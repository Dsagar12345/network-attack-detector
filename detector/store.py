"""Keeps everything that the page shows, in an SQLite database.

The sensor writes and the page reads, each in its own process. SQLite's write-ahead log
lets them do that at the same time.
"""

import contextlib
import datetime
import json
import math
import pathlib
import sqlite3
import time
from collections.abc import Iterable, Iterator, Mapping
from typing import Any

from . import memory
from .alerts import BY_RULES, KINDS, TARGETS, Alert

TABLES = """
CREATE TABLE IF NOT EXISTS alerts (
    id          INTEGER PRIMARY KEY,
    kind        TEXT NOT NULL,
    thing       TEXT NOT NULL,             -- what it is about, to find the same again
    source      TEXT NOT NULL,             -- the address with the most connections, if there are several
    target      TEXT NOT NULL,
    port        INTEGER NOT NULL,
    first_seen  REAL NOT NULL,
    last_seen   REAL NOT NULL,
    raised      REAL NOT NULL,
    urgent      INTEGER NOT NULL,          -- 3: look at it now, 2: today, 1: when there is time
    connections INTEGER NOT NULL,
    score       REAL NOT NULL,             -- how sure the model was, on average. A rule is always sure
    detail      TEXT NOT NULL,
    reasons     TEXT NOT NULL,             -- JSON: the numbers that made the model suspicious
    verdict     TEXT CHECK (verdict IN ('attack', 'harmless')),
    note        TEXT,
    sent        REAL,                      -- when Splunk got it
    targets     TEXT NOT NULL DEFAULT '[]', -- JSON: the attacked computers
    decided     REAL,                      -- when a person said what it is
    until       TEXT,                      -- until this day, the same is harmless too, if the person wants that
    repeats     INTEGER,                   -- the alert whose verdict this one has taken over, or would have
    told        INTEGER NOT NULL DEFAULT 0 -- 1 if the detector had missed it, and a person told it
);
CREATE INDEX IF NOT EXISTS open_things ON alerts (thing) WHERE verdict IS NULL;
CREATE INDEX IF NOT EXISTS judged_things ON alerts (thing) WHERE verdict IS NOT NULL AND repeats IS NULL;
CREATE INDEX IF NOT EXISTS judged_kinds ON alerts (kind, verdict) WHERE verdict IS NOT NULL AND repeats IS NULL;
CREATE INDEX IF NOT EXISTS attackers ON alerts (source) WHERE verdict = 'attack' AND repeats IS NULL;
CREATE TABLE IF NOT EXISTS evidence (      -- some of the connections of each alert
    alert       INTEGER NOT NULL REFERENCES alerts (id) ON DELETE CASCADE,
    begin       REAL NOT NULL,
    source      TEXT NOT NULL,
    source_port INTEGER NOT NULL,
    target      TEXT NOT NULL,
    port        INTEGER NOT NULL,
    seconds     REAL NOT NULL,
    sent        INTEGER NOT NULL,          -- bytes from the source
    received    INTEGER NOT NULL,
    score       REAL NOT NULL,
    packets     TEXT NOT NULL,             -- JSON: for each of the first packets [who sent it, its size, its flags]
    numbers     BLOB                       -- what the model has seen, so that it can learn from this
);
CREATE INDEX IF NOT EXISTS evidence_of_alert ON evidence (alert);
CREATE TABLE IF NOT EXISTS findings (      -- what the rules have noticed
    alert       INTEGER REFERENCES alerts (id) ON DELETE CASCADE,  -- empty for a hint, which is too weak for an alert
    time        REAL NOT NULL,
    source      TEXT NOT NULL,
    source_port INTEGER NOT NULL,
    target      TEXT NOT NULL,
    port        INTEGER NOT NULL,
    rule        INTEGER NOT NULL,          -- its number
    title       TEXT NOT NULL,
    cve         TEXT NOT NULL,             -- one or more, with commas
    technique   TEXT NOT NULL,             -- in MITRE ATT&CK
    worked      INTEGER NOT NULL,          -- 1 if the answer shows that the attack worked
    exploited   TEXT NOT NULL,             -- since when CISA knows that attackers use this weakness
    ransomware  INTEGER NOT NULL,          -- 1 if ransomware uses it
    asked       TEXT NOT NULL,             -- the request, or whatever else it was about
    trick       TEXT NOT NULL,             -- the words that the rule noticed, if they aren't in the address
    answer      TEXT NOT NULL,
    server      TEXT NOT NULL DEFAULT ''   -- which programs the server says it is
);
CREATE INDEX IF NOT EXISTS findings_of_alert ON findings (alert);
CREATE INDEX IF NOT EXISTS findings_by_time ON findings (time);
CREATE TABLE IF NOT EXISTS connections (   -- the latest ones, in case somebody finds out later that it was an attack
    begin       REAL NOT NULL,
    last        REAL NOT NULL,
    source      TEXT NOT NULL,
    source_port INTEGER NOT NULL,
    target      TEXT NOT NULL,
    port        INTEGER NOT NULL,
    seconds     REAL NOT NULL,
    sent        INTEGER NOT NULL,
    received    INTEGER NOT NULL,
    score       REAL NOT NULL,
    packets     TEXT NOT NULL,
    numbers     BLOB NOT NULL
);
CREATE INDEX IF NOT EXISTS connections_by_source ON connections (source, begin);
CREATE TABLE IF NOT EXISTS trainings (     -- when the model has learned from people, and what came out of it
    at          REAL NOT NULL,
    mark        TEXT NOT NULL,             -- changes with every decision
    report      TEXT NOT NULL              -- JSON
);
CREATE TABLE IF NOT EXISTS minutes (       -- what went through the network, minute by minute
    minute      INTEGER PRIMARY KEY,
    packets     INTEGER NOT NULL,
    bytes       INTEGER NOT NULL,
    connections INTEGER NOT NULL,
    suspicious  INTEGER NOT NULL,
    unsure      INTEGER NOT NULL           -- not suspicious, but the model wasn't sure
);
CREATE TABLE IF NOT EXISTS sensor (name TEXT PRIMARY KEY, value NOT NULL);
"""

# What older versions of this program didn't have
ADDED = {
    "alerts": [
        "urgent INTEGER NOT NULL DEFAULT 2",
        "targets TEXT NOT NULL DEFAULT '[]'",
        "decided REAL",
        "until TEXT",
        "repeats INTEGER",
        "told INTEGER NOT NULL DEFAULT 0",
    ],
    "evidence": ["numbers BLOB"],
    "findings": ["server TEXT NOT NULL DEFAULT ''"],
}

NEW_ALERT = """
INSERT INTO alerts (
    kind, thing, source, target, port, first_seen, last_seen, raised, urgent, connections, score, detail, reasons,
    targets, verdict, note, repeats
) VALUES (
    :kind, :thing, :source, :target, :port, :first_seen, :last_seen, :raised, :urgent, :connections, :score, :detail,
    :reasons, :targets, :verdict, :note, :repeats
)
"""

SAME_ALERT = """
UPDATE alerts
SET sent = CASE WHEN :urgent > urgent THEN NULL ELSE sent END,  -- if it got worse, Splunk has to know,
    verdict = CASE WHEN :urgent > urgent THEN NULL ELSE verdict END,  -- and a person has to look again
    thing = :thing, source = :source, target = :target, port = :port, last_seen = :last_seen, urgent = :urgent,
    connections = :connections, score = :score, detail = :detail, reasons = :reasons, targets = :targets
WHERE id = :id
"""

# What a new decision could change: alerts that have taken over a verdict, and open ones that could do so now.
# A sample stays open.
COULD_CHANGE = """
SELECT * FROM alerts WHERE repeats IS NOT NULL AND verdict IS NOT NULL
UNION ALL
SELECT * FROM alerts WHERE repeats IS NULL AND verdict IS NULL
  AND thing IN (SELECT thing FROM alerts WHERE until IS NOT NULL AND verdict = 'harmless' AND repeats IS NULL)
"""
# What a person has decided is kept for a year, because the detector learns from it.
OLD_ALERTS = """
DELETE FROM alerts WHERE last_seen < :before AND coalesce(until, '') < :today
  AND (verdict IS NULL OR repeats IS NOT NULL OR last_seen < :year)
"""
# What patient.py finds goes on for days
QUIET_DAYS = 3 * 86400
SAME_LATELY = "SELECT * FROM alerts WHERE thing = :thing AND last_seen > :last_seen - :quiet ORDER BY id DESC LIMIT 1"
FASTER = {"slow scan": "scan", "slow guessing": "guessing", "beacon": "control"}  # what the model calls the same

TAKE_OVER = "UPDATE alerts SET verdict = :verdict, note = :note, repeats = :repeats WHERE id = :id"

# What a person should look at now comes first, or somebody could hide it behind hundreds of new alerts.
NEWEST = "SELECT * FROM alerts ORDER BY verdict IS NULL AND urgent = 3 DESC, raised DESC, id DESC LIMIT 500"

UNSENT = "SELECT * FROM alerts WHERE sent IS NULL AND raised < ? AND verdict IS NOT 'harmless' ORDER BY raised"

EVIDENCE = "INSERT INTO evidence VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
CONNECTIONS = "INSERT INTO connections VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
FORGET_OLD = "DELETE FROM connections WHERE rowid <= (SELECT max(rowid) FROM connections) - ?"
LATEST = 300_000  # so many connections are kept, which are about 130 MB
TOLD = """
SELECT rowid, begin, last, target, port, received, score FROM connections
WHERE source = :source AND begin BETWEEN :begin AND :end AND (:target = '' OR target = :target) ORDER BY begin
"""
AS_EVIDENCE = """
INSERT INTO evidence
SELECT ?, begin, source, source_port, target, port, seconds, sent, received, score, packets, numbers
FROM connections WHERE rowid = ?
"""

# What people have decided about alerts of the model, since it had to forget everything. That is what it learns from.
JUDGED = """
SELECT id, kind, verdict FROM alerts
WHERE verdict IS NOT NULL AND repeats IS NULL
  AND coalesce(decided, 0) > coalesce((SELECT value FROM sensor WHERE name = 'forgotten'), -1)
  AND EXISTS (SELECT 1 FROM evidence WHERE alert = alerts.id AND numbers IS NOT NULL)
ORDER BY decided DESC, id DESC LIMIT ?
"""
LESSONS = 1000  # it learns from so many decisions, the latest ones, or it would need more memory every day
FINDINGS = "INSERT INTO findings VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"

# What the rules noticed about the same two computers around the time of an alert, without being sure.
HINTS = """
SELECT title, min(time) AS time, count(*) AS times, max(asked) AS asked FROM findings
WHERE alert IS NULL AND source IN (:source, :target) AND target IN (:source, :target)
  AND time BETWEEN :first_seen - 3600 AND :last_seen + 3600
GROUP BY rule ORDER BY time LIMIT 20
"""

MINUTES = """
INSERT INTO minutes VALUES (?, ?, ?, ?, ?, ?)
ON CONFLICT (minute) DO UPDATE SET
    packets     = packets     + excluded.packets,
    bytes       = bytes       + excluded.bytes,
    connections = connections + excluded.connections,
    suspicious  = suspicious  + excluded.suspicious,
    unsure      = unsure      + excluded.unsure
"""

SENSOR = "INSERT INTO sensor VALUES (?, ?) ON CONFLICT (name) DO UPDATE SET value = excluded.value"

# The last minutes that were recorded. The clock fills in the minutes in which nothing happened.
TRAFFIC = """
WITH RECURSIVE
    latest AS (SELECT max(minute) AS minute FROM minutes),
    clock (minute) AS (
        SELECT minute FROM latest WHERE minute IS NOT NULL
        UNION ALL
        SELECT minute - 1 FROM clock WHERE minute > (SELECT minute FROM latest) - ? + 1
    )
SELECT clock.minute,
       coalesce(packets, 0)     AS packets,
       coalesce(bytes, 0)       AS bytes,
       coalesce(connections, 0) AS connections,
       coalesce(suspicious, 0)  AS suspicious
FROM clock LEFT JOIN minutes USING (minute)
ORDER BY clock.minute
"""

# The sums of the last so many minutes.
TOTALS = """
SELECT coalesce(sum(packets), 0)     AS packets,
       coalesce(sum(bytes), 0)       AS bytes,
       coalesce(sum(connections), 0) AS connections,
       coalesce(sum(suspicious), 0)  AS suspicious,
       coalesce(sum(unsure), 0)      AS unsure
FROM minutes WHERE minute > (SELECT max(minute) FROM minutes) - ?
"""

DAYS = 30  # how long everything is kept


class Store:
    def __init__(self, path: str | pathlib.Path) -> None:
        self.path = str(path)
        with self.open() as database:
            database.execute("PRAGMA journal_mode = WAL")
            for table, columns in ADDED.items():
                there = [row["name"] for row in database.execute(f"PRAGMA table_info({table})")]
                for column in columns if there else []:
                    if column.split()[0] not in there:
                        database.execute(f"ALTER TABLE {table} ADD COLUMN {column}")
            database.executescript(TABLES)

    @contextlib.contextmanager
    def open(self) -> Iterator[sqlite3.Connection]:
        database = sqlite3.connect(self.path, timeout=10)
        database.row_factory = sqlite3.Row
        database.execute("PRAGMA foreign_keys = ON")
        database.execute("PRAGMA synchronous = NORMAL")
        try:
            with database:
                yield database
        finally:
            database.close()

    # What the sensor writes

    def save(
        self,
        changes: list[tuple[Alert, dict[str, Any], list[tuple]]],
        minutes: list[tuple[int, ...]],
        sensor: Mapping[str, Any],
        hints: Iterable[tuple] = (),
        connections: Iterable[tuple] = (),
    ) -> None:
        """Everything that happened in the last second, in one go."""
        with self.open() as database:
            for alert, row, evidence in changes:
                if alert.id is None:
                    verdict = self._verdict(self._harmless_before(database, row), memory.sample())
                    alert.id = database.execute(NEW_ALERT, row | verdict).lastrowid
                else:
                    database.execute(SAME_ALERT, row | {"id": alert.id})
                    self._look_again(database, alert.id)
                table = FINDINGS if alert.kind in BY_RULES else EVIDENCE
                database.executemany(table, [(alert.id, *one) for one in evidence])
            database.executemany(FINDINGS, [(None, *one) for one in hints])
            database.executemany(MINUTES, minutes)
            database.executemany(SENSOR, sensor.items())
            if connections:
                database.executemany(CONNECTIONS, connections)
                database.execute(FORGET_OLD, [LATEST])

    @staticmethod
    def _verdict(before: sqlite3.Row | None, sample: bool = False) -> dict[str, Any]:
        """What an alert takes over from an earlier one. A sample stays open, but it knows that it is one."""
        known = before is not None and not sample
        return {
            "verdict": "harmless" if known else None,
            "note": before["note"] if before is not None and known else None,
            "repeats": before["id"] if before is not None else None,
        }

    @staticmethod
    def _harmless_before(database: sqlite3.Connection, row: Mapping[str, Any]) -> sqlite3.Row | None:
        """The alert that was exactly the same, if a person has said that this is harmless every time."""
        kind = database.execute(memory.KIND, row).fetchone()
        if kind["attacks"] > memory.RARE * kind["judged"]:
            return None
        for before in database.execute(memory.SAME, row).fetchall():
            if before["verdict"] == "attack":
                return None  # the latest answer counts
            since = before["decided"] or before["raised"]
            if not memory.still(before["until"], row["first_seen"]) or memory.news(before, row):
                continue
            if not database.execute(memory.ATTACKED_LATER, {"source": row["source"], "since": since}).fetchone():
                return before
        return None

    def _look_again(self, database: sqlite3.Connection, number: int) -> None:
        """An alert that goes on can turn out to be something else than what a person has judged."""
        now = database.execute("SELECT * FROM alerts WHERE id = ? AND repeats IS NOT NULL", [number]).fetchone()
        if now:
            before = database.execute("SELECT * FROM alerts WHERE id = ?", [now["repeats"]]).fetchone()
            if before is None or memory.news(before, now):
                database.execute(TAKE_OVER, self._verdict(None) | {"id": number})

    def notice(self, found: Iterable[Mapping[str, Any]], now: float) -> list[dict[str, Any]]:
        """Saves what patient.py has found, and returns what is new.

        The same thing stays the same alert, until it has been quiet for three days.
        """
        new = list[dict[str, Any]]()
        with self.open() as database:
            for row in found:
                before = database.execute(SAME_LATELY, {"quiet": QUIET_DAYS} | dict(row)).fetchone()
                if before and before["verdict"] == "harmless" and memory.news(before, row):
                    before = None  # a person has seen the old one, but not this
                if before and row["connections"] < before["connections"]:  # it is ending, and an alert never shrinks
                    database.execute("UPDATE alerts SET last_seen = ? WHERE id = ?", [row["last_seen"], before["id"]])
                elif before:
                    database.execute(SAME_ALERT, dict(row) | {"id": before["id"]})
                    self._look_again(database, before["id"])
                elif not self._noticed(database, row):
                    new.append(dict(row) | {"raised": now})
                    verdict = self._verdict(self._harmless_before(database, row), memory.sample())
                    database.execute(NEW_ALERT, new[-1] | verdict)
        return new

    @staticmethod
    def _noticed(database: sqlite3.Connection, row: Mapping[str, Any]) -> bool:
        """Whether the model has raised an alert about the same already. Then a second one says nothing new."""
        since = {"faster": FASTER.get(row["kind"]), "source": row["source"], "since": row["last_seen"] - QUIET_DAYS}
        some = database.execute(
            "SELECT targets FROM alerts WHERE kind = :faster AND source = :source AND last_seen > :since", since
        ).fetchall()
        known = {target for one in some for target in json.loads(one["targets"])}
        return bool(some) and (row["kind"] == "slow scan" or known.issuperset(json.loads(row["targets"])))

    def clean_up(self, now: float | None = None) -> None:
        now = now or time.time()
        before, today = now - DAYS * 86400, datetime.date.fromtimestamp(now).isoformat()
        with self.open() as database:
            database.execute(OLD_ALERTS, {"before": before, "year": now - 365 * 86400, "today": today})
            database.execute("DELETE FROM connections WHERE last < ?", [before])
            database.execute("DELETE FROM findings WHERE alert IS NULL AND time < ?", [before])
            database.execute("DELETE FROM minutes WHERE minute < ?", [before // 60])
            database.execute("DELETE FROM trainings WHERE at < ?", [now - 365 * 86400])

    # What the page reads

    def alerts(self) -> list[dict[str, Any]]:
        with self.open() as database:
            rows = database.execute(NEWEST)
            return [self._alert(row) for row in rows]

    def alert(self, number: int) -> dict[str, Any] | None:
        """One alert, together with some of its connections."""
        with self.open() as database:
            row = database.execute("SELECT * FROM alerts WHERE id = ?", [number]).fetchone()
            if row is None:
                return None
            evidence = database.execute("SELECT * FROM evidence WHERE alert = ? ORDER BY begin LIMIT 200", [number])
            connections = [dict(one) | {"packets": json.loads(one["packets"]), "numbers": None} for one in evidence]
            findings = database.execute("SELECT * FROM findings WHERE alert = ? ORDER BY time LIMIT 1000", [number])
            more = {
                "findings": [dict(one) for one in findings],
                "hints": [dict(one) for one in database.execute(HINTS, dict(row))],
            }
            return self._alert(row) | {"evidence": connections} | more

    @staticmethod
    def _alert(row: sqlite3.Row) -> dict[str, Any]:
        return dict(row) | {key: json.loads(row[key]) for key in ("reasons", "targets")}

    def decide(self, number: int, verdict: str, note: str, until: str | None = None, now: float | None = None) -> bool:
        """Saves what a person says, and looks again at every alert that this could change."""
        with self.open() as database:
            change = database.execute(
                "UPDATE alerts SET verdict = ?, note = ?, until = ?, decided = ?, repeats = NULL WHERE id = ?",
                [verdict, note, until if verdict == "harmless" else None, now or time.time(), number],
            )
            for one in database.execute(COULD_CHANGE).fetchall() if change.rowcount else []:
                before = self._harmless_before(database, dict(one))
                if one["repeats"] != (before["id"] if before else None):
                    database.execute(TAKE_OVER, self._verdict(before) | {"id": one["id"]})
            return change.rowcount == 1

    def before(self, number: int) -> dict[str, Any] | None:
        """The last time that a person has decided about the same thing, and what is new now."""
        with self.open() as database:
            now = database.execute("SELECT * FROM alerts WHERE id = ?", [number]).fetchone()
            for before in database.execute(memory.SAME, dict(now)).fetchall() if now else []:
                if before["id"] != number:
                    return self._alert(before) | {"news": memory.news(before, now)}
        return None

    def tell(self, kind: str, source: str, begin: float, end: float, note: str, target: str = "") -> int | None:
        """A person has found an attack that the detector had missed. It becomes an alert like the others."""
        alert, sure = Alert(kind, 0, 0), 0.0
        rows: list[int] = []
        with self.open() as database:
            for one in database.execute(TOLD, {"source": source, "begin": begin, "end": end, "target": target}):
                if not rows:
                    alert.first = one["begin"]
                rows.append(one["rowid"])  # there can be very many
                alert.add(one["last"], source, one["target"], one["port"], None, silent=not one["received"], sent=0)
                sure += one["score"]
            if not rows:
                return None
            _, usual, port = alert.usual()
            score, now = sure / len(rows), time.time()
            row = {
                "kind": kind,
                "thing": alert.thing(),
                "source": source,
                "target": usual,
                "port": port,
                "first_seen": alert.first,
                "last_seen": alert.last,
                "raised": now,
                "urgent": KINDS[kind].urgent,
                "connections": alert.count,
                "score": score,
                "detail": alert.detail(),
                "reasons": json.dumps({"port": None, "score": score, "reasons": []}),
                "targets": json.dumps([one for one, _ in alert.targets.most_common(TARGETS)]),
            }
            number = database.execute(NEW_ALERT, row | {"verdict": "attack", "note": note, "repeats": None}).lastrowid
            database.execute("UPDATE alerts SET told = 1, decided = ?, sent = ? WHERE id = ?", [now, now, number])
            some = rows[:: math.ceil(len(rows) / Alert.KEEP)]
            database.executemany(AS_EVIDENCE, [(number, row) for row in some])
            return number

    # What learn.py needs

    def judged(self) -> list[tuple[int, str, str]]:
        """Each alert that the model can learn from, with its kind and what a person said."""
        with self.open() as database:
            return sorted(tuple(row) for row in database.execute(JUDGED, [LESSONS]))

    def numbers(self, alert: int) -> list[bytes]:
        """What the model has seen of its connections."""
        with self.open() as database:
            rows = database.execute("SELECT numbers FROM evidence WHERE alert = ? ORDER BY begin", [alert])
            return [row["numbers"] for row in rows if row["numbers"]]

    def last_decision(self) -> float:
        with self.open() as database:
            return database.execute("SELECT coalesce(max(decided), 0) FROM alerts").fetchone()[0]

    def learning(self) -> None:
        """The program that learns is alive."""
        with self.open() as database:
            database.execute(SENSOR, ["learner", time.time()])

    def trained(self, report: Mapping[str, Any], mark: str, number: int | None = None) -> int | None:
        """Notes what came out of a training, or that one has begun."""
        what = [time.time(), mark, json.dumps(report)]
        with self.open() as database:
            if number is None:
                return database.execute("INSERT INTO trainings VALUES (?, ?, ?)", what).lastrowid
            database.execute("UPDATE trainings SET at = ?, mark = ?, report = ? WHERE rowid = ?", [*what, number])
            return number

    def trainings(self, most: int = 10) -> list[dict[str, Any]]:
        """What the model has learned from people, the latest first."""
        with self.open() as database:
            rows = database.execute("SELECT rowid AS number, * FROM trainings ORDER BY at DESC LIMIT ?", [most])
            return [dict(row) | {"report": json.loads(row["report"])} for row in rows]

    def forget_lessons(self) -> None:
        """Nothing that was decided until now teaches the model anything. It still counts for the same alerts."""
        with self.open() as database:
            database.execute(SENSOR, ["forgotten", time.time()])

    def traffic(self, minutes: int = 60) -> list[dict[str, int]]:
        with self.open() as database:
            return [dict(row) for row in database.execute(TRAFFIC, [minutes])]

    def sensor(self) -> dict[str, Any]:
        with self.open() as database:
            return dict(database.execute("SELECT name, value FROM sensor").fetchall())

    def totals(self, minutes: int = DAYS * 24 * 60) -> dict[str, int]:
        with self.open() as database:
            return dict(database.execute(TOTALS, [minutes]).fetchone())

    def unsure(self) -> float | None:
        """The share of the last day's harmless connections that the model wasn't sure about, if there are enough."""
        day = self.totals(24 * 60)
        harmless = day["connections"] - day["suspicious"]
        return day["unsure"] / harmless if harmless >= 1000 else None

    # What splunk.py needs

    def unsent(self, before: float) -> list[dict[str, Any]]:
        with self.open() as database:
            rows = database.execute(UNSENT, [before])
            return [self._alert(row) for row in rows]

    def sent(self, number: int) -> None:
        with self.open() as database:
            database.execute("UPDATE alerts SET sent = ? WHERE id = ?", [time.time(), number])
