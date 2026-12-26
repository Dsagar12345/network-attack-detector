"""Keeps everything that the page shows, in an SQLite database.

The sensor writes and the page reads, each in its own process. SQLite's write-ahead log
lets them do that at the same time.
"""

import contextlib
import json
import pathlib
import sqlite3
import time
from collections.abc import Iterable, Iterator, Mapping
from typing import Any

from .alerts import BY_RULES, Alert

TABLES = """
CREATE TABLE IF NOT EXISTS alerts (
    id          INTEGER PRIMARY KEY,
    kind        TEXT NOT NULL,
    thing       TEXT NOT NULL,             -- what a person has to judge only once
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
    sent        REAL                       -- when Splunk got it
);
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
    packets     TEXT NOT NULL              -- JSON: for each of the first packets [who sent it, its size, its flags]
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
ADDED = {"alerts": "urgent INTEGER NOT NULL DEFAULT 2", "findings": "server TEXT NOT NULL DEFAULT ''"}

NEW_ALERT = """
INSERT INTO alerts (
    kind, thing, source, target, port, first_seen, last_seen, raised, urgent, connections, score, detail, reasons,
    verdict, note
) VALUES (
    :kind, :thing, :source, :target, :port, :first_seen, :last_seen, :raised, :urgent, :connections, :score, :detail,
    :reasons, :verdict, :note
)
"""

# What a person said about the same thing the last time. If it was less urgent then, that doesn't count: a test of
# the company may be harmless, but not if one of its attacks has suddenly worked.
LAST_VERDICT = """
SELECT verdict, note FROM alerts
WHERE verdict IS NOT NULL AND thing = :thing AND urgent >= :urgent ORDER BY id DESC LIMIT 1
"""

SAME_ALERT = """
UPDATE alerts
SET sent = CASE WHEN :urgent > urgent THEN NULL ELSE sent END,  -- if it got worse, Splunk has to know,
    verdict = CASE WHEN :urgent > urgent THEN NULL ELSE verdict END,  -- and a person has to look again
    thing = :thing, source = :source, target = :target, port = :port, last_seen = :last_seen, urgent = :urgent,
    connections = :connections, score = :score, detail = :detail, reasons = :reasons
WHERE id = :id
"""

# What a person should look at now comes first, or somebody could hide it behind hundreds of new alerts.
NEWEST = "SELECT * FROM alerts ORDER BY verdict IS NULL AND urgent = 3 DESC, raised DESC, id DESC LIMIT 500"

UNSENT = "SELECT * FROM alerts WHERE sent IS NULL AND raised < ? AND verdict IS NOT 'harmless' ORDER BY raised"

EVIDENCE = "INSERT INTO evidence VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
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
            for table, column in ADDED.items():
                there = [row["name"] for row in database.execute(f"PRAGMA table_info({table})")]
                if there and column.split()[0] not in there:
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
    ) -> None:
        """Everything that happened in the last second, in one go."""
        with self.open() as database:
            for alert, row, evidence in changes:
                if alert.id is None:
                    last = database.execute(LAST_VERDICT, row).fetchone()
                    known = last if last and last["verdict"] == "harmless" else {"verdict": None, "note": None}
                    alert.id = database.execute(NEW_ALERT, row | dict(known)).lastrowid
                else:
                    database.execute(SAME_ALERT, row | {"id": alert.id})
                table = FINDINGS if alert.kind in BY_RULES else EVIDENCE
                database.executemany(table, [(alert.id, *one) for one in evidence])
            database.executemany(FINDINGS, [(None, *one) for one in hints])
            database.executemany(MINUTES, minutes)
            database.executemany(SENSOR, sensor.items())

    def clean_up(self, now: float | None = None) -> None:
        before = (now or time.time()) - DAYS * 86400
        with self.open() as database:
            database.execute("DELETE FROM alerts WHERE last_seen < ?", [before])
            database.execute("DELETE FROM findings WHERE alert IS NULL AND time < ?", [before])
            database.execute("DELETE FROM minutes WHERE minute < ?", [before // 60])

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
            connections = [dict(one) | {"packets": json.loads(one["packets"])} for one in evidence]
            findings = database.execute("SELECT * FROM findings WHERE alert = ? ORDER BY time LIMIT 1000", [number])
            more = {
                "findings": [dict(one) for one in findings],
                "hints": [dict(one) for one in database.execute(HINTS, dict(row))],
            }
            return self._alert(row) | {"evidence": connections} | more

    @staticmethod
    def _alert(row: sqlite3.Row) -> dict[str, Any]:
        return dict(row) | {"reasons": json.loads(row["reasons"])}

    def decide(self, number: int, verdict: str, note: str) -> bool:
        with self.open() as database:
            change = database.execute("UPDATE alerts SET verdict = ?, note = ? WHERE id = ?", [verdict, note, number])
            return change.rowcount == 1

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
