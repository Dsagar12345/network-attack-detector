"""Finds attackers who take their time.

The model looks at the last minutes. Somebody who tries one port every five minutes gets past it, and so does a
program that calls its owner once an hour. So this part remembers for 30 days who has called whom, and once an hour,
it looks for five things:

- Somebody tries one closed port after the other.
- Somebody signs in at the same service again and again, and always says the same.
- A program calls the same stranger as regularly as a clock.
- A computer sends much more out of the network than on any day before.
- A computer suddenly signs in at many others.

Ordinary programs do most of this too: they look for updates, fetch mail and make backups. But they do it every week,
and often on many computers. So what counts is what is new here, and what hardly anybody else does.
docs/patient.md says how I tried that out, and how often it goes wrong.
"""

import json
import sqlite3
import struct
import time as clock
from collections import Counter, defaultdict
from collections.abc import Iterable, Iterator, Mapping
from ipaddress import ip_address, ip_network
from itertools import pairwise
from statistics import median
from typing import Any, NamedTuple

from numpy.typing import NDArray

from .alerts import SERVICES, address, duration, local
from .connections import TCP, UDP, Connection
from .features import NAMES
from .language import VARIABLES

HOUR, DAY = 3600, 86400
KEPT = 30 * DAY  # so long it remembers who has called whom
USUAL = 3 * DAY  # after so long, it knows what is usual here
SAVE = 600  # so often it writes down what it remembers
MOST = 1_000_000  # so many pairs of a computer and a service fit in. These are about 200 MB
WAITING = 50_000  # so many of them may wait until they are written down

TOGETHER = 10  # seconds. Calls that begin in so short a time are one visit
VISITS = 48  # so many of the latest visits are kept for each pair
WINDOW = 60  # hours. So far back it looks for regular calls
HOURS = 16  # so many of these hours need a visit
WOBBLE = 0.3  # half of the pauses differ from the usual one by less than this share of it
ALIKE = 0.8  # so many of the visits have to say the same
RARE = 0.01  # a stranger is an address that at most two computers call, or this share of them ...
SEVERAL, EVERYBODY = 3, 0.8  # ... or a new one, if so many do that, and most of its callers are as regular as a clock
CROWD, MANY = 10, 100  # if more strangers do the same, or more computers of the network, they share one alert

DOORS, DOOR_TIME = 20, 3 * DAY  # so many closed ports that somebody has never tried before, in so long
GUESSES, GUESS_HOURS = 12, 6  # so many sign-ins, in so many different hours
SHORT = 10_000  # bytes. A wrong password doesn't say more, and doesn't get more
NEW = 10  # in a day, a computer signs in at so many others for the first time
UPLOAD, RECORD = 100_000_000, 5  # so many bytes in a day, and so many times more than on any day before
LARGE = 100_000  # from so many bytes on, it also writes down where they went

# Where people sign in. Mail isn't among them, because every mail program asks for new mail all day long.
SIGN_IN = {21, 22, 23, 1433, 1521, 3306, 3389, 5432, 5900}
ADMIN = {22, 23, 135, 139, 445, 3389, 5900, 5985, 5986}  # who gets in here can do anything
# Outside of the network, a closed port means nothing, because file sharing and phone programs try thousands. But if
# somebody tries one of these at many addresses, it is a worm, or it sends spam.
WANTED = SIGN_IN | ADMIN | {25, 2323, 5555, 6379, 7547}
TIME_SERVICE = 123  # every computer asks for the time, as regularly as a clock

SENT, RECEIVED, ACCEPTED = map(NAMES.index, ("bytes from source", "bytes from target", "call accepted"))
MASK = (1 << WINDOW) - 1
VISIT = struct.Struct("<LLL")  # when, and how many bytes were sent and received
LARGEST = 2**32 - 1

Key = tuple[bytes, bytes, int, int]  # who, whom, the port and the protocol

TABLES = """
CREATE TABLE IF NOT EXISTS pairs (         -- who has called whom in the last 30 days
    source      TEXT NOT NULL,
    target      TEXT NOT NULL,
    port        INTEGER NOT NULL,
    protocol    INTEGER NOT NULL,
    network     BLOB NOT NULL,             -- the beginning of the target's address, as its neighbours have it too
    outside     INTEGER NOT NULL,          -- 1 if the source is outside of the network, 2 if the target is, 3 for both
    first       REAL NOT NULL,             -- when it called for the first time
    new         INTEGER NOT NULL,          -- 1 if the detector had been watching for three days before that
    last        REAL NOT NULL,
    calls       INTEGER NOT NULL,
    answers     INTEGER NOT NULL,          -- how many of them somebody answered, even if he had nothing to say
    hours       INTEGER NOT NULL,          -- a bit for each of the last 60 hours. The lowest is that of the last call
    visits      BLOB NOT NULL,             -- the latest ones: when, and how many bytes were sent and received
    PRIMARY KEY (source, target, port, protocol)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS uploads (       -- how much each computer sends out of the network
    source      TEXT NOT NULL,
    day         INTEGER NOT NULL,
    target      TEXT NOT NULL,             -- empty for the sum
    bytes       INTEGER NOT NULL,
    PRIMARY KEY (source, day, target)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS watching (      -- without a break of a day
    since       REAL NOT NULL,
    until       REAL NOT NULL
);
"""
KNOWN = """
SELECT new, first, last, calls, answers, hours, visits FROM pairs
WHERE (source, target, port, protocol) = (?, ?, ?, ?)
"""
KEEP = "REPLACE INTO pairs VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
SEND = "INSERT INTO uploads VALUES (?, ?, ?, ?) ON CONFLICT DO UPDATE SET bytes = bytes + excluded.bytes"

# If there is no more room, what is older than three days goes first, beginning with those who have called only once.
LEAST = """
DELETE FROM pairs WHERE (source, target, port, protocol) IN (
    SELECT source, target, port, protocol FROM pairs ORDER BY last >= ?, calls > 1, last LIMIT ?
)
"""
SMALLEST = """
DELETE FROM uploads WHERE (source, day, target) IN (SELECT source, day, target FROM uploads ORDER BY bytes LIMIT ?)
"""
REGULAR = "SELECT * FROM pairs WHERE outside = 2 AND last > ? AND length(visits) >= ?"
GUESSED = f"""
SELECT * FROM pairs
WHERE outside & 2 = 0 AND last > ? AND length(visits) >= ? AND answers > 0 AND port IN ({", ".join(map(str, SIGN_IN))})
"""  # noqa: S608 - all numbers in here are my own
# A port that never answered. If the other side had called before, it may only be a late answer.
CLOSED = f"""
FROM pairs WHERE answers = 0 AND first > :since
  AND (outside & 2 = 0 OR protocol = {TCP} AND port IN ({", ".join(map(str, WANTED))}))
  AND NOT (protocol = {UDP} AND port >= 1024 AND EXISTS (
    SELECT 1 FROM pairs AS other WHERE other.source = pairs.target AND other.target = pairs.source AND other.answers > 0
  ))
"""  # noqa: S608
SCANNERS = f"""
SELECT source {CLOSED} GROUP BY source HAVING count(*) >= {DOORS} AND max(first) > :since + {DOOR_TIME - DAY}
"""
TRIED = f"SELECT * {CLOSED} AND source = :source ORDER BY first"
ANSWERED = "SELECT target, port FROM pairs WHERE source = ? AND answers > 0"
SPREAD = f"""
SELECT * FROM pairs
WHERE outside = 0 AND answers > 0 AND new AND first > ? AND port IN ({", ".join(map(str, ADMIN))})
"""  # noqa: S608
CALLERS = """
SELECT count(*) AS callers, min(first) AS first, min(new) AS new FROM pairs
WHERE target = :target AND port = :port AND protocol = :protocol AND outside & 1 = 0
"""
NEAR = """
SELECT network, count(DISTINCT source) AS callers, min(first) AS first, min(new) AS new
FROM pairs WHERE outside = 2 GROUP BY network
"""
COMPUTERS = "SELECT count(DISTINCT source) FROM pairs WHERE outside & 1 = 0"
BIG_DAYS = "SELECT source, bytes FROM uploads WHERE day = ? AND target = '' AND bytes >= ?"
DAYS = "SELECT day, bytes FROM uploads WHERE source = ? AND target = '' AND day <= ? ORDER BY day"
WHERE_TO = "SELECT target, bytes FROM uploads WHERE source = ? AND target != '' AND day = ? ORDER BY bytes DESC"
ANYBODY = "SELECT coalesce(min(first), 0) AS first, min(new) AS new FROM pairs WHERE target = ?"


class Pair:
    """How one computer uses one service of another."""

    __slots__ = ("answers", "calls", "first", "hours", "last", "visits")

    def __init__(
        self, first: float, last: float, calls: int = 0, answers: int = 0, hours: int = 0, visits: bytes = b""
    ) -> None:
        self.first, self.last, self.calls, self.answers, self.hours = first, last, calls, answers, hours
        self.visits: list[tuple[float, int, int]] = list(VISIT.iter_unpack(visits))

    def call(self, time: float, sent: int, received: int, answered: bool) -> None:
        self.calls += 1
        self.answers += answered
        self.mark(time, 1)
        if not self.visits or abs(time - self.visits[-1][0]) >= TOGETHER:
            self.visits.append((time, sent, received))
            if len(self.visits) > 2 * VISITS:
                del self.visits[:VISITS]

    def mark(self, last: float, hours: int) -> None:
        """Adds hours with calls. The lowest bit is for the hour of the last one."""
        ahead = int(last // HOUR) - int(self.last // HOUR)
        if ahead >= 0:
            self.hours = (self.hours << min(ahead, WINDOW)) & MASK | hours
        else:
            self.hours |= (hours << min(-ahead, WINDOW)) & MASK
        self.first, self.last = min(self.first, last), max(self.last, last)

    def add(self, old: "Pair") -> None:
        """What was known before."""
        self.mark(old.last, old.hours)
        self.first = min(self.first, old.first)
        self.calls, self.answers = self.calls + old.calls, self.answers + old.answers
        if self.visits and old.visits and abs(self.visits[0][0] - old.visits[-1][0]) < TOGETHER:
            del self.visits[0]
        self.visits = old.visits + self.visits

    def packed(self) -> bytes:
        latest = sorted(self.visits)[-VISITS:]
        return b"".join(VISIT.pack(int(when), min(sent, LARGEST), min(got, LARGEST)) for when, sent, got in latest)


class Rhythm(NamedTuple):
    """How somebody calls the same service, again and again."""

    hours: int  # in so many different ones
    pauses: list[float]
    every: float  # the usual pause
    wobble: float  # 0 is a clock, and people are above 0.5
    alike: float  # so many of the visits said the same ...
    answered: float  # ... and so many got the same answer
    sent: float  # the usual number of bytes
    received: float


def rhythm(row: sqlite3.Row) -> Rhythm:
    visits = [visit for visit in VISIT.iter_unpack(row["visits"]) if visit[0] > row["last"] - WINDOW * HOUR]
    pauses = [float(after[0] - before[0]) for before, after in pairwise(visits)]
    every = median(pauses) if pauses else 0.0
    wobble = median(abs(pause - every) for pause in pauses) / every if every else 1.0

    def usual(sizes: list[int]) -> tuple[float, float]:
        middle = median(sizes)
        return sum(abs(size - middle) <= 16 + middle / 20 for size in sizes) / len(sizes), middle

    (alike, sent), (answered, received) = (usual([visit[side] for visit in visits]) for side in (1, 2))
    return Rhythm(row["hours"].bit_count(), pauses, every, wobble, alike, answered, sent, received)


Call = tuple[sqlite3.Row, Rhythm]


class Past:
    """Who has called whom in the last 30 days. Without a path, it forgets everything at the end."""

    def __init__(self, path: str = "", home: str = "") -> None:
        # Only one thread uses it at a time
        self.database = sqlite3.connect(path, timeout=10, check_same_thread=False)
        self.database.row_factory = sqlite3.Row
        self.database.execute("PRAGMA synchronous = NORMAL")
        self.database.executescript(TABLES)
        self.home = [ip_network(one.strip()) for one in (home or VARIABLES["HOME_NET"]).strip("[]").split(",")]
        self.where: dict[bytes, bool] = {}
        self.now: dict[Key, Pair] = {}
        self.sent: Counter[tuple[bytes, int, bytes]] = Counter()
        self.since = self.until = self.saved = 0.0
        for row in self.database.execute("SELECT * FROM watching"):
            self.since, self.until = row
        self.no_room = 0  # so many pairs there was no room for, although they were still needed

    def start_over(self) -> None:
        """What comes next is from an earlier time, so it has nothing to do with all this."""
        self.now, self.sent, self.since, self.until, self.saved = {}, Counter(), 0.0, 0.0, 0.0
        with self.database:
            for table in ("pairs", "uploads", "watching"):
                self.database.execute(f"DELETE FROM {table}")  # noqa: S608

    def inside(self, raw: bytes) -> bool:
        known = self.where.get(raw)
        if known is None:
            if len(self.where) > 100_000:
                self.where.clear()
            one = ip_address(raw)
            known = self.where[raw] = any(one in network for network in self.home)
        return known

    # What it remembers

    def add(self, connections: list[Connection], numbers: NDArray) -> None:
        some = numbers[:, [SENT, RECEIVED, ACCEPTED]].tolist()
        for one, (sent, received, accepted) in zip(connections, some, strict=True):
            who = one.source, one.target, one.port, one.protocol
            self.call(one.times[0], *who, int(sent), int(received), one.goes_on, accepted > 0)

    def call(
        self,
        time: float,
        source: bytes,
        target: bytes,
        port: int,
        protocol: int,
        sent: int,
        received: int,
        goes_on: bool = False,
        accepted: bool = False,
    ) -> None:
        """One call. A long connection comes in several parts, and then all but the first one only go on.

        A server can accept a call without saying anything, for example if somebody sends it a file.
        """
        if means_everybody(target):
            return
        time = possible(time)
        if not goes_on:
            key = source, target, port, protocol
            pair = self.now.get(key)
            if pair is None:
                pair = self.now[key] = Pair(time, time)
            pair.call(time, sent, received, accepted or received > 0)
        if sent and self.inside(source) and not self.inside(target):
            day = int(time // DAY)
            self.sent[source, day, b""] += sent
            if sent >= LARGE:
                self.sent[source, day, target] += sent
        if len(self.now) >= WAITING:
            self.save(self.until or time)

    def save(self, now: float = 0.0) -> None:
        """Writes down what happened since the last time."""
        now = possible(now)
        if now:
            self.watch(now)
        with self.database as database:
            for key, pair in self.now.items():
                source, target, port, protocol = key
                names = address(source), address(target), port, protocol
                new = pair.first >= self.since + USUAL  # otherwise, it may have been usual long before
                if known := database.execute(KNOWN, names).fetchone():
                    new, *before = known
                    pair.add(Pair(*before))
                outside = (not self.inside(source)) + 2 * (not self.inside(target))
                what = pair.first, new, pair.last, pair.calls, pair.answers, pair.hours, pair.packed()
                database.execute(KEEP, (*names, neighbours(target), outside, *what))
            uploads = [(address(a), day, address(b) if b else "", size) for (a, day, b), size in self.sent.items()]
            database.executemany(SEND, uploads)
        self.now, self.sent, self.saved = {}, Counter(), now or self.saved

    def watch(self, now: float) -> None:
        """What begins while nobody watches isn't new. So after a break, it has to find out again what is usual."""
        if now < self.until - DAY:  # the clock was wrong
            self.start_over()
        if now > self.until + DAY:
            self.since = now
        self.until = max(self.until, now)
        with self.database as database:
            database.execute("DELETE FROM watching")
            database.execute("INSERT INTO watching VALUES (?, ?)", [self.since, self.until])

    def forget(self, now: float) -> None:
        with self.database as database:
            database.execute("DELETE FROM pairs WHERE last < ?", [now - KEPT])
            database.execute("DELETE FROM uploads WHERE day < ?", [(now - KEPT) // DAY])
            many = database.execute("SELECT count(*) FROM pairs").fetchone()[0]
            if many > MOST:  # in a busy network, that is ordinary. But an attacker can do it too, and very fast
                too_many, needed = many - MOST * 9 // 10, now - DOOR_TIME
                old = database.execute("SELECT count(*) FROM pairs WHERE last < ?", [needed]).fetchone()[0]
                self.no_room += max(0, too_many - old)
                database.execute(LEAST, [needed, too_many])
            many = database.execute("SELECT count(*) FROM uploads").fetchone()[0]
            if many > MOST:
                database.execute(SMALLEST, [many - MOST * 9 // 10])

    # What it finds

    def look(self, now: float) -> list[dict[str, Any]]:
        """Everything that looks like a patient attacker, ready for the database."""
        now = possible(now)
        self.save(now)
        self.forget(now)
        kinds = self.scans, self.guesses, self.regular, self.uploads, self.spreads
        return [alert for kind in kinds for alert in self.together(kind(now))]

    def together(self, found: Iterable[dict[str, Any]]) -> Iterator[dict[str, Any]]:
        """Hundreds of strangers a day try the doors of a server on the internet. They share one alert.

        In the network, everybody gets his own. But somebody could make up thousands, to hide behind them.
        """
        strangers, others = list[dict[str, Any]](), list[dict[str, Any]]()
        for one in found:
            (others if self.inside(ip_address(one["source"]).packed) else strangers).append(one)
        for some, most, who in (strangers, CROWD, "strangers"), (others, MANY, "computers"):
            if len(some) <= most:
                yield from some
                continue
            busiest = max(some, key=lambda one: (one["urgent"], one["connections"]))
            targets = dict.fromkeys(target for one in some for target in json.loads(one["targets"]))
            names = ", ".join([one["source"] for one in some][:20])
            reasons = json.loads(busiest["reasons"])
            yield busiest | {
                "thing": f"{busiest['kind']} by many {who}",
                "detail": f"{len(some)} {who} do this. For example: {busiest['detail']}",
                "connections": sum(one["connections"] for one in some),
                "targets": json.dumps(list(targets)[:1000]),
                "reasons": json.dumps(reasons | {"why": [f"Some of them are {names}.", *reasons["why"]]}),
            }

    def scans(self, now: float) -> Iterator[dict[str, Any]]:
        """Somebody who tries many ports that never answered."""
        since = {"since": now - DOOR_TIME}
        for (source,) in self.database.execute(SCANNERS, since).fetchall():
            doors = self.database.execute(TRIED, since | {"source": source}).fetchall()
            outside = Counter(row["port"] for row in doors if row["outside"] & 2)
            doors = [row for row in doors if not row["outside"] & 2 or outside[row["port"]] >= DOORS]
            if len(doors) < DOORS:
                continue
            targets, ports = Counter(row["target"] for row in doors), Counter(row["port"] for row in doors)
            target, port = targets.most_common(1)[0][0], ports.most_common(1)[0][0]
            pauses = [after["first"] - before["first"] for before, after in pairwise(doors)]
            where = target if len(targets) == 1 else f"{len(targets):,} computers"
            what = f"{service(port)} of {where}" if len(ports) == 1 else f"{len(ports):,} ports of {where}"
            what = what if [*ports] != [0] else f"to reach {where} with a ping"
            took, usual = duration(doors[-1]["first"] - doors[0]["first"]), median(pauses)
            why = ["An ordinary computer knows which services are there. In three days, only a few of its calls fail."]
            if usual >= TOGETHER:
                why.append(f"The usual pause between two of them was {pause(usual)}.")
            answered = self.database.execute(ANSWERED, [source]).fetchall()
            if opened := sorted({row["port"] for row in answered if row["target"] in targets}):
                some = ", ".join(map(service, opened[:10])) + (" and others" if len(opened) > 10 else "")
                why.append(f"But on the same computer{'s' * (len(targets) > 1)}, it also got answers: {some}.")
            urgent = 2
            if doors[-1]["outside"] & 1:
                urgent = 1  # that happens all day long
            elif not doors[-1]["outside"] and not doors[-1]["new"]:
                urgent = 1  # perhaps it has always looked for a printer that is gone
                why.append(novelty(doors[0], ""))
            yield self.alert(
                "slow scan", f"slow scan by {source}", doors[0],
                f"{source} tried {what} in {took}. None of them ever answered it.", why,
                target=target, port=port, connections=len(doors), last=doors[-1]["first"], targets=list(targets),
                urgent=urgent, pauses=pauses[-VISITS:], places=places(doors),
            )  # fmt: skip

    def guesses(self, now: float) -> Iterator[dict[str, Any]]:
        """Somebody who signs in again and again, and always says the same. A wrong password looks like that."""
        found: defaultdict[tuple[str, int], list[Call]] = defaultdict(list)
        for row in self.database.execute(GUESSED, [now - DAY, GUESSES * VISIT.size]):
            if row["outside"] & 1 or row["new"]:
                how = rhythm(row)
                often = how.hours >= GUESS_HOURS and len(how.pauses) >= GUESSES - 1
                short = 0 < how.received <= SHORT and how.sent <= SHORT
                if often and short and min(how.alike, how.answered) >= ALIKE:
                    found[row["source"], row["port"]].append((row, how))
        for (source, port), some in found.items():
            row, how = max(some, key=lambda one: one[0]["calls"])
            calls, last = sum(one["calls"] for one, _ in some), max(one["last"] for one, _ in some)
            since = min((one for one, _ in some), key=lambda one: one["first"])
            took = duration(last - since["first"])
            where = row["target"] if len(some) == 1 else f"{len(some)} computers"
            why = [
                f"{share(how.alike)} of the calls said the same, and {share(how.answered)} got the same answer. "
                "A wrong password always looks the same from outside.",
                f"The usual pause between two of them is {pause(how.every)}.",
                novelty(since, f"{source} had never signed in there"),
            ]
            yield self.alert(
                "slow guessing", f"slow guessing by {source} at {row['target']} port {port}", row,
                f"{source} called {service(port)} of {where} {calls:,} times in {took}.", why, pauses=how.pauses,
                connections=calls, first=since["first"], last=last, score=min(how.alike, how.answered),
                targets=[one["target"] for one, _ in some],
            )  # fmt: skip

    def regular(self, now: float) -> Iterator[dict[str, Any]]:
        """Programs that call the same stranger again and again."""
        found: defaultdict[tuple[str, int, int], list[Call]] = defaultdict(list)
        for row in self.database.execute(REGULAR, [now - 4 * HOUR, HOURS * VISIT.size]):
            if row["protocol"] not in (TCP, UDP) or (row["protocol"], row["port"]) == (UDP, TIME_SERVICE):
                continue
            how = rhythm(row)
            if how.hours >= HOURS and how.wobble <= WOBBLE and how.alike >= ALIKE:
                found[row["target"], row["port"], row["protocol"]].append((row, how))
        if not found:
            return
        # Big services have hundreds of addresses, so what counts is who has called one near it
        near = {row["network"]: row for row in self.database.execute(NEAR)}
        computers = self.database.execute(COMPUTERS).fetchone()[0]
        strangers: defaultdict[str, list[Call]] = defaultdict(list)
        for some in found.values():
            row = some[0][0]
            callers = self.database.execute(CALLERS, dict(row)).fetchone() if len(some) >= SEVERAL else None
            if callers and callers["new"] and len(some) >= EVERYBODY * callers["callers"]:
                yield self.outbreak(some, callers)
            elif near[row["network"]]["callers"] <= max(2, computers * RARE):
                for one in some:
                    strangers[one[0]["source"]].append(one)
        for some in strangers.values():
            yield self.beacon(some, near, computers)

    def beacon(self, some: list[Call], near: Mapping[bytes, sqlite3.Row], computers: int) -> dict[str, Any]:
        """One computer, and all strangers that it calls as regularly as a clock."""
        some.sort(key=lambda one: (-one[1].hours, one[1].wobble))
        row, how = some[0]
        source, stranger, crowd = row["source"], near[row["network"]], len(some) > CROWD
        main = f"{row['target']}, {service(row['port'])}, about every {pause(how.every)}"
        text = f"{source} calls {main}. It did so in {how.hours} different hours."
        if len(some) > 1:
            text = f"{source} calls {len(some)} strangers as regularly as a clock. One of them is {main}."
        others = "only this one has" if stranger["callers"] == 1 else f"{stranger['callers']} have"
        compared = f"Of {computers} computers here, {others} ever called this address or one next to it."
        why = [
            f"Half of the pauses between these calls differ from {pause(how.every)} by less than {share(how.wobble)}.",
            f"{share(how.alike)} of the calls sent the same amount, about {how.sent:,.0f} bytes.",
            compared if computers > 2 else "There are hardly any other computers here to compare it with.",
            novelty(stranger, "nobody here had called it"),
        ]
        if crowd:
            why.append("File sharing and phone programs call many strangers. So does malware without a single server.")
        return self.alert(
            "beacon", f"beacon by {source}" + " to many" * crowd, row, text, why,
            connections=sum(one["calls"] for one, _ in some), first=min(one["first"] for one, _ in some),
            last=max(one["last"] for one, _ in some), score=1 - how.wobble, pauses=how.pauses,
            targets=[row["target"]] if crowd else [one["target"] for one, _ in some],
            urgent=2 if stranger["new"] else 1, places=places([one for one, _ in some]),
        )  # fmt: skip

    def outbreak(self, some: list[Call], callers: sqlite3.Row) -> dict[str, Any]:
        """Several computers began to call the same new address, and all of them do it like a clock."""
        some.sort(key=lambda one: one[0]["first"])
        row, how = some[0]
        main = f"{row['target']}, {service(row['port'])}, about every {pause(how.every)}"
        names = ", ".join(one["source"] for one, _ in some[:20]) + (" and others" if len(some) > 20 else "")
        why = [
            f"{len(some)} of the {callers['callers']} computers that ever called it do that like a clock: {names}.",
            novelty(callers, "nobody here had called it"),
        ]
        return self.alert(
            "beacon", f"beacon to {row['target']} port {row['port']}", row,
            f"{row['source']} and {len(some) - 1} other computers call {main}.", why, urgent=3, pauses=how.pauses,
            connections=sum(one["calls"] for one, _ in some), last=max(one["last"] for one, _ in some),
            score=1 - how.wobble,
        )  # fmt: skip

    def uploads(self, now: float) -> Iterator[dict[str, Any]]:
        """Computers that send much more out of the network than on any day before."""
        today = int(now // DAY)
        for day in (today - 1, today):  # what was sent in the last hour of a day only shows on the next one
            for source, sent in self.database.execute(BIG_DAYS, [day, UPLOAD]).fetchall():
                *before, _ = days = self.database.execute(DAYS, [source, day]).fetchall()
                record = max((one["bytes"] for one in before), default=0)
                if len(before) >= USUAL // DAY and sent >= RECORD * record:
                    yield self.upload(source, sent, record, days, min(now, (day + 1) * DAY))

    def upload(self, source: str, sent: int, record: int, days: list[sqlite3.Row], last: float) -> dict[str, Any]:
        """What this computer sent on the last of these days, and where that went."""
        day = days[-1]["day"]
        where = self.database.execute(WHERE_TO, [source, day]).fetchmany(100)
        target = where[0]["target"] if where else ""
        most = f" {amount(where[0]['bytes'])} of it went to {target}." if where else ""
        why = [f"On the busiest of the {len(days) - 1} days before, it was {amount(record)}."]
        if where:
            since = self.database.execute(ANYBODY, [target]).fetchone()
            why.append(novelty(since, f"nobody here had called {target}"))
        return self.alert(
            "upload", f"upload by {source} to {target or 'many'}",
            {"source": source, "target": target or source, "port": 0},
            f"{source} sent {amount(sent)} out of the network in one day.{most}", why, connections=1,
            first=day * DAY, last=last, score=1 - record / sent, targets=[one["target"] for one in where] or [source],
            days=[(one["day"] * DAY, one["bytes"]) for one in days],
        )  # fmt: skip

    def spreads(self, now: float) -> Iterator[dict[str, Any]]:
        """A computer that suddenly signs in at many others."""
        found: defaultdict[str, list[sqlite3.Row]] = defaultdict(list)
        for row in self.database.execute(SPREAD, [now - DAY]):
            if any(received for *_, received in VISIT.iter_unpack(row["visits"])):  # an open port isn't a sign-in yet
                found[row["source"]].append(row)
        for source, some in found.items():
            targets, ports = Counter(row["target"] for row in some), Counter(row["port"] for row in some)
            if len(targets) < NEW:
                continue
            some.sort(key=lambda row: row["first"])
            port, took = ports.most_common(1)[0][0], duration(some[-1]["first"] - some[0]["first"])
            why = [f"Most of these calls went to {service(port)}. Whoever may sign in there can do anything."]
            yield self.alert(
                "spread", f"spread by {source}", some[0],
                f"{source} signed in at {len(targets)} computers in {took}, and it had never called them before.", why,
                port=port, connections=sum(row["calls"] for row in some), last=max(row["last"] for row in some),
                targets=list(targets), places=places(some),
            )  # fmt: skip

    @staticmethod
    def alert(
        kind: str,
        thing: str,
        row: sqlite3.Row | Mapping[str, Any],
        detail: str,
        why: list[str],
        *,
        connections: int,
        last: float,
        first: float | None = None,
        target: str = "",
        port: int | None = None,
        targets: list[str] | None = None,
        score: float = 1.0,
        urgent: int = 2,
        **more: Any,
    ) -> dict[str, Any]:
        """As the database keeps it."""
        target = target or row["target"]
        return {
            "kind": kind,
            "thing": thing,
            "source": row["source"],
            "target": target,
            "port": row["port"] if port is None else port,
            "first_seen": row["first"] if first is None else first,
            "last_seen": last,
            "urgent": urgent,
            "connections": connections,
            "score": round(score, 3),
            "detail": detail,
            "targets": json.dumps((targets or [target])[:1000]),
            "reasons": json.dumps({"why": why} | more),
        }


def possible(time: float) -> float:
    """A recording can contain any time, but the database has no room for those before 1970 and after 2106."""
    return 0.0 if time < 0 else LARGEST if time > LARGEST else time


def means_everybody(raw: bytes) -> bool:
    return raw[0] >= 224 or raw[3] == 255 if len(raw) == 4 else raw[0] == 255


def neighbours(raw: bytes) -> bytes:
    """The part of an address that it shares with others of the same owner."""
    return raw[:3] if len(raw) == 4 else raw[:6]


def places(rows: list[sqlite3.Row]) -> list[tuple[float, str, int]]:
    return [(row["first"], row["target"], row["port"]) for row in rows[:100]]


# Words for people


def service(port: int) -> str:
    return f"port {port}" + (f" ({SERVICES[port]})" if port in SERVICES else "") if port else "ping"


def novelty(since: sqlite3.Row, before: str) -> str:
    begin = local(since["first"])
    when = f"{clock.strftime('%A', begin)}, {begin.tm_mday} {clock.strftime('%B at %H:%M', begin)}"
    if since["new"]:
        return f"It began on {when}. Before that, {before}."
    return f"The detector saw it for the first time on {when}. It had just begun to watch, so that may be older."


def pause(seconds: float) -> str:
    """90 seconds, 5 minutes or 2.5 hours"""
    if seconds < 1:
        return "less than a second"
    if seconds < 100:
        return f"{seconds:.0f} seconds"
    if seconds < 5400:
        return f"{seconds / 60:.0f} minutes"
    return f"{seconds / 3600:.1f}".removesuffix(".0") + " hours"


def share(part: float) -> str:
    return "1%" if part < 0.01 else f"{100 * part:.0f}%"


def amount(size: float) -> str:
    return f"{size / 1e9:.1f} GB" if size >= 1e9 else f"{size / 1e6:.0f} MB" if size >= 1e6 else "less than 1 MB"
