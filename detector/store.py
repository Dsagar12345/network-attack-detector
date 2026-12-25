"""Keeps everything that the page shows, in an SQLite database.

The sensor writes and the page reads, each in its own process. SQLite's write-ahead log
lets them do that at the same time.
"""
import contextlib
import json
import sqlite3
import time

TABLES = """
CREATE TABLE IF NOT EXISTS alerts (
    id          INTEGER PRIMARY KEY,
    kind        TEXT NOT NULL,
    source      TEXT NOT NULL,             -- the address with the most connections, if there are several
    target      TEXT NOT NULL,
    port        INTEGER NOT NULL,
    first_seen  REAL NOT NULL,
    last_seen   REAL NOT NULL,
    raised      REAL NOT NULL,
    connections INTEGER NOT NULL,
    score       REAL NOT NULL,             -- how sure the model was, on average
    detail      TEXT NOT NULL,
    reasons     TEXT NOT NULL,             -- JSON: the numbers that made the model suspicious
    verdict     TEXT CHECK (verdict IN ('attack', 'harmless')),
    note        TEXT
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
    packets     TEXT NOT NULL              -- JSON: the size of the first packets, negative if they came from the target
);
CREATE INDEX IF NOT EXISTS evidence_of_alert ON evidence (alert);
CREATE TABLE IF NOT EXISTS minutes (       -- what went through the network, minute by minute
    minute      INTEGER PRIMARY KEY,
    packets     INTEGER NOT NULL,
    bytes       INTEGER NOT NULL,
    connections INTEGER NOT NULL,
    suspicious  INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS sensor (name TEXT PRIMARY KEY, value NOT NULL);
"""
DAYS = 30                       # how long everything is kept


class Store:
    def __init__(self, path):
        self.path = str(path)
        with self.open() as database:
            database.execute("PRAGMA journal_mode = WAL")
            database.executescript(TABLES)

    @contextlib.contextmanager
    def open(self):
        database = sqlite3.connect(self.path, timeout=10)
        database.row_factory = sqlite3.Row
        database.execute("PRAGMA foreign_keys = ON")
        try:
            with database:
                yield database
        finally:
            database.close()

    # What the sensor writes

    def save(self, changes, minutes, sensor):
        """Everything that happened in the last second, in one go."""
        with self.open() as database:
            for alert, row, evidence in changes:
                if alert.id is None:
                    alert.id = database.execute(f"INSERT INTO alerts ({', '.join(row)}) VALUES ({', '.join('?' * len(row))})", list(row.values())).lastrowid
                else:
                    database.execute(f"UPDATE alerts SET {', '.join(f'{name} = ?' for name in row)} WHERE id = ?", [*row.values(), alert.id])
                database.executemany("INSERT INTO evidence VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", [(alert.id, *one) for one in evidence])
            database.executemany("INSERT INTO minutes VALUES (?, ?, ?, ?, ?) ON CONFLICT (minute) DO UPDATE SET packets = packets + excluded.packets, bytes = bytes + excluded.bytes, "
                                 "connections = connections + excluded.connections, suspicious = suspicious + excluded.suspicious", minutes)
            database.executemany("INSERT INTO sensor VALUES (?, ?) ON CONFLICT (name) DO UPDATE SET value = excluded.value", sensor.items())

    def clean_up(self, now=None):
        before = (now or time.time()) - DAYS * 86400
        with self.open() as database:
            database.execute("DELETE FROM alerts WHERE last_seen < ?", [before])
            database.execute("DELETE FROM minutes WHERE minute < ?", [before // 60])

    # What the page reads

    def alerts(self):
        with self.open() as database:
            return [self._alert(row) for row in database.execute("SELECT * FROM alerts ORDER BY raised DESC, id DESC LIMIT 500")]

    def alert(self, number):
        with self.open() as database:
            row = database.execute("SELECT * FROM alerts WHERE id = ?", [number]).fetchone()
            if row is None:
                return None
            evidence = database.execute("SELECT * FROM evidence WHERE alert = ? ORDER BY begin LIMIT 200", [number]).fetchall()
            return self._alert(row) | {"evidence": [dict(one) | {"packets": json.loads(one["packets"])} for one in evidence]}

    @staticmethod
    def _alert(row):
        return dict(row) | {"reasons": json.loads(row["reasons"])}

    def decide(self, number, verdict, note):
        with self.open() as database:
            return database.execute("UPDATE alerts SET verdict = ?, note = ? WHERE id = ?", [verdict, note, number]).rowcount == 1

    def traffic(self, minutes=60):
        """The last minutes that were recorded, without gaps."""
        with self.open() as database:
            return [dict(row) for row in database.execute("""
                WITH RECURSIVE clock (minute) AS (
                    SELECT max(minute) FROM minutes
                    UNION ALL SELECT minute - 1 FROM clock WHERE minute > (SELECT max(minute) FROM minutes) - ? + 1
                )
                SELECT clock.minute, coalesce(packets, 0) AS packets, coalesce(bytes, 0) AS bytes, coalesce(connections, 0) AS connections, coalesce(suspicious, 0) AS suspicious
                FROM clock LEFT JOIN minutes USING (minute) WHERE clock.minute IS NOT NULL ORDER BY clock.minute""", [minutes])]

    def sensor(self):
        with self.open() as database:
            return dict(database.execute("SELECT name, value FROM sensor").fetchall())

    def totals(self):
        with self.open() as database:
            return dict(database.execute("SELECT coalesce(sum(packets), 0) AS packets, coalesce(sum(bytes), 0) AS bytes, coalesce(sum(connections), 0) AS connections, "
                                         "coalesce(sum(suspicious), 0) AS suspicious, (SELECT count(*) FROM alerts) AS alerts FROM minutes").fetchone())
