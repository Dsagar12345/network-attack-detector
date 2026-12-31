"""The sensor. It watches a network, or reads a recording, and raises alerts.

    python -m detector.watch eth0             a network card, on Linux
    python -m detector.watch "Wi-Fi"          a network card, on Windows (needs Wireshark)
    python -m detector.watch monday.pcap      a recording, or several one after the other (also .gz)
    some-program | python -m detector.watch - whatever writes a recording

The alerts go to a database. To see them, start the page with python -m detector.page
"""

import argparse
import contextlib
import ctypes
import gzip
import json
import pathlib
import signal
import sqlite3
import sys
import threading
import time
from collections import Counter
from collections.abc import Callable
from typing import Any, BinaryIO, cast

import numpy as np
from numpy.typing import NDArray

from . import known
from .alerts import BY_RULES, KINDS, QUIET, TARGETS, Alert, Alerts, address, local
from .capture import Capture
from .connections import BACK, FIN, RST, SYN, Connection, Meter
from .features import FIRST_PACKETS, NAMES
from .listener import Listener
from .model import FOLDER as MODEL
from .model import UNSURE, Model
from .packets import NotARecording, read
from .patient import HOUR, SAVE, Past
from .rules import Finding, Rules
from .store import Store

RULES = pathlib.Path(__file__).parent.parent / "rules"
PATIENCE = 3  # seconds. So long, an alert waits for what the server answers
SOME = 20  # so many connections from one computer to one service are kept each minute, because the others look the same
AT_ONCE = 500  # so many are kept each second, or a flood would fill the disk
REFUSED: set[str] = set()  # models that can't be used, so that it says so only once
HINTS = 1000  # so many different hints are kept in ten minutes, or an attacker could fill the disk with them

SECONDS, SENT, RECEIVED, REQUESTS = (
    NAMES.index(name) for name in ("seconds", "bytes from source", "bytes from target", "data packets from source")
)


class Detector:
    """Packets go into the meter, and alerts come out.

    The model looks at every connection from outside, and finds attacks that nobody has described yet.
    The rules read what is said, and find the known ones. Without rules, nothing is read. The past
    helps to find attackers who are too slow for both.
    """

    def __init__(self, model: Model, rules: Rules | None = None, past: Past | None = None) -> None:
        self.model, self.meter, self.alerts = model, Meter(listens=rules is not None), Alerts()
        self.past, self.next_look = past or Past(), 0.0
        self.listener = Listener(rules) if rules else None
        self.findings: list[Finding] = []
        self.hints: list[tuple] = []
        self.hinted: dict[tuple, float] = {}
        self.tidied = 0.0
        self.latest: Connection | None = None  # the last one with a finding
        self.changed: dict[int, Alert] = {}
        self.minutes: dict[int, list[int]] = {}
        self.connections: list[tuple] = []
        self.kept: tuple[int, Counter[tuple]] = (0, Counter())
        self.judged = Counter(connections=0, suspicious=0, unsure=0)
        self.counted = 0, 0

    def start_over(self) -> None:
        """The next recording is from an earlier time, so nothing that happened until now belongs to it."""
        self.meter.start_over()
        self.past.start_over()
        self.alerts, self.hinted, self.tidied, self.next_look = Alerts(), {}, 0.0, 0.0
        if self.listener:
            self.listener.rules.start_over()

    def hear(self) -> None:
        """Reads what was said since the last time. Meanwhile, no packet may come in."""
        if self.listener:
            self.findings += self.listener.listen(*self.meter.heard())

    def know(self, everything: bool = False) -> list[Alert]:
        """Goes through what the rules have found, and returns the alerts that are new."""
        now, new, waiting = self.meter.now, list[Alert](), list[Finding]()
        for finding in self.findings:
            if finding.exchange and not finding.exchange.answer and now - finding.time < PATIENCE and not everything:
                waiting.append(finding)
                continue
            c, kind = finding.connection, known.meaning(finding.rule)
            source, target = address(c.source), address(c.target)
            if not kind:
                key = finding.rule.sid, source, target
                if len(self.hinted) >= HINTS and now > self.tidied + 60:
                    self.hinted = {key: when for key, when in self.hinted.items() if when > now - QUIET}
                    self.tidied = now
                before = self.hinted.get(key)
                if before is None and len(self.hinted) >= HINTS:
                    continue
                if before is None or finding.time - before > QUIET:  # the same hint once in ten minutes is enough
                    self.hinted[key] = finding.time
                    self.hints.append(known.evidence(finding, source, target))
                continue
            more = finding.connection is not self.latest
            self.latest = finding.connection
            alert = self.alerts.know(finding.time, kind, source, target, c.port, more)
            known.add(finding, alert)
            if alert.raised is None:
                alert.raised = now
            self.changed[id(alert)] = alert
        for alert in self.changed.values():  # tell again if it turns out that the attack worked
            if (
                alert.kind in BY_RULES
                and known.urgent(alert) > (alert.told or 0)
                and (not alert.told or known.urgent(alert) == 3)
            ):
                alert.told = known.urgent(alert)
                new.append(alert)
        self.findings = waiting
        return new

    def judge(self, connections: list[Connection]) -> list[Alert]:
        """Looks at connections that have ended, and returns the alerts that are new."""
        numbers, scores, kinds = self.model.judge(connections)
        self.past.add(connections, numbers)
        suspicious, new = scores > self.model.threshold, []
        for i in suspicious.nonzero()[0].tolist():
            one = connections[i]
            alert = self.alerts.add(
                one.last,
                kinds[i],
                address(one.source),
                address(one.target),
                one.port,
                (one, numbers[i], float(scores[i])),
                silent=bool(numbers[i, RECEIVED] == 0),
                sent=int(numbers[i, REQUESTS]),
                began=one.times[0],
            )
            if alert:
                if alert.raised is None:
                    alert.raised = self.meter.now
                    new.append(alert)
                self.changed[id(alert)] = alert
        self.alerts.forget(self.meter.now)
        self.keep(connections, numbers, scores)
        unsure = (scores > UNSURE) & ~suspicious
        self.count(len(connections), int(suspicious.sum()), int(unsure.sum()))
        return new

    def look(self, at_last: bool = False) -> list[dict[str, Any]]:
        """Once an hour, it looks for attackers who take their time. Meanwhile, it only writes down who calls whom."""
        now = self.meter.now
        if now < self.next_look and not at_last:
            if now >= self.past.saved + SAVE:
                self.past.save(now)
            return []
        self.next_look = (now // HOUR + 1) * HOUR
        return self.past.look(now)

    def keep(self, connections: list[Connection], numbers: NDArray, scores: NDArray) -> None:
        """Keeps some of all connections, in case a person finds out later that they were part of an attack."""
        minute, left = int(self.meter.now // 60), AT_ONCE
        if minute != self.kept[0]:
            self.kept = minute, Counter()
        counted = self.kept[1]
        for i, one in enumerate(connections):
            key = one.source, one.target, one.port
            if left and counted[key] < SOME:
                counted[key] += 1
                left -= 1
                begin, *rest = evidence(one, numbers[i], float(scores[i]))
                self.connections.append((begin, one.last, *rest))

    def count(self, connections: int, suspicious: int, unsure: int) -> None:
        self.judged.update(connections=connections, suspicious=suspicious, unsure=unsure)
        packets, size = self.meter.packets, self.meter.bytes
        minute = self.minutes.setdefault(int(self.meter.now // 60), [0, 0, 0, 0, 0])
        for i, more in enumerate((packets - self.counted[0], size - self.counted[1], connections, suspicious, unsure)):
            minute[i] += more
        self.counted = packets, size

    def news(self) -> tuple[list[tuple[Alert, dict[str, Any], list[tuple]]], list[tuple[int, ...]]]:
        """What changed since the last time, ready for the database."""
        changes = []
        for alert in self.changed.values():
            some = alert.items[alert.saved :]
            if alert.kind in BY_RULES:
                proof = [
                    known.evidence(one, address(one.connection.source), address(one.connection.target)) for one in some
                ]
            else:
                proof = [evidence(*item) for item in some]
            changes.append((alert, self.row(alert), proof))
            alert.saved = len(alert.items)
        minutes = [(minute, *counts) for minute, counts in self.minutes.items()]
        self.changed, self.minutes = {}, {}
        return changes, minutes

    def row(self, alert: Alert) -> dict[str, Any]:
        """What the database keeps of an alert."""
        source, target, port = alert.usual()
        both = {
            "kind": alert.kind,
            "source": source,
            "target": target,
            "port": port,
            "first_seen": alert.first,
            "last_seen": alert.last,
            "raised": alert.raised,
            "connections": alert.count,
            "targets": json.dumps([one for one, _ in alert.targets.most_common(TARGETS)]),
        }
        if alert.kind in BY_RULES:
            return both | known.row(alert)
        some = np.array([numbers for _, numbers, _ in alert.items[-20:]])
        return both | {
            "thing": alert.thing(),
            "urgent": KINDS[alert.kind].urgent,
            "score": sum(score for *_, score in alert.items) / len(alert.items),
            "detail": alert.detail(),
            "reasons": json.dumps(self.model.reasons(some, None if alert.kind == "scan" else port)),
        }


def evidence(one: Connection, numbers: NDArray, score: float) -> tuple:
    """One connection, as the page shows it, with who sent its first packets, how big they were, and their flags."""
    packets = [
        (-1 if flags & BACK else 1, size, flags & (SYN | FIN | RST))
        for size, flags in zip(one.sizes[:FIRST_PACKETS], one.flags[:FIRST_PACKETS], strict=True)
    ]
    return (
        one.times[0],
        address(one.source),
        one.source_port,
        address(one.target),
        one.port,
        float(numbers[SECONDS]),
        int(numbers[SENT]),
        int(numbers[RECEIVED]),
        score,
        json.dumps(packets),
        numbers.tobytes(),
    )


class Sensor:
    """Runs the detector, says when there is a new alert, and writes everything to the database."""

    def __init__(
        self,
        detector: Detector,
        store: Store,
        source: str,
        tell: Callable[[str], None] = print,
        learned: pathlib.Path | None = None,
    ) -> None:
        self.detector, self.store, self.source, self.tell, self.learned = detector, store, source, tell, learned
        self.capture: Capture | None = None
        self.saved, self.raised = 0.0, Counter[str]()
        self.reading: threading.Thread | None = None

    def step(self, connections: list[Connection], save: bool = False) -> None:
        for alert in self.detector.know(everything=save) + self.detector.judge(connections):
            self.raised[alert.kind] += not alert.counted
            alert.counted = True
            self.say(alert.raised or 0, alert.kind, known.detail(alert) if alert.kind in BY_RULES else alert.detail())
        patient, now = self.detector.look(at_last=save), self.detector.meter.now
        if save or patient or time.monotonic() - self.saved > 1:
            self.save()
        for row in self.store.notice(patient, now) if patient else []:  # it needs to know what was just saved
            self.raised[row["kind"]] += 1
            self.say(now, row["kind"], row["detail"])

    def say(self, when: float, kind: str, what: str) -> None:
        self.tell(f"{time.strftime('%H:%M:%S', local(when))}  {KINDS[kind].name}: {what}")

    def save(self) -> None:
        meter, listener = self.detector.meter, self.detector.listener
        hints, self.detector.hints = self.detector.hints, []
        connections, self.detector.connections = self.detector.connections, []
        self.store.save(
            *self.detector.news(),
            {
                "source": self.source,
                "seen": time.time(),
                "clock": meter.now,
                "packets": meter.packets,
                "copies": meter.copies,
                "broken": meter.broken,
                "other": meter.other,
                "lost": self.capture.lost if self.capture else 0,
                "open": len(meter.table),
                **self.detector.judged,
                "trained": self.detector.model.card["trained"],
                "threshold": self.detector.model.threshold,
                "learned": learned_from(self.detector.model),
                "rules": len(listener.rules.all) if listener else 0,
                "given_up": listener.rules.given_up + listener.failed if listener else 0,
                "unheard": meter.unheard,
                "forged": meter.forged,
                "too_slow": listener.rules.too_slow if listener else 0,
                "remembers": self.detector.past.since,
                "no_room": self.detector.past.no_room,
            },
            hints,
            connections,
        )
        self.saved = time.monotonic()

    def recording(self, file: BinaryIO) -> None:
        """Goes through a recording as fast as it can. Every second of the recording is one step."""
        detector, meter, next_step, before = self.detector, self.detector.meter, 0.0, self.detector.meter.now
        try:
            for packet in read(file):
                if packet[0] < before:  # it was recorded before the last one
                    detector.start_over()
                before = 0.0  # only the first packet tells
                meter.add(*packet)
                if meter.now >= next_step:
                    connections = meter.finished()
                    detector.hear()
                    self.step(connections)
                    next_step = meter.now + 1
                elif meter.urgent:
                    detector.hear()
        finally:  # if the recording is damaged, everything before that still counts
            connections = meter.finished(everything=True)
            detector.hear()
            self.step(connections, save=True)

    def look_for_rules(self, lock: threading.Lock) -> None:
        """Takes over new rules without a break. Reading them takes a few seconds, so that happens on the side."""
        listener = self.detector.listener
        if not listener or not listener.rules.changed() or (self.reading and self.reading.is_alive()):
            return
        old = listener.rules

        def read_them() -> None:
            new = Rules(old.variables).load(*old.paths)
            with lock:
                new.counts, new.marks, listener.rules = old.counts, old.marks, new
            give_back()
            self.tell(f"The rules have changed. Now there are {len(new.all):,} for known attacks.")

        self.reading = threading.Thread(target=read_them, daemon=True)
        self.reading.start()

    def look_for_model(self) -> None:
        """Takes over a model that has learned from people, or goes back to the original one."""
        new = find_model(self.learned, self.detector.model)
        if new is not self.detector.model:
            self.detector.model = new
            many = learned_from(new)
            what = f"has learned from {many} decision{'s' * (many != 1)}" if many else "is the original one again"
            self.tell(f"The model {what}.")
            give_back()

    def live(self, packets: BinaryIO) -> None:
        """One thread takes in the packets, and this one judges the connections once a second."""
        meter, lock = self.detector.meter, threading.Lock()
        failed: list[Exception] = []

        def take_in() -> None:
            try:
                for packet in read(packets):
                    with lock:
                        meter.add(*packet)
                        if meter.urgent:
                            self.detector.hear()
            except Exception as error:  # noqa: BLE001 - whatever it is, the other thread has to know
                failed.append(error)

        thread, turn = threading.Thread(target=take_in, daemon=True), 0
        thread.start()
        while thread.is_alive():
            time.sleep(1)
            turn += 1
            with lock:
                meter.add(time.time() - 2, b"", 0)  # time passes, even if no packet comes
                connections = meter.finished()
                self.detector.hear()
            self.step(connections)
            if turn % 10 == 0 and self.capture:
                self.capture.ask_for_losses()
            if turn % 30 == 0:
                self.look_for_rules(lock)
                self.look_for_model()
            if turn % 3600 == 0:
                self.store.clean_up()
                if self.detector.listener:
                    self.detector.listener.rules.forget(meter.now)
        connections = meter.finished(everything=True)
        self.detector.hear()
        self.step(connections, save=True)
        if failed:
            raise failed[0]


def learned_from(model: Model) -> int:
    """From how many decisions of people."""
    return sum((model.card.get("learned") or {}).values())


def find_model(learned: pathlib.Path | None, now: Model | None = None) -> Model:
    """The model that has learned from people, if there is one, and if it was made for this version of the program.

    "now" is the one in use. As long as that is the right one, only the cards are read, and not the models.
    """
    original = wanted = json.loads((MODEL / "card.json").read_text(encoding="utf-8"))["sha256"]
    if learned:
        with contextlib.suppress(OSError, ValueError, KeyError):  # nobody has decided anything yet
            card = json.loads((learned / "card.json").read_text(encoding="utf-8"))
            if card["original"] == original and card["sha256"] not in REFUSED:
                wanted = card["sha256"]
    if now and now.card["sha256"] == wanted:
        return now
    if learned and wanted != original:
        try:
            return Model(learned)
        except (OSError, ValueError, KeyError) as error:
            REFUSED.add(wanted)
            print(f"The model in {learned} can't be used: {error}", file=sys.stderr, flush=True)
    return now if now and now.card["sha256"] == original else Model()


def give_back() -> None:
    """Reading the model and the rules takes twice as much memory as keeping them. Linux has to be asked for it."""
    with contextlib.suppress(OSError, AttributeError, TypeError):  # Windows and Macs don't have this
        ctypes.CDLL(None).malloc_trim(0)


def is_recording(name: str) -> bool:
    return pathlib.Path(name).suffix in (".pcap", ".pcapng", ".cap", ".gz") or pathlib.Path(name).is_file()


def watch(sensor: Sensor, sources: list[str]) -> None:
    """Reads the recordings, or watches the network card until somebody presses Ctrl+C."""
    if is_recording(sources[0]):
        begin = time.time()
        for name in sources:
            with (gzip.open if name.endswith(".gz") else open)(name, "rb") as file:
                sensor.recording(cast(BinaryIO, file))
        packets, alerts = sensor.detector.meter.packets, sum(sensor.raised.values())
        print(f"{packets:,} packets in {time.time() - begin:.0f} s, {alerts} alerts.")
        return
    if sources != ["-"]:
        sensor.capture = Capture(sources[0], whole=sensor.detector.listener is not None)
        print(f"Watching {sources[0]}. Press Ctrl+C to stop.", flush=True)
    try:
        # Python itself wants sys.stdin back at the end, and it would crash if the other thread was still reading it
        sensor.live(sensor.capture.packets if sensor.capture else open(0, "rb", closefd=False))
        if sensor.capture:
            sys.exit("The capture ended: " + "; ".join(sensor.capture.messages))
    except KeyboardInterrupt:
        pass
    finally:
        if sensor.capture:
            sensor.capture.stop()
        sensor.save()
        sensor.detector.past.save()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("source", nargs="+", help="a network card, one or more recordings, or - for standard input")
    parser.add_argument("--database", type=pathlib.Path, default=pathlib.Path("detector.db"))
    parser.add_argument("--rules", type=pathlib.Path, action="append", help="folders with rules (default: rules)")
    parser.add_argument("--no-rules", action="store_true", help="look only at the packets' headers, and read nothing")
    parser.add_argument("--home", help='your networks, like "10.1.0.0/16,192.168.7.0/24" (default: all private ones)')
    args = parser.parse_args()
    signal.signal(signal.SIGTERM, signal.default_int_handler)  # Docker stops it like this, and that is like Ctrl+C
    try:
        store = Store(args.database)
        what = args.source[0] if len(args.source) == 1 else f"{len(args.source)} recordings"
        rules = None
        if not args.no_rules:
            rules = Rules({"HOME_NET": f"[{args.home}]"} if args.home else None).load(*(args.rules or [RULES]))
            print(f"{len(rules.all):,} rules for known attacks.", flush=True)
        learned = args.database.parent / "model"  # learn.py puts it there
        past = Past("" if is_recording(args.source[0]) else store.path, args.home or "")
        sensor = Sensor(
            Detector(find_model(learned), rules, past), store, what, lambda text: print(text, flush=True), learned
        )
        give_back()
        watch(sensor, args.source)
    except sqlite3.OperationalError as error:
        sys.exit(f"{args.database}: {error}")
    except (NotARecording, OSError) as error:
        sys.exit(str(error))


if __name__ == "__main__":
    main()
