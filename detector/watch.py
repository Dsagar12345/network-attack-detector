"""The sensor. It watches a network, or reads a recording, and raises alerts.

    python -m detector.watch eth0             a network card, on Linux
    python -m detector.watch "Wi-Fi"          a network card, on Windows (needs Wireshark)
    python -m detector.watch monday.pcap      a recording, or several one after the other (also .gz)
    some-program | python -m detector.watch - whatever writes a recording

The alerts go to a database. To see them, start the page with python -m detector.page
"""

import argparse
import gzip
import json
import pathlib
import socket
import sqlite3
import sys
import threading
import time
from collections import Counter
from collections.abc import Callable
from typing import Any, BinaryIO, cast

import numpy as np
from numpy.typing import NDArray

from .alerts import KINDS, Alert, Alerts
from .capture import Capture
from .connections import BACK, FIN, RST, SYN, Connection, Meter
from .features import FIRST_PACKETS, NAMES
from .model import UNSURE, Model
from .packets import NotARecording, read
from .store import Store

SECONDS, SENT, RECEIVED, REQUESTS = (
    NAMES.index(name) for name in ("seconds", "bytes from source", "bytes from target", "data packets from source")
)


class Detector:
    """Packets go into the meter, and alerts come out."""

    def __init__(self, model: Model) -> None:
        self.model, self.meter, self.alerts = model, Meter(), Alerts()
        self.changed: dict[int, Alert] = {}
        self.minutes: dict[int, list[int]] = {}
        self.judged = Counter(connections=0, suspicious=0, unsure=0)
        self.counted = 0, 0

    def judge(self, connections: list[Connection]) -> list[Alert]:
        """Looks at connections that have ended, and returns the alerts that are new."""
        numbers, scores, kinds = self.model.judge(connections)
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
            )
            if alert:
                if alert.raised is None:
                    alert.raised = self.meter.now
                    new.append(alert)
                self.changed[id(alert)] = alert
        self.alerts.forget(self.meter.now)
        unsure = (scores > UNSURE) & ~suspicious
        self.count(len(connections), int(suspicious.sum()), int(unsure.sum()))
        return new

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
            changes.append((alert, self.row(alert), [evidence(*item) for item in alert.items[alert.saved :]]))
            alert.saved = len(alert.items)
        minutes = [(minute, *counts) for minute, counts in self.minutes.items()]
        self.changed, self.minutes = {}, {}
        return changes, minutes

    def row(self, alert: Alert) -> dict[str, Any]:
        """What the database keeps of an alert. If there are several addresses or ports, it is the most common one."""
        port = alert.ports.most_common(1)[0][0]
        some = np.array([numbers for _, numbers, _ in alert.items[-20:]])
        return {
            "kind": alert.kind,
            "source": alert.sources.most_common(1)[0][0],
            "target": alert.targets.most_common(1)[0][0],
            "port": port,
            "first_seen": alert.first,
            "last_seen": alert.last,
            "raised": alert.raised,
            "connections": alert.count,
            "score": sum(score for *_, score in alert.items) / len(alert.items),
            "detail": alert.detail(),
            "reasons": json.dumps(self.model.reasons(some, None if alert.kind == "scan" else port)),
        }


def address(raw: bytes) -> str:
    return socket.inet_ntop(socket.AF_INET if len(raw) == 4 else socket.AF_INET6, raw)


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
    )


class Sensor:
    """Runs the detector, says when there is a new alert, and writes everything to the database."""

    def __init__(self, detector: Detector, store: Store, source: str, tell: Callable[[str], None] = print) -> None:
        self.detector, self.store, self.source, self.tell = detector, store, source, tell
        self.capture: Capture | None = None
        self.saved, self.raised = 0.0, Counter[str]()

    def step(self, connections: list[Connection], save: bool = False) -> None:
        for alert in self.detector.judge(connections):
            self.raised[alert.kind] += 1
            self.tell(
                f"{time.strftime('%H:%M:%S', time.localtime(alert.raised))}  {KINDS[alert.kind].name}: {alert.detail()}"
            )
        if save or time.monotonic() - self.saved > 1:
            self.save()

    def save(self) -> None:
        meter = self.detector.meter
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
            },
        )
        self.saved = time.monotonic()

    def recording(self, file: BinaryIO) -> None:
        """Goes through a recording as fast as it can. Every second of the recording is one step."""
        meter, next_step = self.detector.meter, 0.0
        try:
            for packet in read(file):
                meter.add(*packet)
                if meter.now >= next_step:
                    self.step(meter.finished())
                    next_step = meter.now + 1
        finally:  # if the recording is damaged, everything before that still counts
            self.step(meter.finished(everything=True), save=True)

    def live(self, packets: BinaryIO) -> None:
        """One thread takes in the packets, and this one judges the connections once a second."""
        meter, lock = self.detector.meter, threading.Lock()
        failed: list[Exception] = []

        def take_in() -> None:
            try:
                for packet in read(packets):
                    with lock:
                        meter.add(*packet)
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
            self.step(connections)
            if turn % 10 == 0 and self.capture:
                self.capture.ask_for_losses()
            if turn % 3600 == 0:
                self.store.clean_up()
        self.step(meter.finished(everything=True), save=True)
        if failed:
            raise failed[0]


def watch(sensor: Sensor, sources: list[str]) -> None:
    """Reads the recordings, or watches the network card until somebody presses Ctrl+C."""
    if sources == ["-"]:
        sensor.live(sys.stdin.buffer)
    elif pathlib.Path(sources[0]).suffix in (".pcap", ".pcapng", ".cap", ".gz") or pathlib.Path(sources[0]).is_file():
        begin = time.time()
        for name in sources:
            with (gzip.open if name.endswith(".gz") else open)(name, "rb") as file:
                sensor.recording(cast(BinaryIO, file))
        packets, alerts = sensor.detector.meter.packets, sum(sensor.raised.values())
        print(f"{packets:,} packets in {time.time() - begin:.0f} s, {alerts} alerts.")
    else:
        sensor.capture = Capture(sources[0])
        print(f"Watching {sources[0]}. Press Ctrl+C to stop.", flush=True)
        try:
            sensor.live(sensor.capture.packets)
            sys.exit("The capture ended: " + "; ".join(sensor.capture.messages))
        except KeyboardInterrupt:
            pass
        finally:
            sensor.capture.stop()
            sensor.save()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("source", nargs="+", help="a network card, one or more recordings, or - for standard input")
    parser.add_argument("--database", type=pathlib.Path, default=pathlib.Path("detector.db"))
    args = parser.parse_args()
    try:
        store = Store(args.database)
        what = args.source[0] if len(args.source) == 1 else f"{len(args.source)} recordings"
        sensor = Sensor(Detector(Model()), store, what, lambda text: print(text, flush=True))
        watch(sensor, args.source)
    except sqlite3.OperationalError as error:
        sys.exit(f"{args.database}: {error}")
    except (NotARecording, OSError) as error:
        sys.exit(str(error))


if __name__ == "__main__":
    main()
