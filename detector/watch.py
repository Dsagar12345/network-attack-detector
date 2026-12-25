"""The sensor. It watches a network, or reads a recording, and raises alerts.

    python -m detector.watch eth0             a network card, on Linux
    python -m detector.watch "Wi-Fi"          a network card, on Windows (needs Wireshark)
    python -m detector.watch monday.pcap      a recording
    some-program | python -m detector.watch - whatever writes a recording

The alerts go to a database. To see them, start the page with python -m detector.page
"""
import argparse
import json
import pathlib
import socket
import sys
import threading
import time
from collections import Counter

from .alerts import KINDS, Alerts
from .capture import Capture
from .connections import BACK, FIN, RST, SYN, Meter
from .drift import Drift
from .features import FIRST_PACKETS, NAMES
from .model import Model
from .packets import read
from .store import Store

SECONDS, SENT, RECEIVED = (NAMES.index(name) for name in ("seconds", "bytes from source", "bytes from target"))


class Detector:
    """Packets go into the meter, and alerts come out."""

    def __init__(self, model):
        self.model, self.meter, self.alerts, self.drift = model, Meter(), Alerts(), Drift(model.card)
        self.changed, self.minutes, self.counted = {}, {}, (0, 0)

    def judge(self, connections):
        """Looks at connections that have ended, and returns the alerts that are new."""
        numbers, scores, kinds = self.model.judge(connections)
        suspicious, new = scores > self.model.threshold, []
        for i in suspicious.nonzero()[0].tolist():
            one = connections[i]
            alert = self.alerts.add(one.last, kinds[i], address(one.source), address(one.target), one.port, bool(numbers[i, RECEIVED] == 0), (one, numbers[i], float(scores[i])))
            if alert:
                if alert.raised is None:
                    alert.raised = self.meter.now
                    new.append(alert)
                alert.latest = numbers[i]
                self.changed[id(alert)] = alert
        self.drift.add(numbers[~suspicious])
        self.alerts.forget(self.meter.now)
        self.count(len(connections), int(suspicious.sum()))
        return new

    def count(self, connections, suspicious):
        packets, size = self.meter.packets, self.meter.bytes
        minute = self.minutes.setdefault(int(self.meter.now // 60), [0, 0, 0, 0])
        for i, more in enumerate((packets - self.counted[0], size - self.counted[1], connections, suspicious)):
            minute[i] += more
        self.counted = packets, size

    def news(self):
        """What changed since the last time, ready for the database."""
        changes = []
        for alert in self.changed.values():
            changes.append((alert, self.row(alert), [evidence(*item) for item in alert.items[alert.saved:]]))
            alert.saved = len(alert.items)
        minutes = [(minute, *counts) for minute, counts in self.minutes.items()]
        self.changed, self.minutes = {}, {}
        return changes, minutes

    def row(self, alert):
        source, target, port = (table.most_common(1)[0][0] for table in (alert.sources, alert.targets, alert.ports))
        return {"kind": alert.kind, "source": source, "target": target, "port": port, "first_seen": alert.first, "last_seen": alert.last, "raised": alert.raised,
                "connections": alert.count, "score": sum(score for *_, score in alert.items) / len(alert.items),
                "detail": alert.detail(), "reasons": json.dumps(self.model.reasons(alert.latest))}


def address(raw):
    return socket.inet_ntop(socket.AF_INET if len(raw) == 4 else socket.AF_INET6, raw)


def evidence(one, numbers, score):
    """One connection, as the page shows it. Of its first packets: who sent them, how big they were, and whether they said hello or goodbye."""
    packets = [(-1 if flags & BACK else 1, size, flags & (SYN | FIN | RST)) for size, flags in zip(one.sizes[:FIRST_PACKETS], one.flags[:FIRST_PACKETS], strict=True)]
    return (one.times[0], address(one.source), one.source_port, address(one.target), one.port,
            float(numbers[SECONDS]), int(numbers[SENT]), int(numbers[RECEIVED]), score, json.dumps(packets))


class Sensor:
    """Runs the detector, says when there is a new alert, and writes everything to the database."""

    def __init__(self, detector, store, source, tell=()):
        self.detector, self.store, self.source, self.tell = detector, store, source, tell
        self.capture, self.saved, self.raised = None, 0.0, Counter()

    def step(self, connections, save=False):
        for alert in self.detector.judge(connections):
            self.raised[alert.kind] += 1
            print(f"{time.strftime('%H:%M:%S', time.localtime(alert.raised))}  {KINDS[alert.kind].name}: {alert.detail()}", flush=True)
            for tell in self.tell:
                tell(alert)
        if save or time.monotonic() - self.saved > 1:
            self.save()

    def save(self):
        meter = self.detector.meter
        self.store.save(*self.detector.news(), {
            "source": self.source, "seen": time.time(), "clock": meter.now, "packets": meter.packets, "copies": meter.copies, "broken": meter.broken, "other": meter.other,
            "lost": self.capture.lost if self.capture else 0, "open": len(meter.table), "trained": self.detector.model.card["trained"], "threshold": self.detector.model.threshold,
            "drift": json.dumps(self.detector.drift.result())})
        self.saved = time.monotonic()

    def recording(self, file):
        """Goes through a recording as fast as it can. Every second of the recording is one step."""
        meter, next_step = self.detector.meter, 0.0
        for packet in read(file):
            meter.add(*packet)
            if meter.now >= next_step:
                self.step(meter.finished())
                next_step = meter.now + 1
        self.step(meter.finished(everything=True), save=True)

    def live(self, packets):
        """One thread takes in the packets, and this one judges the connections once a second."""
        meter, lock, failed = self.detector.meter, threading.Lock(), []

        def take_in():
            try:
                for packet in read(packets):
                    with lock:
                        meter.add(*packet)
            except Exception as error:                          # noqa: BLE001 - whatever it is, the other thread has to know
                failed.append(error)

        thread, turn = threading.Thread(target=take_in, daemon=True), 0
        thread.start()
        while thread.is_alive():
            time.sleep(1)
            turn += 1
            with lock:
                meter.add(time.time() - 2, b"", 0)              # time passes, even if no packet comes
                connections = meter.finished()
            self.step(connections)
            if turn % 10 == 0 and self.capture:
                self.capture.ask_for_losses()
            if turn % 3600 == 0:
                self.store.clean_up()
        self.step(meter.finished(everything=True), save=True)
        if failed:
            raise failed[0]


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("source", help="a network card, a recording, or - for standard input")
    parser.add_argument("--database", type=pathlib.Path, default=pathlib.Path("detector.db"))
    args = parser.parse_args()
    sensor = Sensor(Detector(Model()), Store(args.database), args.source)
    if args.source == "-":
        sensor.live(sys.stdin.buffer)
    elif pathlib.Path(args.source).is_file():
        begin = time.time()
        with open(args.source, "rb") as file:
            sensor.recording(file)
        print(f"{sensor.detector.meter.packets:,} packets in {time.time() - begin:.0f} s, {sum(sensor.raised.values())} alerts.")
    else:
        sensor.capture = Capture(args.source)
        print(f"Watching {args.source}. Press Ctrl+C to stop.", flush=True)
        try:
            sensor.live(sensor.capture.packets)
            sys.exit("The capture ended: " + "; ".join(sensor.capture.messages))
        except KeyboardInterrupt:
            pass
        finally:
            sensor.capture.stop()
            sensor.save()


if __name__ == "__main__":
    main()
