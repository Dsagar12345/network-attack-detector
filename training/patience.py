"""How patient may an attacker be? Plays three attacks of the lab in slow motion.

    python -m training.patience

The packets are those that were recorded in the lab, with everything that was said. Only the pauses between two
connections are longer. So a scan that tries one port every hour takes days, but going through it takes seconds.
Before each attack, the detector has already watched for four days in which hardly anything happened. The result
goes to results/patience.json.
"""

import gzip
import io
import json
import pathlib
import random
import socket
import struct
import tempfile

from detector.model import Model
from detector.packets import read
from detector.store import Store
from detector.watch import Detector, Sensor

ROOT = pathlib.Path(__file__).parent.parent
ATTACKS = {"scan": "1-port-scan", "guessing": "3-password-guessing", "control": "4-remote-control"}
PAUSES = [10, 60, 300, 1800, 3600, 7200, 4 * 3600]  # seconds
LONGEST = 100  # hours
BEGIN, BEFORE = 1_800_000_000, 4 * 86400
STRANGER = socket.inet_aton("203.0.113.30")  # who controls a computer is outside of the network
ATTACKER, ORDINARY = socket.inet_aton("10.20.0.30"), socket.inet_aton("10.20.0.40")


def connections(name, who=ATTACKER):
    """The connections of the attacker: for each packet, how long after the first one it came, and what is in it."""
    found = {}
    with gzip.open(ROOT / "tests" / "recordings" / f"{name}.pcap.gz") as file:
        for when, frame, _ in read(file):
            protocol, sides, ports = frame[23], (frame[26:30], frame[30:34]), struct.unpack(">HH", frame[34:38])
            if protocol != 6 or who not in sides:
                continue
            both = frozenset(zip(sides, ports, strict=True))
            found.setdefault(both, []).append((when, frame))
    return [[(when - packets[0][0], frame) for when, frame in packets] for packets in found.values()]


def slowly(attack, pause, hours, outside=False):
    """A recording in which every connection begins so many seconds after the last one, more or less."""
    chance, begin, i = random.Random(0), 0.0, 0
    visit = connections("0-ordinary-day", ORDINARY)[0]  # somebody opens a website, four times a day
    packets = [
        (BEGIN - early + after, frame) for early in range(6 * 3600, BEFORE + 1, 6 * 3600) for after, frame in visit
    ]
    while begin < hours * 3600:
        for after, frame in attack[i % len(attack)]:
            packets.append((BEGIN + begin + after, frame.replace(ATTACKER, STRANGER) if outside else frame))
        begin, i = begin + pause * chance.uniform(0.9, 1.1), i + 1
    file = io.BytesIO()
    file.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    for when, frame in sorted(packets, key=lambda packet: packet[0]):
        file.write(struct.pack("<IIII", int(when), int(when % 1 * 1e6), len(frame), len(frame)) + frame)
    file.seek(0)
    return file


def measure(model):
    results = {}
    for kind, name in ATTACKS.items():
        attack = connections(name)
        for pause in PAUSES:
            with tempfile.TemporaryDirectory() as folder:
                sensor = Sensor(Detector(model), Store(pathlib.Path(folder) / "test.db"), name, lambda text: None)
                sensor.recording(slowly(attack, pause, min(LONGEST, 20 + 40 * pause / 3600), outside=kind == "control"))
                alerts = sorted(sensor.store.alerts(), key=lambda alert: alert["raised"])
            first = alerts[0] if alerts else None
            results.setdefault(kind, {})[str(pause)] = {
                "alert": first and first["kind"], "after": first and round(first["raised"] - BEGIN)
            }  # fmt: skip
            print(kind, pause, results[kind][str(pause)], flush=True)
    return results


if __name__ == "__main__":
    found = measure(Model())
    (ROOT / "results" / "patience.json").write_text(json.dumps(found, indent=1) + "\n", encoding="utf-8")
