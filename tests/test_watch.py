"""The whole detector with the real model: on recordings of the lab, and live."""

import gzip
import hashlib
import json
import os
import pathlib
import random
import struct
import subprocess
import sys
import threading
import time

import pytest
from handmade import ACK, RST, SYN, Talk, pcap

from detector.features import NAMES
from detector.model import FOLDER, Model
from detector.packets import read
from detector.patient import Past
from detector.rules import Rules
from detector.store import Store
from detector.watch import RULES, Detector, Sensor

RECORDINGS = pathlib.Path(__file__).parent / "recordings"
EXPECTED = json.loads((RECORDINGS / "recordings.json").read_text(encoding="utf-8"))


@pytest.fixture(scope="module")
def model():
    return Model()


@pytest.fixture
def sensor(model, tmp_path):
    return Sensor(Detector(model), Store(tmp_path / "test.db"), "test", tell=lambda text: None)


def play(name, begin=1000.0, slower=1.0):
    """The packets of a recording, as if it had begun at another time, on a slower or faster computer."""
    with gzip.open(RECORDINGS / f"{name}.pcap.gz") as file:
        packets = [(when, frame) for when, frame, _ in read(file)]
    return [(begin + (when - packets[0][0]) * slower, frame) for when, frame in packets]


@pytest.mark.parametrize("slower", [1, 4, 0.25], ids=["as recorded", "four times slower", "four times faster"])
@pytest.mark.parametrize("name", EXPECTED)
def test_recording(sensor, name, slower):
    sensor.recording(pcap(play(name, slower=slower)))
    alerts = sensor.store.alerts()
    assert sorted({alert["kind"] for alert in alerts}) == sorted(EXPECTED[name]["alerts"]), [
        alert["detail"] for alert in alerts
    ]
    for alert in alerts:
        assert (alert["source"], alert["target"]) == tuple(EXPECTED[name]["from_to"])


@pytest.mark.parametrize("first, kind", [("1-port-scan", "scan"), ("5-denial-of-service", "dos")])
def test_an_attacker_who_does_two_things(sensor, first, kind):
    """Ten seconds after the first attack, it is the website's turn. That has to be an alert of its own."""
    packets = play(first)
    sensor.recording(pcap(packets + play("2-attack-on-the-website", begin=packets[-1][0] + 10)))
    alerts = {alert["kind"]: alert["connections"] for alert in sensor.store.alerts()}
    assert set(alerts) == {kind, "web"}
    assert alerts["web"] > 40, "if only a few of its connections are suspicious, the next run may miss it"


def test_recordings_in_the_wrong_order(sensor):
    """If the second recording is older than the first, its clock must not stand still."""
    sensor.recording(pcap(play("1-port-scan", begin=500_000)))
    sensor.recording(pcap(play("1-port-scan", begin=2000)))
    alerts = sorted(sensor.store.alerts(), key=lambda alert: alert["first_seen"])
    assert [alert["first_seen"] // 1000 for alert in alerts] == [2, 500]
    assert all(alert["raised"] - alert["first_seen"] < 60 for alert in alerts)


def scan(begin, ports=400):
    packets = []
    for port in range(1, ports + 1):
        packets += (
            Talk(begin + port / 200, source="10.0.0.9", port=port, source_port=40000)
            .source(SYN, after=0)
            .target(RST | ACK, after=0.0001)
            .packets
        )
    return packets


class Pipe:
    """Plays tcpdump: the packets come in one after the other, and the end never comes until close()."""

    def __init__(self, sensor):
        read_end, write_end = os.pipe()
        self.out = os.fdopen(write_end, "wb", 0)
        self.thread = threading.Thread(target=sensor.live, args=(os.fdopen(read_end, "rb"),), daemon=True)
        self.thread.start()
        self.write(pcap([]).getvalue())

    def write(self, data):
        self.out.write(data)

    def close(self):
        self.out.close()
        self.thread.join(20)
        assert not self.thread.is_alive()


def wait_for_alert(sensor, seconds=15):
    end = time.time() + seconds
    while time.time() < end:
        if alerts := sensor.store.alerts():
            return alerts
        time.sleep(0.2)
    return []


def test_live(sensor):
    """The alert has to come while the capture is still running."""
    pipe = Pipe(sensor)
    pipe.write(pcap(scan(time.time() - 2)).getvalue()[24:])
    alerts = wait_for_alert(sensor)
    assert [alert["kind"] for alert in alerts] == ["scan"] and alerts[0]["source"] == "10.0.0.9"
    pipe.close()


def test_live_with_garbage(sensor):
    """An attacker can send anything. Nonsense between the packets must not blind the sensor."""
    pipe, now = Pipe(sensor), time.time() - 2
    nonsense = [
        (now, data)
        for data in (
            b"",
            b"\0",
            bytes(14),
            bytes(12) + b"\x08\x00",
            bytes(12) + b"\x08\x00\x4f" + b"\xff" * 30,
            bytes(12) + b"\x86\xdd" + b"\0" * 60,
            b"\xff" * 200,
        )
    ]
    pipe.write(pcap(nonsense * 20 + scan(now) + nonsense).getvalue()[24:])
    assert [alert["kind"] for alert in wait_for_alert(sensor)] == ["scan"]
    pipe.close()
    assert sensor.detector.meter.broken > 0


def test_damaged_packets_and_a_clock_that_jumps(model, tmp_path):
    """The whole detector, with its rules and its memory. Whatever comes, it has to go on."""
    chance, store = random.Random(1), Store(tmp_path / "test.db")
    sensor = Sensor(Detector(model, Rules().load(RULES), Past(store.path)), store, "test", tell=lambda text: None)
    packets, now = [frame[:200] for name in EXPECTED for _, frame in play(name)[:3000]], 1.8e9
    for i in range(30_000):
        frame = bytearray(chance.choice(packets))
        for _ in range(chance.choice([0, 1, 2, 8])):
            frame[chance.randrange(12, min(54, len(frame)))] = chance.randrange(256)
        now += chance.expovariate(100)
        if i % 1000 == 0:
            now = chance.choice([now + 4000, now + 300_000, now - 5000, now - 200_000, 0.0, 1.8e9, 1e13])
        sensor.detector.meter.add(now, bytes(frame), len(frame))
        if i % 500 == 0:
            connections = sensor.detector.meter.finished()
            sensor.detector.hear()
            sensor.step(connections)
    sensor.step(sensor.detector.meter.finished(everything=True), save=True)
    assert sensor.detector.meter.packets == 30_000 and sensor.store.alerts()


def test_capture_that_breaks_is_no_secret(sensor):
    """If the capture sends something impossible, the sensor has to stop with an error, not go blind silently."""
    read_end, write_end = os.pipe()
    with os.fdopen(write_end, "wb") as out:
        out.write(pcap([]).getvalue() + struct.pack("<IIII", 1, 0, 1 << 30, 1 << 30))
    with pytest.raises(ValueError, match="damaged"):
        sensor.live(os.fdopen(read_end, "rb"))


def test_every_minute_is_counted_once(sensor):
    packets = [
        packet for minute in range(3) for packet in Talk(6000 + 60 * minute, source_port=5000 + minute).visit().packets
    ]
    sensor.recording(pcap(packets))
    assert (
        sum(minute["packets"] for minute in sensor.store.traffic(10)) == len(packets)
        and sensor.store.totals()["connections"] == 3
    )


def test_the_model_is_the_one_on_the_card(model):
    assert hashlib.sha256((FOLDER / "detector.onnx").read_bytes()).hexdigest() == model.card["sha256"]
    assert model.card["numbers"] == NAMES and model.families[0] == "harmless"


def test_nobody_is_called(tmp_path):
    """ONNX Runtime would send usage data to Microsoft, and keeps an ID for that in the home folder."""
    environment = {key: value for key, value in os.environ.items() if key not in ("CI", "GITHUB_ACTIONS")}
    done = subprocess.run(
        [sys.executable, "-c", "from detector.model import Model; Model()"],
        env=environment | {"HOME": str(tmp_path), "USERPROFILE": str(tmp_path)},
        cwd=pathlib.Path(__file__).parent.parent,
        capture_output=True,
        text=True,
        check=True,
    )
    assert "telemetry" not in done.stderr.lower() and not list(tmp_path.rglob("*"))


def test_reasons_are_plausible(sensor):
    sensor.recording(pcap(scan(1000.0)))
    (alert,) = sensor.store.alerts()
    assert alert["reasons"]["score"] > 0.7 and alert["reasons"]["port"] is None, "a scan isn't about one service"
    reasons = {reason["group"]: reason for reason in alert["reasons"]["reasons"]}
    assert all(reason["score without"] < alert["reasons"]["score"] for reason in reasons.values())
    assert reasons["What else the caller did"]["value"] > reasons["What else the caller did"]["rarely above"]


def test_unsure(sensor):
    """In the networks that it learned from, the model is almost never unsure."""
    sensor.recording(pcap([p for i in range(1200) for p in Talk(9000 + i, source_port=2000 + i).visit().packets]))
    assert sensor.store.totals()["connections"] == 1200 and 0 <= sensor.store.unsure() <= 1
