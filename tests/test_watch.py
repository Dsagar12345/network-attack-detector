"""The whole detector with the real model: on recordings of the lab, and live."""

import gzip
import hashlib
import json
import os
import pathlib
import struct
import subprocess
import sys
import threading
import time

import numpy as np
import pytest
from handmade import ACK, RST, SYN, Talk, pcap

from detector.features import NAMES
from detector.model import FOLDER, Model
from detector.store import Store
from detector.watch import Detector, Sensor

RECORDINGS = pathlib.Path(__file__).parent / "recordings"
EXPECTED = json.loads((RECORDINGS / "recordings.json").read_text(encoding="utf-8"))


@pytest.fixture(scope="module")
def model():
    return Model()


@pytest.fixture
def sensor(model, tmp_path):
    return Sensor(Detector(model), Store(tmp_path / "test.db"), "test", tell=lambda text: None)


@pytest.mark.parametrize("name", EXPECTED)
def test_recording(sensor, name):
    with gzip.open(RECORDINGS / f"{name}.pcap.gz") as file:
        sensor.recording(file)
    alerts = sensor.store.alerts()
    assert sorted({alert["kind"] for alert in alerts}) == sorted(EXPECTED[name]["alerts"]), [
        alert["detail"] for alert in alerts
    ]
    for alert in alerts:
        assert (alert["source"], alert["target"]) == tuple(EXPECTED[name]["from_to"])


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
    assert alert["reasons"] and all(reason["name"] in NAMES and reason["less"] > 0 for reason in alert["reasons"])


def test_drift(model):
    """The card's own network looks familiar, and a very different one doesn't."""
    detector = Detector(model)
    assert detector.drift.result() is None, "too early to say"
    chance = np.random.default_rng(0)
    usual = np.array(
        [
            model.card["steps"][name][chance.integers(len(model.card["steps"][name]))]
            if len(model.card["steps"][name])
            else 0
            for _ in range(3000)
            for name in NAMES
        ],
        np.float32,
    ).reshape(3000, -1)
    detector.drift.add(usual)
    familiar = len(detector.drift.result())
    detector.drift.add(np.full((60_000, len(NAMES)), 1e6, np.float32))
    assert len(detector.drift.result()) > familiar + 10
