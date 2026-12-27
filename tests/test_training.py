"""The training: are the labels right, and is the test really about something new?"""

import csv
import pathlib

import numpy as np
import pytest
from handmade import Talk

pytest.importorskip("torch", reason="only needed for the training: pip install -r requirements-training.txt")
pytest.importorskip("skl2onnx")
import onnxruntime

from detector.connections import Meter
from detector.exam import FAMILIES, mark, watch
from detector.features import CONNECTION, NAMES
from detector.learn import save
from training import days, models
from training.dataset import (
    ATTACKERS,
    UNCLEAR,
    Collection,
    OneAttacker,
    label,
    only_attackers,
    quiet_networks,
    rules,
)


def rows(*connections):
    """Each is (begin, source, target, port, bytes from the source)."""
    begin, source, target, port, sent = zip(*connections, strict=True)
    numbers = np.zeros((len(begin), len(NAMES)), np.float32)
    numbers[:, NAMES.index("bytes from source")] = sent
    numbers[:, NAMES.index("packets from source")] = 30
    return {
        "begin": np.array(begin, float),
        "source": np.array(source, "S39"),
        "target": np.array(target, "S39"),
        "port": np.array(port),
        "protocol": np.full(len(begin), 6),
        "numbers": numbers,
    }


def test_labels():
    inside, begin = "192.168.10.50", 1499170672.9  # the password guessing on FTP, which began at this time
    family, attack = label(
        rows(
            (begin + 10, "172.16.0.1", inside, 21, 50),  # one of the guesses
            (begin + 10, "172.16.0.1", inside, 21, 0),  # a call that got nowhere
            (begin - 90, "172.16.0.1", inside, 21, 50),  # the attacker, but before the attack
            (begin + 10, "192.168.10.8", inside, 21, 50),  # a colleague who uses the same service
            (begin + 10, "8.8.8.8", inside, 3389, 50),  # a stranger from the internet
            (begin + 10, "192.168.10.8", "8.8.8.8", 443, 50),  # an ordinary call to the internet
        ),
        "2017",
        rules("2017", "Tuesday"),
    )
    assert family.tolist() == [FAMILIES.index("guessing"), UNCLEAR, UNCLEAR, 0, UNCLEAR, 0]
    assert attack.tolist()[:2] == ["FTP password guessing"] * 2 and not any(attack[2:])


def test_computer_that_attacks_is_not_harmless():
    """While a computer scans the network, its other connections are neither harmless nor an attack."""
    begin = 1499364314.5
    family, _ = label(
        rows((begin + 60, "192.168.10.8", "8.8.8.8", 443, 50), (begin - 3600, "192.168.10.8", "8.8.8.8", 443, 50)),
        "2017",
        rules("2017", "Thursday"),
    )
    assert family.tolist() == [UNCLEAR, 0]


def test_timetable():
    with open(pathlib.Path(__file__).parent.parent / "training" / "attacks.csv", encoding="utf-8") as file:
        for rule in csv.DictReader(file):
            assert float(rule["begin"]) < float(rule["end"]) < float(rule["begin"]) + 86400
            assert rule["family"] in FAMILIES and rule["day"] in days.DAYS[rule["network"]]
            assert (
                rule["family"] == "scan"
                or set(rule["sources"].split() + rule["targets"].split()) & ATTACKERS[rule["network"]]
            ), "the attacker must not count as harmless at other times"


def a_day(attack=1000, harmless=5000):
    chance, many = np.random.default_rng(0), attack + harmless
    family = np.repeat([3, 0], [attack, harmless]).astype(np.int8)
    begin = np.concatenate([chance.uniform(500, 600, attack), chance.uniform(0, 1000, harmless)])
    return {
        "family": family,
        "attack": np.where(family > 0, "Flood", ""),
        "begin": begin,
        "end": begin + 1,
        "place": np.arange(many) % 20,
        "places": np.array([f"computer {i}" for i in range(20)]),
        "source": np.where(family > 0, b"attacker", b"colleague"),
        "target": np.full(many, b"server"),
        "port": np.full(many, 80),
    }


def test_the_test_is_later_than_the_training():
    day = a_day()
    test = days.is_test(day, "2017")
    for family in (0, 3):
        rows = day["family"] == family
        assert day["begin"][rows & ~test].max() <= day["begin"][rows & test].min(), (
            "otherwise the model has already seen half of the test"
        )
        assert 0.25 < test[rows].mean() < 0.35


def test_the_test_has_other_computers():
    day = a_day()
    test, harmless = days.is_test(day, "2018"), day["family"] == 0
    assert not set(day["place"][harmless & test]) & set(day["place"][harmless & ~test])


def calls(source, many, place=0, sent=500, new=1):
    """Calls to the Remote Desktop of one computer, as (source, place, bytes from the source, beginning seen)."""
    return [(source, place, sent, new)] * many


def remote_desktop(*rows):
    source, place, sent, new = zip(*(row for group in rows for row in group), strict=True)
    numbers = np.zeros((len(source), len(NAMES)), np.float32)
    numbers[:, NAMES.index("bytes from source")] = sent
    numbers[:, NAMES.index("beginning seen")] = new
    day = a_day(attack=1, harmless=len(source) - 1)
    return day | {
        "source": np.array(source, "S39"),
        "place": np.array(place),
        "numbers": numbers,
        "port": np.full(len(source), 3389),
        "family": np.full(len(source), UNCLEAR, np.int8),
        "attack": np.full(len(source), "", "U40"),
    }


def test_strangers():
    """Whoever calls the Remote Desktop of one computer 100 times is guessing, unless it is one long session."""
    day = remote_desktop(
        calls("1.2.3.4", 100),
        calls("5.6.7.8", 99),
        calls("9.9.9.9", 60, place=1) + calls("9.9.9.9", 60, place=2),  # not often enough on one computer
        calls("2.2.2.2", 300, sent=0),  # never says anything
        calls("3.3.3.3", 300, new=0),  # one session, which the meter looks at once a minute
        calls("131.202.1.1", 5),  # the researchers
    )
    days.find_strangers(day)
    assert set(day["source"][day["family"] == FAMILIES.index("guessing")].tolist()) == {b"1.2.3.4"}
    assert set(day["attack"].tolist()) == {"", "stranger 1.2.3.4"}
    assert set(day["source"][day["family"] == 0].tolist()) == {b"131.202.1.1"}
    assert set(days.group(day["attack"]).tolist()) == {"", "strangers"}


def test_neighbours_are_on_the_same_side_of_the_test():
    """One group of attackers often has many addresses. If the model knows one of them, the others are no test."""
    day = remote_desktop(*(calls(f"{net}.0.0.{last}", 100) for net in range(20, 60) for last in (1, 2, 3)))
    days.find_strangers(day)
    test, network = days.is_test(day, "2018"), np.char.partition(day["source"], b".")[:, 0]
    assert all(len(set(test[network == one].tolist())) == 1 for one in np.unique(network))
    assert 0.1 < test.mean() < 0.5


def test_quiet_networks():
    """My own network is also read as if it were many small ones."""
    visits = [("10.30.0.101", "10.30.0.10"), ("10.30.0.106", "10.30.0.11"), ("10.30.0.62", "10.30.0.10")]
    others = [("10.30.0.203", "10.30.0.10"), ("10.30.0.101", "10.30.0.102"), ("10.30.0.201", "10.30.0.10")]
    packets = [p for source, target in visits + others for p in Talk(source=source, target=target).visit().packets]
    places = quiet_networks((when, data, len(data)) for when, data in packets)
    one = len(Talk().visit().packets)
    assert {place: len(some) for place, some in places.items()} == {
        "only 10.30.0.101": one,
        "only 10.30.0.106": one,
        "only 10.30.0.62": one,
        "only 10.30.0.201": one,  # an attacker is alone too, but never in an office
        "only one attacker": one,
        "office 52": 2 * one,  # 101 and 106 share the address 10.30.0.52
        "office 53": one,
    }
    meter = Meter()
    for packet in places["office 53"]:
        meter.add(*packet)
    (connection,) = meter.finished(everything=True)
    assert connection.source == bytes([10, 30, 0, 53]) and connection.target == bytes([10, 30, 0, 10])


def test_one_attacker_does_everything():
    """My four attackers can count as one, but each connection still has its own address, and so its own label."""
    talks = [Talk(source=f"10.30.0.{last}", port=port, target="10.30.0.10") for last, port in ((201, 22), (204, 80))]
    talks.append(Talk(source="10.30.0.101", port=443, target="10.30.0.10"))
    meter, services = Meter(), NAMES.index("services called")
    meter.surroundings = OneAttacker()
    for when, data in sorted(packet for talk in talks for packet in talk.visit().packets):
        meter.add(when, data, len(data))
    connections = {c.source[3]: c for c in meter.finished(everything=True)}
    around = {last: c.around[services - len(CONNECTION)] for last, c in connections.items()}
    assert around == {201: 2, 204: 2, 101: 1}

    def label(rows):
        return np.array([1, 4, 0], np.int8), np.array(["scan", "probe", ""])

    family, attack = only_attackers(label)({"source": np.array([b"10.30.0.201", b"10.30.0.204", b"10.30.0.101"])})
    assert family.tolist() == [1, 4, UNCLEAR] and attack.tolist() == ["scan", "probe", ""]


def test_weights():
    family, attack = (
        np.array([0] * 900 + [1] * 99 + [2] + [0] * 10 + [1] * 10),
        np.array([""] * 900 + ["scan"] * 99 + ["rare"] + [""] * 10 + ["scan"] * 10),
    )
    network = np.array(["big"] * 1000 + ["small"] * 20)
    weight = days.weights(family, attack, network)
    shares = [
        weight[(network == one) & ((family > 0) == bad)].sum() for one in ("big", "small") for bad in (True, False)
    ]
    assert shares == pytest.approx([shares[0]] * 4, rel=1e-3), "every network, and harmless and attack, count the same"
    assert weight[999] > 5 * weight[950], "rare attacks count more"


def test_floods_are_thinned_out_evenly(monkeypatch):
    collection, when = Collection(lambda part: (part["family"], part["attack"]), most=100), 0
    monkeypatch.setattr("training.dataset.rows", lambda part: part)
    for _ in range(50):
        many = 40
        collection.add(
            {
                "begin": np.arange(when, when + many, dtype=float),
                "family": np.full(many, 3),
                "attack": np.where(np.arange(many) % 4 == 0, "", "Flood"),
            }
        )
        when += many
    everything = collection.everything()
    kept = everything["begin"][everything["attack"] == "Flood"]
    assert 100 <= len(kept) <= 200 and (everything["attack"] == "").sum() == 500, "only the flood gets thinner"
    assert np.diff(kept).max() < 3 * np.diff(kept).mean()


def test_exam():
    day = a_day(attack=100, harmless=300)
    sure = np.zeros((400, 6))
    sure[:, 0] = 1
    noticed, false = mark(day, watch(day, sure, 0.7))
    assert noticed == {"Flood": None} and not false
    sure[:100] = [0, 0, 0, 1, 0, 0]
    noticed, false = mark(day, watch(day, sure, 0.7))
    assert 0 <= noticed["Flood"] < 60 and not false
    sure[100:] = [0, 0, 1, 0, 0, 0]
    _, false = mark(day, watch(day, sure, 0.7))
    assert len(false) >= 1


@pytest.fixture(scope="module")
def small_data():
    chance = np.random.default_rng(0)
    family = chance.integers(0, 6, 3000).astype(np.int8)
    numbers = np.abs(chance.lognormal(0, 2, (3000, len(NAMES)))).astype(np.float32) * (
        1 + family[:, None] * chance.uniform(0, 3, len(NAMES)).astype(np.float32)
    )
    return {
        "numbers": numbers,
        "family": family,
        "weight": np.ones(3000, np.float32),
        "sizes": chance.integers(0, 1460, (3000, 32)).astype(np.uint16),
        "gaps": chance.exponential(1, (3000, 32)).astype(np.float32),
        "flags": (chance.integers(0, 2, (3000, 32)) * 256 + 16).astype(np.uint16),
    }


def test_saved_forest_gives_the_same_answers(small_data, tmp_path):
    forest = models.Forest(trees=20).train(small_data)
    save(forest.trees, tmp_path / "forest.onnx")
    saved = onnxruntime.InferenceSession(tmp_path / "forest.onnx", providers=["CPUExecutionProvider"]).run(
        ["sure"], {"numbers": small_data["numbers"]}
    )[0]
    np.testing.assert_allclose(saved, forest.ask(small_data), atol=1e-5)


@pytest.mark.parametrize("kind", [models.Dense, models.Convolution])
def test_networks_can_learn(small_data, kind):
    sure = models.Network(kind, epochs=6, batch=128).train(small_data).ask(small_data)
    np.testing.assert_allclose(sure.sum(1), 1, atol=1e-4)
    assert (sure.argmax(1) == small_data["family"]).mean() > 0.3, "guessing would be right in 17% of all cases"


def test_what_the_models_may_see():
    assert models.ALONE == list(range(len(CONNECTION)))
    assert {NAMES[i] for i in models.TIMES} == {"seconds", *(name for name in NAMES if "gap" in name)}
