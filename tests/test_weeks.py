"""The programs that play weeks of recorded calls into the memory. A mistake here would make the results look better."""

import numpy as np
import pytest

from detector.connections import TCP, UDP
from detector.packets import read
from detector.patient import DAY, HOUR
from training import patience, weeks

ME, SERVER, STRANGER = 10 << 24 | 5, 10 << 24 | 80, 203 << 24 | 9
BEGIN = 1_800_000_000 // DAY * DAY


def calls(whens, source=ME, target=STRANGER, port=443, source_port=0, protocol=TCP, sent=500, received=2000, took=1.0):
    return weeks.collect(
        weeks.row(BEGIN + when, BEGIN + when + took, source, target, source_port, port, protocol, sent, received)
        for when in whens
    )


def test_an_answer_without_its_question():
    """A server doesn't call its clients. But if the recorder misses the question, it looks like that."""
    turned = weeks.row(1, 2, SERVER, ME, 80, 50_000, TCP, 9000, 300)
    assert turned == (1, 2, ME, SERVER, 50_000, 80, TCP, 300, 9000)
    assert weeks.row(1, 2, SERVER, ME, 80, 50_000, TCP, 9000, 300, answered=True)[2] == SERVER, "it saw the greeting"
    assert weeks.row(1, 2, ME, SERVER, 50_000, 80, TCP, 300, 9000)[2] == ME


@pytest.mark.parametrize("about, pause, goes_on", [
    ({"source_port": 50_000}, 1800, True), ({"source_port": 50_000}, DAY + 10, False), ({}, 1800, False),
    ({"source_port": 50_000, "protocol": UDP}, 45, True), ({"source_port": 50_000, "protocol": UDP}, 90, False),
])  # fmt: skip
def test_parts_of_a_long_connection(about, pause, goes_on):
    """Some recorders write a long connection down again and again, as regularly as a clock."""
    rows = calls([pause * i for i in range(5)], **about)
    assert weeks.parts(rows).tolist() == [False] + [goes_on] * 4


def test_the_player_looks_once_an_hour():
    ordinary = calls(np.arange(0, 5 * DAY, 700.0), source=ME + 1, target=SERVER)
    rows = np.concatenate([ordinary, calls(np.arange(4 * DAY, 5 * DAY, 900.0))])
    player = weeks.Player("10.0.0.0/8")
    player.play(rows[np.argsort(rows["begin"], kind="stable")], watch=True)
    (alert,) = player.told()
    assert alert["kind"] == "beacon" and alert["urgent"] == 2 and alert["raised"] == BEGIN + 4 * DAY + 16 * HOUR
    assert player.often == {("203.0.0.9", 443)} and player.calls == len(rows)
    assert player.room() == {"remembers": 2, "forgot too early": 0}


def test_counting():
    rows = np.concatenate([calls([0, DAY + 5]), calls([10, 20], source=ME + 1), calls([30], source=STRANGER)])
    about = weeks.days_and_computers(rows, weeks.of("10.0.0.0", 8))
    assert about == {"days": 1, "computers": 2, "on one day": round((2 + 1) / 2)}


def test_the_lab_in_slow_motion():
    """The same packets as in the lab, but with longer pauses between the connections."""
    attack = patience.connections("3-password-guessing")
    packets = list(read(patience.slowly(attack, pause=600, hours=2)))
    begins = [when for when, frame, _ in packets if frame[26:30] == patience.ATTACKER and frame[47] & 18 == 2]
    pauses = np.diff(begins)
    assert packets[0][0] == patience.BEGIN - patience.BEFORE and abs(begins[0] - patience.BEGIN) < 1
    assert 11 <= len(begins) <= 14 and pauses.min() >= 0.89 * 600 and pauses.max() <= 1.11 * 600
