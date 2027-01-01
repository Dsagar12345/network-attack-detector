"""Attackers who take their time, and the ordinary programs that look a little like them."""

import json
import os
import random
import socket
import sqlite3
import subprocess
import sys
import time

import pytest
from handmade import ACK, FIN, RST, SYN, Talk, pcap

from detector import memory, patient
from detector.connections import ICMP, TCP, UDP
from detector.model import Model
from detector.patient import CROWD, DAY, DOORS, GUESSES, HOUR, HOURS, KEPT, NEW, SAVE, USUAL, Pair, Past, pause
from detector.store import Store
from detector.watch import Detector, Sensor

ME, SERVER, STRANGER = "10.0.0.5", "10.0.0.80", "203.0.113.9"
BEGIN = 1_800_000_000 // DAY * DAY  # midnight


def raw(address):
    return socket.inet_pton(socket.AF_INET6 if ":" in address else socket.AF_INET, address)


def call(when, source=ME, target=STRANGER, port=443, protocol=TCP, sent=500, received=2000, goes_on=False):
    return BEGIN + when, source, target, port, protocol, sent, received, goes_on


def play(calls, past=None):
    """Every alert in the end, by what it is about. The detector looks once an hour."""
    past, found, following = past or Past(), {}, None
    for when, source, target, *rest in sorted(calls):
        while following and when >= following:
            found |= {
                one["thing"]: one | {"raised": following} for one in past.look(following) if one["thing"] not in found
            }
            following += HOUR
        following = following or when // HOUR * HOUR + HOUR
        past.call(when, raw(source), raw(target), *rest)
    return found | {one["thing"]: one | {"raised": when} for one in past.look(when) if one["thing"] not in found}


def every(seconds, hours, jitter=0.0, begin=0.0, **about):
    """Calls with the same pause between them, more or less."""
    chance, when = random.Random(1), begin
    while when < begin + hours * HOUR:
        yield call(when, **about)
        when += seconds * chance.uniform(1 - jitter, 1 + jitter)


def a_person(days, begin=0.0, **about):
    """Comes to work, and looks at the same website again and again."""
    chance = random.Random(2)
    for day in range(days):
        when = begin + day * DAY + 8 * HOUR
        while when < begin + day * DAY + 17 * HOUR:
            yield call(when, sent=chance.randrange(300, 5000), received=chance.randrange(1000, 500_000), **about)
            when += chance.expovariate(1 / 400)


USUAL_WORK = [one for i in range(6) for one in a_person(4, source=f"10.0.0.{20 + i}", target="198.51.100.7")]


def only(found):
    assert len(found) == 1, list(found)
    return next(iter(found.values()))


# Port scans


@pytest.mark.parametrize("minutes", [5, 23, 120])
def test_one_port_every_few_minutes(minutes):
    tries = [call(60 * minutes * i, "10.0.0.66", SERVER, 1000 + i, sent=0, received=0) for i in range(2 * DOORS)]
    alert = only(play(tries))
    assert alert["kind"] == "slow scan" and alert["source"] == "10.0.0.66" and alert["target"] == SERVER
    assert alert["raised"] <= tries[DOORS - 1][0] + HOUR, "as soon as there are enough of them"
    assert pause(60 * minutes) in " ".join(json.loads(alert["reasons"])["why"])


def test_the_alert_says_which_ports_did_answer():
    """That is what the attacker wanted to know."""
    tries = [call(900 * i, "10.0.0.66", SERVER, 10 + i, sent=0, received=90 * (10 + i in (21, 80))) for i in range(100)]
    elsewhere = call(50, "10.0.0.66", "10.0.0.81", 443)
    alert = only(play([*tries, elsewhere]))
    assert "it also got answers: port 21 (FTP)." in alert["reasons"], "it hasn't reached the website yet"
    pings = [call(1000 * i, "10.0.0.66", f"10.0.0.{70 + i}", 0, ICMP, received=60 * (i == 10)) for i in range(40)]
    alert = play([*tries, *pings])["slow scan by 10.0.0.66"]
    assert "it also got answers: ping, port 21 (FTP)." in alert["reasons"]


def test_one_port_of_many_computers():
    alert = only(play(call(900 * i, "10.0.0.66", f"10.0.1.{i}", 445, sent=0, received=0) for i in range(1, 40)))
    assert "port 445 (Windows file sharing) of" in alert["detail"] and "computers" in alert["detail"]


def test_a_few_closed_ports_are_ordinary():
    assert not play(call(HOUR * i, target=SERVER, port=1000 + i, received=0) for i in range(DOORS - 1))
    too_slow = [call(4 * HOUR * i, target=SERVER, port=1000 + i, received=0) for i in range(60)]
    assert not play(too_slow), "more than three days for twenty ports"


def test_a_server_that_is_off_is_no_closed_port():
    """These services have answered before."""
    before = [call(60 * i, target=SERVER, port=1000 + i) for i in range(50)]
    assert not play(before + [call(DAY + 60 * i, target=SERVER, port=1000 + i, received=0) for i in range(50)])


def test_file_sharing_tries_thousands_of_strangers():
    peers = [call(30 * i, target=f"198.51.{i // 200}.{1 + i % 200}", port=6881 + i, received=0) for i in range(900)]
    assert not play(peers) and not play([(*one[:4], UDP, *one[5:]) for one in peers])


def files(many, begin=0.0):
    """FTP opens another port for every file. If somebody sends one, the server only says that it got it."""
    for i in range(many):
        talk = Talk(BEGIN + begin + 900 * i, source=ME, target=SERVER, port=40000 + i, source_port=50000 + i)
        talk.source(SYN).target(SYN | ACK).source().source(size=1200).target().source(size=900).target()
        yield from talk.source(ACK | FIN).target(ACK | FIN).source().packets


def knocks(ports, begin=0.0, opened=()):
    """What Nmap does: it never finishes the greeting, and hangs up if a port is open."""
    for i, port in enumerate(ports):
        talk = Talk(BEGIN + begin + 900 * i, source="10.0.0.66", target=SERVER, port=port).source(SYN)
        yield from (talk.target(SYN | ACK).source(RST) if port in opened else talk.target(RST | ACK)).packets


def test_open_ports_that_say_nothing(tmp_path):
    """Somebody sends 40 files, and somebody else tries 40 ports. Both get no data back."""
    sensor = Sensor(Detector(Model()), Store(tmp_path / "test.db"), "test", tell=lambda text: None)
    sensor.recording(pcap(sorted([*files(40), *knocks(range(70, 110), opened=(80, 100))], key=lambda one: one[0])))
    (alert,) = sensor.store.alerts()
    assert alert["source"] == "10.0.0.66" and "38 ports of 10.0.0.80" in alert["detail"], "two of them are open"
    assert "it also got answers: port 80 (web), port 100." in " ".join(alert["reasons"]["why"])


def test_a_worm_tries_the_same_port_everywhere():
    alert = only(play(call(300 * i, target=f"198.51.100.{i}", port=445, sent=0, received=0) for i in range(1, 60)))
    assert alert["kind"] == "slow scan" and alert["urgent"] == 2


def test_late_answers_are_no_scan():
    """This server sends something to its clients after such a long time that it looks like a call."""
    asked = [call(400 * i, target=SERVER, port=2049, protocol=UDP) for i in range(100)]
    late = [call(400 * i + 200, SERVER, ME, 40000 + i, UDP, received=0) for i in range(100)]
    assert not play(asked + late)
    assert play(late), "but without the questions, it is one"


def test_hundreds_of_strangers_share_an_alert():
    """Every server on the internet knows them."""

    def strangers(many):
        return [
            call(600 * i + who, f"198.51.100.{1 + who}", SERVER, 1000 + i, received=0)
            for i in range(DOORS + 5) for who in range(many)
        ]  # fmt: skip

    few, many = play(strangers(CROWD)), play(strangers(CROWD + 5))
    assert len(few) == CROWD and {one["urgent"] for one in few.values()} == {1}
    assert "15 strangers do this" in many["slow scan by many strangers"]["detail"]


def test_somebody_makes_up_other_computers(monkeypatch):
    """Whoever is in the network can write any address on his packets, and hide behind hundreds of alerts."""
    monkeypatch.setattr(patient, "MANY", 20)
    tries = [
        call(300 * i + who, f"10.0.7.{1 + who}", SERVER, 1000 + i, received=0)
        for i in range(DOORS + 5) for who in range(30)
    ]  # fmt: skip
    alert = only(play(tries))
    assert alert["thing"] == "slow scan by many computers" and "30 computers do this" in alert["detail"]
    assert "Some of them are 10.0.7.1, " in json.loads(alert["reasons"])["why"][0] and alert["connections"] > 30 * (
        DOORS - 1
    )


@pytest.mark.parametrize("begin, urgent", [(0, 1), (5 * DAY, 2)], ids=["on the first day", "later"])
def test_somebody_looks_for_computers(begin, urgent):
    """On the first day, it may be a program that has always done that."""
    work = [call(HOUR * i, target=SERVER, port=80) for i in range(24 * 6)]
    sweep = [call(begin + 300 * i, target=f"10.0.1.{i}", port=0, protocol=ICMP, received=0) for i in range(1, 30)]
    alert = only(play([*work, *sweep]))
    assert "tried to reach" in alert["detail"] and "computers with a ping in" in alert["detail"]
    assert alert["urgent"] == urgent and ("may be older" in alert["reasons"]) == (urgent == 1)


def test_everybody_is_nobody():
    everybody = "255.255.255.255", "10.0.0.255", "224.0.0.251", "ff02::fb"
    assert not play(call(60 * i, target=everybody[i % 4], port=1000 + i, protocol=UDP, received=0) for i in range(400))


# Password guessing


def guesses(source, begin=0.0, many=40, **size):
    about = {"port": 22, "sent": 2982, "received": 3615} | size
    return [call(begin + 1500 * i, source, SERVER, **about) for i in range(many)]


def test_a_password_every_25_minutes():
    alert = only(play(guesses("198.51.100.9")))
    assert alert["kind"] == "slow guessing" and "port 22 (SSH) of 10.0.0.80" in alert["detail"]
    assert GUESSES <= alert["connections"] < 20


def test_guessing_from_inside():
    """In the first days, nobody can know which of these are the scripts of the company."""
    assert not play(guesses("10.0.0.66", many=300))
    work = [call(3600 * i, target=SERVER, port=80) for i in range(24 * 5)]
    alert = only(play(work + guesses("10.0.0.66", USUAL + HOUR)))
    assert alert["source"] == "10.0.0.66" and "had never signed in there" in json.loads(alert["reasons"])["why"][-1]


def test_sessions_are_no_guesses():
    assert not play(guesses("198.51.100.9", sent=290_000, received=19_000)), "they copy files"
    chance = random.Random(3)
    people = [
        (*one[:5], chance.randrange(1000, 9000), chance.randrange(1000, 9000), False) for one in guesses("198.51.100.9")
    ]
    assert not play(people), "every one of them is different"
    assert not play(guesses("198.51.100.9", received=0)), "nobody answers"


# Remote control


@pytest.mark.parametrize("seconds, jitter", [(15, 0), (60, 0.1), (300, 0.5), (1800, 0.2), (3 * HOUR, 0.1)])
def test_a_program_that_calls_its_owner(seconds, jitter):
    alert = only(play([*USUAL_WORK, *every(seconds, 60, jitter)]))
    assert alert["kind"] == "beacon" and (alert["source"], alert["target"]) == (ME, STRANGER)
    hours = (alert["raised"] - BEGIN) / HOUR
    assert HOURS <= hours <= HOURS * max(1, seconds / HOUR) + 5, "as soon as it has called in so many hours"
    why = json.loads(alert["reasons"])["why"]
    assert "Of 7 computers here, only this one has ever called this address or one next to it." in why


def test_a_computer_that_is_alone():
    """On a single laptop, there is nobody to compare it with."""
    alert = only(play(every(900, 20)))
    assert "hardly any other computers" in alert["reasons"] and "Of 1 computers" not in alert["reasons"]
    assert "Of 7 computers here, only this one has" in only(play([*USUAL_WORK, *every(900, 20)]))["reasons"]


def test_new_strangers_are_more_urgent():
    assert only(play([*USUAL_WORK, *every(900, 20)]))["urgent"] == 1
    alert = only(play([*USUAL_WORK, *every(900, 20, begin=USUAL + DAY)]))
    assert alert["urgent"] == 2 and "nobody here had called it" in json.loads(alert["reasons"])["why"][-1]


def test_people_are_not_regular():
    assert not play(USUAL_WORK) and not play(a_person(10))


def test_what_many_computers_do_is_usual():
    updates = [one for i in range(8) for one in every(1800, 48, 0.1, i * 7, source=f"10.0.0.{30 + i}")]
    assert not play(updates)
    neighbours = [one for i in range(8) for one in a_person(2, source=f"10.0.0.{30 + i}", target="203.0.113.77")]
    assert not play([*neighbours, *every(1800, 48)]), "big services have many addresses next to each other"
    assert not play([*USUAL_WORK, *every(1024, 48, port=123, protocol=UDP)]), "every computer asks for the time"
    assert not play([*USUAL_WORK, *every(1800, 48, target=SERVER)]), "inside, there are too many of these"
    assert not play([*USUAL_WORK, *every(300, 48, target="203.0.113.9", port=0, protocol=ICMP)])


def test_a_long_connection_is_one_call():
    parts = [call(60 * i, goes_on=i > 0) for i in range(48 * 60)]
    assert not play([*USUAL_WORK, *parts])


@pytest.mark.parametrize("others", [0, 600], ids=["a small network", "a big one"])
def test_several_infected_computers(others):
    """Nobody has called this address before, and now many do. The first two are enough for an alert."""
    ill = [one for i in range(5) for one in every(600, 60, 0.1, 4 * DAY + 10 * i * HOUR, source=f"10.0.0.{20 + i}")]
    found = play([*USUAL_WORK, *(call(i, f"10.0.{1 + i // 200}.{1 + i % 200}", SERVER) for i in range(others)), *ill])
    assert "beacon by 10.0.0.20" in found
    alert = found[f"beacon to {STRANGER} port 443"]
    assert alert["urgent"] == 3 and "10.0.0.20, 10.0.0.21, 10.0.0.22" in json.loads(alert["reasons"])["why"][0]


def test_a_computer_with_many_strangers_gets_one_alert():
    peers = [one for i in range(12) for one in every(3000, 40, 0.05, 10 * i, target=f"198.51.{i}.1", port=5000 + i)]
    found = play([*USUAL_WORK, *peers[: len(peers) // 4], *peers])
    assert set(found) <= {f"beacon by {ME}", f"beacon by {ME} to many"} and f"beacon by {ME} to many" in found
    assert "12 strangers" in found[f"beacon by {ME} to many"]["detail"]


# Uploads and sign-ins


def test_an_unusual_upload():
    work = [
        call(day * DAY + HOUR * hour, target=f"198.51.{hour}.{1 + day}", sent=2_000_000)
        for day in range(5) for hour in range(8, 17)
    ]  # fmt: skip
    big = [call(4 * DAY + 18 * HOUR + 60 * i, target="192.0.2.44", sent=20_000_000) for i in range(30)]
    alert = only(play(work + big))
    assert alert["kind"] == "upload" and alert["detail"] == (
        "10.0.0.5 sent 618 MB out of the network in one day. 600 MB of it went to 192.0.2.44."
    )
    reasons = json.loads(alert["reasons"])
    assert reasons["why"][0] == "On the busiest of the 4 days before, it was 18 MB."
    assert [size for _, size in reasons["days"]] == [18_000_000] * 4 + [618_000_000]
    assert not play(work[:18] + [(one[0] - 2 * DAY, *one[1:]) for one in big]), "after two days, nothing is unusual"
    assert not play(work + [(*one[:2], SERVER, *one[3:]) for one in big]), "it stays inside"
    backup = [call(day * DAY + 2 * HOUR, sent=900_000_000) for day in range(6)]
    assert not play(backup), "that happens every night"


@pytest.mark.parametrize("hour", [0.2, 12, 23.5])
def test_an_upload_at_any_time_of_the_day(hour):
    """The last look of a day comes when the next one has begun."""
    work = [call(day * DAY + 9 * HOUR, target="198.51.100.7", sent=2_000_000) for day in range(6)]
    found = play([*work, call(4 * DAY + hour * HOUR, sent=600_000_000)])
    alert = only({thing: one for thing, one in found.items() if thing.startswith("upload")})
    assert alert["raised"] <= BEGIN + 4 * DAY + (hour + 1) * HOUR and STRANGER in alert["detail"]
    assert alert["first_seen"] == BEGIN + 4 * DAY and alert["last_seen"] <= BEGIN + 5 * DAY


def test_a_long_upload_counts_too():
    """It comes in many parts, and each of them only goes on."""
    work = [call(day * DAY + HOUR, sent=2_000_000) for day in range(5)]
    parts = [call(4 * DAY + 2 * HOUR + 60 * i, sent=5_000_000, goes_on=i > 0) for i in range(100)]
    assert only(play(work + parts))["kind"] == "upload"


def test_sign_ins_at_many_new_computers():
    work = [call(HOUR * i, target=f"10.0.1.{1 + i % 30}", port=445) for i in range(24 * 5)]
    assert not play(work), "it has always done that"

    def moves(many, begin=4 * DAY):
        return [call(begin + 1800 * i, "10.0.0.66", f"10.0.2.{1 + i}", 3389) for i in range(many)]

    alert = only(play(work + moves(NEW + 2)))
    assert alert["kind"] == "spread" and f"{NEW} computers" in alert["detail"] and "Remote Desktop" in alert["reasons"]
    assert not play(work + moves(NEW - 1))
    assert not play(moves(NEW + 2, 0)), "on the first day, everything is new"


# The memory


def test_it_remembers_after_a_restart(tmp_path):
    past, calls = Past(tmp_path / "test.db"), [*USUAL_WORK, *every(900, 20)]
    calls.sort()
    assert not play(calls[: len(calls) // 8], past)
    assert only(play(calls[len(calls) // 8 :], Past(tmp_path / "test.db")))["kind"] == "beacon"


def test_what_is_long_ago_is_forgotten():
    past = Past()
    play([call(0, target=SERVER), call(DAY, sent=10)], past)
    past.look(BEGIN + KEPT + HOUR)
    assert [row["target"] for row in past.database.execute("SELECT target FROM pairs")] == [STRANGER]
    past.start_over()
    assert not past.since and not past.database.execute("SELECT * FROM pairs").fetchall()


def test_after_a_break_nobody_knows_what_is_new():
    """What the sensor sees for the first time then may have begun while it was off."""
    past = Past()
    old = only(play([*USUAL_WORK, *every(900, 20, begin=3.5 * DAY)], past))
    assert old["urgent"] == 2 and "It began on" in old["reasons"]
    began = only(play(every(900, 20, begin=8 * DAY, target="192.0.2.99"), past))
    assert began["urgent"] == 1 and "that may be older" in began["reasons"]
    assert past.database.execute("SELECT new FROM pairs WHERE target = ?", [STRANGER]).fetchone()[0], "this stays true"
    later = [*a_person(4, begin=9 * DAY, source="10.0.0.20"), *every(900, 20, begin=12.5 * DAY, target="198.18.0.77")]
    assert only(play(later, past))["urgent"] == 2, "and three days later, it knows again"


@pytest.mark.parametrize("begin", [-3e9, -DAY, 0, 1e13, 1e18])
def test_any_clock(begin):
    """A recording can contain any time. Nobody should be able to stop the detector with that."""
    past = Past()
    for i in range(400):
        past.call(begin + 300 * i, raw(ME), raw(STRANGER), 443, TCP, 2**40, 2**63)
        past.look(begin + 300 * i)
    past.look(BEGIN)


def test_a_clock_that_was_wrong():
    """Small computers without a battery begin in 1970, or wherever they were. Then their clock jumps."""
    past = Past()
    past.look(100.0)
    assert only(play(every(900, 20), past))["urgent"] == 1, "it hasn't been watching for 50 years"
    past.look(BEGIN - 100 * DAY)
    assert past.since == BEGIN - 100 * DAY and not past.database.execute("SELECT * FROM pairs").fetchall()


def test_a_flood_does_not_push_out_the_others(monkeypatch):
    """Somebody calls from thousands of made-up addresses, so that the detector forgets who called his server."""
    monkeypatch.setattr(patient, "MOST", 1000)
    past = Past()
    flood = [call(5 * HOUR + i, f"198.18.{i // 250}.{1 + i % 250}", SERVER, 80, received=0) for i in range(5000)]
    found = play([*every(900, 20), *flood], past)
    assert past.database.execute("SELECT count(*) FROM pairs").fetchone()[0] <= 1000
    assert "beacon by 10.0.0.5" in found and past.no_room > 4000, "and the page says that there was no room"


def test_made_up_uploads_dont_fill_the_disk(monkeypatch):
    monkeypatch.setattr(patient, "MOST", 1000)
    past = Past()
    play((call(i, f"10.{i // 62500}.{i // 250 % 250}.{1 + i % 250}", sent=1 + i % 7) for i in range(5000)), past)
    assert past.database.execute("SELECT count(*) FROM uploads").fetchone()[0] <= 1000


def test_a_busy_network_fills_it_too(monkeypatch):
    """Every day, people open websites that they never open again. After a few days, nobody needs to know that."""
    monkeypatch.setattr(patient, "MOST", 1000)
    past = Past()
    play((call(i * 300, target=f"198.{18 + i // 62500}.{i // 250 % 250}.{1 + i % 250}") for i in range(3000)), past)
    assert past.database.execute("SELECT count(*) FROM pairs").fetchone()[0] <= 1000
    assert past.no_room == 0


def test_pairs_can_be_put_together_in_any_order():
    chance = random.Random(4)
    times = [BEGIN + chance.uniform(0, 50 * HOUR) for _ in range(60)]
    whole = Pair(times[0], times[0])
    for when in times:
        whole.call(when, 1, 1, True)
    parts = []
    for some in (times[:20], times[20:35], times[35:]):
        parts.append(Pair(some[0], some[0]))
        for when in some:
            parts[-1].call(when, 1, 1, True)
    parts[1].add(parts[0])
    parts[1].add(parts[2])
    for name in ("first", "last", "calls", "answers", "hours"):
        assert getattr(parts[1], name) == getattr(whole, name), name
    assert whole.hours.bit_count() == len({when // HOUR for when in times})


def test_the_memory_has_a_limit():
    past = Past()
    for i in range(patient.WAITING + 10):
        past.call(BEGIN + i / 100, raw(ME), raw(f"198.18.{i // 60000}.{1 + i // 250 % 250}"), i % 60000, UDP, 1, 1)
    assert len(past.now) < 100, "it was written down"
    assert not past.database.execute("SELECT * FROM pairs WHERE new").fetchall(), "it has just begun to watch"


# What becomes of it


@pytest.fixture
def store(tmp_path, monkeypatch):
    monkeypatch.setattr(memory, "sample", lambda: False)
    return Store(tmp_path / "test.db")


def notice(store, calls, hours):
    """Plays it, and looks at the end of each of these hours. Returns the new alerts."""
    past, new = Past(), []
    for when, source, target, *rest in sorted(calls):
        while hours and when >= BEGIN + hours[0] * HOUR:
            new += store.notice(past.look(BEGIN + hours[0] * HOUR), BEGIN + hours.pop(0) * HOUR)
        past.call(when, raw(source), raw(target), *rest)
    return new


def test_it_stays_the_same_alert(store):
    calls = [*USUAL_WORK, *every(900, 60)]
    assert len(notice(store, calls, [17, 18, 30, 50])) == 1
    (alert,) = store.alerts()
    assert "50 different hours" in alert["detail"] and alert["last_seen"] > BEGIN + 49 * HOUR


def test_an_alert_does_not_shrink(store):
    """After three days, the first ports are too old to count."""
    scan = [call(600 * i, "10.0.0.66", SERVER, 1000 + i, received=0) for i in range(100)]
    late = [call(2.9 * DAY + 600 * i, "10.0.0.66", SERVER, 5000 + i, received=0) for i in range(30)]
    assert len(notice(store, scan + late + [call(4 * DAY)], [20, 80])) == 1
    (alert,) = store.alerts()
    assert alert["connections"] == 100 and alert["last_seen"] > BEGIN + 2.9 * DAY


def test_somebody_new_after_a_harmless_one(store):
    """A person has looked at these calls, but not at the new ones."""
    calls = [*USUAL_WORK, *every(900, 60)]
    notice(store, calls, [17])
    store.decide(1, "harmless", "our weather station")
    assert not notice(store, calls, [18])
    more = notice(store, [*calls, *every(700, 60, target="192.0.2.99")], [17, 18])
    assert len(more) == 1 and len(store.alerts()) == 2
    assert "192.0.2.99" in store.alerts()[0]["targets"]


def test_what_the_model_has_noticed_is_enough(store):
    from test_page import fill

    calls = [*USUAL_WORK, *every(900, 60)]
    control = {"kind": "control", "thing": "x", "source": ME, "target": STRANGER, "port": 443}
    fill(store, targets=json.dumps([STRANGER]), first_seen=BEGIN + 60, last_seen=BEGIN + 5 * HOUR, **control)
    assert not notice(store, calls, [17, 18])
    assert notice(store, [*calls, *every(700, 60, target="192.0.2.99")], [17]), "but there is another one"


def test_through_the_whole_detector(tmp_path):
    """Real packets, for a day: an ordinary computer, and one that calls a stranger every half hour."""
    packets = []
    for i in range(36):
        packets += (
            Talk(BEGIN + 1800 * i, source=ME, target=STRANGER, port=443, source_port=40000 + i).visit(517, 3000).packets
        )
    for i in range(300):
        when = BEGIN + random.Random(i).uniform(0, 18 * HOUR)
        packets += (
            Talk(when, source=f"10.0.0.{20 + i % 6}", target="198.51.100.7", source_port=30000 + i)
            .visit(300 + 7 * i, 900 * (i % 40))
            .packets
        )
    sensor = Sensor(Detector(Model()), Store(tmp_path / "test.db"), "test", tell=lambda text: said.append(text))
    said = []
    sensor.recording(pcap(sorted(packets, key=lambda one: one[0])))
    (alert,) = sensor.store.alerts()
    assert alert["kind"] == "beacon" and alert["source"] == ME and "about every 30 minutes" in alert["detail"]
    assert len(said) == 1 and "Regular calls to a stranger: 10.0.0.5 calls 203.0.113.9, port 443 (web)" in said[0]


def test_an_open_connection_is_no_beacon(tmp_path):
    """A chat keeps one connection open all day, and says every few minutes that it is still there."""
    chat = Talk(BEGIN, source=ME, target=STRANGER, port=443).source(SYN).target(SYN | ACK)
    for _ in range(20 * 12):
        chat.source(size=40, after=300).target(size=40)
    sensor = Sensor(Detector(Model()), Store(tmp_path / "test.db"), "test", tell=lambda text: None)
    sensor.recording(pcap(chat.packets))
    assert not sensor.store.alerts()
    assert [row["calls"] for row in sensor.detector.past.database.execute("SELECT * FROM pairs")] == [1]


def test_a_live_sensor_writes_it_down(tmp_path):
    """The next one starts with what this one knew."""
    store = Store(tmp_path / "test.db")
    sensor = Sensor(Detector(Model(), past=Past(store.path)), store, "test", tell=lambda text: None)
    sensor.recording(pcap(Talk(BEGIN, source=ME, target=STRANGER, port=443).visit().packets))
    with sqlite3.connect(store.path) as database:
        assert database.execute("SELECT source, target, port, calls FROM pairs").fetchall() == [(ME, STRANGER, 443, 1)]


def test_it_is_written_down_every_ten_minutes(tmp_path):
    """Between two looks, so that a power cut takes only a few minutes away."""
    sensor = Sensor(Detector(Model(), past=Past(tmp_path / "test.db")), Store(tmp_path / "test.db"), "test", print)
    past, meter, saved = sensor.detector.past, sensor.detector.meter, []
    for i in range(4):
        meter.now = BEGIN + i * SAVE / 2
        past.call(meter.now, raw(ME), raw(STRANGER), 443, TCP, 1, 1)
        sensor.step([])
        saved.append(not past.now)
    assert saved == [True, False, True, False]


@pytest.mark.skipif(os.name == "nt", reason="Windows doesn't ask a program to stop")
def test_a_sensor_that_is_stopped_writes_it_down(tmp_path):
    """Docker sends a signal, and ten seconds later it pulls the plug."""
    path = tmp_path / "test.db"
    command = [sys.executable, "-m", "detector.watch", "-", "--no-rules", "--database", path]
    with subprocess.Popen(command, stdin=subprocess.PIPE, stderr=subprocess.PIPE) as sensor:
        now = time.time()
        sensor.stdin.write(pcap(Talk(now, source=ME, target=STRANGER, port=443).visit().packets).getvalue())
        sensor.stdin.flush()
        while not (path.exists() and Store(path).totals()["connections"]):
            assert time.time() < now + 30 and sensor.poll() is None
            time.sleep(0.2)
        sensor.terminate()
        assert sensor.wait(9) == 0 and b"Traceback" not in sensor.stderr.read()
    with sqlite3.connect(path) as database:
        assert database.execute("SELECT source, target, port FROM pairs").fetchall() == [(ME, STRANGER, 443)]
