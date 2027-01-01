"""The page: does it show the right things, and does it keep strangers out?"""

import datetime
import json
import re
import sqlite3
import time

import pytest
from fastapi.testclient import TestClient

from detector import memory
from detector.alerts import Alert
from detector.page import again, clock, day, make_app, names
from detector.store import DAYS, NEW_ALERT, TABLES, Store

ROW = {
    "kind": "guessing",
    "thing": "guessing by 10.0.0.9 at 10.0.0.1 port 22",
    "source": "10.0.0.9",
    "target": "10.0.0.1",
    "port": 22,
    "first_seen": 1.8e9,
    "last_seen": 1.8e9 + 60,
    "raised": 1.8e9 + 5,
    "urgent": 2,
    "connections": 4321,
    "targets": json.dumps(["10.0.0.1"]),
    "score": 0.93,
    "detail": "10.0.0.9 called port 22 (SSH) of 10.0.0.1 4,321 times in 60 s.",
    "reasons": json.dumps(
        {
            "port": 22,
            "score": 0.93,
            "reasons": [
                {
                    "group": "How the caller used this service",
                    "score without": 0.4,
                    "name": "calls in a row",
                    "value": 4321,
                    "usual": 3,
                    "rarely above": 40,
                }
            ],
        }
    ),
}
EVIDENCE = (
    1.8e9,
    "10.0.0.9",
    51234,
    "10.0.0.1",
    22,
    1.5,
    800,
    1200,
    0.95,
    json.dumps([[1, 0, 2], [-1, 0, 2], [1, 40, 0], [-1, 1400, 0]]),
    bytes(4 * 41),
)


@pytest.fixture
def store(tmp_path, monkeypatch):
    monkeypatch.setattr(memory, "sample", lambda: False)  # nothing here should happen by chance
    return Store(tmp_path / "test.db")


@pytest.fixture
def page(store):
    return TestClient(make_app(store.path), base_url="http://localhost:8090", follow_redirects=False)


def fill(store, seen=None, **changes):
    alert = Alert("guessing", 0, 0)
    store.save(
        [(alert, ROW | changes, [EVIDENCE])],
        [(int(1.8e9 // 60), 100, 9000, 2005, 5, 200)],
        {
            "source": "eth0",
            "seen": seen or time.time(),
            "clock": 1.8e9,
            "packets": 100,
            "broken": 1,
            "lost": 7,
            "open": 3,
            "connections": 2005,
            "suspicious": 5,
            "unsure": 200,
            "trained": "today",
            "threshold": 0.7,
        },
    )
    return alert


def test_nothing_yet(page):
    answer = page.get("/")
    assert answer.status_code == 200 and "Nothing suspicious so far" in answer.text and "hasn't started" in answer.text


def test_the_learning_part_was_faster(store, page):
    """It writes into the same table as the sensor, which has to read the model and the rules first."""
    store.learning()
    test_nothing_yet(page)
    assert [page.get(path).status_code for path in ("/learned", "/metrics", "/health")] == [200, 200, 503]


@pytest.mark.parametrize("kind, thing, targets, says", [
    ("control", "control of 10.0.0.1 port 22", 1, "calls to 10.0.0.1, port 22, from any computer"),
    ("beacon", "beacon to 10.0.0.1 port 22", 1, "calls to 10.0.0.1, port 22, from any computer"),
    ("beacon", "beacon by 10.0.0.9", 1, "regular calls by 10.0.0.9 to 10.0.0.1"),
    ("beacon", "beacon by 10.0.0.9", 2, "regular calls by 10.0.0.9 to these addresses"),
    ("beacon", "beacon by 10.0.0.9 to many", 1, "regular calls by 10.0.0.9 to many strangers"),
    ("slow scan", "slow scan by 10.0.0.9", 3, "a port scan by 10.0.0.9"),
    ("slow scan", "slow scan by many strangers", 3, "slow port scan by many strangers"),
    ("beacon", "beacon by many computers", 3, "regular calls to a stranger by many computers"),
    ("slow guessing", "slow guessing by 10.0.0.9 at 10.0.0.1 port 22", 1, "10.0.0.9 and port 22 of 10.0.0.1"),
    ("upload", "upload by 10.0.0.9 to 10.0.0.1", 1, "an upload by 10.0.0.9 to 10.0.0.1"),
    ("spread", "spread by 10.0.0.9", 3, "sign-ins by 10.0.0.9 at these computers"),
    ("malware", "2024792 by 10.0.0.9", 1, "this rule and 10.0.0.9"),
])  # fmt: skip
def test_what_the_same_means(kind, thing, targets, says):
    alert = {"kind": kind, "thing": thing, "source": "10.0.0.9", "target": "10.0.0.1", "port": 22}
    assert again(alert | {"targets": ["10.0.0.1"] * targets}) == says


@pytest.mark.parametrize("since, no_room, says", [
    (1.8e9 - 3600, 0, "After three days, it knows"),
    (1.8e9 - 5 * 86400, 0, "in the last 5 days"),
    (1.8e9 - 400 * 86400, 0, "in the last 30 days"),
    (1.8e9 - 5 * 86400, 50_000, "It had to forget 50,000 pairs"),
])  # fmt: skip
def test_what_the_memory_knows(store, page, since, no_room, says):
    fill(store)
    assert "who has called whom" not in page.get("/").text, "the sensor may be older than the page"
    with store.open() as database:
        database.executemany("INSERT INTO sensor VALUES (?, ?)", [("remembers", since), ("no_room", no_room)])
    assert says in page.get("/").text and f"detector_pairs_forgotten_total {no_room}" in page.get("/metrics").text


def test_overview(store, page):
    fill(store)
    text = page.get("/").text
    assert (
        "One alert is waiting" in text
        and "Password guessing" in text
        and "4,321" in text
        and "7 packets, because" in text
        and "unsure about 10% of the harmless" in text
    )


@pytest.mark.parametrize("when", [-2400, 0, 1.8e9, 1e18])
def test_any_time_can_be_shown(when):
    assert re.fullmatch(r"\d\d:\d\d", clock(when)) and re.fullmatch(r"\w+ [1-3]?\d \w+ \d+", day(when))


def test_the_list_names_the_worst_weakness_first():
    shell, apache, loot, tool = [
        {"cve": "CVE-2014-6271", "title": "ShellShock", "worked": 0},
        {"cve": "CVE-2021-41773", "title": "Apache", "worked": 0},
        {"cve": "", "title": "The attack worked: the answer has the file with all users", "worked": 1},
        {"cve": "", "title": "A tool that looks for weaknesses", "worked": 0},
    ]
    alert = {"detail": "10.0.0.9 attacked port 80: CVE-2021-41773, CVE-2014-6271 and another. CVE-2021-41773 worked."}
    assert names(alert, [tool, shell, apache, loot]) == ["CVE-2021-41773", "CVE-2014-6271", tool["title"]]
    assert names(alert, [loot]) == [loot["title"]], "better than nothing"


def test_an_upload_has_no_number_of_connections(store, page):
    """The memory only knows how much was sent on that day."""
    fill(store, kind="upload", thing="upload by 10.0.0.9 to 10.0.0.1", connections=1)
    assert '<td class="count"></td>' in page.get("/").text


def test_one_alert(store, page):
    alert = fill(store)
    text = page.get(f"/alert/{alert.id}").text
    assert ROW["detail"] in text and "T1110" in text and "Do this first" in text and "Calls in a row" in text
    assert "The same means 10.0.0.9 and port 22 of 10.0.0.1, with nothing new in it." in text
    assert text.count('class="sent"') >= 1 and text.count('class="received"') >= 1, "the packets are drawn"
    assert page.get("/alert/999").status_code == 404


def test_same_alert_again(store):
    """While an attack goes on, its alert is updated, and there is no second one."""
    alert = fill(store)
    store.save([(alert, ROW | {"connections": 9999}, [EVIDENCE])], [], {})
    assert [a["connections"] for a in store.alerts()] == [9999] and len(store.alert(alert.id)["evidence"]) == 2


def test_an_urgent_alert_cannot_hide_behind_newer_ones(store, page):
    fill(store, urgent=3, raised=1.8e9, detail="This one matters.")
    for i in range(520):
        alert = Alert("scan", 0, 0)
        store.save([(alert, ROW | {"thing": str(i), "urgent": 1, "raised": 1.8e9 + i, "detail": "noise"}, [])], [], {})
    assert store.alerts()[0]["detail"] == "This one matters."
    assert "One of them shouldn't wait" in page.get("/").text


def test_decide(store, page):
    alert = fill(store)
    answer = page.post(f"/alert/{alert.id}", data={"verdict": "harmless", "note": "<script>alert(1)</script>"})
    assert answer.status_code == 303
    text = page.get(f"/alert/{alert.id}").text
    assert "You said that it is harmless" in text and "<script>alert" not in text and "&lt;script&gt;" in text
    assert "No alert is waiting" in page.get("/").text


@pytest.mark.parametrize("said, status", [
    ({}, 303),  # a program, like the AI analyst
    ({"Sec-Fetch-Site": "same-origin", "Origin": "http://localhost:8090"}, 303),
    ({"Sec-Fetch-Site": "same-origin", "Origin": "null"}, 303),  # a browser that keeps its origin to itself
    ({"Sec-Fetch-Site": "cross-site", "Origin": "http://evil.example"}, 403),
    ({"Sec-Fetch-Site": "cross-site", "Origin": "null"}, 403),
    ({"Sec-Fetch-Site": "same-site", "Origin": "http://localhost:1"}, 403),
    ({"Origin": "http://localhost:8090"}, 303),  # old browsers say only this
    ({"Origin": "http://localhost:1"}, 403),
    ({"Origin": "http://evil.example"}, 403),
    ({"Origin": "null"}, 403),
])  # fmt: skip
def test_who_may_decide(store, page, said, status):
    alert = fill(store)
    for path, form in ((f"/alert/{alert.id}", {"verdict": "attack"}), ("/forget", {})):
        assert page.post(path, data=form, headers=said).status_code == status
    assert store.alert(alert.id)["verdict"] == ("attack" if status == 303 else None)


def test_strangers_stay_out(store, page):
    alert = fill(store)
    assert page.post(f"/alert/{alert.id}", data={"verdict": "whatever"}).status_code == 422
    assert page.post("/alert/999", data={"verdict": "attack"}).status_code == 404
    for path in (f"/alert/{10**30}", f"/api/alerts/{10**30}", "/alert/one", "/alert/1%20OR%201=1"):
        assert page.get(path).status_code == 422
    assert page.get("/", headers={"Host": "evil.example"}).status_code == 400
    assert store.alert(alert.id)["verdict"] is None


def test_nothing_inside_the_page_can_run(store, page):
    """The page forbids scripts and styles that are not in files of their own, so it must not need any."""
    alert = fill(store)
    for path in ("/", f"/alert/{alert.id}"):
        answer = page.get(path)
        assert "default-src 'none'" in answer.headers["Content-Security-Policy"]
        assert not re.search(
            r"<style|style=|onclick|<script>|javascript:|https?://(?!attack\.mitre\.org|www\.w3\.org)", answer.text
        )


def test_health(store, page):
    assert page.get("/health").status_code == 503
    fill(store)
    assert page.get("/health").status_code == 200
    fill(store, seen=time.time() - 3600)
    assert page.get("/health").status_code == 503 and "has been silent since" in page.get("/").text


# What a person said about the same thing before


def harmless(store, note="our monitoring", days=30, **changes):
    """An alert that is harmless every time, for some days from its own time on."""
    alert = fill(store, **changes)
    until = datetime.date.fromtimestamp(ROW["first_seen"]) + datetime.timedelta(days)
    assert store.decide(alert.id, "harmless", note, until.isoformat(), now=ROW["last_seen"])
    return alert


def test_what_a_person_said_is_remembered(store, page):
    """If a monitoring program looks like a bot, somebody has to say so only once."""
    harmless(store)
    same, other = fill(store), fill(store, thing="guessing by 10.0.0.9 at 10.0.0.99 port 22")
    assert store.alert(same.id)["verdict"] == "harmless" and store.alert(same.id)["note"] == "our monitoring"
    assert store.alert(other.id)["verdict"] is None, "that is something else"
    assert "One alert is waiting" in page.get("/").text
    assert "This is harmless, because you said so the last time" in page.get(f"/alert/{same.id}").text
    assert [alert["id"] for alert in store.unsent(before=2e9)] == [other.id], "Splunk doesn't get it either"


def test_only_if_the_person_wants_it(store, page):
    alert, until = fill(store), datetime.date.today() + datetime.timedelta(30)
    page.post(f"/alert/{alert.id}", data={"verdict": "harmless", "until": until.isoformat()})
    assert store.alert(alert.id)["until"] is None and store.alert(fill(store).id)["verdict"] is None
    page.post(f"/alert/{alert.id}", data={"verdict": "harmless", "again": "yes", "until": until.isoformat()})
    assert store.alert(alert.id)["until"] == until.isoformat()
    for wrong in ("", "2020-01-01", "2999-01-01", "soon"):
        data = {"verdict": "harmless", "again": "yes", "until": wrong}
        assert page.post(f"/alert/{alert.id}", data=data).status_code == 422
    page.post(f"/alert/{alert.id}", data={"verdict": "attack", "again": "yes", "until": until.isoformat()})
    assert store.alert(alert.id)["until"] is None, "an attack is never harmless the next time"


@pytest.mark.parametrize(
    "changes, news",
    [
        ({}, ""),
        ({"connections": 40_000}, ""),
        ({"connections": 43_210}, "there were 4,321 connections then, and 43,210 now"),
        ({"targets": '["10.0.0.1", "10.0.0.2"]'}, "this is new: 10.0.0.2"),
        ({"reasons": '{"weaknesses": ["CVE-2021-44228"]}'}, "this is new: CVE-2021-44228"),
        ({"urgent": 3}, "it is more urgent than then"),
    ],
)
def test_only_the_same_is_harmless(store, page, changes, news):
    harmless(store)
    again = store.alert(fill(store, **changes).id)
    assert again["verdict"] == (None if news else "harmless")
    assert not news or f"But now {news}." in page.get(f"/alert/{again['id']}").text


def test_an_alert_that_goes_on_can_become_something_else(store):
    harmless(store)
    alert = fill(store)
    assert store.alert(alert.id)["verdict"] == "harmless"
    store.save([(alert, ROW | {"targets": '["10.0.0.1", "10.0.0.7"]'}, [])], [], {})
    assert store.alert(alert.id)["verdict"] is None and store.alert(alert.id)["note"] is None


def test_everything_ends(store):
    harmless(store, days=30)
    in_time, too_late = ROW["first_seen"] + 29 * 86400, ROW["first_seen"] + 31 * 86400
    assert store.alert(fill(store, first_seen=in_time).id)["verdict"] == "harmless"
    assert store.alert(fill(store, first_seen=too_late).id)["verdict"] is None


def test_after_an_attack_nothing_is_harmless_anymore(store):
    first = harmless(store)
    same = fill(store)
    store.decide(fill(store, kind="scan", thing="scan by 10.0.0.9").id, "attack", "", now=ROW["last_seen"] + 60)
    assert store.alert(same.id)["verdict"] is None, "the same computer did something else, and that was an attack"
    assert store.alert(first.id)["verdict"] == "harmless", "but nobody changes what a person has said"
    assert store.alert(fill(store).id)["verdict"] is None


def test_the_latest_answer_counts(store):
    first, same = harmless(store), fill(store)
    store.decide(same.id, "attack", "", now=ROW["last_seen"] + 60)
    assert store.alert(fill(store).id)["verdict"] is None
    store.decide(same.id, "harmless", "", now=ROW["last_seen"] + 120)
    assert store.alert(fill(store).id)["repeats"] == first.id, "somebody had made a mistake"


def test_a_kind_that_is_often_an_attack(store):
    attack = fill(store, thing="guessing by 10.0.0.66 at 10.0.0.1 port 22", source="10.0.0.66")
    store.decide(attack.id, "attack", "")
    harmless(store)
    assert store.alert(fill(store).id)["verdict"] is None, "one of two was an attack"
    for i in range(18):
        store.decide(fill(store, thing=str(i), source=f"10.0.1.{i}").id, "harmless", "")
    assert store.alert(fill(store).id)["verdict"] == "harmless", "and now it is one of twenty"


def test_the_others_that_are_waiting(store):
    """If the same alert is there five times, somebody has to answer only once."""
    others = [fill(store) for _ in range(4)]
    first = harmless(store)
    assert all(store.alert(one.id)["repeats"] == first.id for one in others)
    store.decide(first.id, "attack", "")
    assert all(store.alert(one.id)["verdict"] is None for one in others)


def test_one_of_ten_comes_anyway(store, page, monkeypatch):
    harmless(store)
    monkeypatch.setattr(memory, "sample", lambda: True)
    sample = fill(store)
    assert store.alert(sample.id)["verdict"] is None
    assert "one of ten comes to you anyway" in page.get(f"/alert/{sample.id}").text
    store.decide(fill(store, thing="something else").id, "harmless", "")
    assert store.alert(sample.id)["verdict"] is None, "another decision doesn't hide it again"
    monkeypatch.undo()
    assert 700 < sum(memory.sample() for _ in range(10_000)) < 1300


def test_what_a_person_has_decided_is_kept_for_a_year(store):
    """The detector learns from it, and it may still be harmless."""
    nobody, attack, last = fill(store), fill(store), harmless(store, thing="something else", days=360)
    store.decide(attack.id, "attack", "", now=ROW["last_seen"])
    store.clean_up(now=ROW["last_seen"] + 45 * 86400)
    assert store.alert(nobody.id) is None and store.alert(attack.id) and store.alert(last.id)
    store.clean_up(now=ROW["last_seen"] + 370 * 86400)
    assert store.alert(attack.id) is None and store.alert(last.id) is None


def test_a_decision_is_fast_even_after_thousands_of_alerts(store):
    """Somebody attacks from many made-up addresses. While a decision is saved, the sensor can't save anything."""
    alert = ROW | {"verdict": None, "note": "", "repeats": None}
    with store.open() as database:
        alerts = [alert | {"thing": f"thing {i % 6000}", "source": str(i)} for i in range(9000)]
        database.executemany(NEW_ALERT, alerts)
    begin = time.time()
    store.decide(1, "harmless", "", "2099-01-01")
    assert store.alert(6001)["repeats"] == 1 and store.alert(6002)["repeats"] is None
    store.decide(2, "attack", "")
    assert store.alert(6001)["repeats"] is None, "now, too many alerts of this kind were attacks"
    assert time.time() - begin < 1


def test_an_old_database(tmp_path):
    """The first versions knew less about an alert."""
    with sqlite3.connect(tmp_path / "old.db") as database:
        new = ("targets", "decided", "until", "repeats", "told", "urgent", "server", "numbers", "--")
        lines = [line for line in TABLES.splitlines() if not line.strip().startswith(new) and " WHERE " not in line]
        database.executescript(re.sub(r",(\s*(?:--[^\n]*)?\n\);)", r"\1", "\n".join(lines)))
    old = Store(tmp_path / "old.db")
    assert old.alert(fill(old).id)["targets"] == ["10.0.0.1"]


def test_other_programs(store, page):
    alert = fill(store)
    (short,) = page.get("/api/alerts").json()
    long = page.get(f"/api/alerts/{alert.id}").json()
    assert short.items() <= long.items()
    assert [one["source_port"] for one in long["evidence"]] == [51234] and long["findings"] == []
    assert page.get("/api/alerts/999").status_code == 404


def test_metrics(store, page):
    fill(store)
    text = page.get("/metrics").text
    assert "detector_packets_lost_total 7\n" in text and 'detector_alerts{kind="guessing"} 1\n' in text
    assert "detector_unsure_total 200\n" in text
    assert all(
        re.fullmatch(r"# (HELP|TYPE) detector_\w+ .+|detector_\w+(\{kind=\"[\w ]+\"\})? [\d.]+", line)
        for line in text.splitlines()
    )


def test_traffic_has_no_gaps(store):
    store.save([], [(100, 1, 1, 1, 0, 0), (103, 5, 5, 5, 5, 0)], {})
    store.save([], [(103, 1, 1, 1, 0, 0)], {})
    assert [(m["minute"], m["connections"]) for m in store.traffic(5)] == [
        (99, 0),
        (100, 1),
        (101, 0),
        (102, 0),
        (103, 6),
    ]


def test_unsure_is_about_the_last_day(store):
    assert store.unsure() is None, "nothing was seen yet"
    store.save([], [(100, 1, 1, 5000, 0, 5000), (2000, 1, 1, 1500, 500, 100)], {})
    assert store.unsure() == 0.1, "100 of the 1,000 that weren't suspicious"


def test_old_things_go(store):
    fill(store)
    store.clean_up(now=1.8e9 + (DAYS - 1) * 86400)
    assert len(store.alerts()) == 1
    store.clean_up(now=1.8e9 + (DAYS + 1) * 86400)
    assert not store.alerts() and not store.traffic()
    with store.open() as database:
        assert database.execute("SELECT count(*) FROM evidence").fetchone()[0] == 0
