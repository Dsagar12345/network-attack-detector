"""When do suspicious connections become an alert, and what does it say?"""

import pytest

from detector.alerts import ENOUGH, KINDS, QUIET, WITHIN, Alerts, duration


def feed(steps, alerts=None):
    """Each step is (when, kind, source, target, port). Returns the different alerts, in order."""
    alerts, seen = alerts or Alerts(), []
    for when, kind, source, target, port in steps:
        alert = alerts.add(when, kind, source, target, port, (when, source))
        if alert and alert not in seen:
            seen.append(alert)
    return seen


def test_too_few_are_no_alert():
    assert not feed([(i, "scan", "a", "b", i) for i in range(ENOUGH - 1)])


def test_too_slow_is_no_alert():
    assert not feed([(i * WITHIN, "scan", "a", "b", i) for i in range(20)])


def test_enough_are_an_alert():
    (alert,) = feed([(i, "scan", "a", "b", i) for i in range(500)])
    assert alert.count == 500 and alert.first == 0 and alert.last == 499
    assert len(alert.items) == alert.KEEP, "a flood must not fill the memory"


def test_different_things_are_different_alerts():
    steps = [
        (i, kind, source, "target", 80)
        for i in range(5)
        for kind, source in (("scan", "a"), ("scan", "b"), ("guessing", "a"))
    ]
    assert len(feed(steps)) == 3


def test_guessing_at_two_services_are_two_alerts():
    """But the same service on many computers is one."""
    ssh = [(i, "guessing", "a", f"computer {i}", 22) for i in range(5)]
    assert len(feed(ssh)) == 1
    assert len(feed(ssh + [(i, "guessing", "a", "computer 1", 21) for i in range(5)])) == 2


def test_flood_from_many_addresses_is_one_alert():
    (alert,) = feed([(i / 100, "dos", f"bot {i % 40}", "website", 80) for i in range(400)])
    assert len(alert.sources) == 40 and "40 addresses" in alert.detail()


def test_leftovers_of_a_flood_are_no_new_alert():
    """An overloaded server answers strangely, and then some calls look like another kind of attack."""

    def how_many(source, port, began):
        alerts = Alerts()
        floods = feed([(i / 100, "dos", "a", "website", 80) for i in range(400)], alerts)
        for ended in range(10, 15):
            alert = alerts.add(ended, "web", source, "website", port, None, began=began)
        return len({id(one) for one in (*floods, alert)})

    assert how_many("a", 80, began=3) == 1
    assert how_many("b", 80, began=3) == 2, "somebody else"
    assert how_many("a", 22, began=3) == 2, "another service"
    assert how_many("a", 80, began=9) == 2, "the next attack, a few seconds after the flood"


def test_after_a_break_it_is_a_new_alert():
    first = [(i, "scan", "a", "b", i) for i in range(5)]
    assert len(feed(first + [(when + QUIET / 2, *rest) for when, *rest in first])) == 1
    assert len(feed(first + [(when + QUIET * 2, *rest) for when, *rest in first])) == 2


def test_nothing_is_kept_forever():
    alerts = Alerts()
    feed([(i, "scan", f"address {i // 4}", "b", i) for i in range(4000)] + [(4000, "scan", "waiting", "b", 1)], alerts)
    alerts.forget(4000 + QUIET * 2)
    assert not alerts.active and not alerts.waiting


@pytest.mark.parametrize(
    "kind, target, ports, says",
    [
        ("scan", lambda i: "10.0.0.1", range(1000), "10.0.0.9 tried 1,000 ports of 10.0.0.1 in 100 s."),
        ("scan", lambda i: f"10.0.0.{i}", [22], "10.0.0.9 tried port 22 (SSH) on 1,000 computers in 100 s."),
        ("guessing", lambda i: "10.0.0.1", [22], "10.0.0.9 called port 22 (SSH) of 10.0.0.1 1,000 times in 100 s."),
        ("dos", lambda i: "10.0.0.1", [80], "10.0.0.9 called port 80 (web) of 10.0.0.1 1,000 times in 100 s."),
        ("web", lambda i: "10.0.0.1", [80], "10.0.0.9 called port 80 (web) of 10.0.0.1 1,000 times in 100 s."),
        ("control", lambda i: "10.0.0.1", [4444], "10.0.0.9 keeps calling 10.0.0.1, port 4444: 1,000 times in 100 s."),
    ],
    ids=["ports", "computers", "guessing", "dos", "web", "control"],
)
def test_what_it_says(kind, target, ports, says):
    (alert,) = feed([(i / 10, kind, "10.0.0.9", target(i), ports[i % len(ports)]) for i in range(1000)])
    assert alert.detail().startswith(says)


def test_attack_on_a_website_counts_the_requests():
    """A scanner sends thousands of requests over a few connections. The connections alone would look harmless."""
    alerts = Alerts()
    for i in range(10):
        alert = alerts.add(i / 100, "web", "10.0.0.9", "10.0.0.1", 80, None, sent=460)
    assert alert.detail() == (
        "10.0.0.9 sent about 4,600 requests to port 80 (web) of 10.0.0.1 in less than a second, over 10 connections."
    )


def test_what_a_person_judges():
    """A service that is harmless for one computer is harmless for all. But a scanner is only one computer."""

    def thing(kind, source, target, port):
        (alert,) = feed([(i, kind, source, target, port) for i in range(5)])
        return alert.thing()

    assert thing("control", "a", "cloud", 80) == thing("control", "b", "cloud", 80) != thing("control", "a", "c", 80)
    assert thing("scan", "a", "x", 1) == thing("scan", "a", "y", 2) != thing("scan", "b", "x", 1)
    assert thing("guessing", "a", "x", 22) != thing("guessing", "b", "x", 22)


@pytest.mark.parametrize(
    "seconds, says",
    [(0, "less than a second"), (1, "1 s"), (119, "119 s"), (120, "2 min"), (7100, "118 min"), (7200, "2 h")],
)
def test_duration(seconds, says):
    assert duration(seconds) == says


def test_every_kind_says_what_to_do():
    for kind in KINDS.values():
        text = kind.do_first.format(source="10.0.0.9", target="10.0.0.1")
        assert "10.0.0." in text and "{" not in text and kind.technique.startswith("T1")
