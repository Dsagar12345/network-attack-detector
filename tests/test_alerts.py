"""When do suspicious connections become an alert, and what does it say?"""

import pytest

from detector.alerts import ENOUGH, KINDS, QUIET, WITHIN, Alerts


def feed(steps, alerts=None):
    """Each step is (when, kind, source, target, port). Returns the different alerts, in order."""
    alerts, seen = alerts or Alerts(), []
    for when, kind, source, target, port in steps:
        alert = alerts.add(when, kind, source, target, port, False, (when, source))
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


def test_flood_from_many_addresses_is_one_alert():
    (alert,) = feed([(i / 100, "dos", f"bot {i % 40}", "website", 80) for i in range(400)])
    assert len(alert.sources) == 40 and "40 addresses" in alert.detail()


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


def test_every_kind_says_what_to_do():
    for kind in KINDS.values():
        text = kind.do_first.format(source="10.0.0.9", target="10.0.0.1")
        assert "10.0.0." in text and "{" not in text and kind.technique.startswith("T1")
