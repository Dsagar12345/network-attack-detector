"""Lets a model watch recorded connections, and counts what a security team would have seen: alerts."""

from collections.abc import Mapping
from typing import Any

import numpy as np
from numpy.typing import NDArray

from .alerts import Alert, Alerts

FAMILIES = ["harmless", "scan", "guessing", "dos", "web", "control", "exploit"]
Day = Mapping[str, NDArray[Any]]


def watch(day: Day, sure: NDArray[np.float32], threshold: float) -> list[tuple[Alert, dict[int, float]]]:
    """All alerts of one day, each with {connection: when it became part of the alert}."""
    bad, kinds = 1 - sure[:, 0], sure[:, 1:].argmax(1) + 1
    suspicious = np.flatnonzero(bad > threshold)
    sensors: dict[int, Alerts] = {}
    alerts: dict[int, tuple[Alert, dict[int, float]]] = {}
    for row in suspicious[day["end"][suspicious].argsort(kind="stable")].tolist():
        sensor = sensors.setdefault(int(day["place"][row]), Alerts())  # every recording has its own detector
        now = float(day["end"][row])
        alert = sensor.add(
            now,
            FAMILIES[kinds[row]],
            day["source"][row],
            day["target"][row],
            int(day["port"][row]),
            row,
            began=float(day["begin"][row]),
        )
        if alert:
            alerts.setdefault(id(alert), (alert, dict.fromkeys(alert.items, now)))[1][row] = now
    return list(alerts.values())


def mark(day: Day, alerts: list[tuple[Alert, dict[int, float]]]) -> tuple[dict[str, float | None], list[Alert]]:
    """After how many seconds each attack was noticed (or None), and the false alerts.

    An alert is false if none of its connections has anything to do with an attack.
    """
    begins = {name: day["begin"][day["attack"] == name].min() for name in np.unique(day["attack"]).tolist() if name}
    noticed: dict[str, float] = {}
    false = []
    for alert, connections in alerts:
        rows = list(connections)
        for attack, when in zip(day["attack"][rows].tolist(), connections.values(), strict=True):
            if attack:
                noticed[attack] = min(when, noticed.get(attack, when))
        if (day["family"][rows] == 0).all():
            false.append(alert)
    return {attack: noticed[attack] - begin if attack in noticed else None for attack, begin in begins.items()}, false
