"""Lets a model watch whole days, and counts what a security team would have seen: alerts."""
import numpy as np

from detector.alerts import Alerts

from .dataset import FAMILIES, rules


def watch(day, sure, threshold):
    """All alerts of one day, each as {connection: when it became part of the alert}."""
    bad, kinds = 1 - sure[:, 0], sure[:, 1:].argmax(1) + 1
    suspicious = np.flatnonzero(bad > threshold)
    sensors, alerts = {}, {}
    for row in suspicious[day["end"][suspicious].argsort(kind="stable")].tolist():
        sensor = sensors.setdefault(int(day["place"][row]), Alerts())                      # every recording has its own detector
        now = float(day["end"][row])
        alert = sensor.add(now, FAMILIES[kinds[row]], day["source"][row], day["target"][row], int(day["port"][row]), False, row)
        if alert:
            alerts.setdefault(id(alert), (alert, dict.fromkeys(alert.items, now)))[1][row] = now
    return [connections for _, connections in alerts.values()]


def mark(day, network, name, alerts):
    """After how many seconds each attack was noticed (or None), and the false alerts.

    An alert is false if none of its connections has anything to do with an attack.
    """
    noticed, false = {}, []
    for connections in alerts:
        rows = list(connections)
        for attack, when in zip(day["attack"][rows].tolist(), connections.values(), strict=True):
            if attack:
                noticed[attack] = min(when, noticed.get(attack, when))
        if (day["family"][rows] == 0).all():
            false.append(rows)
    begins = {}
    for rule in rules(network, name):
        begins.setdefault(rule["attack"], float(rule["begin"]))
    return {attack: noticed[attack] - begin if attack in noticed else None for attack, begin in begins.items()}, false
