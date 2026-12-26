"""The reports: does the lab only call an attack caught if it really was, and do the docs show what was measured?"""

import importlib.machinery
import importlib.util
import pathlib

from training.report import ROOT, everything

FILE = str(pathlib.Path(__file__).parent.parent / "lab" / "office" / "report")
loader = importlib.machinery.SourceFileLoader("report", FILE)
report = importlib.util.module_from_spec(importlib.util.spec_from_loader("report", loader))
loader.exec_module(report)

RUNS = {1: {"started": 100, "ended": 101}, 2: {"started": 121, "ended": 122}}


def alert(kind, first, raised, last, source=report.KALI):
    return {
        "kind": kind,
        "source": source,
        "target": "10.20.0.10",
        "first_seen": first,
        "raised": raised,
        "last_seen": last,
        "detail": f"{kind} by {source}",
    }


def caught(*alerts):
    """What the table says about each of the two attacks."""
    return [[cell.strip() for cell in line.split("|")[2:4]] for line in report.table(RUNS, list(alerts))[2:4]]


def test_every_attack_with_its_own_alert():
    assert caught(alert("scan", 100, 102, 101), alert("web", 121, 124, 122)) == [["yes", "2 s"], ["yes", "3 s"]]


def test_an_old_alert_of_another_kind_catches_nothing():
    """One more connection joined the scan's alert during the second attack. Nobody noticed that attack."""
    assert caught(alert("scan", 100, 102, 122)) == [["yes", "2 s"], ["**no**", ""]]


def test_a_new_alert_of_another_kind_counts_but_says_so():
    assert caught(alert("scan", 100, 102, 101), alert("dos", 121, 125, 122))[1] == ["yes, as denial of service", "4 s"]


def test_the_same_attack_again():
    """The second time, it belongs to the alert that is still open."""
    assert caught(alert("web", 50, 52, 122))[1] == ["yes", "0 s"]


def test_other_computers_dont_count():
    assert caught(alert("scan", 100, 102, 101, source="10.20.0.40")) == [["**no**", ""], ["**no**", ""]]


def test_the_docs_show_what_was_measured():
    """If a result changes, somebody has to run python -m training.report."""
    for name, text in everything().items():
        assert (ROOT / name).read_text(encoding="utf-8") == text, name
