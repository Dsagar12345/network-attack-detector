"""Trains the model of the detector on all three networks, and saves it to model/.

python -m training.train
"""

import argparse
import collections
import datetime
import hashlib
import json
import pathlib
import platform
import re

import numpy as np
import onnx
import onnxruntime
import skl2onnx
import sklearn
from skl2onnx.common.data_types import FloatTensorType

from detector.alerts import SERVICES
from detector.features import NAMES
from detector.model import UNSURE

from .dataset import FAMILIES
from .days import DAYS, PRAGUE, group, load, training_data
from .exam import mark, watch
from .models import TRAINED, Forest

MODEL = pathlib.Path(__file__).parent.parent / "model"
THRESHOLD = 0.8  # compare.py showed: with less, there are false alerts in a network that is new to the model


def save(forest, to):
    """As ONNX, which needs neither scikit-learn nor PyTorch to run, and can't hide any code."""
    graph = skl2onnx.to_onnx(
        forest.trees,
        initial_types=[("numbers", FloatTensorType([None, len(NAMES)]))],
        options={id(forest.trees): {"zipmap": False}},
        target_opset={"": 18, "ai.onnx.ml": 3},
    )
    for node in graph.graph.node:
        for i, output in enumerate(node.output):
            if output == "probabilities":
                node.output[i] = "sure"
    for output in graph.graph.output:
        if output.name == "probabilities":
            output.name = "sure"
    onnx.checker.check_model(graph)
    onnx.save(graph, to)


def test_day(folder, ask, network, name):
    """What the model makes of the part of one day that it hasn't learned from.

    For each attack, this counts the connections that it had, those that were found, and those that
    were taken for the right kind, and it says whether there was an alert.
    """
    day, attacks = load(folder, network, name, exam=True), {}
    kept = day.pop("test")
    day = {key: column[kept] for key, column in day.items() if len(column) == len(kept)}
    sure = ask(day["numbers"])
    noticed, false = mark(day, watch(day, sure, THRESHOLD))
    alerts = {attack for attack, after in noticed.items() if after is not None}
    visits = {attack for attack in noticed if attack.startswith("stranger ")}
    suspicious, right = 1 - sure[:, 0] > THRESHOLD, sure[:, 1:].argmax(1) + 1 == day["family"]
    groups = group(day["attack"])
    for attack in np.unique(groups[day["family"] > 0]).tolist():
        rows = (groups == attack) & (day["family"] > 0)
        attacks[f"{network} {name}: {attack}"] = {
            "kind": FAMILIES[day["family"][rows][0]],
            "connections": int(rows.sum()),
            "found": int(suspicious[rows].sum()),
            "right kind": int((suspicious & right)[rows].sum()),
            "alert": bool(alerts & visits) if attack == "strangers" else attack in alerts,
        }
    return count_harmless(day, sure, false), attacks, visits, len(alerts & visits)


def test(folder, ask):
    """The same for all days."""
    harmless, attacks, strangers, days = collections.Counter(), {}, collections.Counter(), {}
    addresses = set()
    for network in DAYS:
        for name in DAYS[network]:
            days[f"{network} {name}"], some, visits, noticed = test_day(folder, ask, network, name)
            harmless.update(days[f"{network} {name}"])
            attacks |= some
            addresses |= visits
            strangers.update({"visits": len(visits), "noticed": noticed})
    day = load(folder, *PRAGUE)
    sure = ask(day["numbers"])
    _, false = mark(day, watch(day, sure, THRESHOLD))
    return {
        "harmless": dict(harmless),
        "days": days,
        "prague": count_harmless(day, sure, false),
        "strangers": {"addresses": len(addresses), **strangers},
        "attacks": attacks,
    }


def count_harmless(day, sure, false_alerts):
    score = 1 - sure[day["family"] == 0, 0]
    return {
        "connections": len(score),
        "suspicious": int((score > THRESHOLD).sum()),
        "unsure": int(((score > UNSURE) & (score <= THRESHOLD)).sum()),
        "false alerts": len(false_alerts),
    }


def usual(harmless, ports):
    """{port: {number: [what is usual there, what is rarely exceeded]}}, for the services with enough connections."""

    def middle_and_most(rows):
        quantiles = np.quantile(rows, (0.5, 0.95), axis=0)
        return {name: [round(float(value), 6) for value in quantiles[:, i]] for i, name in enumerate(NAMES)}

    services = {str(port): harmless[ports == port] for port in SERVICES}
    enough = {port: rows for port, rows in services.items() if len(rows) >= 300}
    tcp = harmless[harmless[:, NAMES.index("is TCP")] > 0]
    return {port: middle_and_most(rows) for port, rows in (enough | {"all": tcp}).items()}


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--data", type=pathlib.Path, default=pathlib.Path("data"))
    args = parser.parse_args()
    MODEL.mkdir(exist_ok=True)
    data = training_data(args.data, DAYS, inputs=("numbers",))
    forest = Forest().train(data)
    save(forest, MODEL / "detector.onnx")
    ask = onnxruntime.InferenceSession(MODEL / "detector.onnx", providers=["CPUExecutionProvider"])
    results = test(args.data, lambda numbers: ask.run(["sure"], {"numbers": numbers})[0])
    card = {
        "about": "Random forest with 200 trees. It says which family of attacks a connection belongs to, if any.",
        "trained": f"{datetime.date.today():%d %B %Y}",
        "with": {
            "python": platform.python_version(),
            "scikit-learn": sklearn.__version__,
            "skl2onnx": skl2onnx.__version__,
            "onnx": onnx.__version__,
        },
        "on": {FAMILIES[family]: int((data["family"] == family).sum()) for family in range(len(TRAINED))},
        "sha256": hashlib.sha256((MODEL / "detector.onnx").read_bytes()).hexdigest(),
        "families": TRAINED,
        "threshold": THRESHOLD,
        "numbers": NAMES,
        "usual": usual(data["numbers"][data["family"] == 0], data["port"][data["family"] == 0]),
        "importance": {
            NAMES[i]: round(float(forest.trees.feature_importances_[i]), 4)
            for i in np.argsort(-forest.trees.feature_importances_)
        },
        "test": results,
    }
    text = json.dumps(card, indent=1)
    text = re.sub(r"\[[^\[\]{}]*\]", lambda some: " ".join(some[0].split()), text)  # a list needs only one line
    (MODEL / "card.json").write_text(text, encoding="utf-8")
    for what in ("harmless", "prague", "strangers"):
        print(f"{what}: {results[what]}")
    for attack, seen in results["attacks"].items():
        found, right = seen["found"] / seen["connections"], seen["right kind"] / seen["connections"]
        text = f"{attack:62s} {seen['connections']:7,}  found {found:7.1%}  right kind {right:7.1%}"
        print(text, "" if seen["alert"] else "NO ALERT")


if __name__ == "__main__":
    main()
