"""Trains the model of the detector on all three networks, and saves it to model/.

python -m training.train
"""

import argparse
import datetime
import hashlib
import json
import pathlib
import platform

import numpy as np
import onnx
import onnxruntime
import skl2onnx
import sklearn
from skl2onnx.common.data_types import FloatTensorType

from detector.drift import shares
from detector.features import NAMES

from .dataset import FAMILIES
from .days import DAYS, group, load, training_data
from .exam import mark, watch
from .models import TRAINED, Forest

MODEL = pathlib.Path(__file__).parent.parent / "model"
THRESHOLD = 0.7  # compare.py showed: from here on, there are no false alerts in a network that is new to the model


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


def test(folder, ask):
    """What the model makes of the part of each day that it hasn't learned from.

    For each attack: how many connections it had, how many of them were found, how many were taken
    for the right kind, and whether there was an alert.
    """
    result = {"harmless": 0, "false": 0, "false alerts": 0, "strangers": [0, 0], "attacks": {}}
    for network in DAYS:
        for name in DAYS[network]:
            day = load(folder, network, name)
            kept = day.pop("test")
            day = {key: column[kept] for key, column in day.items() if len(column) == len(kept)}
            sure = ask(day["numbers"])
            suspicious, right = 1 - sure[:, 0] > THRESHOLD, sure[:, 1:].argmax(1) + 1 == day["family"]
            noticed, false = mark(day, watch(day, sure, THRESHOLD))
            alerts = {attack for attack, after in noticed.items() if after is not None}
            result["strangers"][0] += sum(attack.startswith("stranger ") for attack in alerts)
            result["strangers"][1] += sum(attack.startswith("stranger ") for attack in noticed)
            alerts |= set(group(np.array(sorted(alerts), "U40")).tolist())
            result["harmless"] += int((day["family"] == 0).sum())
            result["false"] += int(suspicious[day["family"] == 0].sum())
            result["false alerts"] += len(false)
            attacks = group(day["attack"])
            for attack in np.unique(attacks[day["family"] > 0]).tolist():
                rows = (attacks == attack) & (day["family"] > 0)
                result["attacks"][f"{network} {name}: {attack}"] = [
                    int(rows.sum()),
                    int(suspicious[rows].sum()),
                    int((suspicious & right)[rows].sum()),
                    attack in alerts,
                ]
    return result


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
    harmless = data["numbers"][data["family"] == 0]
    steps = [
        np.unique(np.quantile(harmless[:, i], np.arange(0.1, 1, 0.1), method="nearest")) for i in range(len(NAMES))
    ]
    share = shares(harmless, steps) / len(harmless)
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
        "usual": {
            name: [round(float(v), 6) for v in np.quantile(harmless[:, i], (0.05, 0.5, 0.95))]
            for i, name in enumerate(NAMES)
        },
        "steps": {name: [float(v) for v in steps[i]] for i, name in enumerate(NAMES)},
        "shares": {name: [round(float(v), 5) for v in share[i]] for i, name in enumerate(NAMES)},
        "importance": {
            NAMES[i]: round(float(forest.trees.feature_importances_[i]), 4)
            for i in np.argsort(-forest.trees.feature_importances_)
        },
        "test": results,
    }
    (MODEL / "card.json").write_text(json.dumps(card, indent=1), encoding="utf-8")
    print(f"{results['false']} of {results['harmless']:,} harmless connections look suspicious", end=", ")
    print(f"{results['false alerts']} false alerts, {results['strangers']} strangers noticed")
    for attack, (many, found, right, alert) in results["attacks"].items():
        share = f"found {found / many:7.1%}  right kind {right / many:7.1%}"
        print(f"{attack:62s} {many:7,}  {share}  {'alert' if alert else 'NO ALERT'}")


if __name__ == "__main__":
    main()
