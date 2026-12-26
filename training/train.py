"""Trains the model of the detector on both networks, and saves it to model/.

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
from .days import DAYS, load, training_data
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
    """How many connections of the part for the test are recognised: {attack: [how many, found, right family]}"""
    results, false, harmless = {}, 0, 0
    for network in DAYS:
        for name in DAYS[network]:
            day = load(folder, network, name)
            sure = ask(day["numbers"][day["test"]])
            suspicious, family, attack = (
                1 - sure[:, 0] > THRESHOLD,
                day["family"][day["test"]],
                day["attack"][day["test"]],
            )
            harmless, false = harmless + int((family == 0).sum()), false + int(suspicious[family == 0].sum())
            for one in np.unique(attack[family > 0]):
                rows = (attack == one) & (family > 0)
                right = suspicious[rows] & (sure[rows, 1:].argmax(1) + 1 == family[rows])
                results[f"{network} {name}: {one}"] = [int(rows.sum()), int(suspicious[rows].sum()), int(right.sum())]
    return {"attacks": results, "harmless": harmless, "false": false}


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
        "on": {
            f"{network}, {FAMILIES[family]}": int((data["family"] == family).sum())
            for network in ["2017 and 2018"]
            for family in range(6)
        },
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
    print(f"false alarms: {results['false']} of {results['harmless']:,} harmless connections")
    for attack, (many, found, right) in results["attacks"].items():
        print(f"{attack:62s} {many:7,}  found {found / many:7.1%}  right kind {right / many:7.1%}")


if __name__ == "__main__":
    main()
