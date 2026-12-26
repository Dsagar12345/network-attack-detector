"""Loads the trained model and asks it about connections."""

import json
import os
import pathlib
from typing import Any

import numpy as np
from numpy.typing import NDArray

# ONNX Runtime sends usage data to Microsoft, unless this is set before it loads. A sensor shouldn't call anybody.
os.environ["ORT_DISABLE_TELEMETRY"] = "1"
import onnxruntime

from .connections import Connection
from .features import NAMES, describe

FOLDER = pathlib.Path(__file__).parent.parent / "model"
OBVIOUS = "is TCP", "is UDP", "beginning seen"  # true, but they explain nothing to a person
UNSURE = 0.3  # Harmless connections usually get a score near 0. From here on, the model isn't sure any more.


class Model:
    def __init__(self, folder: pathlib.Path = FOLDER) -> None:
        self.card: dict[str, Any] = json.loads((folder / "card.json").read_text(encoding="utf-8"))
        if self.card["numbers"] != NAMES:
            raise ValueError("This model was trained on other numbers than the detector computes now. Train it again.")
        options = onnxruntime.SessionOptions()
        options.intra_op_num_threads = 1  # leaves the other processors to the capture
        self.session = onnxruntime.InferenceSession(
            folder / "detector.onnx", options, providers=["CPUExecutionProvider"]
        )
        self.families: list[str] = self.card["families"]
        self.threshold: float = self.card["threshold"]

    def ask(self, numbers: NDArray[np.float32]) -> NDArray[np.float32]:
        """How sure the model is of each family, for each row of numbers."""
        if not len(numbers):
            return np.zeros((0, len(self.families)), np.float32)
        return self.session.run(["sure"], {"numbers": numbers})[0]

    def judge(self, connections: list[Connection]) -> tuple[NDArray[np.float32], NDArray[np.float32], list[str]]:
        """The numbers of each connection, how suspicious it is, and which kind of attack it would be."""
        numbers = describe(connections)
        sure = self.ask(numbers)
        kinds = [self.families[1 + kind] for kind in sure[:, 1:].argmax(1)] if len(sure) else []
        return numbers, 1 - sure[:, 0], kinds

    def reasons(self, numbers: NDArray[np.float32], port: int | None = None, most: int = 4) -> dict[str, Any]:
        """Which numbers made this connection suspicious?

        Puts the usual value in place of each number, one at a time, and sees how much less suspicious
        the connection looks then. What is usual depends on the service, so if the model knows enough
        harmless connections to this port, it compares with those.
        """
        service = str(port) if str(port) in self.card["usual"] else "all"
        usual = np.array([self.card["usual"][service][name] for name in NAMES], np.float32)
        changed = np.repeat(numbers[None], len(NAMES) + 1, 0)
        changed[np.arange(len(NAMES)), np.arange(len(NAMES))] = usual[:, 0]
        score = 1 - self.ask(changed)[:, 0]
        less = score[-1] - score[:-1]
        less[[NAMES.index(name) for name in OBVIOUS]] = 0
        found = [
            {
                "name": NAMES[i],
                "value": float(numbers[i]),
                "usual": float(usual[i, 0]),
                "rarely above": float(usual[i, 1]),
                "less": float(less[i]),
            }
            for i in np.argsort(-less)[:most]
            if less[i] > 0.005
        ]
        return {"port": int(service) if service != "all" else None, "numbers": found}
