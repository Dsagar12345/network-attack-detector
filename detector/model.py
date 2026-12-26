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
        self.usual = np.array(
            [self.card["usual"][name] for name in NAMES], np.float32
        )  # for each number: the 5%, 50% and 95% of harmless traffic

    def ask(self, numbers: NDArray[np.float32]) -> NDArray[np.float32]:
        """How sure the model is of each family, for each row of numbers."""
        return (
            self.session.run(["sure"], {"numbers": numbers})[0]
            if len(numbers)
            else np.zeros((0, len(self.families)), np.float32)
        )

    def judge(self, connections: list[Connection]) -> tuple[NDArray[np.float32], NDArray[np.float32], list[str]]:
        """The numbers of each connection, how suspicious it is, and which kind of attack it would be."""
        numbers = describe(connections)
        sure = self.ask(numbers)
        return numbers, 1 - sure[:, 0], [self.families[1 + kind] for kind in sure[:, 1:].argmax(1)] if len(sure) else []

    def reasons(self, numbers: NDArray[np.float32], most: int = 3) -> list[dict[str, Any]]:
        """Which numbers made this connection suspicious?

        Puts the usual value in place of each number, one at a time, and sees how much less
        suspicious the connection looks then.
        """
        changed = np.repeat(numbers[None], len(NAMES) + 1, 0)
        changed[np.arange(len(NAMES)), np.arange(len(NAMES))] = self.usual[:, 1]
        score = 1 - self.ask(changed)[:, 0]
        less = score[-1] - score[:-1]
        return [
            {
                "name": NAMES[i],
                "value": float(numbers[i]),
                "usual": float(self.usual[i, 1]),
                "rarely above": float(self.usual[i, 2]),
                "less": float(less[i]),
            }
            for i in np.argsort(-less)[:most]
            if less[i] > 0.005
        ]
