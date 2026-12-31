"""Loads the trained model and asks it about connections."""

import hashlib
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
from .features import GROUPS, NAMES, describe

FOLDER = pathlib.Path(__file__).parent.parent / "model"
UNSURE = 0.3  # Harmless connections usually get a score near 0. From here on, the model isn't sure any more.


class Model:
    def __init__(self, folder: pathlib.Path = FOLDER) -> None:
        self.card: dict[str, Any] = json.loads((folder / "card.json").read_text(encoding="utf-8"))
        if self.card["numbers"] != NAMES:
            raise ValueError("This model was trained on other numbers than the detector computes now. Train it again.")
        name = folder / self.card.get("file", "detector.onnx")
        with open(name, "rb") as file:
            if hashlib.file_digest(file, "sha256").hexdigest() != self.card["sha256"]:
                raise ValueError("This isn't the model that its card describes.")
        options = onnxruntime.SessionOptions()
        options.intra_op_num_threads = 1  # leaves the other processors to the capture
        self.session = onnxruntime.InferenceSession(name, options, providers=["CPUExecutionProvider"])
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

    def reasons(self, numbers: NDArray[np.float32], port: int | None = None, most: int = 3) -> dict[str, Any]:
        """What made these connections suspicious?

        Many of the numbers belong together, so this changes one group of them at a time to what is
        usual, and sees how suspicious the connections look then. What is usual depends on the service.
        If the model knows enough harmless connections to this port, it compares with those. From each
        group, it shows the number that is the least usual.
        """
        service = str(port) if str(port) in self.card["usual"] else "all"
        usual, rarely_above = np.array([self.card["usual"][service][name] for name in NAMES], np.float32).T
        here = np.median(numbers, 0)
        beyond = (here - usual) / np.maximum(rarely_above - usual, 1e-3)
        ratio = np.maximum(here + 1, 1e-3) / (usual + 1)  # if somebody has set the clock back, a time can be negative
        unusual = np.where(here > rarely_above, 100 + beyond, np.abs(np.log(ratio)))
        score = float((1 - self.ask(numbers)[:, 0]).mean())
        found: list[dict[str, Any]] = []
        for group, names in GROUPS.items():
            columns = [NAMES.index(name) for name in names]
            changed = numbers.copy()
            changed[:, columns] = usual[columns]
            i = max(columns, key=lambda column: unusual[column])
            found.append(
                {
                    "group": group,
                    "score without": float((1 - self.ask(changed)[:, 0]).mean()),
                    "name": NAMES[i],
                    "value": float(here[i]),
                    "usual": float(usual[i]),
                    "rarely above": float(rarely_above[i]),
                }
            )
        found.sort(key=lambda reason: reason["score without"])
        reasons = [reason for reason in found[:most] if reason["score without"] < score - 0.03]
        return {"port": int(service) if service != "all" else None, "score": score, "reasons": reasons}
