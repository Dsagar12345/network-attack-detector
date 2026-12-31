"""Learns from what people have decided: trains the model again, and only uses it if it passes the exam.

    python -m detector.learn             waits for decisions, and learns from them
    python -m detector.learn --once      learns now, if there is anything new
    python -m detector.learn --forget    goes back to the model that came with the program

It needs scikit-learn: pip install -r requirements-learning.txt

The training is the same as for the original model, but with a tenth of its data, which is in model/sample.npz. That is
enough, and takes about a minute. The exam in model/exam.npz has attacks and harmless connections that no model has
learned from. The new model has to find what the original one finds. It is always compared with the original one, not
with the last one. Otherwise, somebody could lead it astray in many small steps.
"""

import argparse
import contextlib
import copy
import dataclasses
import hashlib
import importlib.util
import json
import os
import pathlib
import shutil
import sys
import tempfile
import time
import warnings
from collections import Counter
from collections.abc import Callable, Iterable, Mapping
from typing import Any

import numpy as np
from numpy.typing import NDArray

from .exam import FAMILIES, mark, watch
from .features import CONNECTION, NAMES
from .model import FOLDER, Model
from .store import Store

TRAINED = FAMILIES[:6]  # what the model can answer
TREES = 200
LARGEST = 100  # connections of an attack are enough to learn from it
VARIATIONS = 30  # of each of them, because the next attacker is faster or slower, and has other passwords
ROWS = 100_000  # all variations together, so that the training doesn't get slower with every decision
PATIENCE = 60  # seconds without a new decision, because people often decide about several alerts in a row
FEWER = 1  # attacks of each kind that the new model may miss in the exam. Two models are never quite the same
MORE = 2  # false alerts that it may raise there

TIMES = [i for i, name in enumerate(NAMES) if name == "seconds" or "gap" in name]
COUNTS = [
    NAMES.index(name)
    for name in (
        "calls to this service",
        "services called",
        "computers called",
        "callers of this service",
        "all calls to this service",
        "calls still open",
        "calls in a row",
    )
]
SIZES = [i for i, name in enumerate(CONNECTION) if name.startswith(("packet", "data packets", "bytes", "largest"))]
Ask = Callable[[NDArray[np.float32]], NDArray[np.float32]]


@dataclasses.dataclass
class Lesson:
    """An alert that a person has judged, with its connections."""

    alert: int
    family: int  # 0 if it was harmless
    numbers: NDArray[np.float32]


# Training


def stretch(rows: int, chance: np.random.Generator, spread: float = 1.5) -> NDArray[np.float32]:
    """A random factor for each connection. Two thirds of them are between 0.2 and 4.5."""
    return np.exp(chance.normal(0, spread, rows)).astype(np.float32)[:, None]


def vary(numbers: NDArray[np.float32], chance: np.random.Generator, copies: int = VARIATIONS) -> NDArray[np.float32]:
    """The same attack, as it could look the next time: longer or shorter, faster or slower."""
    some = np.repeat(numbers, copies, 0)
    more = stretch(len(some), chance, 0.7)
    some[:, COUNTS] = np.maximum(np.round(some[:, COUNTS] * more), np.minimum(some[:, COUNTS], 1))
    some[:, NAMES.index("gap between calls")] *= stretch(len(some), chance, 0.7)[:, 0]
    some[:, SIZES] *= stretch(len(some), chance, 0.2)
    some[:, TIMES] *= stretch(len(some), chance, 1.0)
    return some


def grow(numbers: NDArray[np.float32], family: NDArray, weight: NDArray, trees: int = TREES) -> Any:
    """A random forest. Every connection is also stretched in time, or it would learn how far away the attacker is."""
    from sklearn.ensemble import RandomForestClassifier

    numbers = numbers.copy()
    numbers[:, TIMES] *= stretch(len(numbers), np.random.default_rng(0))
    forest = RandomForestClassifier(trees, min_samples_leaf=3, max_samples=0.6, n_jobs=-1, random_state=0)
    return forest.fit(numbers, family, weight)


def train(sample: Mapping[str, NDArray], lessons: Iterable[Lesson], trees: int = TREES) -> Any:
    """The training data of the original model, and what people have decided.

    All attacks that people have told it about weigh as much as those of one network in the original training, and so
    does everything that they have called harmless. So one decision has some weight, but a hundred can't outweigh all
    the others.
    """
    chance = np.random.default_rng(0)
    parts = [(sample["numbers"], sample["family"], sample["weight"])]
    lessons = list(lessons)
    for harmless in (True, False):
        same = [lesson for lesson in lessons if (lesson.family == 0) == harmless and len(lesson.numbers)]
        copies = max(3, min(VARIATIONS, ROWS // max(1, sum(min(len(lesson.numbers), LARGEST) for lesson in same))))
        for lesson in same:
            numbers = lesson.numbers
            if not harmless:
                if len(numbers) > LARGEST:
                    numbers = numbers[np.sort(chance.choice(len(numbers), LARGEST, replace=False))]
                numbers = vary(numbers, chance, copies)
            network = sample["weight"][(sample["family"] == 0) == harmless].sum() / 3  # there were three of them
            weight = np.full(len(numbers), network / len(same) / len(numbers))
            parts.append((numbers, np.full(len(numbers), lesson.family), weight))
    numbers, family, weights = (np.concatenate(column) for column in zip(*parts, strict=True))
    return grow(numbers.astype(np.float32), family.astype(np.int8), weights, trees)


def save(forest: Any, to: str | pathlib.Path) -> None:
    """As ONNX, which needs neither scikit-learn nor PyTorch to run, and can't hide any code."""
    import onnx

    with warnings.catch_warnings():  # it asks scikit-learn for something in an old way, which doesn't matter here
        warnings.simplefilter("ignore", UserWarning)
        import skl2onnx
        from skl2onnx.common.data_types import FloatTensorType

    graph = skl2onnx.to_onnx(
        forest,
        initial_types=[("numbers", FloatTensorType([None, len(NAMES)]))],
        options={id(forest): {"zipmap": False}},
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
    onnx.save(graph, str(to))


# The exam


def examine(ask: Ask, exam: Mapping[str, NDArray], threshold: float) -> dict[str, Any]:
    """Which attacks a model notices, and how many false alerts it raises."""
    noticed, false = mark(exam, watch(exam, ask(exam["numbers"]), threshold))
    attacks = exam["family"] > 0
    kinds = {name: FAMILIES[exam["family"][attacks & (exam["attack"] == name)][0]] for name in noticed}
    return {
        "attacks": dict(Counter(kinds.values())),
        "noticed": dict(Counter(kinds[name] for name, after in noticed.items() if after is not None)),
        "missed": sorted(name for name, after in noticed.items() if after is None),
        "false alerts": len(false),
    }


def worse(new: Mapping[str, Any], original: Mapping[str, Any]) -> str:
    """Why the new model isn't good enough. Empty if it is."""
    problems = []
    for kind, all_of_them in original["attacks"].items():
        found, before = new["noticed"].get(kind, 0), original["noticed"].get(kind, 0)
        if found < before - FEWER:
            problems.append(
                f"it would only find {found} of {all_of_them} attacks of the kind “{kind}”, and not {before}"
            )
    if new["false alerts"] > original["false alerts"] + MORE:
        problems.append(f"it would raise {new['false alerts']} false alerts, and not {original['false alerts']}")
    return ", and ".join(problems)


# From the decisions to a new model


class Learner:
    def __init__(self, store: Store, to: pathlib.Path, original: pathlib.Path = FOLDER, trees: int = TREES) -> None:
        self.store, self.to, self.original, self.trees = store, to, original, trees
        self.card = json.loads((original / "card.json").read_text(encoding="utf-8"))

        for last in store.trainings(1):
            if last["report"].get("begun"):  # and nobody has written down how it ended
                why = "the computer has stopped the training, perhaps because it needs more memory"
                store.trained(last["report"] | {"begun": False, "why": why}, last["mark"], last["number"])

    def lessons(self) -> list[Lesson]:
        """What people have decided about alerts of the model. The rules don't learn, because they are always sure."""
        found = []
        for alert, kind, verdict in self.store.judged():
            numbers = np.frombuffer(b"".join(self.store.numbers(alert)), np.float32).reshape(-1, len(NAMES))
            found.append(Lesson(alert, TRAINED.index(kind) if verdict == "attack" else 0, numbers))
        return found

    def look(self, now: float | None = None) -> bool:
        """Learns if there is anything new, and says whether it did."""
        self.store.learning()
        judged = self.store.judged()
        mark = self.mark(judged)
        last = self.store.trainings(1)
        if (last and last[0]["mark"] == mark) or (not last and not judged):
            return False
        if (now or time.time()) - self.store.last_decision() < PATIENCE:
            return False
        self.learn()
        return True

    def mark(self, judged: list[tuple[int, str, str]]) -> str:
        """Changes with every decision, and with every new version of the program."""
        return hashlib.sha256(json.dumps([self.card["sha256"], judged]).encode()).hexdigest()

    def learn(self) -> dict[str, Any]:
        """Everything from the decisions to a new model, if it passes the exam."""
        begin, mark, lessons = time.time(), self.mark(self.store.judged()), self.lessons()
        attacks = sum(lesson.family > 0 for lesson in lessons)
        report: dict[str, Any] = {"attacks": attacks, "harmless": len(lessons) - attacks, "why": "", "used": False}
        number = self.store.trained(report | {"begun": True}, mark)
        if lessons:
            report |= self.new_model(lessons) | {"seconds": round(time.time() - begin)}
        else:
            self.forget()
            report["used"] = True
        self.store.trained(report, mark, number)
        return report

    def new_model(self, lessons: list[Lesson]) -> dict[str, Any]:
        """Trains it, lets it take the exam, and says what came out of it."""
        attacks = sum(lesson.family > 0 for lesson in lessons)
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as folder:
            new = pathlib.Path(folder)
            with np.load(self.original / "sample.npz") as sample:
                save(train({key: sample[key] for key in sample.files}, lessons, self.trees), new / "detector.onnx")
            checksum = hashlib.sha256((new / "detector.onnx").read_bytes()).hexdigest()
            card = copy.copy(self.card) | {
                "file": f"{checksum[:16]}.onnx",
                "sha256": checksum,
                "original": self.card["sha256"],
                "trained": time.strftime("%d %B %Y").removeprefix("0"),
                "learned": {"attacks": attacks, "harmless": len(lessons) - attacks},
            }
            (new / card["file"]).write_bytes((new / "detector.onnx").read_bytes())
            (new / "card.json").write_text(json.dumps(card, indent=1), encoding="utf-8")
            with np.load(self.original / "exam.npz") as file:
                exam = {key: file[key] for key in file.files}
            threshold = self.card["threshold"]
            before, after = (examine(Model(one).ask, exam, threshold) for one in (self.original, new))
            why, right = worse(after, before), self.right(Model(new).ask, lessons)
            if not why:
                self.use(new, card)
        return {"exam": {"original": before, "new": after}, "why": why, "right": right, "used": not why}

    def right(self, ask: Ask, lessons: list[Lesson]) -> int:
        """How many of the judged alerts the new model would judge like the person."""
        bad = [1 - ask(lesson.numbers)[:, 0] > self.card["threshold"] for lesson in lessons]
        return sum(bool(some.sum() >= 3) == (one.family > 0) for some, one in zip(bad, lessons, strict=True))

    def use(self, new: pathlib.Path, card: dict[str, Any]) -> None:
        """The sensor looks at the card, so the card comes last."""
        self.to.mkdir(parents=True, exist_ok=True)
        for name in (card["file"], "card.json"):
            shutil.copyfile(new / name, self.to / f"{name}.new")
            replace(self.to / f"{name}.new", self.to / name)
        for old in self.to.glob("*.onnx"):
            if old.name != card["file"]:
                with contextlib.suppress(OSError):  # on Windows, the sensor may still be reading it
                    old.unlink()

    def forget(self) -> None:
        shutil.rmtree(self.to, ignore_errors=True)


def replace(new: pathlib.Path, old: pathlib.Path) -> None:
    for patience in range(20, -1, -1):
        try:
            return os.replace(new, old)
        except PermissionError:  # Windows doesn't replace a file while somebody reads it
            if not patience:
                raise
            time.sleep(0.05)


def say(report: dict[str, Any]) -> str:
    many = report["attacks"] + report["harmless"]
    if not many:
        return "There is nothing to learn from, so the detector uses its original model."
    learned = f"Learned from {many} decision{'s' * (many != 1)}"
    if report["used"]:
        return f"{learned} in {report['seconds']} s. The detector uses the new model from now on."
    return f"{learned}, but the new model isn't used: {report['why']}."


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--database", type=pathlib.Path, default=pathlib.Path("detector.db"))
    parser.add_argument("--once", action="store_true", help="learn now, then stop")
    parser.add_argument("--forget", action="store_true", help="use the original model again, and forget all decisions")
    args = parser.parse_args()
    learner = Learner(Store(args.database), args.database.parent / "model")
    if args.forget:
        learner.store.forget_lessons()
        learner.forget()
        sys.exit("The detector uses its original model again.")
    if not (importlib.util.find_spec("sklearn") and importlib.util.find_spec("skl2onnx")):
        sys.exit("Learning needs more packages: pip install -r requirements-learning.txt")
    with contextlib.suppress(OSError, AttributeError):  # everything else on this computer goes first
        os.nice(10)
    print("Waiting for decisions. Press Ctrl+C to stop." if not args.once else "Looking for decisions.", flush=True)
    while True:
        if args.once:
            print(say(learner.learn()), flush=True)
            break
        if learner.look():
            print(say(learner.store.trainings(1)[0]["report"]), flush=True)
        time.sleep(10)


if __name__ == "__main__":
    main()
