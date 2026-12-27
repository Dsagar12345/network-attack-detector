"""How well does the detector learn from people? Three experiments, with the same program that does it in the end.

    python -m training.learning

1. It doesn't know one kind of attack. It misses the first ones, and a person tells it. Does it find the next ones?
2. It doesn't know a whole network, and raises false alerts there. How many are left after a person has called one of
   them harmless?
3. A person is wrong, and calls attacks harmless. Does the model get blind, and does the exam notice that?

It writes results/learning.json, and takes about half an hour.
"""

import argparse
import json
import pathlib
import tempfile

import numpy as np

from detector.exam import FAMILIES, watch
from detector.learn import TRAINED, Lesson, examine, save, train, worse
from detector.model import FOLDER, Model

from .days import DAYS, load
from .sample import make_sample
from .train import THRESHOLD

RESULTS = pathlib.Path(__file__).parent.parent / "results"
MOST = 200  # connections are kept as proof of an alert, and that is what the detector learns from


def model(sample, lessons):
    """A model as learn.py makes it. It goes through a file, as it does there."""
    with tempfile.TemporaryDirectory() as folder:
        save(train(sample, lessons), pathlib.Path(folder) / "detector.onnx")
        return ask_file(pathlib.Path(folder) / "detector.onnx")


def ask_file(file):
    import onnxruntime

    session = onnxruntime.InferenceSession(file.read_bytes(), providers=["CPUExecutionProvider"])
    return lambda numbers: session.run(["sure"], {"numbers": numbers})[0]


def attacks_in_time(day, family):
    """The attacks of my own network that are in the training part, in the order in which they happened."""
    rows = ~day["test"] & (day["family"] == family)
    begins = {name: day["begin"][rows & (day["attack"] == name)].min() for name in np.unique(day["attack"][rows])}
    return [
        np.flatnonzero(rows & (day["attack"] == name))[np.argsort(day["begin"][rows & (day["attack"] == name)])][:MOST]
        for name in sorted(begins, key=begins.get)
    ]


def count(result, kind):
    """Attacks of one kind that were noticed, apart from the many real attackers of 2018, who all do the same."""
    missed = [name for name in result["missed"] if "stranger " in name] if kind == "guessing" else []
    many = 125 if kind == "guessing" else 0
    return result["noticed"].get(kind, 0) - (many - len(missed)), result["attacks"][kind] - many


def unknown_attacks(folder, day, exam):
    results = {}
    for kind in TRAINED[1:]:
        sample, family = make_sample(folder, without=kind), TRAINED.index(kind)
        attacks = attacks_in_time(day, family)
        for told in (0, 1, 3, 10):
            lessons = [Lesson(i, family, day["numbers"][rows]) for i, rows in enumerate(attacks[:told])]
            result = examine(model(sample, lessons), exam, THRESHOLD)
            noticed, there = count(result, kind)
            results.setdefault(kind, {})[told] = {
                "noticed": noticed,
                "of": there,
                "false alerts": result["false alerts"],
            }
            print(
                f"{kind}, told about {told}: finds {noticed} of {there}, {result['false alerts']} false alerts",
                flush=True,
            )
    return results


def unknown_network(folder, exam):
    """The cloud of 2018, for a model that has only seen the other two networks."""
    sample, lessons, results = make_sample(folder, {one: DAYS[one] for one in ("2017", "own")}), [], []
    while len(results) < 6:
        ask, false = model(sample, lessons), []
        for name in DAYS["2018"]:
            day = load(folder, "2018", name, exam=True)
            kept = day.pop("test")
            day = {key: column[kept] for key, column in day.items() if len(column) == len(kept)}
            for alert, connections in watch(day, ask(day["numbers"]), THRESHOLD):
                rows = list(connections)
                if (day["family"][rows] == 0).all():
                    false.append((alert.thing(), day["numbers"][rows[:MOST]]))
        others = {name: n for name, n in examine(ask, exam, THRESHOLD)["noticed"].items() if name != "guessing"}
        results.append(
            {"decisions": len(lessons), "false alerts": len(false), "things": len({thing for thing, _ in false})}
        )
        results[-1]["attacks noticed"] = sum(others.values())
        print(results[-1], flush=True)
        if not false:
            break
        lessons.append(Lesson(len(lessons), 0, false[0][1]))
    return results


def wrong_decisions(folder, day, exam, original):
    sample, results = make_sample(folder), {}
    for kind in TRAINED[1:]:
        attacks = attacks_in_time(day, TRAINED.index(kind))
        for told in (1, 5, 15):
            lessons = [Lesson(i, 0, day["numbers"][rows]) for i, rows in enumerate(attacks[:told])]
            result = examine(model(sample, lessons), exam, THRESHOLD)
            noticed, there = count(result, kind)
            why = worse(result, original)
            results.setdefault(kind, {})[told] = {"noticed": noticed, "of": there, "used": not why, "why": why}
            print(f"{kind}, called harmless {told} times: finds {noticed} of {there}. {why or 'It passes'}", flush=True)
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--data", type=pathlib.Path, default=pathlib.Path("data"))
    args = parser.parse_args()
    with np.load(FOLDER / "exam.npz") as file:
        exam = {key: file[key] for key in file.files}
    original = examine(Model().ask, exam, THRESHOLD)
    day = load(args.data, "own", "lab")
    first = day["place"] == 0  # the sensor that saw everything
    day = {key: column[first] for key, column in day.items() if len(column) == len(first)}
    results = {
        "original": {kind: count(original, kind) for kind in FAMILIES[1:6]},
        "unknown attacks": unknown_attacks(args.data, day, exam),
        "unknown network": unknown_network(args.data, exam),
        "wrong decisions": wrong_decisions(args.data, day, exam, original),
    }
    (RESULTS / "learning.json").write_text(json.dumps(results, indent=1), encoding="utf-8")


if __name__ == "__main__":
    main()
