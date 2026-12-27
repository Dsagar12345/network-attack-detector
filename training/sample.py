"""Makes the two files that the detector needs to learn from people: model/sample.npz and model/exam.npz.

    python -m training.sample

The whole training data have 2.1 million connections and don't fit into the repo. A tenth of them is enough: a forest
that has learned from this sample passes the same exam (docs/learning.md). The exam has attacks and harmless
connections that aren't in the training data, most of all the harmless ones that look the most like attacks.
"""

import argparse
import pathlib

import numpy as np

from detector.exam import FAMILIES
from detector.learn import TRAINED
from detector.model import FOLDER, Model

from .days import DAYS, PRAGUE, load, training_rows, weights

EACH = 1000  # connections of each attack
HARMLESS = 40_000  # harmless ones of each network
LOOKS_LIKE_ONE = 40_000  # harmless connections in the exam that the model finds the most suspicious
OTHERS = 20_000  # and so many others
BEGINNING = 200  # connections of each attack in the exam
EXAM = ("numbers", "begin", "end", "source", "target", "port", "place", "family", "attack")


def three_digits(numbers):
    """1.234567 becomes 1.23. That makes the file smaller, and the trees don't notice it."""
    size = np.where(numbers == 0, 1, np.abs(numbers)).astype(np.float64)
    unit = 10.0 ** (np.floor(np.log10(size)) - 2)
    return (np.round(numbers / unit) * unit).astype(np.float32)


def choose(rows, most, chance):
    return rows if len(rows) <= most else np.sort(chance.choice(rows, most, replace=False))


def make_sample(folder, networks=DAYS, without=None):
    """The part of the training data that the detector learns from again. "without" leaves out one family."""
    data, chance = training_rows(folder, networks, without, inputs=("numbers",)), np.random.default_rng(0)
    keep = []
    for network in np.unique(data["network"]):
        here = data["network"] == network
        keep.append(choose(np.flatnonzero(here & (data["family"] == 0)), HARMLESS, chance))
        for attack in np.unique(data["attack"][here & (data["family"] > 0)]):
            rows = np.flatnonzero(here & (data["family"] > 0) & (data["attack"] == attack))
            keep.append(choose(rows, EACH, chance))
    data = {key: column[np.concatenate(keep)] for key, column in data.items()}
    weight = weights(data["family"], data["attack"], data["network"])
    return {"numbers": three_digits(data["numbers"]), "family": data["family"], "weight": weight}


def make_exam(folder, ask):
    """The beginning of every attack, and harmless connections. All from the part that no model has learned from."""
    parts, chance = [], np.random.default_rng(0)
    for number, (network, name) in enumerate([*((one, name) for one in DAYS for name in DAYS[one]), PRAGUE]):
        day = load(folder, network, name, exam=True)
        kept = day["test"] if network != PRAGUE[0] else np.ones(len(day["family"]), bool)
        day = {key: day[key][kept] for key in EXAM}
        day["place"] = day["place"].astype(np.int32) + 1000 * number  # every recording has its own detector
        day["score"] = 1 - ask(day["numbers"])[:, 0]
        named = day["attack"] != ""
        day["attack"] = np.where(named, np.char.add(f"{network} {name}: ", day["attack"]), "")
        rows = [np.flatnonzero(day["family"] == 0)]
        for attack in np.unique(day["attack"][(day["family"] > 0) & (day["family"] < len(TRAINED))]):
            some = np.flatnonzero((day["attack"] == attack) & (day["family"] > 0))
            rows.append(some[np.argsort(day["begin"][some], kind="stable")[:BEGINNING]])
        parts.append({key: column[np.concatenate(rows)] for key, column in day.items()})
    data = {key: np.concatenate([part[key] for part in parts]) for key in parts[0]}
    harmless = np.flatnonzero(data["family"] == 0)
    order = harmless[np.argsort(-data["score"][harmless], kind="stable")]
    keep = np.concatenate([np.flatnonzero(data["family"] > 0), order[:LOOKS_LIKE_ONE]])
    keep = np.sort(np.concatenate([keep, choose(order[LOOKS_LIKE_ONE:], OTHERS, chance)]))
    data = {key: data[key][keep] for key in EXAM}
    return data | {"numbers": three_digits(data["numbers"])}


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--data", type=pathlib.Path, default=pathlib.Path("data"))
    args = parser.parse_args()
    for name, data in {"sample": make_sample(args.data), "exam": make_exam(args.data, Model().ask)}.items():
        np.savez_compressed(FOLDER / f"{name}.npz", **data)
        counted = {FAMILIES[family]: int((data["family"] == family).sum()) for family in range(len(TRAINED))}
        size = (FOLDER / f"{name}.npz").stat().st_size
        print(f"{name}: {len(data['family']):,} connections, {size / 1e6:.1f} MB, {counted}")


if __name__ == "__main__":
    main()
