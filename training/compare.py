"""Which model is the best in a network that it has never seen?

    python -m training.compare            each model learns from two networks and then watches the third
    python -m training.compare --unknown  leaves out one family of attacks at a time

After each round, the models also watch a fourth network, in Prague, where nothing bad happens.
The results go to results/, and report.py puts them into README.md.
"""

import argparse
import json
import pathlib
import time

import numpy as np

from .dataset import FAMILIES
from .days import DAYS, PRAGUE, group, load, training_data
from .exam import mark, watch
from .models import MODELS, Forest
from .train import THRESHOLD

THRESHOLDS = [0.5, 0.6, 0.7, 0.8, 0.9, 0.95, 0.98, 0.99, 0.995, 0.998, 0.999]
RESULTS = pathlib.Path(__file__).parent.parent / "results"


def another_network(folder: pathlib.Path) -> dict:
    """{network that is watched: {model: {threshold: what examine() says}}}"""
    results = {}
    for away in DAYS:
        home = [network for network in DAYS if network != away]
        data, models = training_data(folder, home), {}
        for name, make in MODELS.items():
            begin = time.time()
            models[name] = make().train(data)
            print(f"{name}: learned from {len(data['family']):,} connections of {home}", end=" ", flush=True)
            print(f"in {time.time() - begin:.0f} s", flush=True)
        del data
        results[away] = {name: examine(folder, away, DAYS[away], model) for name, model in models.items()}
        results[f"prague, without {away}"] = {
            name: examine(folder, PRAGUE[0], PRAGUE[1:], model) for name, model in models.items()
        }
        (RESULTS / "another-network.json").write_text(json.dumps(results, indent=1), encoding="utf-8")
    return results


def examine(folder: pathlib.Path, network: str, days, model) -> dict:
    """Lets a model watch every day of a network, with one threshold after the other.

    {threshold: {"noticed": {attack: after how many seconds, or None}, "false": how many false alerts,
    "things": how many different things these are about, because a person has to judge each only once,
    "suspicious": [how many harmless connections looked suspicious, how many there were],
    "strangers": [how many of them were noticed, how many there were]}}
    """
    results, things = {}, {threshold: set() for threshold in THRESHOLDS}
    for threshold in THRESHOLDS:
        results[str(threshold)] = {"noticed": {}, "false": 0, "things": 0, "suspicious": [0, 0], "strangers": [0, 0]}
    for name in days:
        day = load(folder, network, name, exam=True)
        sure = model.ask(day)
        score = 1 - sure[day["family"] == 0, 0]
        for threshold in THRESHOLDS:
            result = results[str(threshold)]
            noticed, false = mark(day, watch(day, sure, threshold))
            result["false"] += len(false)
            things[threshold] |= {alert.thing() for alert in false}
            result["things"] = len(things[threshold])
            result["suspicious"][0] += int((score > threshold).sum())
            result["suspicious"][1] += len(score)
            for attack, after in noticed.items():
                if attack.startswith("stranger "):
                    result["strangers"][0] += after is not None
                    result["strangers"][1] += 1
                else:
                    result["noticed"][f"{name}: {attack}"] = None if after is None else round(after)
    print(f"  watched {network}:", {t: summary(result) for t, result in results.items()}, flush=True)
    return results


def summary(result: dict) -> str:
    noticed, (known, all_of_them) = result["noticed"].values(), result["strangers"]
    text = f"{sum(after is not None for after in noticed)}/{len(noticed)} noticed"
    text += f", {result['false']} false about {result['things']}"
    return text + (f", {known}/{all_of_them} strangers" if all_of_them else "")


def unknown_attacks(folder: pathlib.Path) -> dict:
    """{family that the model has never seen: {attack: after how many seconds it was noticed, or None}}"""
    results: dict[str, dict] = {}
    for family in FAMILIES[1:6]:
        model = Forest().train(training_data(folder, DAYS, without=family, inputs=("numbers",)))
        results[family] = {}
        for network in DAYS:
            for name in DAYS[network]:
                day = load(folder, network, name, exam=True)
                day["attack"] = group(day["attack"])
                attacks = np.unique(day["attack"][day["family"] == FAMILIES.index(family)]).tolist()
                if attacks:
                    noticed, _ = mark(day, watch(day, model.ask(day), THRESHOLD))
                    for attack in attacks:
                        after = noticed.get(attack)
                        results[family][f"{network} {name}: {attack}"] = None if after is None else round(after)
        print(family, sum(v is not None for v in results[family].values()), "of", len(results[family]), flush=True)
        (RESULTS / "unknown-attacks.json").write_text(json.dumps(results, indent=1), encoding="utf-8")
    return results


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--data", type=pathlib.Path, default=pathlib.Path("data"))
    parser.add_argument("--unknown", action="store_true")
    args = parser.parse_args()
    RESULTS.mkdir(exist_ok=True)
    if args.unknown:
        unknown_attacks(args.data)
    else:
        another_network(args.data)
