"""Which model is the best in a network that it has never seen?

    python -m training.compare            trains 4 models on each network and lets them watch the other one
    python -m training.compare --unknown  leaves out one family of attacks at a time

The results go to results/, and report.py puts them into README.md.
"""

import argparse
import json
import pathlib
import time

import numpy as np

from .dataset import FAMILIES
from .days import DAYS, load, training_data
from .exam import mark, watch
from .models import MODELS, Forest

THRESHOLDS = [0.5, 0.6, 0.7, 0.8, 0.9, 0.95, 0.98, 0.99, 0.995, 0.998, 0.999]
RESULTS = pathlib.Path(__file__).parent.parent / "results"


def examine(folder, network, models, thresholds):
    """Every model watches every day of the network. {model: {threshold: {"noticed": ..., "false": ...}}}"""
    results = {model: {str(t): {"noticed": {}, "false": 0} for t in thresholds} for model in models}
    for name in DAYS[network]:
        day = load(folder, network, name)
        for model, trained in models.items():
            sure = trained.ask(day)
            for threshold in thresholds:
                if (1 - sure[day["family"] == 0, 0] > threshold).mean() > 0.02:
                    results[model][str(threshold)]["false"] = None  # far too many to be useful, and slow to count
                    continue
                noticed, false = mark(day, network, name, watch(day, sure, threshold))
                result = results[model][str(threshold)]
                result["noticed"] |= {
                    f"{name}: {attack}": None if after is None else round(after) for attack, after in noticed.items()
                }
                if result["false"] is not None:
                    result["false"] += len(false)
        print(f"  watched {network} {name}", flush=True)
    return results


def between_networks(folder):
    results = {}
    for home, away in (("2018", "2017"), ("2017", "2018")):
        data, models = training_data(folder, [home]), {}
        for name, make in MODELS.items():
            begin = time.time()
            models[name] = make().train(data)
            print(
                f"{name}: trained on {len(data['family']):,} connections of {home} in {time.time() - begin:.0f} s",
                flush=True,
            )
        results[f"trained on {home}, watched {away}"] = examine(folder, away, models, THRESHOLDS)
    return results


def unknown_attacks(folder, threshold=0.7):
    results = {}
    for family in FAMILIES[1:6]:
        model, results[family] = Forest().train(training_data(folder, DAYS, without=family, inputs=("numbers",))), {}
        for network in DAYS:
            for name in DAYS[network]:
                day = load(folder, network, name)
                of_family = np.unique(day["attack"][day["family"] == FAMILIES.index(family)])
                if len(of_family):
                    noticed, _ = mark(day, network, name, watch(day, model.ask(day), threshold))
                    results[family] |= {
                        f"{network} {name}: {attack}": None if noticed[attack] is None else round(noticed[attack])
                        for attack in of_family.tolist()
                    }
        print(family, results[family], flush=True)
    return results


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--data", type=pathlib.Path, default=pathlib.Path("data"))
    parser.add_argument("--unknown", action="store_true")
    args = parser.parse_args()
    RESULTS.mkdir(exist_ok=True)
    name, results = (
        ("unknown-attacks", unknown_attacks(args.data))
        if args.unknown
        else ("another-network", between_networks(args.data))
    )
    (RESULTS / f"{name}.json").write_text(json.dumps(results, indent=1), encoding="utf-8")
