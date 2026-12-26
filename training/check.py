"""Repeats a part of the exam on another computer. Are the results the same as on the model's card?

    python -m training.check 2017 Tuesday            reads 11 GB over the internet, which takes about ten minutes
    python -m training.check 2018 Friday-16-02-2018  training/days.py has the names of all days

It goes the whole way: from the recorded packets to connections, numbers, answers of the model and alerts.
"""

import argparse
import json
import pathlib
import subprocess
import sys

import onnxruntime

from .days import DAYS
from .train import MODEL, test_day


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("network", choices=["2017", "2018"])
    parser.add_argument("day", choices=DAYS["2017"] + DAYS["2018"])
    parser.add_argument("--data", type=pathlib.Path, default=pathlib.Path("data"))
    args = parser.parse_args()
    if not (args.data / args.network / f"{args.day}.npz").exists():
        prepare = ["-m", "training.dataset", args.network, args.day, "--to", str(args.data)]
        subprocess.run([sys.executable, *prepare], check=True)  # noqa: S603 - the names are from the list
    card = json.loads((MODEL / "card.json").read_text(encoding="utf-8"))["test"]
    session = onnxruntime.InferenceSession(MODEL / "detector.onnx", providers=["CPUExecutionProvider"])
    harmless, attacks, _, _ = test_day(
        args.data, lambda numbers: session.run(["sure"], {"numbers": numbers})[0], args.network, args.day
    )
    name = f"{args.network} {args.day}"
    here = {f"{name}: harmless": harmless} | attacks
    there = {f"{name}: harmless": card["days"][name]}
    there |= {attack: seen for attack, seen in card["attacks"].items() if attack.startswith(f"{name}: ")}
    for attack in sorted(here.keys() | there.keys()):
        same = here.get(attack) == there.get(attack)
        print(f"{'the same ' if same else 'DIFFERENT'}  {attack}: {here.get(attack)}")
        if not same:
            print(f"           on the card: {there.get(attack)}")
    if here != there:
        sys.exit("The results are not the same as on the card.")
    print("Everything is the same as on the card.")


if __name__ == "__main__":
    main()
