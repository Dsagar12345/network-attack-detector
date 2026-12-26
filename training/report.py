"""Puts everything that was measured into README.md and docs/model.md.

python -m training.report
"""

import json
import pathlib
import re

from detector.alerts import KINDS

ROOT = pathlib.Path(__file__).parent.parent


def read(name):
    return json.loads((ROOT / name).read_text(encoding="utf-8"))


NETWORKS = {"2017": "the office of 2017", "2018": "the cloud of 2018", "own": "my own network"}
RIVALS = "2017", "2018", "prague, without 2017", "prague, without 2018"  # where the models compete
FOREST, THRESHOLD = "Random forest", str(read("model/card.json")["threshold"])


def write(name, tables):
    """Replaces what is between <!-- name --> and <!-- end name -->."""
    file = ROOT / name
    text = file.read_text(encoding="utf-8")
    for part, lines in tables.items():
        new = "\n".join(lines)
        text, found = re.subn(
            rf"(<!-- {part} -->\n).*?(<!-- end {part} -->)", lambda m, new=new: f"{m[1]}{new}\n{m[2]}", text, flags=re.S
        )
        if found != 1:
            raise SystemExit(f"{name} has no place for {part}")
    file.write_text(text, encoding="utf-8", newline="\n")


def table(head, rows):
    """The first column is text, and the others are numbers."""
    lines = [head, ["---"] + ["---:"] * (len(head) - 1), *rows]
    return ["| " + " | ".join(str(cell) for cell in line) + " |" for line in lines]


def count(result):
    """How many attacks were noticed, and how many there were."""
    return sum(after is not None for after in result["noticed"].values()), len(result["noticed"])


def threshold_of(results, model):
    """The forest has the threshold of the detector. The others get the lowest one that makes no more work.

    What makes work is a false alert about something new, because a person has to judge each thing only
    once. My own network doesn't count here. Without it in the training, no model can cope with it.
    """

    def work(model, threshold):
        return sum(results[network][model][threshold]["things"] for network in RIVALS)

    if model == FOREST:
        return THRESHOLD
    enough = work(FOREST, THRESHOLD)
    thresholds = list(results["2017"][model])
    return next((threshold for threshold in thresholds if work(model, threshold) <= enough), thresholds[-1])


def share(pair):
    return f"{pair[0] / pair[1]:.0%}"


def compare_models(results):
    """The networks that no model has seen, as rows, and the models as columns."""
    models = list(results["2017"])
    chosen = {model: {name: results[name][model][threshold_of(results, model)] for name in results} for model in models}
    rows = [["Threshold", *(threshold_of(results, model) for model in models)]]
    for network in ("2017", "2018"):
        cells = ["{} of {}".format(*count(chosen[model][network])) for model in models]
        rows.append([f"Attacks noticed in {NETWORKS[network]}", *cells])
    rows.append(["Real attackers noticed there", *("{} of {}".format(*chosen[m]["2018"]["strangers"]) for m in models)])
    for title, networks in (
        ("False alerts in both", RIVALS[:2]),
        ("False alerts in Prague", RIVALS[2:]),
    ):
        cells = []
        for model in models:
            false, things = (sum(chosen[model][network][what] for network in networks) for what in ("false", "things"))
            cells.append(f"{false}, about {things} {'thing' if things == 1 else 'things'}" if false else "0")
        rows.append([title, *cells])
    return table(["", *models], rows)


def only_public(results):
    """What a model makes of my own network, if it has only learned from the public ones."""
    models, rows = list(results["own"]), []
    chosen = {model: results["own"][model][threshold_of(results, model)] for model in models}
    rows.append(["Harmless connections that look suspicious", *(share(chosen[m]["suspicious"]) for m in models)])
    rows.append(["False alerts in 30 minutes", *(chosen[model]["false"] for model in models)])
    rows.append(["Attacks noticed", *("{} of {}".format(*count(chosen[model])) for model in models)])
    return table(["", *models], rows)


def test_of(card):
    test, rows = card["test"], []
    for kind, about in KINDS.items():
        attacks = [seen for seen in test["attacks"].values() if seen["kind"] == kind]
        connections, found = sum(seen["connections"] for seen in attacks), sum(seen["found"] for seen in attacks)
        alerts = sum(seen["alert"] for seen in attacks)
        rows.append([about.name, f"{alerts} of {len(attacks)}", f"{connections:,}", f"{found / connections:.1%}"])
    harmless, strangers = test["harmless"], test["strangers"]
    return [
        *table(["Kind", "Attacks with an alert", "Their connections", "Found"], rows),
        "",
        f"Of {harmless['connections']:,} harmless connections, {harmless['suspicious']} looked suspicious. "
        f"They raised {harmless['false alerts'] or 'no'} alerts.",
        "",
        f"The {strangers['addresses']} real attackers in the test came back on several days, so there were "
        f"{strangers['visits']} chances to notice one. The detector noticed {strangers['noticed']}.",
    ]


def unsure_of(card):
    rows = [
        [name, f"{seen['connections']:,}", f"{seen['unsure'] / seen['connections']:.2%}", seen["false alerts"]]
        for name, seen in (
            ("The networks from the training", card["test"]["harmless"]),
            ("Prague, which the model has never seen", card["test"]["prague"]),
        )
    ]
    return table(["", "Harmless connections", "Unsure", "False alerts"], rows)


def importance_of(card, most=8):
    rows = [[name[0].upper() + name[1:], f"{share:.0%}"] for name, share in list(card["importance"].items())[:most]]
    return table(["Number", "Share"], rows)


def unknown_attacks(results):
    rows = []
    for kind, attacks in results.items():
        noticed = sum(after is not None for after in attacks.values())
        rows.append([KINDS[kind].name, f"{noticed} of {len(attacks)}"])
    return table(["Kind that was left out", "Noticed anyway"], rows)


def main():
    card, results = read("model/card.json"), read("results/another-network.json")
    write("README.md", {"models": compare_models(results)})
    write(
        "docs/model.md",
        {
            "importance": importance_of(card),
            "test": test_of(card),
            "unsure": unsure_of(card),
            "networks": compare_models(results),
            "public": only_public(results),
            "unknown": unknown_attacks(read("results/unknown-attacks.json")),
        },
    )
    print("README.md and docs/model.md show the latest results.")


if __name__ == "__main__":
    main()
