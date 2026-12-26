"""Puts everything that was measured into README.md and docs/model.md.

python -m training.report
"""

import json
import pathlib
import re

from detector.alerts import KINDS

ROOT = pathlib.Path(__file__).parent.parent
NETWORKS = {"2017": "the office of 2017", "2018": "the cloud of 2018", "own": "my own network"}
ALLOWED = 1  # false alerts of a model in all networks together


def read(name):
    return json.loads((ROOT / name).read_text(encoding="utf-8"))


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
    """The lowest threshold with hardly any false alert, or the highest one if there is none like that."""
    thresholds = list(results["2017"][model])
    for threshold in thresholds:
        false = [network[model][threshold]["false"] for network in results.values()]
        if None not in false and sum(false) <= ALLOWED:
            return threshold
    return thresholds[-1]


def compare_models(results):
    rows = []
    for model in results["2017"]:
        threshold = threshold_of(results, model)
        chosen = {network: models[model][threshold] for network, models in results.items()}
        noticed, attacks = map(sum, zip(*(count(chosen[network]) for network in NETWORKS), strict=True))
        strangers, all_of_them = chosen["2018"]["strangers"]
        false = [result["false"] for result in chosen.values()]
        total = "thousands" if None in false else f"{sum(false):,}"
        rows.append([model, f"{noticed} of {attacks}", f"{strangers} of {all_of_them}", total])
    rows[0] = [f"**{cell}**" for cell in rows[0]]
    return table(["Model", "Attacks noticed", "Real attackers noticed", "False alerts"], rows)


def compare_networks(results):
    models, rows = list(results["2017"]), []
    for network, name in NETWORKS.items():
        home = " and ".join(other for key, other in NETWORKS.items() if key != network)
        cells = []
        for model in models:
            result = results[network][model][threshold_of(results, model)]
            cells.append("{} of {}".format(*count(result)) + f", {result['false']} false")
        rows.append([f"{name[0].upper()}{name[1:]}, after learning from {home}", *cells])
        if network == "2018":
            strangers = [results[network][model][threshold_of(results, model)]["strangers"] for model in models]
            rows.append(["The real attackers there", *("{} of {}".format(*pair) for pair in strangers)])
    for network in NETWORKS:
        found = [results[f"prague, without {network}"][m][threshold_of(results, m)]["false"] for m in models]
        rows.append([f"Prague, without having seen {NETWORKS[network]}", *(f"{false} false" for false in found)])
    rows.append(["Threshold", *(threshold_of(results, model) for model in models)])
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
            "networks": compare_networks(results),
            "unknown": unknown_attacks(read("results/unknown-attacks.json")),
        },
    )
    print("README.md and docs/model.md show the latest results.")


if __name__ == "__main__":
    main()
