"""Puts everything that was measured into README.md, docs/model.md and docs/learning.md.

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
ALONE = "Random forest, each connection on its own"


def fill(name, tables):
    """The text of a file, with new tables between <!-- name --> and <!-- end name -->."""
    text = (ROOT / name).read_text(encoding="utf-8")
    for part, lines in tables.items():
        new = "\n".join(lines)
        text, found = re.subn(
            rf"(<!-- {part} -->\n).*?(<!-- end {part} -->)", lambda m, new=new: f"{m[1]}{new}\n{m[2]}", text, flags=re.S
        )
        if found != 1:
            raise SystemExit(f"{name} has no place for {part}")
    return text


def table(head, rows):
    """The first column is text, and the others are numbers."""
    lines = [head, ["---"] + ["---:"] * (len(head) - 1), *rows]
    return ["| " + " | ".join(str(cell) for cell in line) + " |" for line in lines]


def count(result):
    """How many attacks were noticed, and how many there were."""
    return sum(after is not None for after in result["noticed"].values()), len(result["noticed"])


def threshold_of(results, model, most=10):
    """The lowest threshold at which a model reports at most so many harmless things, or None.

    One thing can raise many alerts, but a person has to judge it only once. My own network doesn't
    count here, because no model can cope with it if it wasn't in the training.
    """
    for threshold in results["2017"][model]:
        if sum(results[network][model][threshold]["things"] for network in RIVALS) <= most:
            return threshold
    return None


def with_so_many_mistakes(results):
    """How many attacks each model notices, if it may report so many harmless things."""
    models, rows = [model for model in results["2017"] if model != ALONE], []
    for most in (0, 10, 100):
        cells = []
        for model in models:
            threshold = threshold_of(results, model, most)
            pairs = [count(results[network][model][threshold]) for network in ("2017", "2018")]
            cells.append("{} of {}".format(*(sum(numbers) for numbers in zip(*pairs, strict=True))))
        rows.append([f"up to {most}" if most else "none", *cells])
    return table(["Harmless things that it may report", *models], rows)


def alerts(many):
    return {0: "no alert", 1: "one alert"}.get(many, f"{many} alerts")


def share(pair):
    return f"{pair[0] / pair[1]:.0%}"


def compare_models(results):
    """The same in detail, for up to ten harmless things: the networks as rows, and the models as columns."""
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
    for kind in card["families"][1:]:  # the first one is harmless
        about, attacks = KINDS[kind], [seen for seen in test["attacks"].values() if seen["kind"] == kind]
        connections, found = sum(seen["connections"] for seen in attacks), sum(seen["found"] for seen in attacks)
        noticed = sum(seen["alert"] for seen in attacks)
        rows.append([about.name, f"{noticed} of {len(attacks)}", f"{connections:,}", f"{found / connections:.1%}"])
    harmless, strangers = test["harmless"], test["strangers"]
    missed = ["{1} ({0})".format(*name.split(": ", 1)) for name, seen in test["attacks"].items() if not seen["alert"]]
    return [
        *table(["Kind", "Attacks with an alert", "Their connections", "Found"], rows),
        "",
        f"These attacks raised no alert: {', '.join(missed)}.",
        "",
        f"Of {harmless['connections']:,} harmless connections, {harmless['suspicious']} looked suspicious. "
        f"They raised {alerts(harmless['false alerts'])}.",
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


def in_short(results):
    """The three experiments about learning, for the README."""
    unknown, wrong = results["unknown attacks"].values(), results["wrong decisions"].values()
    before, found = (sum(after[times]["noticed"] for after in unknown) for times in ("0", "10"))
    there = sum(after["10"]["of"] for after in unknown)
    first, last = results["unknown network"][0], results["unknown network"][-1]
    many = [after[times] for after in wrong for times in ("5", "15")]
    got_worse = sum(not one["used"] for one in many)
    if not all(after["1"]["used"] for after in wrong) or last["attacks noticed"] < first["attacks noticed"]:
        raise SystemExit("The experiments have other results now, so the README needs other words")
    rows = [
        "It doesn't know one kind of attack. A person tells it about ten of them",
        f"It finds {found} of {there} others. Before, it was {before}",
        f"It doesn't know a whole network. A person calls {last['decisions']} of its false alerts harmless",
        f"There were {first['false alerts']} false alerts in nine days, and now there are "
        f"{last['false alerts'] or 'none'}. It finds as many attacks as before",
        "A person calls one attack after the other harmless",
        f"One such mistake does no harm. After 5 or 15 of them, the model gets worse in {got_worse} of {len(many)} "
        "cases, and then it isn't used",
    ]
    lines = [f"| {what} | {result} |" for what, result in zip(rows[::2], rows[1::2], strict=True)]
    return ["| What I tried | What came out of it |", "| --- | --- |", *lines]


def told(results):
    """How many of the other attacks it finds, after a person has told it about some of them."""
    rows, times = [], ["0", "1", "3", "10"]
    for kind, after in results["unknown attacks"].items():
        found = [f"{after[one]['noticed']} of {after[one]['of']}" for one in times]
        rows.append([KINDS[kind].name, *found, "{} of {}".format(*results["original"][kind])])
    return table(
        ["Kind that was left out", "Told about none", "About 1", "About 3", "About 10", "Original model"], rows
    )


def cloud(results):
    there = sum(of for kind, (_, of) in results["original"].items() if kind != "guessing")
    rows = [
        [one["decisions"], one["false alerts"], one["things"], f"{one['attacks noticed']} of {there}"]
        for one in results["unknown network"]
    ]
    return table(["Decisions", "False alerts in nine days", "About so many things", "Attacks that it finds"], rows)


def wrong(results):
    rows, times = [], ["1", "5", "15"]
    for kind, after in results["wrong decisions"].items():
        found = [f"{one['noticed']} of {one['of']}" + ("" if one["used"] else ", not used") for one in after.values()]
        rows.append([KINDS[kind].name, "{} of {}".format(*results["original"][kind]), *found])
    head = [
        "",
        "Attacks that the original model finds",
        *(f"After {n} wrong decision{'s' * (n != '1')}" for n in times),
    ]
    return table(head, rows)


def everything():
    """{file: its text with the latest results}"""
    card, results = read("model/card.json"), read("results/another-network.json")
    learning = read("results/learning.json")
    details = {
        "importance": importance_of(card),
        "test": test_of(card),
        "unsure": unsure_of(card),
        "networks": compare_models(results),
        "public": only_public(results),
        "unknown": unknown_attacks(read("results/unknown-attacks.json")),
    }
    return {
        "README.md": fill("README.md", {"models": with_so_many_mistakes(results), "learning": in_short(learning)}),
        "docs/model.md": fill("docs/model.md", details),
        "docs/learning.md": fill(
            "docs/learning.md", {"told": told(learning), "cloud": cloud(learning), "wrong": wrong(learning)}
        ),
    }


def main():
    for name, text in everything().items():
        (ROOT / name).write_text(text, encoding="utf-8", newline="\n")
    print("README.md and docs show the latest results.")


if __name__ == "__main__":
    main()
