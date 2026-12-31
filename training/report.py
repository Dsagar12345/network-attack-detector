"""Puts everything that was measured into README.md, docs/model.md, docs/learning.md and docs/patient.md.

python -m training.report
"""

import json
import pathlib
import re

from detector.alerts import BY_DAYS, KINDS, duration
from detector.patient import pause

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


def patience(results, by=False):
    """How long an attack goes on until there is an alert, if the attacker waits between two connections."""
    kinds, rows = list(results), []
    for seconds in results[kinds[0]]:
        cells = []
        for kind in kinds:
            one = results[kind][seconds]
            who = f", {'memory' if one['alert'] in BY_DAYS else 'model'}" if by and one["alert"] else ""
            cells.append(f"{duration(one['after'])}{who}" if one["alert"] else "no alert")
        rows.append([pause(int(seconds)), *cells])
    return table(["Pause between two connections", *(KINDS[kind].name for kind in kinds)], rows)


def hours(number):
    return "half an hour" if number <= 0.5 else f"{number:.0f} hours"


def weeks(results):
    """What the memory said about weeks of recorded calls, for the README."""
    exercise, university, malware, company = (
        results[name] for name in ("exercise", "university", "malware", "company")
    )
    after = [one["hours"] for one in exercise["attacks"] if one["hours"]]
    wrong, others = sum(exercise["wrong"].values()), sum(university["wrong"].values())
    rows = [
        [
            f"A small company that was built for an exercise, {exercise['days']} days",
            f"Real attackers took their time, in {len(exercise['attacks'])} ways",
            f"It noticed {len(after)} of them, after {hours(min(after))} to {hours(max(after))}. "
            f"{wrong} other alerts were wrong",
        ],
        [
            f"A university, {university['days']} days, {university['on one day']} computers a day",
            f"{university['infected']} of them were infected",
            f"It noticed {university['noticed']} of these. There were {others} alerts about others, "
            f"and {university['can wait']} of them say that they can wait",
        ],
        [
            f"{malware['recordings']} recordings of computers with real malware",
            f"In {malware['call a rare address']} of them, it called a rare address in 16 different hours",
            f"It noticed {malware['noticed']} of these, usually after {malware['usual hours']:.0f} hours",
        ],
        [
            f"Inside a real company, {company['days']} days, {company['on one day']} computers a day",
            "Nobody knows of an attack",
            f"{sum(company['wrong'].values())} alerts",
        ],
    ]
    lines = [["Where", "What happened there", "What the detector said"], ["---"] * 3, *rows]
    return ["| " + " | ".join(line) + " |" for line in lines]


def by_kind(wrong):
    return [[KINDS[kind].name, many] for kind, many in wrong.items()]


def exercise(results):
    rows = [[one["what"], f"after {hours(one['hours'])}" if one["hours"] else "no"] for one in results["attacks"]]
    return table(["Attack", "Noticed"], rows)


def exercise_wrong(results):
    days, many = results["days"], sum(results["wrong"].values())
    return [f"In these {days} days, {many} other alerts were wrong. That is one every {days / many:.0f} days."]


def university(results):
    return table(["", "Number"], [
        ["Computers on one day", results["on one day"]],
        ["Infected ones", results["infected"]],
        ["Infected ones that were noticed", results["noticed"]],
        *([f"Alerts about others: {name.lower()}", many] for name, many in by_kind(results["wrong"])),
        ["Alerts about others that say \"It can wait\"", results["can wait"]],
    ])  # fmt: skip


def malware(results):
    return table(["", "Number"], [
        ["Recordings of 20 hours or more", results["recordings"]],
        ["All of them together, in days", f"{results['days']:,}"],
        ["Recordings in which a computer called a rare address in 16 different hours", results["call a rare address"]],
        ["Noticed", results["noticed"]],
        ["Usual time until the alert, in hours", f"{results['usual hours']:.0f}"],
    ])  # fmt: skip


def regular(results):
    return table(["Pairs of a computer and a service", "Number"], [
        ["As regular as a clock", f"{results['as regular as a clock']:,}"],
        ["... and new, because they weren't there in the first three days", results["new"]],
        ["... and rare, because hardly any other computer calls this service", results["new and rare"]],
    ])  # fmt: skip


def company(results):
    return table(["", "Number"], [
        ["Computers on one day", results["on one day"]],
        ["Days", results["days"]],
        *([f"Alerts: {name.lower()}", many] for name, many in by_kind(results["wrong"])),
    ])  # fmt: skip


def everything():
    """{file: its text with the latest results}"""
    card, results = read("model/card.json"), read("results/another-network.json")
    learning, slow, long = read("results/learning.json"), read("results/patience.json"), read("results/weeks.json")
    patient = {
        "regular": regular(long["company"]),
        "exercise": exercise(long["exercise"]),
        "exercise wrong": exercise_wrong(long["exercise"]),
        "university": university(long["university"]),
        "malware": malware(long["malware"]),
        "company": company(long["company"]),
        "patience in detail": patience(slow, by=True),
    }
    details = {
        "importance": importance_of(card),
        "test": test_of(card),
        "unsure": unsure_of(card),
        "networks": compare_models(results),
        "public": only_public(results),
        "unknown": unknown_attacks(read("results/unknown-attacks.json")),
    }
    return {
        "README.md": fill(
            "README.md",
            {
                "patience": patience(slow),
                "weeks": weeks(long),
                "models": with_so_many_mistakes(results),
                "learning": in_short(learning),
            },
        ),
        "docs/model.md": fill("docs/model.md", details),
        "docs/learning.md": fill(
            "docs/learning.md", {"told": told(learning), "cloud": cloud(learning), "wrong": wrong(learning)}
        ),
        "docs/patient.md": fill("docs/patient.md", patient),
    }


def main():
    for name, text in everything().items():
        (ROOT / name).write_text(text, encoding="utf-8", newline="\n")
    print("README.md and docs show the latest results.")


if __name__ == "__main__":
    main()
