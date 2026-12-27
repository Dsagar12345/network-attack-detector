"""Loads the days that dataset.py has prepared, and decides what is for training and what for the test."""

import pathlib
import zlib

import numpy as np

from detector.exam import FAMILIES
from detector.features import NAMES

from .dataset import UNCLEAR

DAYS = {
    "2017": ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday"],
    "2018": [
        "Wednesday-14-02-2018",
        "Thursday-15-02-2018",
        "Friday-16-02-2018",
        "Wednesday-21-02-2018",
        "Thursday-22-02-2018",
        "Friday-23-02-2018",
        "Wednesday-28-02-2018",
        "Thursday-01-03-2018",
        "Friday-02-03-2018",
    ],
    "own": ["lab"],
}
PRAGUE = "prague", "all"  # harmless, and only for the exam
UNIVERSITY = b"131.202."  # New Brunswick, where the recordings of 2018 were made
EVERY = {"2017": 2, "2018": 8, "own": 1}  # of the harmless connections of 2018, every eighth one is enough for training
MOST = 20_000  # and so many connections of each attack
INPUTS = ("numbers", "sizes", "gaps", "flags")


def find_strangers(day):
    """Real attackers, and the researchers themselves, in the recordings of 2018.

    The computers of 2018 were reachable from the whole internet, and strangers tried passwords on
    their Remote Desktop all day long. The labels don't mention them, so dataset.py left all calls
    from the internet UNCLEAR. But whoever makes at least 100 new calls to the Remote Desktop of one
    computer in a day is guessing. I looked into nine recordings, and all of these calls bring user
    names, one after the other. The researchers called it too, from their university, with a few long
    sessions. These are the only ordinary Remote Desktop sessions in the data.
    """
    desktop = (day["port"] == 3389) & (day["family"] == UNCLEAR)
    talks = day["numbers"][:, NAMES.index("bytes from source")] > 0
    new = desktop & talks & (day["numbers"][:, NAMES.index("beginning seen")] > 0)
    pair = np.char.add(np.char.add(day["source"], b" "), day["place"].astype("S6"))
    pairs, count = np.unique(pair[new], return_counts=True)
    guessing = desktop & talks & np.isin(pair, pairs[count >= 100])
    day["family"][guessing] = FAMILIES.index("guessing")
    day["attack"][guessing] = np.char.add("stranger ", day["source"][guessing].astype("U"))
    day["family"][desktop & np.char.startswith(day["source"], UNIVERSITY)] = 0


def group(attacks):
    """All strangers together count as one attack, or they would outweigh all others."""
    return np.where(np.char.startswith(attacks, "stranger "), "strangers", attacks)


def is_test(day, network):
    """The last 30% of every attack are for the test, and so are 30% of the harmless traffic.

    In 2017, that is the end of each day. In 2018, where every computer has its own recording, it
    is 30% of the computers. In my own network, it is everything in the last 30% of the time.
    Picking connections at random instead would be cheating: thousands of them are almost the
    same, so the model would already know most of the test. For the same reason, strangers with
    neighbouring addresses are either all for the training or all for the test.
    """
    if network == "own":
        first, last = day["begin"].min(), day["begin"].max()
        return day["begin"] > first + 0.7 * (last - first)
    strangers = np.char.startswith(day["attack"], "stranger ")
    test = day["family"] == FAMILIES.index("exploit")
    test[strangers] = [zlib.crc32(name.rsplit(".", 1)[0].encode()) % 10 >= 7 for name in day["attack"][strangers]]
    for attack in np.unique(day["attack"][(day["family"] > 0) & ~strangers]):
        test |= _last(day["begin"], (day["attack"] == attack) & (day["family"] > 0) & ~test)
    harmless = day["family"] == 0
    if network == "2017":
        return test | _last(day["begin"], harmless)
    computers = np.array([zlib.crc32(name.split("/")[-1].encode()) % 10 >= 7 for name in day["places"]])
    return test | (harmless & computers[day["place"]])


def _last(begin, which, share=0.3):
    result = np.zeros(len(begin), bool)
    rows = np.flatnonzero(which)
    result[rows[np.argsort(begin[rows], kind="stable")[int(len(rows) * (1 - share)) :]]] = True
    return result


def load(folder, network, name, exam=False):
    """One whole day.

    My own recordings are in there several times, as if there had been more sensors, and quieter
    networks. For an exam, the sensor that saw everything is enough.
    """
    with np.load(pathlib.Path(folder) / network / f"{name}.npz") as file:
        day = {key: file[key] for key in file.files}
    if network == "2018":
        find_strangers(day)
    if network == "own" and exam:
        everything = day["place"] == 0
        day = {key: column[everything] for key, column in day.items() if len(column) == len(everything)}
    day["test"] = is_test(day, network)
    return day


def training_data(folder, networks, without=None, inputs=INPUTS):
    """The part for training, of one or more networks. "without" leaves out one family of attacks."""
    data = training_rows(folder, networks, without, inputs)
    data["weight"] = weights(data["family"], data.pop("attack"), data.pop("network"))
    return data


def training_rows(folder, networks, without=None, inputs=INPUTS):
    """The same, with the names of the attacks and networks instead of the weights."""
    chance, parts = np.random.default_rng(0), []
    for network in networks:
        for name in DAYS[network]:
            day = load(folder, network, name)
            day["attack"] = group(day["attack"])
            keep = ~day["test"] & np.where(
                day["family"] == 0, np.arange(len(day["test"])) % EVERY[network] == 0, day["family"] > 0
            )
            if without:
                keep &= day["family"] != FAMILIES.index(without)
            for attack in np.unique(day["attack"][keep & (day["family"] > 0)]):
                rows = np.flatnonzero(keep & (day["family"] > 0) & (day["attack"] == attack))
                if len(rows) > MOST:
                    keep[rows] = False
                    keep[chance.choice(rows, MOST, replace=False)] = True
            parts.append(
                {key: day[key][keep] for key in (*inputs, "family", "attack", "port")}
                | {"network": np.full(keep.sum(), network)}
            )
    return {key: np.concatenate([part[key] for part in parts]) for key in parts[0]}


def weights(family, attack, network):
    """Every network counts the same, and so do harmless connections and attacks.

    Rare attacks count more, but not without limit.
    """
    weight = np.ones(len(family), np.float64)
    for one in np.unique(network):
        harmless, attacks = (network == one) & (family == 0), (network == one) & (family > 0)
        _, which, count = np.unique(attack[attacks], return_inverse=True, return_counts=True)
        weight[attacks] = np.sqrt(count.max() / count)[which]
        weight[attacks] /= weight[attacks].sum()
        weight[harmless] = 1 / harmless.sum()
    return (weight / weight.mean()).astype(np.float32)
