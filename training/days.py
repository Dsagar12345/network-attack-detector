"""Loads the days that dataset.py has prepared, and decides what is for training and what for the test."""

import pathlib
import zlib

import numpy as np

from .dataset import FAMILIES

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
    "own": ["training-lab"],
}
EVERY = {"2017": 2, "2018": 8, "own": 1}  # of the harmless connections of 2018, every eighth one is enough for training
MOST = 20_000  # and so many connections of each attack
INPUTS = ("numbers", "sizes", "gaps", "flags")
TRAINED = FAMILIES[:6]  # everything but "exploit": there is only one, so it is kept for the test


def is_test(day, network):
    """The last 30% of every attack are for the test, and so are 30% of the harmless traffic.

    In 2017, that is the end of each day. In 2018, where every computer has its own recording, it
    is 30% of the computers. In my own network, it is everything in the last 30% of the time.
    Picking connections at random instead would be cheating: thousands of them are almost the
    same, so the model would already know most of the test.
    """
    if network == "own":
        first, last = day["begin"].min(), day["begin"].max()
        return day["begin"] > first + 0.7 * (last - first)
    test = day["family"] == FAMILIES.index("exploit")
    for attack in np.unique(day["attack"][day["family"] > 0]):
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


def load(folder, network, name):
    """One whole day."""
    with np.load(pathlib.Path(folder) / network / f"{name}.npz") as file:
        day = {key: file[key] for key in file.files}
    day["test"] = is_test(day, network)
    return day


def training_data(folder, networks, without=None, inputs=INPUTS):
    """The part for training, of one or more networks. "without" leaves out one family of attacks."""
    chance, parts = np.random.default_rng(0), []
    for network in networks:
        for name in DAYS[network]:
            day = load(folder, network, name)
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
                {key: day[key][keep] for key in (*inputs, "family", "attack")}
                | {"network": np.full(keep.sum(), network)}
            )
    data = {key: np.concatenate([part[key] for part in parts]) for key in parts[0]}
    data["weight"] = weights(data["family"], data.pop("attack"), data.pop("network"))
    return data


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
