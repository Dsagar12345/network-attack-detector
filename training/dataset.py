"""Turns the recordings into training data: one row for each connection, and what it was.

    python -m training.dataset 2017 Tuesday                 one day, straight from the internet
    python -m training.dataset 2018 Friday-16-02-2018
    python -m training.dataset own lab --recordings folder  what training/lab/record.sh has recorded
    python -m training.dataset prague all                   only harmless traffic, only for the exam

The times and addresses of the attacks of 2017 and 2018 are in attacks.csv. They come from Liu,
Engelen and others, who found many wrong labels in both datasets and corrected them:
https://intrusion-detection.distrinet-research.be/CNS2022/
"""

import argparse
import collections
import csv
import ipaddress
import json
import pathlib
import socket
import time

import numpy as np

from detector.connections import LONGEST, WINDOW, Meter, Surroundings
from detector.features import NAMES, describe, first_packets
from detector.packets import NotARecording
from training import download

FAMILIES = ["harmless", "scan", "guessing", "dos", "web", "control", "exploit"]
UNCLEAR = -1
ATTACKERS = {
    "2017": {"172.16.0.1", "205.174.165.73"},
    "2018": set(
        """
        13.58.98.64 18.221.219.4 13.59.126.31 18.219.211.138 18.217.165.70 18.219.193.20
        18.218.115.60 18.219.9.1 18.219.32.43 18.218.55.126 52.14.136.135 18.219.5.43
        18.216.200.189 18.218.229.235 18.218.11.51 18.216.24.42 13.58.225.34
        """.split()
    ),
}


def rules(network, day):
    with open(pathlib.Path(__file__).with_name("attacks.csv"), encoding="utf-8") as file:
        return [rule for rule in csv.DictReader(file) if rule["network"] == network and rule["day"] == day]


def label(rows, network, day_rules):
    """Which family of attack each connection belongs to, and which attack it was.

    Some connections are neither, so they are marked as unclear, and nothing is trained or tested
    on them. The researchers call one kind "attempted", for example a call that got no further than
    the first greeting because the server was already down. Another kind is what a computer does
    while it is attacking: its owner may be reading the news at the same time, but an alert about
    this computer would be right. The third kind are calls from the internet. The computers of 2018
    could be reached from there, and strangers tried thousands of passwords on them. Both datasets
    call that harmless. days.py picks out those strangers who are certainly guessing.
    """

    def is_one_of(column, addresses):
        return np.isin(rows[column], [address.encode() for address in addresses])

    family, attack = np.zeros(len(rows["begin"]), np.int8), np.full(len(rows["begin"]), "", "U40")
    from_internet, to_internet = (in_the_internet(rows[side]) for side in ("source", "target"))
    family[from_internet & ~to_internet] = UNCLEAR
    family[is_one_of("source", ATTACKERS[network]) | is_one_of("target", ATTACKERS[network])] = UNCLEAR
    for rule in day_rules:
        busy = (rows["begin"] >= float(rule["begin"]) - LONGEST) & (rows["begin"] <= float(rule["end"]) + WINDOW)
        family[busy & is_one_of("source", rule["sources"].split()) & (family == 0)] = UNCLEAR
        match = (rows["begin"] >= float(rule["begin"]) - 0.001) & (rows["begin"] <= float(rule["end"]) + 0.001)
        for column in ("source", "target"):
            if rule[column + "s"]:
                match &= is_one_of(column, rule[column + "s"].split())
        for column in ("port", "protocol"):
            if rule[column]:
                match &= rows[column] == int(rule[column])
        # A scan rarely sends any data, but every other attack has to. For guessing passwords on a
        # website, the researchers found that only the longer connections really did.
        worked = rows["numbers"][:, NAMES.index("bytes from source")] >= (rule["family"] != "scan")
        worked &= rows["numbers"][:, NAMES.index("packets from source")] >= int(rule["least_packets"] or 0)
        attack[match] = rule["attack"]
        family[match] = np.where(worked[match], FAMILIES.index(rule["family"]), UNCLEAR)
    return family, attack


def in_the_internet(addresses):
    different, where = np.unique(addresses, return_inverse=True)
    return np.array([ipaddress.ip_address(address.decode()).is_global for address in different], bool)[where]


def rows(connections):
    sizes, gaps, flags = first_packets(connections)
    return {
        "numbers": describe(connections),
        "sizes": sizes,
        "gaps": gaps,
        "flags": flags,
        "begin": np.array([c.times[0] for c in connections], float),
        "end": np.array([c.last for c in connections], float),
        "source": np.array([address(c.source) for c in connections], "S39"),
        "target": np.array([address(c.target) for c in connections], "S39"),
        "source_port": np.array([c.source_port for c in connections], np.uint16),
        "port": np.array([c.port for c in connections], np.uint16),
        "protocol": np.array([c.protocol for c in connections], np.uint8),
    }


def address(raw):
    return socket.inet_ntop(socket.AF_INET if len(raw) == 4 else socket.AF_INET6, raw)


OWN_ATTACKERS = {f"10.30.0.{200 + number}".encode(): family for number, family in enumerate(FAMILIES[1:5], 1)}
BOSS = b"10.30.0.250"  # the computer that gives the "bots" their orders


def label_own(rows, log):
    """In my own recording, every attacker has an address, and the log says what it did when."""
    family, attack = np.zeros(len(rows["begin"]), np.int8), np.full(len(rows["begin"]), "", "U40")
    for row, source in enumerate(rows["source"].tolist()):
        if source in OWN_ATTACKERS:
            family[row] = FAMILIES.index(OWN_ATTACKERS[source])
        elif rows["target"][row] == BOSS:
            family[row], attack[row] = FAMILIES.index("control"), f"bot {source.decode()}"
        elif not source.startswith((b"10.30.0.", b"fe80", b"::")):  # one flood comes from made-up addresses
            family[row] = FAMILIES.index("dos")
    for number, step in enumerate(log):
        during = (
            (rows["begin"] >= step["begin"] - 0.5)
            & (rows["begin"] <= step["end"] + 5)
            & (family == FAMILIES.index(step["family"]))
            & (attack == "")
        )
        attack[during] = f"{number}: {step['command'].removeprefix('sh -c ')}"[:40]
    return family, attack


class OneAttacker(Surroundings):
    """Counts what my four attackers do as if one computer did all of it.

    In the recording, each of them only knows one kind of attack. But a real attacker scans a computer
    and attacks its website a few seconds later, and then the numbers around a connection are a mixture.
    """

    ALL = frozenset(socket.inet_aton(address.decode()) for address in OWN_ATTACKERS)
    ONE = min(ALL)

    def start(self, time, source, service):
        super().start(time, self.ONE if source in self.ALL else source, service)

    def finish(self, time, source, service, sent, received):
        super().finish(time, self.ONE if source in self.ALL else source, service, sent, received)

    def of(self, source, service):
        return super().of(self.ONE if source in self.ALL else source, service)


def only_attackers(label):
    """The same labels, but only for the attackers. Everybody else is already in the other places."""

    def label_them(rows):
        family, attack = label(rows)
        others = ~np.isin(rows["source"], list(OWN_ATTACKERS))
        family[others], attack[others] = UNCLEAR, ""
        return family, attack

    return label_them


def all_harmless(rows):
    return np.zeros(len(rows["begin"]), np.int8), np.full(len(rows["begin"]), "", "U40")


class Collection:
    """The labelled connections of one recording.

    Floods have millions of connections that all look the same. Of each attack, this keeps up to
    twice "most", spread evenly over its time: first all of them, then every second, every fourth...
    """

    def __init__(self, label, most):
        self.label, self.most = label, most
        self.parts, self.counts = [], collections.Counter()
        self.seen, self.every = collections.Counter(), collections.defaultdict(lambda: 1)

    def add(self, connections):
        part = rows(connections)
        part["family"], part["attack"] = self.label(part)
        part["turn"] = np.zeros(len(part["begin"]), np.int64)
        self.counts.update(zip(part["attack"].tolist(), part["family"].tolist(), strict=True))
        for attack in set(part["attack"].tolist()) - {""}:
            where = np.flatnonzero(part["attack"] == attack)
            part["turn"][where] = self.seen[attack] + np.arange(len(where))
            self.seen[attack] += len(where)
            part = self.thin_out(part, attack)
            while self.seen[attack] / self.every[attack] > 2 * self.most:
                self.every[attack] *= 2
                part, self.parts = self.thin_out(part, attack), [self.thin_out(old, attack) for old in self.parts]
        self.parts.append(part)

    def thin_out(self, part, attack):
        keep = (part["attack"] != attack) | (part["turn"] % self.every[attack] == 0)
        return part if keep.all() else {key: column[keep] for key, column in part.items()}

    def everything(self):
        return {key: np.concatenate([part[key] for part in self.parts]) for key in self.parts[0] if key != "turn"}


def until_damaged(packets):
    """Some recordings of 2018 are damaged. Everything before the damage is still good."""
    try:
        yield from packets
    except NotARecording as error:
        print("  stops early:", error)


def only(address, packets):
    """What a sensor on this one computer would see."""
    raw = socket.inet_aton(address)
    return (packet for packet in packets if raw in (packet[1][26:30], packet[1][30:34]))


def quiet_networks(packets):
    """Reads my own recording as if it came from many small networks: {place: its packets}

    In the recording, 130 computers use the same servers at the same time. In a quiet network, a
    server may have a single visitor, and without this, the model would find that suspicious. So
    there is one place for each computer that has the servers for itself, and there are five offices
    where people, programs and bots share one address, as behind the router at home. In one more
    place, nobody is there but the attackers.

    The floods from 203 are too big for the memory, so main() reads them on its own.
    """
    servers = {socket.inet_aton(f"10.30.0.{last}") for last in (10, 11, 250)}
    places = collections.defaultdict(list)
    for time_, frame, length in packets:
        outwards = frame[30:34] in servers
        client = frame[26:30] if outwards else frame[30:34]
        if client[:3] != b"\x0a\x1e\x00" or client[3] in (2, 203) or (not outwards and frame[26:30] not in servers):
            continue
        places[f"only {socket.inet_ntoa(client)}"].append((time_, frame, length))
        if 201 <= client[3] <= 204:
            places["only one attacker"].append((time_, frame, length))
        else:
            office = client[:3] + bytes([51 + client[3] % 5])
            frame = frame[:26] + office + frame[30:] if outwards else frame[:30] + office + frame[34:]
            places[f"office {office[3]}"].append((time_, frame, length))
    return places


def build(recordings, label, most, name):
    """Goes through the recordings one after the other: {place: function that opens it}"""
    parts, counts = [], collections.Counter()
    for number, (place, packets) in enumerate(recordings.items()):
        begin, meter, alone = time.time(), Meter(), place.endswith("one attacker")
        if alone:
            meter.surroundings = OneAttacker()
        collection = Collection(only_attackers(label) if alone else label, most)
        for turn, packet in enumerate(until_damaged(packets())):
            meter.add(*packet)
            if len(meter.done) >= 4000 or (turn % 200_000 == 0 and meter.done):
                collection.add(meter.finished())
        collection.add(meter.finished(everything=True))
        part = collection.everything()
        parts.append(part | {"place": np.full(len(part["begin"]), number, np.int16)})
        counts.update(collection.counts)
        seen = f"{meter.packets:,} packets, {meter.bytes / 1e9:.1f} GB, {meter.copies:,} copies, {meter.broken} broken"
        many = sum(collection.counts.values())
        print(f"{name} {place}: {seen}, {many:,} connections in {time.time() - begin:.0f} s", flush=True)
    for (attack, family), count in sorted(counts.items()):
        print(f"  {attack or '(no attack)':42s} {'unclear' if family < 0 else FAMILIES[family]:10s} {count:9,}")
    return {key: np.concatenate([part[key] for part in parts]) for key in parts[0]} | {
        "places": np.array(list(recordings))
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("network", choices=["2017", "2018", "own", "prague"])
    parser.add_argument("day")
    parser.add_argument("--to", type=pathlib.Path, default=pathlib.Path("data"))
    parser.add_argument(
        "--recordings", type=pathlib.Path, default=pathlib.Path("data"), help="where record.sh put them"
    )
    parser.add_argument(
        "--computers",
        type=int,
        default=40,
        help="how many computers that weren't attacked to take from each day of 2018",
    )
    parser.add_argument("--most", type=int, default=50_000, help="keep up to twice as many connections of each attack")
    args = parser.parse_args()
    folder, name = args.to / args.network, args.day
    folder.mkdir(parents=True, exist_ok=True)

    if args.network == "own":
        recording, log = args.recordings / f"{name}.pcap", (args.recordings / f"{name}.jsonl").read_text()
        steps = [json.loads(line) for line in log.splitlines()]
        views = {
            "switch": lambda packets: packets,
            "server a": lambda packets: only("10.30.0.10", packets),
            "server b": lambda packets: only("10.30.0.11", packets),
            "only 10.30.0.203": lambda packets: only("10.30.0.203", packets),
            "one attacker": lambda packets: packets,
        }
        recordings = {
            place: (lambda view=view: view(download.read(open(recording, "rb", 1 << 20))))
            for place, view in views.items()
        }
        with open(recording, "rb") as file:
            quiet = quiet_networks(download.read(file))
        recordings |= {place: (lambda packets=packets: packets) for place, packets in quiet.items()}
        data = build(recordings, lambda rows: label_own(rows, steps), args.most, name)
    elif args.network == "prague":
        recordings = {
            number: (lambda number=number: download.packets_prague(number)) for number in download.FILES_PRAGUE
        }
        data = build(recordings, all_harmless, args.most, name)
    else:
        day_rules = rules(args.network, args.day)
        if args.network == "2017":
            recordings = {"switch": lambda: download.packets_2017(args.day)}
        else:
            victims = {
                a
                for r in day_rules
                for a in (r["targets"] if r["family"] in ("guessing", "dos", "web") else r["sources"]).split()
            } - ATTACKERS["2018"]
            if args.day == "Friday-02-03-2018":
                victims = {f"172.31.69.{n}" for n in (6, 8, 10, 12, 14, 17, 23, 26, 29, 30)}
            archive = download.archive_2018(args.day)
            recordings = {
                place: (lambda place=place: download.read(archive.open(place)))
                for place in download.choose_2018(archive, victims, args.computers, seed=args.day)
            }
        data = build(recordings, lambda rows: label(rows, args.network, day_rules), args.most, name)
    np.savez_compressed(folder / f"{name}.npz", **data)


if __name__ == "__main__":
    main()
