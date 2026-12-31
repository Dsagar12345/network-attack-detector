"""Does the detector notice patient attackers, and how often is it wrong? Plays weeks of recorded calls into its memory.

    python -m training.weeks exercise      six weeks in a company that was built for an exercise, with real attackers
    python -m training.weeks university    ten days of all computers of a university, ten of them infected
    python -m training.weeks malware       computers with real malware, each of them for a day to ten weeks
    python -m training.weeks company       two weeks inside a real company. That takes two hours

These recordings have no packets. They only say who called whom, when, and how much was said, but detector/patient.py
needs no more than that. This reads them straight from the internet: 4, 3, 2 and 25 GB. With --keep folder, it keeps
what it needs from them, so that the next time is faster. The results go to results/weeks.json.

- exercise: Unraveled, by Myneni and others, https://gitlab.com/asu22/unraveled
- university: CTU-13, by García and others, https://www.stratosphereips.org/datasets-ctu13
- malware: the Malware Capture Facility Project, also from Prague, https://www.stratosphereips.org/datasets-malware
- company: the Unified Host and Network Dataset of Los Alamos National Laboratory, by Turcotte and others,
  https://csr.lanl.gov/data/2017/
"""

import argparse
import bz2
import calendar
import collections
import concurrent.futures
import csv
import functools
import gzip
import io
import ipaddress
import json
import pathlib
import re
import statistics
import tempfile
import time
import urllib.parse
import urllib.request

import numpy as np

from detector.connections import TCP, UDP
from detector.patient import ALIKE, DAY, HOUR, HOURS, RARE, TIME_SERVICE, VISIT, WOBBLE, Past, rhythm
from detector.store import Store

RESULTS = pathlib.Path(__file__).parent.parent / "results" / "weeks.json"
ROW = np.dtype(
    [
        ("begin", "f8"), ("end", "f8"), ("source", "u4"), ("target", "u4"), ("source_port", "u2"), ("port", "u4"),
        ("protocol", "u1"), ("sent", "u8"), ("received", "u8"),
    ]
)  # fmt: skip
PROTOCOLS = {"tcp": TCP, "udp": UDP, "6": TCP, "17": UDP}
SOME = 200_000  # rows at a time


def fetch(url):
    for again in range(5):
        try:
            with urllib.request.urlopen(urllib.parse.quote(url, safe=":/?=&"), timeout=120) as answer:
                return answer.read()
        except OSError:
            if again == 4:
                raise
            time.sleep(5)
    return b""


@functools.cache
def number(address):
    """10.0.0.1 as a number, or None if it is something else. IPv6 hardly appears in these recordings."""
    try:
        return int(ipaddress.IPv4Address(address))
    except ValueError:
        return None


def collect(rows):
    """Tuples into one array, without having all of them in the memory as Python knows them."""
    parts, some = [np.zeros(0, ROW)], []
    for row in rows:
        some.append(row)
        if len(some) == SOME:
            parts.append(np.array(some, ROW))
            some = []
    return np.concatenate([*parts, np.array(some, ROW)])


def row(begin, end, source, target, source_port, port, protocol, sent, received, answered=False):
    """One call. An answer without its question looks like a call, and then it is turned around, as the meter does."""
    if source_port < 1024 <= port and source_port and not answered:
        source, target, source_port, port, sent, received = target, source, port, source_port, received, sent
    return begin, end, source, target, source_port, port, protocol, sent, received


# The four recordings


def exercise():
    """The labels say which calls belong to an attack. Two sensors can see the same call, so copies are left out."""
    base = "https://dapt2021.s3.amazonaws.com/"
    listing = fetch(base + "?list-type=2&prefix=processed/network-flows/&max-keys=1000").decode()

    def read(data):
        lines = csv.reader(io.StringIO(data.decode(errors="replace")))
        at = {name: i for i, name in enumerate(next(lines))}
        first, last, a, b, sport, port, protocol, packets, sent, got, syn, back = (
            at[name] for name in (
                "bidirectional_first_seen_ms", "bidirectional_last_seen_ms", "src_ip", "dst_ip", "src_port", "dst_port",
                "protocol", "dst2src_packets", "src2dst_bytes", "dst2src_bytes", "src2dst_syn_packets",
                "dst2src_syn_packets",
            )
        )  # fmt: skip
        for one in lines:
            source, target = number(one[a]), number(one[b])
            if one[protocol] not in PROTOCOLS or source is None or target is None:
                continue
            received = int(one[got])
            if one[protocol] == "6" and received <= 74 * int(one[packets]):
                received = 0  # only headers
            yield row(
                int(one[first]) / 1000, int(one[last]) / 1000, source, target, int(one[sport]), int(one[port]),
                PROTOCOLS[one[protocol]], int(one[sent]), received, one[syn] != "0" and one[back] != "0",
            )  # fmt: skip

    keys = [key for key in re.findall(r"<Key>(.*?)</Key>", listing) if key.endswith(".csv")]
    rows = np.concatenate([collect(read(fetch(base + key))) for key in keys])
    rows = rows[np.argsort(rows["begin"], kind="stable")]
    order, same = connections(rows)
    copy = same & (np.diff(rows["begin"][order], prepend=0) < 2)
    return np.delete(rows, order[copy])


def university():
    """The calls of the university's own computers."""
    base = "https://mcfp.felk.cvut.cz/publicDatasets/CTU-Malware-Capture-Botnet-"
    days = {
        42: "20110810", 43: "20110811", 44: "20110812", 45: "20110815", 54: "20110815-3", 47: "20110816",
        49: "20110816-3", 50: "20110817", 51: "20110818", 53: "20110819",
    }  # fmt: skip
    seconds = {}

    def when(text):
        if text[:16] not in seconds:
            seconds[text[:16]] = calendar.timegm(time.strptime(text[:16], "%Y/%m/%d %H:%M"))
        return seconds[text[:16]] + float(text[17:])

    def read(data):
        lines = csv.reader(io.TextIOWrapper(io.BytesIO(data), errors="replace"))
        next(lines)
        for one in lines:
            if one[2] not in ("tcp", "udp") or not one[4].isdigit() or not one[7].isdigit():
                continue
            source, target = number(one[3]), number(one[6])
            if source is None or target is None:
                continue
            begin, everything, sent = when(one[0]), int(one[12]), int(one[13])
            called = one[2] == "tcp" and one[5].strip() == "->"
            found = row(
                begin, begin + float(one[1]), source, target, int(one[4]), int(one[7]), PROTOCOLS[one[2]], sent,
                everything - sent, called,
            )  # fmt: skip
            if found[2] >> 16 == 147 << 8 | 32:
                yield *found[:-1], 0 if one[2] == "tcp" and found[-1] <= 200 else found[-1]  # these are only headers

    parts = []
    for number_of_day, name in days.items():
        parts.append(
            collect(read(fetch(f"{base}{number_of_day}/detailed-bidirectional-flow-labels/capture{name}.binetflow")))
        )
        print(name, len(parts[-1]), flush=True)
    rows = np.concatenate(parts)
    return rows[np.argsort(rows["begin"], kind="stable")]


def malware():
    """What each infected computer did. The biggest recordings are left out, because they are floods and spam."""
    base = "https://mcfp.felk.cvut.cz/publicDatasets/"
    link = re.compile(r'href="([^"?/][^"]*)".*?</td><td[^>]*>\s*([\d.]+[KMG]?)\s*</td>')
    names = re.findall(r'href="(CTU-Malware[^"/]*)/"', fetch(base).decode())

    def read(data):
        fields = re.search(rb"^#fields\t(.*)$", data, re.M)
        if not fields:
            return
        at = {name: i for i, name in enumerate(fields[1].decode().split("\t"))}
        columns = (
            "ts",
            "duration",
            "id.orig_h",
            "id.resp_h",
            "id.orig_p",
            "id.resp_p",
            "proto",
            "orig_bytes",
            "resp_bytes",
        )
        for line in data.decode(errors="replace").splitlines():
            one = line.split("\t")
            if line.startswith("#") or len(one) < len(at):
                continue
            begin, took, a, b, sport, port, protocol, sent, got = (one[at[name]] for name in columns)
            source, target = number(a), number(b)
            if protocol in PROTOCOLS and source is not None and target is not None:
                begin = float(begin)
                yield (
                    begin, begin + (0 if took == "-" else float(took)), source, target, int(sport), int(port),
                    PROTOCOLS[protocol], 0 if sent == "-" else int(sent), 0 if got == "-" else int(got),
                )  # fmt: skip

    def recording(name):
        try:
            page = fetch(f"{base}{name}/bro/").decode()
        except OSError:
            return name, None
        files = [(file, size) for file, size in link.findall(page) if file.startswith("conn.log")]
        if (
            not files
            or sum(float(size.rstrip("KMG")) * {"K": 1e3, "M": 1e6, "G": 1e9}.get(size[-1], 1) for _, size in files)
            > 30e6
        ):
            return name, None
        parts = []
        for file, _ in files:
            data = fetch(f"{base}{name}/bro/{file}")
            parts.append(collect(read(gzip.decompress(data) if file.endswith(".gz") else data)))
        rows = np.concatenate(parts)
        return name, rows[np.argsort(rows["begin"], kind="stable")]

    with concurrent.futures.ThreadPoolExecutor(3) as pool:
        return {name: rows for name, rows in pool.map(recording, names) if rows is not None and len(rows)}


def company(days=range(2, 16), every=40):
    """What every 40th computer did. This network has only seen the calls inside the company.

    The names are made up, so the addresses are too. Many of its routers wrote down only one direction. So whether a
    call was answered can only be guessed from what was sent, and nobody can say which ports were closed.
    """
    known = {}

    def made_up(name):
        if name not in known:
            value = 1469598103934665603
            for letter in name:
                value = (value ^ letter) * 1099511628211 % 2**64
            value = (value ^ value >> 32) & 0x1FFFFFFF
            known[name] = 0 if value % every else 1, 10 << 24 | (value % 2**24 or 1)
        return known[name]

    def read(day):
        lines = bz2.open(urllib.request.urlopen(f"http://lanl.ma.ic.ac.uk/data/2017/netflow/netflow_day-{day:02}.bz2"))
        for line in lines:
            some = line.split(b",", 3)
            if not made_up(some[2])[0]:
                continue
            target, protocol, _, port, out, back, sent, got = some[3].split(b",")
            if protocol not in (b"6", b"17"):
                continue
            out, back, sent, got = int(out), int(back), int(sent), int(got)
            answered = got > 100 * max(back, 1) or sent > 100 * max(out, 1) or out > 8
            yield (
                float(some[0]), float(some[0]) + int(some[1]), made_up(some[2])[1], made_up(target)[1], 0,
                100_000 + int(port[4:]) if port.startswith(b"Port") else int(port), int(protocol), sent,
                max(got, 1) if answered else 0,
            )  # fmt: skip

    for day in days:
        rows = collect(read(day))
        print("day", day, len(rows), flush=True)
        yield rows[np.argsort(rows["begin"], kind="stable")]


# Playing them


def connections(rows):
    """The order in which the rows of the same connection stand together, and whether each has the same as the last."""
    columns = "source", "target", "port", "protocol", "source_port"
    order = np.lexsort((rows["begin"], *(rows[name] for name in reversed(columns))))
    some = rows[order]
    same = np.ones(len(some), bool)
    same[:1] = False
    for name in columns:
        same[1:] &= some[name][1:] == some[name][:-1]
    return order, same


def parts(rows):
    """Long connections were written down in several parts. True for all but the first one."""
    order, same = connections(rows)
    some, goes_on = rows[order], np.zeros(len(rows), bool)
    pause = np.where(some["protocol"] == TCP, DAY, 60)
    follows = same & (some["source_port"] > 0)
    follows[1:] &= some["begin"][1:] - some["end"][:-1] < pause[1:]
    goes_on[order] = follows
    return goes_on


class Player:
    """The part of the detector that finds patient attackers, with a database of its own."""

    def __init__(self, home):
        self.folder = tempfile.TemporaryDirectory()
        self.store, self.past = Store(pathlib.Path(self.folder.name) / "weeks.db"), Past("", home)
        self.next, self.alerts, self.often, self.calls = None, [], set(), 0

    def play(self, rows, watch=False):
        goes_on = parts(rows)
        for i in range(0, len(rows), SOME):
            some = rows[i : i + SOME]
            sources, targets = (some[side].astype(">u4").tobytes() for side in ("source", "target"))
            columns = [some[name].tolist() for name in ("begin", "port", "protocol", "sent", "received")]
            for j, (begin, port, protocol, sent, received, part) in enumerate(
                zip(*columns, goes_on[i : i + SOME].tolist(), strict=True)
            ):
                while self.next is None or begin >= self.next:
                    if self.next is not None:
                        self.look(self.next, watch)
                    self.next = max(self.next or 0, begin // HOUR * HOUR) + HOUR
                a, b = sources[4 * j : 4 * j + 4], targets[4 * j : 4 * j + 4]
                self.past.call(begin, a, b, port, protocol, sent, received, part)
        self.calls += len(rows)

    def look(self, now, watch=False):
        self.alerts += self.store.notice(self.past.look(now), now)
        if watch:  # who has been called in so many hours that the detector could have noticed it?
            often = "SELECT target, port, protocol, hours FROM pairs WHERE outside = 2 AND length(visits) >= ?"
            for target, port, protocol, hours in self.past.database.execute(often, [HOURS * VISIT.size]):
                if hours.bit_count() >= HOURS and (protocol, port) != (UDP, TIME_SERVICE):
                    self.often.add((target, port))

    def room(self):
        """How many pairs of a computer and a service it knows in the end, and how many it had to forget too early."""
        many = self.past.database.execute("SELECT count(*) FROM pairs").fetchone()[0]
        return {"remembers": many, "forgot too early": self.past.no_room}

    def told(self):
        """Every alert in short."""
        return [
            {
                "kind": one["kind"], "thing": one["thing"], "source": one["source"], "detail": one["detail"],
                "raised": one["raised"], "urgent": one["urgent"], "targets": json.loads(one["targets"])[:20],
                "why": json.loads(one["reasons"])["why"],
            }
            for one in self.alerts
        ]  # fmt: skip


def days_and_computers(rows, inside):
    """How many days that were, how many computers called somebody, and how many of them on one day."""
    who = rows[inside(rows["source"])]
    day = ((who["begin"] - rows["begin"].min()) // DAY).astype(np.int64)
    a_day = np.unique(day << 32 | who["source"]) >> 32
    days = round((rows["begin"].max() - rows["begin"].min()) / DAY)
    return {
        "days": days,
        "computers": len(np.unique(who["source"])),
        "on one day": round(np.mean(np.unique(a_day, return_counts=True)[1])),
    }


def count(alerts):
    return dict(collections.Counter(one["kind"] for one in alerts).most_common())


def of(network, size):
    base = int(ipaddress.IPv4Address(network))
    return lambda addresses: addresses >> (32 - size) == base >> (32 - size)


# What came out of it

ATTACKS = [  # of the exercise, as its labels say. Who, whom, the port, when it began, and what it was
    ("10.8.10.76", "192.168.0.11", 0, "2021-06-03 21:16", "One port every five minutes, for four days"),
    ("10.8.10.70", "192.168.0.11", 0, "2021-06-07 18:53", "One port every 23 minutes, for three days"),
    (
        "10.1.3.8",
        "10.8.10.84",
        443,
        "2021-06-21 23:36",
        "An infected computer calls its owner once or twice a minute, for 11 days",
    ),
    ("10.1.3.17", "10.8.10.84", 443, "2021-06-25 23:56", "A second one does the same"),
    ("10.1.3.17", "10.8.10.84", 22, "2021-06-30 19:51", "It opens a second way in every two hours, for a day"),
    ("10.1.3.8", "10.1.5.21", 80, "2021-07-01 22:33", "The first one looks for others in the network"),
]


ATTACKERS = {f"10.8.10.{i}" for i in (70, 76, 84, 87)}  # the last one doesn't take his time


def judge_exercise(rows):
    player = Player("10.1.0.0/16,192.168.0.0/16")
    player.play(rows)
    told, found, right = player.told(), [], []
    for source, target, port, begin, what in ATTACKS:
        began = calendar.timegm(time.strptime(begin, "%Y-%m-%d %H:%M"))
        about = [
            one for one in told
            if one["raised"] >= began and source in " ".join([one["source"], *one["why"]])
            and (one["kind"] == "slow scan") == (port not in (443, 22))
            and (target in one["targets"] or port in (0, 80)) and (port != 22 or "port 22" in one["detail"])
        ]  # fmt: skip
        right += about
        found.append({"what": what, "hours": round((about[0]["raised"] - began) / HOUR, 1) if about else None})
    wrong = [one for one in told if one not in right and not ATTACKERS & {one["source"], *one["targets"]}]
    about = days_and_computers(rows, lambda some: of("10.1.0.0", 16)(some) | of("192.168.0.0", 24)(some))
    return about | player.room() | {"calls": len(rows), "attacks": found, "wrong": count(wrong), "alerts": told}


INFECTED = {"147.32.84.165", *(f"147.32.84.{i}" for i in (191, 192, 193, 204, 205, 206, 207, 208, 209))}


def judge_university(rows):
    player = Player("147.32.0.0/16")
    player.play(rows)
    told = player.told()
    others = [one for one in told if one["source"] not in INFECTED]
    begin, about = float(rows["begin"][0]), days_and_computers(rows, of("147.32.0.0", 16))
    return about | player.room() | {
        "calls": len(rows), "infected": len(INFECTED),
        "noticed": len(INFECTED & {one["source"] for one in told}), "wrong": count(others),
        "about computers": len({one["source"] for one in others}),
        "can wait": sum(one["urgent"] == 1 for one in others),
        "each day": [sum((one["raised"] - begin) // DAY == day for one in others) for day in range(about["days"] + 1)],
        "alerts": told,
    }  # fmt: skip


def judge_malware(recordings):
    """Some malware was dead already, and called nobody. So what counts is who called a rare address for 16 hours."""
    found, seen = {}, collections.Counter()
    for rows in recordings.values():
        seen.update({*zip(rows["target"].tolist(), rows["port"].tolist(), strict=True)})
    # What Windows itself calls, most of these computers call
    usual = {(str(ipaddress.IPv4Address(address)), port) for (address, port), many in seen.items() if many > 3}
    for name, rows in recordings.items():
        begin, end = float(rows["begin"][0]), float(rows["begin"][-1])
        if end - begin < 20 * HOUR:
            continue
        player = Player("10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,147.32.0.0/16")
        player.play(rows, watch=True)
        rare = {one for one in player.often if one not in usual and one[1] != 53}

        def names(alert, rare=rare):
            """Whether an alert is about one of these addresses."""
            places = json.loads(alert["reasons"]).get("places", [])
            return alert["kind"] == "beacon" and any((target, port) in rare for _, target, port in places)

        with player.store.open() as database:  # an alert can get more addresses later
            in_the_end = [names(alert) for alert in database.execute("SELECT * FROM alerts")]
        at_once = [round((alert["raised"] - begin) / HOUR, 1) for alert in player.alerts if names(alert)]
        found[name] = {
            "days": round((end - begin) / DAY, 1), "calls a rare address": bool(rare), "noticed": any(in_the_end),
            "hours": min(at_once, default=None),
        }  # fmt: skip
    regular = [one for one in found.values() if one["calls a rare address"]]
    return {
        "recordings": len(found), "days": round(sum(one["days"] for one in found.values())),
        "call a rare address": len(regular), "noticed": sum(one["noticed"] for one in regular),
        "usual hours": statistics.median(one["hours"] for one in regular if one["hours"]), "each": found,
    }  # fmt: skip


def clocks(past, now, found):
    """Who calls another computer as regularly as a clock, whether that is new, and whether hardly anybody else does."""
    computers = past.database.execute("SELECT count(DISTINCT source) FROM pairs").fetchone()[0]
    everybody = "SELECT target, port, protocol, count(*) FROM pairs GROUP BY target, port, protocol"
    callers = {tuple(service): many for *service, many in past.database.execute(everybody)}
    often = "SELECT * FROM pairs WHERE last > ? AND length(visits) >= ?"
    for row in past.database.execute(often, [now - 4 * HOUR, HOURS * VISIT.size]):
        how, service = rhythm(row), (row["target"], row["port"], row["protocol"])
        if how.hours >= HOURS and how.wobble <= WOBBLE and how.alike >= ALIKE:
            found.setdefault((row["source"], *service), (row["new"], callers[service] <= max(2, computers * RARE)))


def judge_company(days):
    player, who, regular, first, last = Player("10.0.0.0/8"), [], {}, None, 0.0
    for rows in days:
        player.play(rows)
        who.append(np.unique(rows["source"]))
        first, last = first or float(rows["begin"][0]), float(rows["begin"][-1])
        clocks(player.past, last, regular)
    told = [one for one in player.told() if one["kind"] != "slow scan"]  # see above
    return player.room() | {
        "days": round((last - (first or 0)) / DAY), "computers": len(np.unique(np.concatenate(who))),
        "on one day": round(np.mean([len(one) for one in who])), "calls": player.calls,
        "as regular as a clock": len(regular), "new": sum(new for new, _ in regular.values()),
        "new and rare": sum(new and rare for new, rare in regular.values()), "wrong": count(told), "alerts": told,
    }  # fmt: skip


WHAT = {
    "exercise": (exercise, judge_exercise),
    "university": (university, judge_university),
    "malware": (malware, judge_malware),
    "company": (company, judge_company),
}


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("what", choices=WHAT)
    parser.add_argument("--keep", type=pathlib.Path)
    args = parser.parse_args()
    get, judge = WHAT[args.what]
    kept = args.keep / f"{args.what}.npz" if args.keep else None
    if kept and kept.exists():
        with np.load(kept) as file:
            data = {name: file[name] for name in file.files}
    else:
        data = get()
        data = (
            data
            if isinstance(data, dict)
            else {"all": data}
            if isinstance(data, np.ndarray)
            else {str(i): one for i, one in enumerate(data)}
        )
        if kept:
            kept.parent.mkdir(parents=True, exist_ok=True)
            np.savez(kept, **data)
    begin = time.time()
    found = judge(data if args.what == "malware" else data["all"] if "all" in data else data.values())
    results = json.loads(RESULTS.read_text(encoding="utf-8")) if RESULTS.exists() else {}
    RESULTS.write_text(json.dumps(results | {args.what: found}, indent=1) + "\n", encoding="utf-8")
    print(
        f"{time.time() - begin:.0f} s", {name: value for name, value in found.items() if name not in ("alerts", "each")}
    )


if __name__ == "__main__":
    main()
