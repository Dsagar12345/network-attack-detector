"""Turns suspicious connections into alerts that a person can work with.

One suspicious connection proves nothing, and a port scan has thousands of them. So an alert
needs a few that belong together, and everything that follows is added to the same alert.
"""

import socket
import time
from collections import Counter, defaultdict, deque
from dataclasses import dataclass, field
from typing import Any, ClassVar

ENOUGH = 3  # so many suspicious connections ...
WITHIN = 600  # ... in so many seconds make an alert
QUIET = 600  # after so many quiet seconds, the same thing is a new alert
CROWD = 10  # so many attackers get an alert of their own for the same target, and all others share one
TARGETS = 1000  # so many attacked computers are kept for each alert


@dataclass(frozen=True)
class Kind:
    name: str
    technique: str  # its number in MITRE ATT&CK, attack.mitre.org
    do_first: str
    urgent: int = 2  # 1: when there is time, 2: today, 3: now


KINDS = {
    "scan": Kind(
        "Port scan",
        "T1046",
        "Find out which computer {source} is. If nobody is checking the network on purpose, disconnect it, or "
        "block it if it is a stranger. Then see which of the ports that answered have to be open at all.",
    ),
    "guessing": Kind(
        "Password guessing",
        "T1110",
        "Look in the log of {target} for a sign-in from {source} that worked. If there is one, reset that "
        "password first. Then block {source}.",
    ),
    "dos": Kind(
        "Denial of service",
        "T1499",
        "Check whether {target} still answers. Then block {source}, or limit how many connections one "
        "address may open.",
        3,
    ),
    "web": Kind(
        "Attack on a website",
        "T1190",
        "Read the web server's log for {source}. It shows what was typed into which page, and whether the "
        "answer was unusual.",
    ),
    "control": Kind(
        "Remote control",
        "T1071",
        "Disconnect {source}, because someone else may be controlling it. Then find the program that keeps "
        "calling {target}.",
        3,
    ),
    # The kinds above are found by the model, and those below by the rules
    "exploit": Kind(
        "Attack on a known weakness",
        "T1190",
        "Look below at what {target} answered. If the attack worked, disconnect {target}, and look for new files, "
        "programs and users on it. If not, install the update that closes this weakness, and block {source}.",
    ),
    "malware": Kind(
        "Known malware",
        "T1071",
        "Disconnect {source} from the network, but don't switch it off. Then see which other computers talk "
        "to {target}.",
        3,
    ),
    "phishing": Kind(
        "Phishing",
        "T1566",
        "Ask the person at {source} whether they typed in a password there. If they did, change it now, and "
        "look for sign-ins with it.",
    ),
    "trap": Kind(
        "Dangerous website",
        "T1189",
        "Ask the person at {source} what they opened or installed. Check {source} for new programs, and block "
        "{target}.",
    ),
    "listed": Kind(
        "Call to a known bad address",
        "T1071",
        "Find out which program on {source} called {target}. If nobody knows it, disconnect {source}.",
    ),
    # And these take hours or days
    "slow scan": Kind(
        "Slow port scan",
        "T1046",
        "If {source} is a stranger, block it. If it is yours, find out which program does that, or who is checking "
        "the network on purpose. If nobody knows, disconnect it, because whoever takes so much time may be hiding.",
    ),
    "slow guessing": Kind(
        "Slow password guessing",
        "T1110",
        "Look in the log of {target} for the sign-ins from {source}. If one of them worked after many others had "
        "failed, reset that password first. Then block {source}.",
    ),
    "beacon": Kind(
        "Regular calls to a stranger",
        "T1071",
        "Find out which program on {source} calls {target}. If nobody knows it, disconnect {source}, and see who "
        "else calls {target}.",
    ),
    "upload": Kind(
        "Unusual upload",
        "T1048",
        "Ask the person at {source} what they sent to {target}. If they don't know anything about it, disconnect "
        "{source}, and find out which files it can read.",
    ),
    "spread": Kind(
        "Sign-ins at many new computers",
        "T1021",
        "Ask who uses {source}. If it isn't somebody who looks after the other computers, disconnect it. Then look "
        "in the logs of the others for what it did there.",
    ),
}
BY_RULES = ("exploit", "malware", "phishing", "trap", "listed")
BY_DAYS = ("slow scan", "slow guessing", "beacon", "upload", "spread")
SERVICES = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "mail",
    53: "DNS",
    80: "web",
    135: "Windows",
    139: "Windows file sharing",
    443: "web",
    445: "Windows file sharing",
    1433: "SQL Server",
    3306: "MySQL",
    3389: "Remote Desktop",
    5432: "PostgreSQL",
    5900: "VNC",
    6379: "Redis",
    8080: "web",
    8443: "web",
}


@dataclass
class Alert:
    kind: str
    first: float
    last: float
    items: list = field(default_factory=list)  # the first connections, as proof
    count: int = 0
    sources: Counter[str] = field(default_factory=Counter)
    targets: Counter[str] = field(default_factory=Counter)
    ports: Counter[int] = field(default_factory=Counter)
    silent: int = 0  # so many of them got no data back
    sent: int = 0  # packets with data, which is about the number of requests
    raised: float | None = None  # these three are for the database
    id: int | None = None
    saved: int = 0
    told: int = 0  # how urgent it was when somebody was told about it
    counted: bool = False  # as a new alert. If it gets worse, somebody is told again, but it is the same one
    tally: Any = None  # known.py counts here what the rules have found

    KEEP: ClassVar[int] = 200

    def add(
        self, time: float, source: str, target: str, port: int, item: Any, silent: bool, sent: int, more: bool = True
    ) -> None:
        """Adds a connection, or if "more" is false, one more thing about the last connection."""
        self.last = max(self.last, time)
        self.count += more
        self.silent += silent
        self.sent += sent
        tables: tuple[tuple[Counter, Any], ...] = (self.sources, source), (self.targets, target), (self.ports, port)
        for table, value in tables:
            if value in table or len(table) < 70_000:  # a flood can come from millions of made-up addresses
                table[value] += 1
        if item is not None and len(self.items) < self.KEEP:
            self.items.append(item)

    def usual(self) -> tuple[str, str, int]:
        """The source, target and port with the most connections, if there are several."""
        return self.sources.most_common(1)[0][0], self.targets.most_common(1)[0][0], self.ports.most_common(1)[0][0]

    def thing(self) -> str:
        """What a person has to judge. If they say that it is harmless, it doesn't bother them again.

        For remote control, that is the service: if it is harmless, it is harmless for every computer.
        """
        source, target, port = self.usual()
        if self.kind == "scan":
            return f"scan by {source}"
        if self.kind == "control":
            return f"control by {target} port {port}"
        return f"{self.kind} by {source} at {target} port {port}"

    def detail(self) -> str:
        """What happened, in one or two sentences."""
        source, target, port = self.usual()
        service = f"port {port}" + (f" ({SERVICES[port]})" if port in SERVICES else "")
        took = duration(self.last - self.first)
        if self.kind == "scan":
            what = service if len(self.ports) == 1 else f"{len(self.ports):,} ports"
            what += f" of {target}" if len(self.targets) == 1 else f" on {len(self.targets):,} computers"
            return f"{source} tried {what} in {took}. {self.silent:,} of {self.count:,} calls got no data back."
        if self.kind == "dos":
            who = source if len(self.sources) == 1 else f"{len(self.sources):,} addresses"
            calls = f"{who} called {service} of {target} {self.count:,} times in {took}."
            return calls + (f" {self.silent:,} of these calls got no data back." if self.silent else "")
        if self.kind == "control":
            return f"{source} keeps calling {target}, {service}: {self.count:,} times in {took}."
        if self.kind == "web" and self.sent > self.count:
            asked = f"{source} sent about {self.sent:,} requests to {service} of {target} in {took}"
            return f"{asked}, over {self.count:,} connections."
        return f"{source} called {service} of {target} {self.count:,} times in {took}."


def address(raw: bytes) -> str:
    return socket.inet_ntop(socket.AF_INET if len(raw) == 4 else socket.AF_INET6, raw)


def local(when: float) -> time.struct_time:
    """The time here. A recording can contain any time, but Windows knows none before 1970, and nobody one far away."""
    return time.localtime(min(max(when, 0), 3e10))


def duration(seconds: float) -> str:
    if seconds < 1:
        return "less than a second"
    if seconds < 120:
        return f"{seconds:.0f} s"
    if seconds < 7200:
        return f"{seconds / 60:.0f} min"
    return f"{seconds / 3600:.0f} h" if seconds < 172800 else f"{seconds / 86400:.0f} days"


class Alerts:
    """Give it every suspicious connection, in the order in which they ended."""

    def __init__(self, enough: int = ENOUGH, within: float = WITHIN, quiet: float = QUIET) -> None:
        self.enough, self.within, self.quiet = enough, within, quiet
        self.waiting: defaultdict[tuple, deque[tuple]] = defaultdict(deque)
        self.active: dict[tuple, Alert] = {}
        self.attackers: defaultdict[tuple, dict[str, float]] = defaultdict(
            dict
        )  # what is attacked -> by whom, and when

    def add(
        self,
        time: float,
        kind: str,
        source: str,
        target: str,
        port: int,
        item: Any,
        silent: bool = False,
        sent: int = 0,
        began: float | None = None,
    ) -> Alert | None:
        """The alert that this connection belongs to, or None as long as there are too few.

        "time" is when it ended, and "began" when it began, if that was earlier.
        """
        key = self.belongs_to(kind, source, target, port)
        flood = self.active.get(("dos", target))
        during = flood and (time if began is None else began) <= flood.last
        if flood and during and source in flood.sources and port in flood.ports:
            key = "dos", target  # a server that is flooded answers strangely, so this may look like something else
        alert = self.active.get(key)
        if alert and time - alert.last <= self.quiet:
            alert.add(time, source, target, port, item, silent, sent)
            return alert
        waiting = self.waiting[key]
        waiting.append((time, source, target, port, item, silent, sent))
        while waiting[0][0] < time - self.within:
            waiting.popleft()
        if len(waiting) < self.enough:
            return None
        alert = self.active[key] = Alert(kind, waiting[0][0], time)
        for one in waiting:
            alert.add(*one)
        del self.waiting[key]
        return alert

    def know(self, time: float, kind: str, source: str, target: str, port: int, more: bool = True) -> Alert:
        """The same for what a rule has found. The rules know what they are looking for, so once is enough.

        Whole networks of infected computers look for the same weakness, and somebody could also make up
        thousands of attackers to hide the real one. So the first ones get their own alerts, and the others one.
        """
        key: tuple = (kind, source) if kind in ("malware", "listed") else (kind, source, target)
        if len(key) > 2 and (key not in self.active or time - self.active[key].last > self.quiet):
            attackers = self.attackers[kind, target]
            if len(attackers) >= CROWD and source not in attackers:
                for old in [one for one, last in attackers.items() if last < time - self.quiet]:
                    del attackers[old]
            if len(attackers) >= CROWD and source not in attackers:
                key = kind, "", target
            else:
                attackers[source] = time
        alert = self.active.get(key)
        if not alert or time - alert.last > self.quiet:
            alert, more = Alert(kind, time, time), True
            self.active[key] = alert
        alert.add(time, source, target, port, None, silent=False, sent=1, more=more)
        return alert

    @staticmethod
    def belongs_to(kind: str, source: str, target: str, port: int) -> tuple:
        """Suspicious connections with the same key are about the same thing."""
        if kind == "scan":
            return kind, source
        if kind == "dos":
            return kind, target  # a flood can come from many addresses at once
        if kind == "guessing":
            return kind, source, port  # the same passwords may be tried on many computers
        return kind, source, target

    def forget(self, now: float) -> None:
        """Drops everything that is too old to matter, so that the memory doesn't fill up."""
        for key in [key for key, waiting in self.waiting.items() if waiting[-1][0] < now - self.within]:
            del self.waiting[key]
        for key in [key for key, alert in self.active.items() if alert.last < now - self.quiet]:
            del self.active[key]
        for key in [key for key, some in self.attackers.items() if max(some.values()) < now - self.quiet]:
            del self.attackers[key]
