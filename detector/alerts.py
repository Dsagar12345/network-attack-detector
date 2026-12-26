"""Turns suspicious connections into alerts that a person can work with.

One suspicious connection proves nothing, and a port scan has thousands of them. So an alert
needs a few that belong together, and everything that follows is added to the same alert.
"""

from collections import Counter, defaultdict, deque
from dataclasses import dataclass, field
from typing import Any, ClassVar

ENOUGH = 3  # so many suspicious connections ...
WITHIN = 300  # ... in so many seconds make an alert
QUIET = 600  # after so many quiet seconds, the same thing is a new alert


@dataclass(frozen=True)
class Kind:
    name: str
    technique: str  # its number in MITRE ATT&CK, attack.mitre.org
    do_first: str


KINDS = {
    "scan": Kind(
        "Port scan",
        "T1046",
        "Find out which computer {source} is. If nobody is checking the network on purpose, disconnect it. "
        "Then see which of the ports that answered have to be open at all.",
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
    ),
}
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
    silent: int = 0
    raised: float | None = None  # these four are for the database
    id: int | None = None
    saved: int = 0
    latest: Any = None

    KEEP: ClassVar[int] = 200

    def add(self, time: float, source: str, target: str, port: int, silent: bool, item: Any) -> None:
        self.last = max(self.last, time)
        self.count += 1
        self.silent += silent
        tables: tuple[tuple[Counter, Any], ...] = (self.sources, source), (self.targets, target), (self.ports, port)
        for table, value in tables:
            if value in table or len(table) < 70_000:  # a flood can come from millions of made-up addresses
                table[value] += 1
        if len(self.items) < self.KEEP:
            self.items.append(item)

    def detail(self) -> str:
        """What happened, in one or two sentences."""
        source, target, port = (
            self.sources.most_common(1)[0][0],
            self.targets.most_common(1)[0][0],
            self.ports.most_common(1)[0][0],
        )
        service = f"port {port}" + (f" ({SERVICES[port]})" if port in SERVICES else "")
        seconds = self.last - self.first
        took = f"{seconds:.0f} s" if seconds < 120 else f"{seconds / 60:.0f} min"
        if self.kind == "scan":
            what = service if len(self.ports) == 1 else f"{len(self.ports):,} ports"
            what += f" of {target}" if len(self.targets) == 1 else f" on {len(self.targets):,} computers"
            return f"{source} tried {what} in {took}. {self.silent:,} of {self.count:,} calls got no data back."
        if self.kind == "dos":
            who = source if len(self.sources) == 1 else f"{len(self.sources):,} addresses"
            calls = f"{who} called {service} of {target} {self.count:,} times in {took}."
            return f"{calls} {self.silent:,} of these calls got no data back."
        if self.kind == "control":
            return f"{source} keeps calling {target}, {service}: {self.count:,} times in {took}."
        return f"{source} called {service} of {target} {self.count:,} times in {took}."


class Alerts:
    """Give it every suspicious connection, in the order in which they ended."""

    def __init__(self, enough: int = ENOUGH, within: float = WITHIN, quiet: float = QUIET) -> None:
        self.enough, self.within, self.quiet = enough, within, quiet
        self.waiting: defaultdict[tuple[str, str], deque[tuple]] = defaultdict(deque)
        self.active: dict[tuple[str, str], Alert] = {}

    def add(self, time: float, kind: str, source: str, target: str, port: int, silent: bool, item: Any) -> Alert | None:
        """The alert that this connection belongs to, or None as long as there are too few."""
        key = kind, target if kind == "dos" else source  # a flood can come from many addresses at once
        alert = self.active.get(key)
        if alert and time - alert.last <= self.quiet:
            alert.add(time, source, target, port, silent, item)
            return alert
        waiting = self.waiting[key]
        waiting.append((time, source, target, port, silent, item))
        while waiting[0][0] < time - self.within:
            waiting.popleft()
        if len(waiting) < self.enough:
            return None
        alert = self.active[key] = Alert(kind, waiting[0][0], time)
        for one in waiting:
            alert.add(*one)
        del self.waiting[key]
        return alert

    def forget(self, now: float) -> None:
        """Drops everything that is too old to matter, so that the memory doesn't fill up."""
        for key in [key for key, waiting in self.waiting.items() if waiting[-1][0] < now - self.within]:
            del self.waiting[key]
        for key in [key for key, alert in self.active.items() if alert.last < now - self.quiet]:
            del self.active[key]
