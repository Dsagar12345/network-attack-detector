"""Did the attacked server call the attacker?

Many attacks show nothing in the answer. They make the server fetch a program or open a connection, and
the page that comes back looks as always. So for ten minutes after an attack, this waits for the server to
call the attacker, or an address or a name from the words of the attack. If it has never done that before,
the attack worked.
"""

import re
import socket
import struct
from collections.abc import Iterator
from dataclasses import dataclass
from itertools import islice

from .alerts import address
from .connections import ACK, ICMP, ICMP6, SYN, TCP, UDP, Connection
from .language import Reader
from .rules import Finding
from .text import Message, shown, unquote

WAIT = 600  # seconds after an attack
SERVERS, PLACES = 200, 50  # so many attacked servers are watched, and so many addresses and names for each of them
KNOWN = 100_000  # so many calls are remembered
WORDS = 16_384  # bytes of an attack in which addresses and names are looked for

WORKED = Reader().rule(
    'alert ip any any -> any any (msg:"The attack worked: the server called back"; classtype:successful-admin; '
    "metadata:mitre_technique_id T1071, signature_severity Critical; sid:1000102;)"
)

SAID = "http.uri.raw", "http.header.raw", "http.request_body", "payload"  # the parts with the words of an attack
NAMES = {"dns": "dns.query", "tls": "tls.sni", "http": "http.host"}  # where a computer says whom it is looking for
SERVICES = {b"http": 80, b"https": 443, b"ldap": 389, b"ldaps": 636, b"rmi": 1099, b"ftp": 21, b"dns": 53, b"iiop": 535}
# These names are only labels in XML and JSON, so nobody ever calls them because of an attack
LABELS = re.compile(rb"(?:^|\.)(?:w3|xmlsoap|openxmlformats|springframework|purl|json-schema|apache)\.org$|\.sun\.com$")

# An attacker chooses the words, so none of these may take long
URL = re.compile(rb"(?i)([a-z][a-z0-9+]{0,9})?:/{2,3}([^\s/\"'<>?#\\|&;]{4,253})")
SHARE = re.compile(rb"\\\\([^\s\\/\"'<>]{4,253})[\\/]")
COMMAND = re.compile(rb"(?i)\b(?:curl|wget|ping|nslookup|dig|host|nc|ncat|telnet|tftp|ssh)\b([^\n;|&]{1,200})")
NUMBERS = re.compile(rb"(?<![\w.])(\d{1,3}(?:\.\d{1,3}){3})(?![\w]|\.\d)(?:[:/ ](\d{1,5})(?!\d))?")
BETWEEN = re.compile(rb"[\s+\"'(){}$`,<>@]+")
LABEL = re.compile(rb"[a-z0-9_-]{1,63}")
MANY = 20  # so many of each are looked at

Place = tuple[bytes, int]  # an address or a name, and the port, or 0 for any


class Known:
    """Remembers at least the last few thousand things, and forgets those that are older."""

    def __init__(self, most: int) -> None:
        self.new, self.old, self.most = set[bytes](), set[bytes](), most

    def __contains__(self, thing: bytes) -> bool:
        return thing in self.new or thing in self.old

    def add(self, thing: bytes) -> None:
        self.new.add(thing)
        if len(self.new) >= self.most:
            self.new, self.old = set(), self.new


@dataclass(slots=True)
class Waiting:
    finding: Finding
    until: float
    sure: bool  # that no other attack would have made the server call the same place


class Calls:
    def __init__(self) -> None:
        self.known, self.caused = Known(KNOWN), Known(KNOWN)  # who calls whom, and which calls came from an attack
        self.waiting: dict[bytes, dict[Place, Waiting]] = {}
        self.latest: tuple[Message | None, list[Place]] = None, []

    def attack(self, finding: Finding, message: Message) -> None:
        """Remembers whom the server would call if this attack works."""
        attacker, server = finding.connection.source, finding.connection.target
        waiting = self.waiting[server] = self.waiting.pop(server, {})  # the last one in the table was attacked last
        if len(self.waiting) > SERVERS:
            del self.waiting[next(iter(self.waiting))]
        if self.latest[0] is not message:  # often, several rules notice the same one
            itself = server, *message.parts.get("http.host", ())
            self.latest = message, [place for place in dict.fromkeys(places(message)) if place[0] not in itself]
        for place in dict.fromkeys([(attacker, 0), *self.latest[1]]):
            before = waiting.pop(place, None)
            sure = before is None or before.until < finding.time or (before.sure and alike(before.finding, finding))
            waiting[place] = Waiting(finding, finding.time + WAIT, sure)
            if len(waiting) > PLACES:
                del waiting[next(iter(waiting))]

    def call(self, new: Connection) -> Finding | None:
        """Somebody calls somebody. Is it an attacked server that has never called there before?"""
        if not begins(new):
            return None
        any_port = new.protocol != UDP or new.port == 53  # a server may still be answering an old question over UDP
        places = [(new.target, new.port)] + [(new.target, 0)] * any_port
        said = f"{address(new.source)} called {address(new.target)}" + (f", port {new.port}" if new.port else "")
        return self._check(new, struct.pack(">BH", new.protocol, new.port) + new.target, places, said)

    def name(self, connection: Connection, message: Message) -> Finding | None:
        """Somebody looks for a name. The same question."""
        if message.back or message.protocol not in NAMES:
            return None
        for said in message.parts.get(NAMES[message.protocol], ()):
            name = said.lower().rstrip(b".")
            parts = name.split(b".")
            places = [(b".".join(parts[i:]), 0) for i in range(len(parts) - 1)]  # x.example.com is part of example.com
            found = self._check(connection, name, places, f"{address(connection.source)} looked for {shown(name)}")
            if found:
                return found
        return None

    def _check(self, new: Connection, whom: bytes, places: list[Place], said: str) -> Finding | None:
        call, waiting = new.source + whom, self.waiting.get(new.source)
        if waiting and call not in self.known:
            for place in places:
                one = waiting.get(place)
                if one and one.finding.connection.times[0] <= new.last <= one.until:
                    self.caused.add(call)
                    attack = one.finding
                    self.waiting[new.source] = {
                        place: other for place, other in waiting.items() if other.finding is not attack
                    }
                    return Finding(
                        WORKED, attack.connection, new.last, True, attack.about, attack.exchange, said, one.sure
                    )
        if call not in self.caused:  # or the same attack tomorrow would look like an old habit
            self.known.add(call)
        return None


def begins(new: Connection) -> bool:
    """Does the source call the target, or only answer?"""
    if new.protocol == TCP:
        return (
            new.flags[0] & (SYN | ACK) == SYN and new.source_port != 20
        )  # that is a server that sends a file with FTP
    if new.protocol in (ICMP, ICMP6):
        mark, back = new.mark, bool(new.flags[-1] >> 8)
        at = 40 if new.protocol == ICMP6 else (mark[0] & 15) * 4
        return mark[at : at + 1] in ((b"\x00", b"\x81") if back else (b"\x08", b"\x80"))  # a ping, or its answer
    return True


def alike(one: Finding, other: Finding) -> bool:
    """Is it the same request, or the same weakness?"""
    same = (one.exchange or one.connection) is (other.exchange or other.connection)
    return same or (one.rule.message == other.rule.message)


def places(message: Message) -> Iterator[Place]:
    """The addresses and names in the words of an attack."""
    text = b"\n".join(piece for part in SAID for piece in message.parts.get(part, ()))[:WORDS]
    text += b"\n" + unquote(text)
    found = [(one[2], SERVICES.get((one[1] or b"").lower(), 0)) for one in islice(URL.finditer(text), MANY)]
    found += [(one[1], 445) for one in islice(SHARE.finditer(text), MANY)]
    found += [(one[1], 0) for one in islice(COMMAND.finditer(text), MANY)]
    found += [(one[1], int(one[2] or 0)) for one in islice(NUMBERS.finditer(text), MANY)]
    for words, port in found:
        for word in BETWEEN.split(words):
            host, colon, its_port = word.rpartition(b":")
            if colon and its_port.isdigit() and len(its_port) < 6:
                word, port = host, int(its_port)
            whom = numbers(word.strip(b"[]")) or name(word)
            if whom and not LABELS.search(whom) and whom[:1] not in (b"\x00", b"\x7f"):  # these are the server itself
                yield whom, 0
                if port:
                    yield whom, port


def name(word: bytes) -> bytes:
    """The name at the end of a word, or nothing if there is none. A name has a dot, and doesn't end with a number."""
    labels = word.lower().strip(b".").split(b".")
    begin = len(labels)
    while begin and LABEL.fullmatch(labels[begin - 1]):
        begin -= 1
    good = labels[begin:]
    return b".".join(good) if len(good) > 1 and good[-1][:1].isalpha() else b""


def numbers(host: bytes) -> bytes:
    """An address as bytes, or nothing if this isn't one. 2130706433 and 0x7f.1 are addresses too."""
    text = host.decode("latin-1")
    try:
        return socket.inet_pton(socket.AF_INET6, text) if ":" in text else socket.inet_aton(text)
    except (OSError, ValueError):
        return b""
