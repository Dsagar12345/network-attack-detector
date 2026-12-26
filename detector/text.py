"""Reads what the two sides of a connection say, as far as it isn't encrypted.

The model never needs this. It is for the rules, which know what attacks on known weaknesses look
like. The packets of a connection are put together again, and then taken apart into messages: a
request to a website, its answer, a question to DNS, or the greeting of an encrypted connection.

Attackers choose what is in here, so nothing may crash, run forever or fill the memory.
"""

import binascii
import hashlib
import re
import struct
import zlib
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from typing import Any, cast

MOST = 128 * 1024  # so many bytes of one message are read
ENOUGH = 8 * 1024  # if a longer text grows, it is only searched again when there is enough new in it
WAITING = 60  # so many packets may wait for one that is missing
OPEN = 1000  # so many requests may wait for their answers
TWINS = 100  # so many bytes may come in two versions
DATAGRAMS = 20  # so many UDP packets of one connection are read, unless it is DNS
SINGLE = 128 * 1024  # up to here, the packets of a TCP connection are also searched one by one
UNPACKED = 256 * 1024  # a small packed page can hide gigabytes

USUAL = re.compile(rb"(GET|POST|HEAD|PUT|DELETE|OPTIONS|PATCH|CONNECT|TRACE|PROPFIND) [/*h\w.\[]")
LINE = re.compile(rb"[A-Z][A-Z_-]{2,19} [^\r\n]{1,64000}\r?\n")
METHOD = re.compile(rb"[A-Z][A-Z_-]{2,19} ")
VERSION = re.compile(rb" HTTP/\d\.\d\r?\Z")
CALLS = re.compile(rb"[A-Z]{3,20} (sips?|rtsps?):")  # telephones and cameras talk almost like websites
STATUS = re.compile(rb"HTTP/\d\.\d \d{3}")
HEADER_END = re.compile(rb"\r?\n\r?\n")
BLANK = re.compile(rb"[\r\n]*")
CHUNK = re.compile(rb"\s*([0-9a-fA-F]{1,8})")


Change = Callable[[bytes], bytes]


class Piece:
    """Some bytes, and the same bytes in small letters as soon as somebody asks for them."""

    __slots__ = ("_low", "data")

    def __init__(self, data: bytes) -> None:
        self.data, self._low = data, b""

    @property
    def low(self) -> bytes:
        self._low = self._low or self.data.lower()
        return self._low


@dataclass(slots=True)
class Message:
    """One thing that one side said, taken apart. "parts" has the names that Suricata's rules use."""

    protocol: str
    back: bool  # from the server
    parts: dict[str, list[bytes]] = field(default_factory=dict)
    about: str = ""  # for people
    raw: bytes | bytearray | None = None  # the bytes that this was made of
    said: tuple[int, int] = (0, 0)  # how many bytes the client and the server have said so far
    first: bool = True  # is it the beginning of what this side says?
    old: int = 0  # so much at the beginning of the payload was already there the last time
    exchange: "Exchange | None" = None
    ready: dict[tuple[str, tuple[Change, ...]], list[Piece]] = field(default_factory=dict)
    known: set[str] = field(default_factory=set)

    def names(self) -> set[str]:
        """All parts that it has."""
        if not self.known:
            self.known = {*self.parts, "payload", "packet"} if self.raw is not None else set(self.parts)
        return self.known

    def pieces(self, name: str, changes: tuple[Change, ...] = ()) -> list[Piece]:
        """The bytes of one part, after some changes. They are kept, because many rules want the same."""
        found = self.ready.get((name, changes))
        if found is None:
            found = [Piece(data) for data in self.parts.get(name, ())]
            if not found and self.raw is not None and name == "payload":
                found = [Piece(bytes(self.raw))]
            for change in changes:
                found = [Piece(change(piece.data)) for piece in found]
            self.ready[name, changes] = found
        return found


@dataclass(slots=True)
class Exchange:
    """A request to a website and what the server said about it, for people."""

    request: str
    answer: str = ""
    size: int = 0  # how long the answer was
    server: str = ""  # which programs the server says it is, like nginx/1.28.0


class Start:
    """What is already known about a message that isn't complete.

    Without this, everything would have to be read again for every new byte. Then somebody who sends one
    byte after the other, on a few dozen connections, could keep the detector busy forever.
    """

    __slots__ = ("about", "at", "lines", "need", "parts", "sought", "values", "whole")

    def __init__(self) -> None:
        self.need = 0  # it isn't worth trying again before there are so many bytes
        self.sought = 0  # up to here, the headers don't end
        self.lines: list[bytes] | None = None  # the headers, as soon as they are complete
        self.parts: dict[str, list[bytes]] = {}
        self.values: dict[bytes, bytes] = {}
        self.at = 0  # here the body goes on, or the next piece of a greeting
        self.whole = bytearray()  # what there is of it, if it comes in pieces
        self.about = ""

    def move(self, back: int) -> None:
        self.need, self.sought, self.at = self.need - back, self.sought - back, self.at - back


class Side:
    """What one side of a TCP connection says, in the right order and without repetitions."""

    __slots__ = (
        "begin", "data", "ends", "language", "late", "next", "read", "scanned", "single", "skip", "start", "total",
        "twins", "waiting",
    )  # fmt: skip

    def __init__(self) -> None:
        self.data = bytearray()  # what hasn't been read yet, or all of it if nobody can read this language
        self.ends = list[tuple[int, int]]()  # where each packet ends, and how much the other side had said by then
        self.next: int | None = None  # the sequence number that comes next
        self.waiting: dict[int, bytes] = {}
        self.late = 0  # so many bytes are waiting
        self.begin = self.total = 0  # how many bytes came before "data", and how many there were in all
        self.read = self.scanned = 0  # so much of "data" has been taken apart, and was searched as a whole
        self.single = 0  # and so much was searched packet by packet
        self.language = ""  # what it was taken for at that time
        self.skip = 0  # so many of the next bytes don't matter
        self.start: Start | None = None
        self.twins = list[tuple[int, bytes]]()  # bytes of which it has sent another version, and where they are

    def add(self, number: int, text: bytes, other: int = 0) -> bool:
        """Takes the text of one packet. "number" is TCP's sequence number, and "other" is how much the
        other side has said so far. Is there something new to read?"""
        if self.next is None:
            self.next = number
        ahead = (number - self.next) & 0xFFFFFFFF
        if ahead >= 0x80000000:  # it begins with something old
            old = 0x100000000 - ahead
            self._compare(text[:old], old)
            text = text[old:]
            if not text:
                return False
        elif ahead:
            if number not in self.waiting:
                self.waiting[number] = text
                self.late += len(text)
            if len(self.waiting) <= WAITING:
                return False
            self.next = min(self.waiting, key=lambda one: (one - (self.next or 0)) & 0xFFFFFFFF)
            text = self._late(self.next)  # the missing packet won't come any more
        self._take(text, other)
        while self.waiting:
            for later in self.waiting:
                old = (self.next - later) & 0xFFFFFFFF
                if old < 0x80000000:
                    text = self._late(later)
                    self._compare(text[:old], old)
                    self._take(text[old:], other)
                    break
            else:
                break
        return bool(self.data)

    def _late(self, number: int) -> bytes:
        text = self.waiting.pop(number)
        self.late -= len(text)
        return text

    def _compare(self, again: bytes, ago: int) -> None:
        """The same bytes twice are normal, but not two versions of them. Then the server may have read something
        else than the detector, so both versions are kept. A single byte doesn't count, because some computers
        send any byte to ask whether the other one is still there."""
        begin = len(self.data) - ago
        if len(again) > 1 and begin >= 0 and self.begin + len(self.data) == self.total and len(self.twins) < TWINS:
            if self.data[begin : begin + len(again)] != again:
                self.twins.append((begin, again))

    def twin(self, begin: int, end: int) -> bytearray | None:
        """The other version of this part, if there is one."""
        other, some = self.data[begin:end], [(at, text) for at, text in self.twins if begin <= at < end]
        for at, text in some:
            other[at - begin : at - begin + len(text)] = text
        return other if some else None

    def _take(self, text: bytes, other: int) -> None:
        self.next = ((self.next or 0) + len(text)) & 0xFFFFFFFF
        self.total += len(text)
        if self.skip:
            gone = min(self.skip, len(text))
            text, self.skip, self.begin = text[gone:], self.skip - gone, self.begin + gone
        if text and len(self.data) < MOST:
            self.data += text
            self.ends.append((len(self.data), other))

    def drop(self) -> None:
        """Forgets what has been read."""
        self.begin += self.read
        self.ends = [(end - self.read, other) for end, other in self.ends if end > self.read]
        del self.data[: self.read]
        self.twins = [(at - self.read, text) for at, text in self.twins if at >= self.read]
        if self.start:
            self.start.move(self.read)
        self.single = max(self.single - self.read, 0)
        self.read = self.scanned = 0

    def lost(self, begins: Callable[[bytearray, int], object]) -> None:
        """Something is missing or makes no sense. Goes on at the next packet that begins like a message."""
        places = (end for end, _ in self.ends if end > self.read and begins(self.data, end))
        self.read, self.start = next(places, len(self.data)), None

    def begun(self, finished: bool) -> Start | None:
        """What is known about the next message, or None if it isn't worth looking at it already."""
        self.start = self.start or Start()
        return self.start if finished or len(self.data) >= min(self.start.need, MOST) else None


class Text:
    """What is known about the words of one connection."""

    __slots__ = (
        "answers", "asked", "bits", "client", "datagrams", "found", "maybe", "packets", "protocol", "requests", "said",
        "server", "told", "tunnel",
    )  # fmt: skip

    def __init__(self) -> None:
        self.client, self.server = Side(), Side()
        self.packets: list[tuple[bool, bytes]] = []  # for UDP, where every packet is a message
        self.datagrams, self.said = 0, [0, 0]
        self.protocol, self.tunnel = "", False  # the protocol is empty as long as it isn't clear
        self.requests = self.answers = 0
        self.asked: dict[int, tuple[bytes, Exchange]] = {}  # the requests that have no answer yet
        self.bits: set[str] = set()  # the marks that rules have left here
        self.found: set[tuple[int, bool]] = set()  # the rules that were true for everything that was said
        self.maybe: dict[tuple[int, bool], Any] = {}  # and those whose word was there
        self.told = False  # that there are two versions of the same bytes

    def size(self) -> int:
        """How much memory it takes."""
        return len(self.client.data) + len(self.server.data) + self.client.late + self.server.late

    def packet(self, back: bool, data: bytes) -> bool:
        """Takes a UDP packet. Is it worth reading? DNS always is, and other languages only at the beginning."""
        self.said[back] += len(data)
        self.datagrams += 1
        if self.datagrams > DATAGRAMS and self.protocol != "dns":
            return False
        self.packets.append((back, data))
        return True

    def messages(self, finished: bool) -> Iterator[Message]:
        """Everything new that is complete. "finished" means that no more will come."""
        packets, self.packets = self.packets, []
        for back, packet in packets:
            message = dns(packet, back) if self.protocol in ("", "dns") else None
            if message:
                self.protocol, message.raw = "dns", packet
                yield message
            yield Message(self.protocol, back, {"packet": [packet]}, said=(self.said[0], self.said[1]))
        if not (self.client.data or self.server.data):
            return
        if self.protocol in ("", "other"):
            self.protocol = recognise(self.client, self.server)
        if self.protocol == "http":
            yield from self._requests(finished)
            yield from self._answers(finished)
        elif self.protocol == "dns":
            yield from self._questions()
        elif self.protocol == "tls":
            yield from self._greetings(finished)
        for back, side in ((False, self.client), (True, self.server)):
            taken_apart = self.protocol in ("http", "dns", "tls")
            until = side.read if taken_apart else len(side.data)
            yield from self._raw(back, side, until, taken_apart or finished)
            enough = not taken_apart and len(side.data) >= MOST
            if enough:
                side.read = len(side.data)
            if side.read and (taken_apart or enough):
                side.drop()
                if enough or self.protocol == "tls":  # from here on, everything is encrypted
                    side.skip = 1 << 62
        if self.tunnel:  # a proxy only passes on what comes now, and that can be anything
            self.protocol, self.tunnel = "", False
            yield from self.messages(finished)

    def _raw(self, back: bool, side: Side, until: int, complete: bool) -> Iterator[Message]:
        """What was said, without taking it apart: the new packets one by one, and then everything together."""
        for end, other in side.ends:
            if side.single < end and side.single < until:
                if side.begin + side.single < SINGLE:
                    said = (other, side.begin + end) if back else (side.begin + end, other)
                    yield Message(self.protocol, back, {"packet": [bytes(side.data[side.single : end])]}, said=said)
                side.single = end
        side.ends = [one for one in side.ends if one[0] > (side.read if complete else side.single)]
        new = until - side.scanned
        if new > 0 and (complete or new >= until // 16 or until < ENOUGH or until >= MOST):
            said, first = (self.client.total, self.server.total), not side.begin
            text, old = bytes(side.data[:until]), side.scanned if side.language == self.protocol else 0
            side.scanned, side.language = until, self.protocol
            yield Message(self.protocol, back, {"payload": [text]}, said=said, first=first, old=old)
            if twin := side.twin(0, until):
                yield Message(self.protocol, back, {"payload": [bytes(twin)]}, said=said, first=first)

    def _about(self, message: Message, side: Side) -> Message:
        message.raw, message.said = side.data, (self.client.total, self.server.total)
        return message

    def _requests(self, finished: bool) -> Iterator[Message]:
        side = self.client
        while side.read < len(side.data):
            if self.asked.get(self.requests - 1, (b"",))[0] == b"CONNECT":
                return  # first, the proxy has to say yes
            if not (start := side.begun(finished)):
                return
            message, after, missing = web_request(side.data, side.read, finished, start)
            if message is None:
                if after == side.read:
                    return  # the rest is still on its way
                side.read = after
                side.lost(request_at)
                continue
            twin = side.twin(side.read, after)
            side.read, side.skip, side.start = after, missing, None
            message.exchange = Exchange(message.about)
            if len(self.asked) < OPEN:
                self.asked[self.requests] = message.parts["http.method"][0], message.exchange
            self.requests += 1
            yield self._about(message, side)
            if twin and (other := web_request(twin, 0, True)[0]):
                other.raw, other.said, other.exchange = twin, message.said, message.exchange
                message.exchange.request = f"{message.about}. Or for the server: {other.about}"
                yield other

    def _answers(self, finished: bool) -> Iterator[Message]:
        side = self.server
        while side.read < len(side.data):
            if self.tunnel or not (start := side.begun(finished)):
                return
            method, exchange = self.asked.get(self.answers, (b"", None))
            head_only = method in (b"HEAD", b"CONNECT")
            message, after, missing = web_answer(side.data, side.read, finished, head_only, start)
            if message is None:
                if after == side.read:
                    return
                side.read = after
                side.lost(STATUS.match)
                continue
            side.read, side.skip, side.start = after, missing, None
            code = message.parts["http.stat_code"][0]
            if self.answers < self.requests and code[:1] != b"1":
                self.asked.pop(self.answers, None)
                self.answers += 1
                self.tunnel = method == b"CONNECT" and code[:1] == b"2"
                if exchange:
                    message.exchange, exchange.answer = exchange, message.about
                    exchange.server = programs(start.values)
                    exchange.size = len(message.parts["http.response_body"][0]) + missing
            yield self._about(message, side)

    def _questions(self) -> Iterator[Message]:
        """DNS over TCP puts the size before each message."""
        for back, side in ((False, self.client), (True, self.server)):
            while len(side.data) - side.read >= 2:
                size = side.data[side.read] << 8 | side.data[side.read + 1]
                if len(side.data) - side.read < 2 + size:
                    break
                if message := dns(bytes(side.data[side.read + 2 : side.read + 2 + size]), back):
                    yield self._about(message, side)
                side.read += 2 + size

    def _greetings(self, finished: bool) -> Iterator[Message]:
        for back, side in ((False, self.client), (True, self.server)):
            if side.data and (start := side.begun(finished)):
                message, side.read = tls(side.data, back, finished, start)
                if message:
                    yield self._about(message, side)


def request_at(data: bytearray, at: int) -> bool:
    """Does a request to a website begin here? The first line has to end with the version."""
    if not METHOD.match(data, at):
        return False
    end = data.find(b"\n", at, at + 16_000)
    return end > 0 and VERSION.search(data, max(end - 11, at), end) is not None


def recognise(client: Side, server: Side) -> str:
    """Which language is this? The port may lie, so only the first words count."""
    asks, says = client.data, server.data
    if (STATUS.match(says) or USUAL.match(asks) or request_at(asks, 0)) and not CALLS.match(asks):
        return "http"
    if asks[:2] == b"\x16\x03" or says[:2] == b"\x16\x03":
        return "tls"
    if asks[:4] == b"SSH-" or says[:4] == b"SSH-":
        return "ssh"
    if asks[4:8] in (b"\xffSMB", b"\xfeSMB"):  # Windows shares
        return "smb"
    if asks[:2] == b"\x03\x00" and asks[5:6] == b"\xe0":  # Remote Desktop
        return "rdp"
    if len(asks) >= 14 and 12 <= (size := asks[0] << 8 | asks[1]) < 600 and len(asks) >= size + 2:
        if dns(bytes(asks[2 : 2 + size]), False):
            return "dns"
    if says[:3] == b"220":
        if re.match(rb"(?i)(EHLO|HELO|MAIL|STARTTLS)\b", asks):
            return "smtp"
        if re.match(rb"(?i)(USER|AUTH|FEAT|PASS|SYST|OPTS)\b", asks):
            return "ftp"
    return "other" if asks and says and len(asks) + len(says) > 64 else ""


# Websites

NAMED = {  # the headers that rules ask for by name
    b"host": "http.host.raw",
    b"user-agent": "http.user_agent",
    b"cookie": "http.cookie",
    b"set-cookie": "http.cookie",
    b"content-type": "http.content_type",
    b"content-length": "http.content_len",
    b"referer": "http.referer",
    b"accept": "http.accept",
    b"accept-encoding": "http.accept_enc",
    b"accept-language": "http.accept_lang",
    b"connection": "http.connection",
    b"location": "http.location",
    b"server": "http.server",
}


def headers(lines: list[bytes], back: bool) -> tuple[dict[str, list[bytes]], dict[bytes, bytes]]:
    """The headers of a request or an answer, in the forms in which rules ask for them."""
    values: dict[bytes, bytes] = {}
    names, order = [], list[tuple[bytes, list[bytes]]]()
    for line in lines:
        if line[:1] in (b" ", b"\t") and order:  # an old way to go on in the next line
            order[-1][1].append(line.strip())
            continue
        name, colon, value = line.partition(b":")
        if colon:
            order.append((name.rstrip(b" \t"), [value.strip(b" \t")]))
    together: dict[bytes, tuple[bytes, list[bytes]]] = {}
    for name, pieces in order:  # the same header twice becomes one, with a comma
        low, value = name.lower(), b" ".join(pieces)
        if low in together:
            together[low][1].append(value)
        else:
            together[low] = name, [value]
            names.append(name)
    normal = []
    for low, (name, all_values) in together.items():
        values[low] = value = b", ".join(all_values)
        if low not in (b"cookie", b"set-cookie"):
            normal.append(name + b": " + value + b"\r\n")
    parts = {
        "http.header": [b"".join(normal)],
        "http.header.raw": [b"".join(line + b"\r\n" for line in lines) + b"\r\n"],
        "http.header_names": [b"\r\n" + b"".join(name + b"\r\n" for name in names) + b"\r\n"],
        "http.response_header" if back else "http.request_header": [line[:-2] for line in normal],
    }
    for low, part in NAMED.items():
        if low in values and (low not in (b"cookie", b"set-cookie") or (low == b"set-cookie") == back):
            parts[part] = [values[low]]
    return parts, values


def programs(values: dict[bytes, bytes]) -> str:
    """The programs of a server, in its own words: Apache/2.4.65 (Debian), PHP/8.4.1"""
    said = (values.get(name, b"") for name in (b"server", b"x-powered-by"))
    return shown(b", ".join(one for one in said if one), 120)


def body(data: bytearray, start: Start, finished: bool, until_the_end: bool) -> tuple[bytes, int, int] | None:
    """The body of a message, where it ends, and how much is too long to be read. None if it isn't complete yet."""
    enough, at, values, whole = finished or len(data) >= MOST, start.at, start.values, start.whole
    if values.get(b"transfer-encoding", b"").lower().endswith(b"chunked"):
        while at < len(data):
            line = data.find(b"\n", at, at + 200)
            size = CHUNK.match(data, at, max(line, at))
            if not size:
                return (bytes(whole), len(data), 0) if enough or line >= 0 else None
            many = int(size[1], 16)
            if many == 0:
                end = HEADER_END.search(data, line - 1)
                return bytes(whole), end.end() if end else len(data), 0
            after = line + 1 + many
            if after + 2 > len(data) and not enough:
                start.need = after + 2
                return None
            whole += data[line + 1 : after]
            if after > len(data):
                return bytes(whole), len(data), after - len(data)
            at = start.at = after + (2 if data[after : after + 2] == b"\r\n" else 1)
        return (bytes(whole), len(data), 0) if enough else None
    length = values.get(b"content-length", b"").split(b",")[0].strip()
    if length.isdigit() and len(length) < 16:
        after = at + int(length)
        if after > len(data) and not enough:
            start.need = after
            return None
        return bytes(data[at:after]), min(after, len(data)), max(after - len(data), 0)
    if until_the_end:
        start.need = MOST
        return (bytes(data[at:]), len(data), 0) if enough else None
    return b"", at, 0


def unpack(text: bytes, how: bytes) -> bytes:
    """Many websites pack their answers. A damaged one still gives what came before the damage."""
    kinds = {b"gzip": (31,), b"x-gzip": (31,), b"deflate": (15, -15)}.get(how.strip().lower(), ())
    for window in kinds:
        unpacker, out = zlib.decompressobj(window), bytearray()
        try:
            for i in range(0, len(text), 4096):
                out += unpacker.decompress(text[i : i + 4096], UNPACKED - len(out))
                if len(out) >= UNPACKED:
                    break
        except zlib.error:
            if not out:
                continue
        return bytes(out)
    return text


def head(data: bytearray, at: int, begin: int, enough: bool, start: Start, back: bool) -> bool:
    """Reads the headers as soon as they are complete. "begin" is where they can end at the earliest."""
    if start.lines is None:
        end = HEADER_END.search(data, max(begin, start.sought - 3))
        if not end and not enough:
            start.sought = len(data)
            return False
        stop, start.at = (end.start(), end.end()) if end else (len(data), len(data))
        start.lines = bytes(data[at:stop]).replace(b"\r\n", b"\n").split(b"\n")
        start.parts, start.values = headers(start.lines[1:], back)
    return True


def web_request(
    data: bytearray, at: int, finished: bool, start: Start | None = None
) -> tuple[Message | None, int, int]:
    """One request, where the next one begins, and how much before that is too long to be read.

    If it isn't complete yet, it begins and ends at the same place.
    """
    begin, enough, start = at, finished or len(data) >= MOST, start or Start()
    at = cast(re.Match, BLANK.match(data, at)).end()
    first = LINE.match(data, at)
    if not first:
        return None, begin if data.find(b"\n", at) < 0 and not enough else at + 1, 0
    if not head(data, at, first.end() - 2, enough, start, back=False):
        return None, begin, 0
    found = body(data, start, finished, until_the_end=False)
    if found is None:
        return None, begin, 0
    parts, values, line = start.parts, start.values, cast(list[bytes], start.lines)[0]
    method, _, rest = line.partition(b" ")
    uri, _, version = rest.rpartition(b" ")
    if not version.startswith(b"HTTP/"):
        uri, version = rest, b""
    host = re.match(rb"(?i)https?://([^/?#]*)", uri)
    if host:  # a request to a proxy has the whole address
        parts["http.host.raw"] = [host[1]]
    if "http.host.raw" in parts:
        parts["http.host"] = [re.sub(rb":\d*$", b"", parts["http.host.raw"][0]).lower()]
    text, after, missing = found
    parts |= {
        "http.method": [method],
        "http.uri": [normal_uri(uri)],
        "http.uri.raw": [uri],
        "http.protocol": [version],
        "http.request_line": [line],
        "http.start": [line + b"\r\n" + parts["http.header.raw"][0]],
        "http.request_body": [text],
    }
    if files := uploads(text, values.get(b"content-type", b"")):
        parts["file.data"] = files
    where = values.get(b"host", b"")
    about = f"{shown(method)} {shown(uri, 200)}" + (f" at {shown(where)}" if where else "")
    return Message("http", False, parts, about), after, missing


def uploads(text: bytes, kind: bytes) -> list[bytes]:
    """The files that somebody sends to a website."""
    border = re.search(rb'(?i)multipart/.*boundary="?([^";,\s]{1,200})', kind)
    if not border:
        return [text] if text and not kind.lower().startswith(b"application/x-www-form-urlencoded") else []
    files = []
    for part in text.split(b"--" + border[1], 200)[1:]:
        head, _, file = part.partition(b"\r\n\r\n")
        if b"filename" in head.lower():
            files.append(file.removesuffix(b"\r\n"))
    return files


def web_answer(
    data: bytearray, at: int, finished: bool, head_only: bool, start: Start | None = None
) -> tuple[Message | None, int, int]:
    begin, enough, start = at, finished or len(data) >= MOST, start or Start()
    at = cast(re.Match, BLANK.match(data, at)).end()
    if not STATUS.match(data, at):
        return None, begin if len(data) - at < 12 and not enough else at + 1, 0
    if not head(data, at, at, enough, start, back=True):
        return None, begin, 0
    parts, values, after = start.parts, start.values, start.at
    line = cast(list[bytes], start.lines)[0]
    version, _, rest = line.partition(b" ")
    code, _, words = rest.partition(b" ")
    text, missing = b"", 0
    if not (head_only or code[:1] == b"1" or code in (b"204", b"304")):
        found = body(data, start, finished, until_the_end=True)
        if found is None:
            return None, begin, 0
        text, after, missing = found
    text = unpack(text, values.get(b"content-encoding", b""))
    parts |= {
        "http.stat_code": [code],
        "http.stat_msg": [words],
        "http.protocol": [version],
        "http.response_line": [line],
        "http.start": [line + b"\r\n" + parts["http.header.raw"][0]],
        "http.response_body": [text],
        "file.data": [text],
    }
    return Message("http", True, parts, f"{shown(code)} {shown(words)}".strip()), after, missing


def normal_uri(uri: bytes) -> bytes:
    """The address without the tricks that hide it, like %2e%2e, // and /a/../b."""
    path, mark, query = re.sub(rb"(?i)^https?://[^/?#]*", b"", uri).partition(b"?")
    path = re.sub(rb"/{2,}", b"/", unquote(path).replace(b"\\", b"/"))
    if b"/." in path:
        steps = list[bytes]()
        for step in path.split(b"/"):
            if step == b"..":
                del steps[max(len(steps) - 1, 1) :]
            elif step != b".":
                steps.append(step)
        path = b"/".join(steps) + (b"/" if path.endswith((b"/.", b"/..")) else b"")
    return (path or b"/") + mark + unquote(query)


def unquote(text: bytes, plus: bool = False) -> bytes:
    """%41 is an A, and so is %u0041."""
    if plus:
        text = text.replace(b"+", b" ")
    if b"%" not in text:
        return text
    return re.sub(rb"%(?:u00)?([0-9a-fA-F]{2})", lambda two: binascii.unhexlify(two[1]), text)


# DNS

TYPES = {1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 10: "NULL", 12: "PTR", 15: "MX", 16: "TXT", 28: "AAAA", 33: "SRV"}
TYPES |= {64: "SVCB", 65: "HTTPS", 255: "ANY"}


def name(data: bytes, at: int) -> tuple[bytes, int]:
    """A name in a DNS message, and where it ends. Names can point to other places, but not in circles."""
    labels, end, jumps = list[bytes](), -1, 0
    while True:
        size = data[at]
        if size >= 0xC0:
            if end < 0:
                end = at + 2
            at, jumps = (size & 0x3F) << 8 | data[at + 1], jumps + 1
            if jumps > 20:
                raise IndexError
        elif size > 63:
            raise IndexError
        elif size == 0:
            return b".".join(labels), end if end >= 0 else at + 1
        else:
            labels.append(data[at + 1 : at + 1 + size])
            if len(labels[-1]) < size or len(labels) > 127:
                raise IndexError
            at += 1 + size


def dns(data: bytes, back: bool) -> Message | None:
    """A question or an answer, or None if this isn't DNS."""
    try:
        _, flags, questions, answers = struct.unpack_from(">4H", data)
        if len(data) < 17 or not 1 <= questions <= 4 or answers > 200 or flags & 0x7870 not in (0, 0x10, 0x20):
            return None
        at, asked, kinds = 12, [], []
        for _ in range(questions):
            word, at = name(data, at)
            kind, group = struct.unpack_from(">2H", data, at)
            if group & 0x7FFF not in (1, 3, 254, 255):
                return None
            asked.append(word)
            kinds.append(kind)
            at += 4
        about = f"{TYPES.get(kinds[0], kinds[0])} {shown(asked[0], 120)}"
        if not flags & 0x8000:
            return Message("dns", back, {"dns.query": asked, "dns.type": [str(kinds[0]).encode()]}, about)
        said = []
        for _ in range(answers):
            _, at = name(data, at)
            kind, _, _, size = struct.unpack_from(">2HIH", data, at)
            value = data[at + 10 : at + 10 + size]
            if len(value) < size:
                break
            said.append(b".".join(str(byte).encode() for byte in value) if kind == 1 and size == 4 else value)
            at += 10 + size
        parts = {"dns.answer": said, "dns.asked": asked, "dns.code": [str(flags & 15).encode()]}
        return Message("dns", back, parts, f"{about}: {len(said)} answers" if said else f"{about}: no answer")
    except (struct.error, IndexError):
        return None


# Encrypted connections: only the greeting can be read

GREASE = {value << 8 | value for value in range(0x0A, 0x100, 0x10)}  # made-up values, to keep servers flexible


def tls(data: bytes | bytearray, back: bool, finished: bool, start: Start | None = None) -> tuple[Message | None, int]:
    """The greeting of one side, and how much of it was read. 0 if it isn't complete yet."""
    start, complete = start or Start(), finished or len(data) >= MOST
    at, talk, parts = start.at, start.whole, start.parts
    while data[at : at + 1] == b"\x16" and len(data) >= at + 5:
        size = data[at + 3] << 8 | data[at + 4]
        if at + 5 + size > len(data) and not complete:
            start.need = at + 5 + size
            break
        talk += data[at + 5 : at + 5 + size]
        at = start.at = at + 5 + size
        complete |= size == 0  # that isn't allowed
    # After the greeting, something of another kind follows. Then nothing readable will come any more
    complete |= at < len(data) and data[at] != 0x16
    about, place = start.about, start.sought
    while len(talk) >= place + 4:
        kind, size = talk[place], int.from_bytes(talk[place + 1 : place + 4])
        text = bytes(talk[place + 4 : place + 4 + size])
        if len(text) < size:
            break
        try:
            if kind == 1 and not back:
                hello = client_hello(text)
                parts |= hello
                about, complete = "TLS to " + shown(hello.get("tls.sni", [b"an unnamed server"])[0]), True
            elif kind == 2 and back:
                parts |= server_hello(text)
            elif kind == 11 and back:
                certificates(text, parts)
                complete = True
        except (IndexError, struct.error, ValueError):
            complete = True
            break
        place += 4 + size
    if not complete:
        start.sought, start.about = place, about
        return None, 0
    return Message("tls", back, parts, about) if parts else None, len(data)


def pairs(data: bytes) -> list[int]:
    return [data[i] << 8 | data[i + 1] for i in range(0, len(data) - 1, 2)]


def extensions(text: bytes, at: int) -> dict[int, bytes]:
    found, end = {}, at + 2 + int.from_bytes(text[at : at + 2])
    at += 2
    while at + 4 <= min(end, len(text)):
        kind, size = struct.unpack_from(">2H", text, at)
        found[kind] = text[at + 4 : at + 4 + size]
        at += 4 + size
    return found


def client_hello(text: bytes) -> dict[str, list[bytes]]:
    """Whom does it want to talk to, and what kind of program is it? JA3 and JA4 are two ways to say that."""
    version = text[0] << 8 | text[1]
    at = 35 + text[34]
    size = text[at] << 8 | text[at + 1]
    ciphers = pairs(text[at + 2 : at + 2 + size])
    at += 2 + size
    at += 1 + text[at]
    more = extensions(text, at) if at + 2 <= len(text) else {}
    parts = {}
    if len(names := more.get(0, b"")) > 5:
        parts["tls.sni"] = [names[5 : 5 + (names[3] << 8 | names[4])]]
    groups, formats = pairs(more.get(10, b"")[2:]), list(more.get(11, b"")[1:])
    fields = (ciphers, list(more), groups, formats)
    ja3 = ",".join([str(version), *("-".join(str(v) for v in some if v not in GREASE) for some in fields)])
    parts["ja3.string"] = [ja3.encode()]
    parts["ja3.hash"] = [hashlib.md5(ja3.encode(), usedforsecurity=False).hexdigest().encode()]
    versions = [v for v in pairs(more.get(43, b"")[1:]) if v not in GREASE]
    parts["tls.ja4"] = [ja4(max(versions, default=version), ciphers, more)]
    parts["tls.version"] = [f"1.{max(versions, default=version) - 0x301}".encode()]
    return parts


def ja4(version: int, ciphers: list[int], more: dict[int, bytes]) -> bytes:
    """https://github.com/FoxIO-LLC/ja4/blob/main/technical_details/JA4.md"""
    ciphers = [c for c in ciphers if c not in GREASE]
    kinds = [kind for kind in more if kind not in GREASE]
    first = more.get(16, b"")[3:][: more.get(16, b"\0\0\0")[2]]  # the protocol that it wants to talk
    if not first or first[0] << 8 | first[-1] in GREASE:
        letters = "00"
    elif chr(first[0]).isalnum() and chr(first[-1]).isalnum() and first[0] < 128 and first[-1] < 128:
        letters = chr(first[0]) + chr(first[-1])
    else:
        letters = first.hex()[0] + first.hex()[-1]
    said = {0x304: "13", 0x303: "12", 0x302: "11", 0x301: "10", 0x300: "s3"}.get(version, "00")
    a = f"t{said}{'d' if 0 in more else 'i'}{min(len(ciphers), 99):02d}{min(len(kinds), 99):02d}{letters}"
    b = ",".join(sorted(f"{c:04x}" for c in ciphers))
    c = ",".join(sorted(f"{kind:04x}" for kind in kinds if kind not in (0, 16)))
    if signatures := [s for s in pairs(more.get(13, b"")[2:]) if s not in GREASE]:
        c += "_" + ",".join(f"{s:04x}" for s in signatures)

    def short(text: str) -> str:
        return hashlib.sha256(text.encode()).hexdigest()[:12] if text else "0" * 12

    return f"{a}_{short(b)}_{short(c) if kinds else '0' * 12}".encode()


def server_hello(text: bytes) -> dict[str, list[bytes]]:
    version = text[0] << 8 | text[1]
    at = 35 + text[34]
    cipher = text[at] << 8 | text[at + 1]
    more = extensions(text, at + 3) if at + 5 <= len(text) else {}
    string = f"{version},{cipher},{'-'.join(str(kind) for kind in more)}".encode()
    return {"ja3s.string": [string], "ja3s.hash": [hashlib.md5(string, usedforsecurity=False).hexdigest().encode()]}


OBJECTS = {  # how the parts of a name in a certificate are written
    "550406": "C", "550408": "ST", "550407": "L", "55040a": "O", "55040b": "OU", "550403": "CN", "550404": "SN",
    "550405": "serialNumber", "550409": "street", "55040c": "title", "55042a": "GN", "550429": "name",
    "550411": "postalCode", "55040d": "description", "0992268993f22c640119": "DC",
    "2a864886f70d010901": "emailAddress",
}  # fmt: skip


def element(data: bytes, at: int) -> tuple[int, int, int]:
    """One element of a certificate (DER): its kind, where its content begins, and where it ends."""
    kind, size, begin = data[at], data[at + 1], at + 2
    if size & 0x80:
        many = size & 0x7F
        size, begin = int.from_bytes(data[begin : begin + many]), begin + many
    if begin + size > len(data):
        raise IndexError
    return kind, begin, begin + size


def certificates(text: bytes, parts: dict[str, list[bytes]]) -> None:
    at = 3
    parts["tls.certs"] = []
    while at + 3 <= len(text) and len(parts["tls.certs"]) < 10:
        size = int.from_bytes(text[at : at + 3])
        parts["tls.certs"].append(text[at + 3 : at + 3 + size])
        at += 3 + size
    if not parts["tls.certs"]:
        del parts["tls.certs"]
        return
    one = parts["tls.certs"][0]
    _, begin, _ = element(one, 0)
    _, at, _ = element(one, begin)
    if one[at] == 0xA0:  # the version, which old ones don't have
        at = element(one, at)[2]
    _, begin, end = element(one, at)
    parts["tls.cert_serial"] = [":".join(f"{byte:02X}" for byte in one[begin:end]).encode()]
    at = element(one, end)[2]  # how it is signed
    _, begin, end = element(one, at)
    parts["tls.cert_issuer"] = [who(one, begin, end)]
    at = element(one, end)[2]  # from when to when it is valid
    _, begin, end = element(one, at)
    parts["tls.cert_subject"] = [who(one, begin, end)]
    digest = hashlib.sha1(one, usedforsecurity=False).digest()
    parts["tls.cert_fingerprint"] = [":".join(f"{byte:02x}" for byte in digest).encode()]


def who(data: bytes, at: int, end: int) -> bytes:
    """A name in a certificate, like C=IN, O=Example, CN=example.com"""
    said = []
    while at < end:
        _, inside, after = element(data, at)
        _, pair, _ = element(data, inside)
        _, begin, stop = element(data, pair)
        kind, first, last = element(data, stop)
        label = OBJECTS.get(data[begin:stop].hex(), "UNKNOWN")
        value = data[first:last]
        said.append(label.encode() + b"=" + (value[1::2] if kind == 0x1E else value))
        at = after
    return b", ".join(said)


def shown(text: bytes, most: int = 80) -> str:
    """For people: only harmless letters, and not too many. Attackers choose these words."""
    clean = "".join(chr(byte) if 32 <= byte < 127 else f"\\x{byte:02x}" for byte in text[:most])
    return clean + ("..." if len(text) > most else "")
