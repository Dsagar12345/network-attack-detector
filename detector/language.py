"""The language in which the rules for known attacks are written.

It is the language of Suricata, the best-known free detector, so this project can use the rules that
its community shares. This reader understands what most of them need, and says about the others that
it can't use them. A rule first says which connections it is about, and then what has to be there:

    alert http any any -> $HOME_NET any (msg:"Somebody wants the passwords"; http.uri; content:"/etc/passwd"; sid:1;)
"""

import base64
import binascii
import hashlib
import ipaddress
import re
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field

import regex

from .text import Change, Message, Piece, shown, unquote

LONGEST = 0.05  # seconds for one regular expression. An attacker could choose words that take it hours
PATIENCE = 2000  # steps for one rule, for the same reason

VARIABLES = {
    "HOME_NET": "[192.168.0.0/16,10.0.0.0/8,172.16.0.0/12,fc00::/7,fe80::/10]",
    "EXTERNAL_NET": "any",  # an attacker can be inside already
    "HTTP_SERVERS": "$HOME_NET",
    "SMTP_SERVERS": "$HOME_NET",
    "SQL_SERVERS": "$HOME_NET",
    "DNS_SERVERS": "$HOME_NET",
    "TELNET_SERVERS": "$HOME_NET",
    "AIM_SERVERS": "$EXTERNAL_NET",
    "DC_SERVERS": "$HOME_NET",
    "HTTP_PORTS": "80",
    "SHELLCODE_PORTS": "!80",
    "ORACLE_PORTS": "1521",
    "SSH_PORTS": "22",
    "FTP_PORTS": "21",
    "FILE_DATA_PORTS": "[$HTTP_PORTS,110,143]",
    "SIP_PORTS": "[5060,5061]",
    "MODBUS_PORTS": "502",
    "DNP3_PORTS": "20000",
}
PAYLOAD, PACKET = "payload", "packet"  # everything that one side has said so far, and one packet alone
REQUEST = {
    "http.uri", "http.uri.raw", "http.method", "http.host", "http.host.raw", "http.user_agent", "http.request_body",
    "http.request_line", "http.referer", "http.accept", "http.accept_enc", "http.accept_lang", "http.request_header",
    "dns.query", "tls.sni", "ja3.hash", "ja3.string", "ja4.hash",
}  # fmt: skip
ANSWER = {
    "http.stat_code", "http.stat_msg", "http.response_body", "http.server", "http.location", "http.response_line",
    "http.response_header", "tls.cert_subject", "tls.cert_issuer", "tls.cert_serial", "tls.certs",
    "tls.cert_fingerprint", "ja3s.hash", "ja3s.string",
}  # fmt: skip
EITHER = {
    "http.header", "http.header.raw", "http.header_names", "http.cookie", "http.content_type", "http.content_len",
    "http.connection", "http.protocol", "http.start", "file.data", "tls.version",
}  # fmt: skip
BUFFERS = REQUEST | ANSWER | EITHER
OLD_NAMES = {
    "dns_query": "dns.query",
    "tls_sni": "tls.sni",
    "ja3_hash": "ja3.hash",
    "ja3s_hash": "ja3s.hash",
    "tls_cert_issuer": "tls.cert_issuer",
    "tls_cert_subject": "tls.cert_subject",
    "tls_cert_serial": "tls.cert_serial",
    "file_data": "file.data",
}
LETTERS = {  # an old way to say in a regular expression where it belongs
    "U": "http.uri", "I": "http.uri.raw", "P": "http.request_body", "H": "http.header", "D": "http.header.raw",
    "M": "http.method", "C": "http.cookie", "S": "http.stat_code", "Y": "http.stat_msg", "V": "http.user_agent",
    "W": "http.host", "Z": "http.host.raw", "Q": "http.response_body",
}  # fmt: skip
SPOKEN = {"http", "dns", "tls", "ssh", "ftp", "smtp", "smb", "rdp"}  # the languages that text.py recognises
PROTOCOLS = {*SPOKEN, "http1", "tcp", "udp", "ip", "tcp-pkt", "tcp-stream"}
WHERE = {
    "tcp-pkt": (PACKET,),
    "tcp-stream": (PAYLOAD,),
    "udp": (PACKET,),
    "dns": (PAYLOAD, PACKET),
    "ip": (PAYLOAD, PACKET),
}
EVENTS = {"reassembly_overlap_different_data"}  # the only one that is noticed here: two versions of the same bytes
IGNORED = {"gid", "target", "rawbytes", "priority", "tag", "rev"}
HIDDEN = {  # parts of a request that people don't see in its address, and what to call them
    "http.header": "", "http.header.raw": "", "http.user_agent": "User-Agent: ", "http.cookie": "Cookie: ",
    "http.referer": "Referer: ", "http.content_type": "Content-Type: ", "http.request_body": "in the body: ",
}  # fmt: skip


class NotSupported(ValueError):
    """The rule needs something that this project doesn't have."""


def lines(text: bytes) -> bytes:
    """The names of the headers in small letters, but what they say stays as it is."""
    split = (one.partition(b":") for one in text.split(b"\r\n"))
    return b"\r\n".join(name.lower() + colon + rest for name, colon, rest in split)


CHANGES: dict[str, Change] = {  # what can be done with a part before a rule looks at it
    "to_lowercase": bytes.lower,
    "to_uppercase": bytes.upper,
    "header_lowercase": lines,
    "dotprefix": lambda text: b"." + text,
    "strip_whitespace": lambda text: text.translate(None, b" \t\r\n\v\f"),
    "compress_whitespace": lambda text: regex.sub(rb"[ \t\r\n\v\f]+", b" ", text),
    "url_decode": lambda text: unquote(text, plus=True),
    "strip_pseudo_headers": bytes,  # only HTTP/2 has them, so nothing changes
    "to_md5": lambda text: hashlib.md5(text, usedforsecurity=False).digest(),
    "to_sha1": lambda text: hashlib.sha1(text, usedforsecurity=False).digest(),
    "to_sha256": lambda text: hashlib.sha256(text).digest(),
}
SAME = {bytes.lower, bytes.upper, lines, bytes}  # they change nothing for the big search, which ignores case


# Which connections is it about?


def pieces(text: str) -> Iterator[str]:
    """Splits a list at its commas, but not inside of [brackets]."""
    deep = begin = 0
    for i, letter in enumerate(text):
        deep += (letter == "[") - (letter == "]")
        if letter == "," and deep == 0:
            yield text[begin:i].strip()
            begin = i + 1
    yield text[begin:].strip()


def resolve(text: str, variables: dict[str, str], negated: bool = False, deep: int = 0) -> Iterator[tuple[str, bool]]:
    """All single entries of a list like "[$HOME_NET,!10.0.0.5]", and which of them are excluded."""
    if deep > 20:
        raise NotSupported("a list in a circle")
    text = text.strip()
    while text.startswith("!"):
        text, negated = text[1:].strip(), not negated
    if text.startswith("[") and text.endswith("]"):
        for one in pieces(text[1:-1]):
            yield from resolve(one, variables, negated, deep + 1)
    elif text.startswith("$"):
        if text[1:] not in variables:
            raise NotSupported("unknown variable")
        yield from resolve(variables[text[1:]], variables, negated, deep + 1)
    else:
        yield text, negated


Networks = dict[tuple[int, int], set[int]]  # how long an address is, how much of it is the network -> networks


class Addresses:
    """Who can be meant? "[10.0.0.0/8,!10.0.0.5]" is a whole network without one computer."""

    __slots__ = ("known", "no", "yes")

    def __init__(self, text: str, variables: dict[str, str]) -> None:
        self.known: dict[bytes, bool] = {}
        self.yes: Networks = {}
        self.no: Networks = {}
        for one, excluded in resolve(text, variables):
            nets = ["0.0.0.0/0", "::/0"] if one == "any" else [one]
            for each in nets:
                try:
                    net = ipaddress.ip_network(each, strict=False)
                except ValueError:
                    raise NotSupported("address") from None
                table, bits = self.no if excluded else self.yes, net.max_prefixlen
                number = int(net.network_address) >> (bits - net.prefixlen)
                table.setdefault((bits, net.prefixlen), set()).add(number)

    def has(self, address: bytes) -> bool:
        known = self.known.get(address)
        if known is None:
            if len(self.known) > 50_000:
                self.known.clear()
            number, bits = int.from_bytes(address), len(address) * 8
            known = not self.yes or self._in(self.yes, number, bits)
            known = self.known[address] = known and not self._in(self.no, number, bits)
        return known

    @staticmethod
    def _in(table: Networks, number: int, bits: int) -> bool:
        return any(size == bits and number >> (bits - prefix) in nets for (size, prefix), nets in table.items())

    @property
    def exact(self) -> bool:
        """Is it a list of certain addresses, and not just "inside" or "outside"?"""
        return bool(self.yes) and min(prefix * 128 // bits for bits, prefix in self.yes) >= 40


class Ports:
    __slots__ = ("no", "yes")

    def __init__(self, text: str, variables: dict[str, str]) -> None:
        self.yes, self.no = list[tuple[int, int]](), list[tuple[int, int]]()
        for one, excluded in resolve(text, variables):
            first, colon, last = ("0", ":", "65535") if one == "any" else one.partition(":")
            try:
                two = (int(first or 0), int(last or 65535)) if colon else (int(first), int(first))
            except ValueError:
                raise NotSupported("port") from None
            (self.no if excluded else self.yes).append(two)

    def has(self, port: int) -> bool:
        return (not self.yes or any(a <= port <= b for a, b in self.yes)) and not any(
            a <= port <= b for a, b in self.no
        )


# What has to be there? Every check gets one part of a message and the place where the last check
# ended. It gives all places from where the next check could go on, and none if it isn't true.


@dataclass(slots=True)
class Search:
    """What the checks of one rule know while they look at one part."""

    piece: Piece
    values: dict[str, int] = field(default_factory=dict)
    decoded: bytes = b""
    steps: int = 0

    def number(self, value: int | str) -> int:
        return value if isinstance(value, int) else self.values.get(value, 1 << 40)


class Check:
    __slots__ = ()
    relative = False  # does it begin where the last one ended?
    anywhere = False  # and can it be anywhere after that?

    def places(self, search: Search, last: int) -> Iterator[int]:
        raise NotImplementedError


class Content(Check):
    """These bytes have to be there, or must not be there."""

    __slots__ = (
        "bytes", "depth", "distance", "ends", "fast", "low",
        "negated", "nocase", "offset", "relative", "starts", "within",
    )  # fmt: skip

    def __init__(self, text: str) -> None:
        self.negated = text.startswith("!")
        self.bytes = unescape(text.removeprefix("!").strip())
        self.low = self.bytes.lower()
        self.nocase = self.starts = self.ends = self.relative = False
        self.offset: int | str = 0
        self.distance: int | str = 0
        self.depth: int | str | None = None
        self.within: int | str | None = None
        self.fast: tuple[int, int] | None = None  # which part of it is best for the big search
        if not self.bytes:
            raise NotSupported("empty content")

    @property
    def anywhere(self) -> bool:  # type: ignore[override]
        return self.relative and self.within is None and not self.negated

    def places(self, search: Search, last: int) -> Iterator[int]:
        data, wanted = (search.piece.low, self.low) if self.nocase else (search.piece.data, self.bytes)
        end = len(data)
        if self.relative:
            begin = last + search.number(self.distance)
            if self.within is not None:
                end = min(end, begin + search.number(self.within))
        else:
            begin = search.number(self.offset)
            if self.starts:
                end = min(end, begin + len(wanted))
            elif self.depth is not None:
                end = min(end, begin + search.number(self.depth))
        begin, end = max(begin, 0), max(end, 0)
        if self.ends:  # then there is only one place where it can be
            begin = max(begin, len(data) - len(wanted))
        at = data.find(wanted, begin, end)
        if self.negated:
            if at < 0:
                yield last
            return
        while at >= 0:
            yield at + len(wanted)
            at = data.find(wanted, at + 1, end)


class Regex(Check):
    """A regular expression. It is only prepared when it is needed for the first time."""

    __slots__ = ("flags", "negated", "pattern", "relative", "text")

    def __init__(self, text: str, negated: bool, flags: str) -> None:
        if "G" in flags:
            raise NotSupported("pcre with G")
        self.text, self.negated, self.flags, self.relative = text, negated, flags, "R" in flags
        self.pattern: regex.Pattern[bytes] | None = None

    def prepare(self) -> "regex.Pattern[bytes]":
        how = regex.V0
        for letter, meaning in (("i", regex.I), ("s", regex.S), ("m", regex.M), ("x", regex.X)):
            how |= meaning if letter in self.flags else 0
        text = regex.sub(r"\(\?<(?![=!])", "(?P<", self.text).replace("\\h", "[ \\t]").replace("\\/", "/")
        try:
            self.pattern = regex.compile(text.encode("latin-1"), how)
        except (regex.error, ValueError, OverflowError) as error:
            raise NotSupported(f"pcre: {error}") from None
        return self.pattern

    def places(self, search: Search, last: int) -> Iterator[int]:
        pattern, begin = self.pattern or self.prepare(), last if self.relative else 0
        data = search.piece.data[begin:] if begin else search.piece.data  # so ^ means the place where it begins
        find = pattern.match if "A" in self.flags else pattern.search
        try:
            found = find(data, timeout=LONGEST)
            if self.negated:
                if not found:
                    yield last
                return
            while found:
                yield begin + found.end()
                if "A" in self.flags or found.start() >= len(data):
                    return
                found = find(data, found.start() + 1, timeout=LONGEST)
        except TimeoutError:
            return


COMPARE: dict[str, Callable[[int, int], bool]] = {
    "<": lambda a, b: a < b,
    ">": lambda a, b: a > b,
    "=": lambda a, b: a == b,
    "<=": lambda a, b: a <= b,
    ">=": lambda a, b: a >= b,
    "&": lambda a, b: a & b != 0,
    "^": lambda a, b: a ^ b != 0,
}


def comparison(text: str) -> Callable[[int], bool]:
    """Understands <10, >=5, !7 and 5<>20."""
    text = text.replace(" ", "")
    if text.startswith("!"):
        opposite = comparison(text[1:])
        return lambda number: not opposite(number)
    try:
        if "<>" in text:
            low, high = (int(part) for part in text.split("<>"))
            return lambda number: low < number < high
        sign = text.rstrip("0123456789")
        compare, value = COMPARE[sign or "="], int(text[len(sign) :])
    except (ValueError, KeyError):
        raise NotSupported("comparison") from None
    return lambda number: compare(number, value)


class Size(Check):
    """How long is the whole part?"""

    __slots__ = ("test",)

    def __init__(self, text: str) -> None:
        self.test = comparison(text)

    def places(self, search: Search, last: int) -> Iterator[int]:
        if self.test(len(search.piece.data)):
            yield last


class DataAt(Check):
    """Is there still something at this place?"""

    __slots__ = ("at", "negated", "relative")

    def __init__(self, text: str) -> None:
        self.negated, words = text.startswith("!"), [word.strip() for word in text.removeprefix("!").split(",")]
        self.at, self.relative = numeral(words[0]), "relative" in words

    def places(self, search: Search, last: int) -> Iterator[int]:
        at, size = search.number(self.at), len(search.piece.data)
        there = last + at <= size if self.relative else at < size
        if there != self.negated:
            yield last


class Number(Check):
    """Reads a number from the message, for one of the checks below."""

    __slots__ = ("base", "bytes", "little", "mask", "offset", "relative", "words")

    def __init__(self, many: str, offset: str, words: list[str]) -> None:
        self.bytes, self.offset, self.words = numeral(many), numeral(offset), words
        flags = {word.split()[0] for word in words if word}
        if "dce" in flags:
            raise NotSupported("numbers in DCE/RPC")
        self.relative, self.little = "relative" in flags, "little" in flags or self.word("endian") == "little"
        bases = {"hex": 16, "oct": 8, "dec": 10}
        self.base = next((base for word, base in bases.items() if word in flags), 10)
        if "string" not in flags:
            self.base = 0
        elif isinstance(said := self.word("string"), str):
            self.base = bases.get(said, 10)
        self.mask = int(str(self.word("bitmask")), 0)

    def word(self, name: str, otherwise: int = 0) -> int | str:
        """The value of an option like "multiplier 4"."""
        for word in self.words:
            if (two := word.split())[:1] == [name] and len(two) > 1:
                return numeral(two[1])
        return otherwise

    def read(self, search: Search, last: int) -> tuple[int, int] | None:
        """The number, and where it ends."""
        many, at = search.number(self.bytes), search.number(self.offset) + (last if self.relative else 0)
        text = search.piece.data[at : at + (many or (24 if self.base else 0))] if at >= 0 else b""
        if not text or len(text) < many:
            return None
        if self.base:
            digits = regex.match(rb"\s*(?:0[xX])?([0-9a-fA-F]+)" if self.base == 16 else rb"\s*(\d+)", text)
            try:
                value, many = int(digits[1], self.base), digits.end()
            except (TypeError, ValueError):
                return None
        else:
            value = int.from_bytes(text, "little" if self.little else "big")
        if self.mask:
            value = (value & self.mask) >> ((self.mask & -self.mask).bit_length() - 1)
        return value, at + many


class ByteTest(Number):
    __slots__ = ("compare", "negated", "value")

    def __init__(self, text: str) -> None:
        many, sign, value, offset, *words = (word.strip() for word in text.split(","))
        super().__init__(many, offset, words)
        self.negated, sign = sign.startswith("!"), sign.removeprefix("!").strip() or "="
        if sign not in COMPARE:
            raise NotSupported("byte_test")
        self.compare, self.value = COMPARE[sign], numeral(value)

    def places(self, search: Search, last: int) -> Iterator[int]:
        found = self.read(search, last)
        if found and self.compare(found[0], search.number(self.value)) != self.negated:
            yield last


class ByteJump(Number):
    """The number says how far it is to the next thing."""

    __slots__ = ("post", "times")

    def __init__(self, text: str) -> None:
        many, offset, *words = (word.strip() for word in text.split(","))
        super().__init__(many, offset, words)
        self.times, self.post = self.word("multiplier", 1), self.word("post_offset")

    def places(self, search: Search, last: int) -> Iterator[int]:
        found = self.read(search, last)
        if not found:
            return
        jump = found[0] * search.number(self.times)
        jump += -jump % 4 if "align" in self.words else 0
        begin = (
            0 if "from_beginning" in self.words else len(search.piece.data) if "from_end" in self.words else found[1]
        )
        to = max(begin + jump + search.number(self.post), 0)
        if to <= len(search.piece.data):
            yield to


class ByteExtract(Number):
    """Remembers a number for later checks."""

    __slots__ = ("name", "times")

    def __init__(self, text: str) -> None:
        many, offset, self.name, *words = (word.strip() for word in text.split(","))
        super().__init__(many, offset, words)
        self.times = self.word("multiplier", 1)

    def places(self, search: Search, last: int) -> Iterator[int]:
        if found := self.read(search, last):
            search.values[self.name] = found[0] * search.number(self.times)
            yield found[1]


class ByteMath(Number):
    __slots__ = ("name", "sign", "value")

    def __init__(self, text: str) -> None:
        words = [word.strip() for word in text.split(",")]
        said = {word.split()[0]: word.split()[-1] for word in words if word}
        try:
            super().__init__(said["bytes"], said["offset"], words)
            self.name, self.sign, self.value = said["result"], said["oper"], numeral(said["rvalue"])
        except KeyError:
            raise NotSupported("byte_math") from None
        if self.sign not in ("+", "-", "*", "/", "<<", ">>"):
            raise NotSupported("byte_math")

    def places(self, search: Search, last: int) -> Iterator[int]:
        found, b = self.read(search, last), search.number(self.value)
        if not found or (self.sign == "/" and not b):
            return
        a, sign = found[0], self.sign
        if sign in ("<<", ">>"):
            result = 0 if b >= 64 else a << b if sign == "<<" else a >> b
        else:
            result = a + b if sign == "+" else a - b if sign == "-" else a * b if sign == "*" else a // b
        search.values[self.name] = result & 0xFFFFFFFFFFFFFFFF
        yield found[1]


class Decode(Check):
    """base64_decode: the checks after base64_data then look at the result."""

    __slots__ = ("many", "offset", "relative")

    def __init__(self, text: str) -> None:
        said = {word.split()[0]: word.split()[-1] for word in text.split(",") if word.strip()}
        self.many, self.offset, self.relative = (
            int(said.get("bytes", 0)),
            int(said.get("offset", 0)),
            "relative" in said,
        )

    def places(self, search: Search, last: int) -> Iterator[int]:
        at = self.offset + (last if self.relative else 0)
        text = search.piece.data[at : at + self.many] if self.many else search.piece.data[at:]
        found = regex.match(rb"[A-Za-z0-9+/\s]*", text)
        letters = found[0].translate(None, b" \t\r\n") if found else b""
        letters = letters[: len(letters) - (len(letters) % 4 == 1)]
        try:
            search.decoded = base64.b64decode(letters + b"=" * (-len(letters) % 4))
        except binascii.Error:
            search.decoded = b""
        if search.decoded:
            yield last


class Decoded(Check):
    """base64_data: from here on, the checks look at what was decoded."""

    __slots__ = ()


CHECKS: dict[str, Callable[[str], Check]] = {
    "bsize": Size,
    "isdataat": DataAt,
    "byte_test": ByteTest,
    "byte_jump": ByteJump,
    "byte_extract": ByteExtract,
    "byte_math": ByteMath,
    "base64_decode": Decode,
    "base64_data": lambda _: Decoded(),
}


def numeral(text: str) -> int | str:
    """A number, or the name of one that the rule reads from the message."""
    text = text.strip()
    try:
        return int(text, 0)
    except ValueError:
        return int(text) if text.lstrip("-+").isdigit() else text


def unescape(text: str) -> bytes:
    """Between two "|" are bytes in hexadecimal, and everything else are letters."""
    if len(text) < 2 or text[0] != '"' or text[-1] != '"':
        raise NotSupported("content without quotes")
    out, hexadecimal, digits, letters = bytearray(), False, "", iter(text[1:-1])
    for letter in letters:
        if letter == "|":
            hexadecimal = not hexadecimal
        elif not hexadecimal:
            out += (next(letters, "\\") if letter == "\\" else letter).encode("latin-1", "replace")
        elif not letter.isspace():
            digits += letter
            if len(digits) == 2:
                try:
                    out.append(int(digits, 16))
                except ValueError:
                    raise NotSupported("content") from None
                digits = ""
    if hexadecimal or digits:
        raise NotSupported("content")
    return bytes(out)


# A whole rule


@dataclass(slots=True)
class Part:
    """One part of a message, and what has to be true for it."""

    names: tuple[str, ...]  # more than one means that any of them will do
    changes: tuple[Change, ...] = ()
    checks: list[Check] = field(default_factory=list)

    def true_for(self, message: Message) -> bool:
        return any(
            fits(self.checks, Search(piece), 0, 0)
            for name in self.names
            for piece in message.pieces(name, self.changes)
        )


def fits(checks: list[Check], search: Search, i: int, last: int) -> bool:
    """Are all checks from the i-th one on true? If a later one isn't, an earlier one tries its next place."""
    if i == len(checks):
        return True
    search.steps += 1
    if search.steps > PATIENCE:
        return False
    check = checks[i]
    if isinstance(check, Decoded):
        return fits(checks[i + 1 :], Search(Piece(search.decoded), search.values), 0, 0)
    for place in check.places(search, last):
        if fits(checks, search, i + 1, place):
            return True
        if i + 1 == len(checks) or not checks[i + 1].relative or checks[i + 1].anywhere:
            return False  # another place won't help: the next one doesn't care, or there is even less after it
    return False


@dataclass(slots=True)
class Often:
    """A rule can ask for several matches in some seconds, or say that one alert is enough for a while."""

    kind: str
    by: str
    count: int
    seconds: int


@dataclass(slots=True, eq=False)
class Rule:
    protocol: str
    source: Addresses
    source_ports: Ports
    target: Addresses
    target_ports: Ports
    both_ways: bool
    sid: int = 0  # its number
    message: str = ""
    kind: str = ""  # Suricata's "classtype"
    back: bool | None = None  # only what the server says, only what the client says, or both
    established: bool = False
    counted: bool = False  # does a place in it count from the beginning of the connection?
    parts: list[Part] = field(default_factory=list)
    sizes: list[tuple[str, Callable[[int], bool]]] = field(default_factory=list)  # how much each side has said
    spoken: list[tuple[str, bool]] = field(default_factory=list)  # which language it is, or isn't
    bits: list[tuple[str, tuple[str, ...]]] = field(default_factory=list)  # marks on this connection
    marks: list[tuple[str, str, str, int]] = field(default_factory=list)  # marks on the two computers
    often: Often | None = None
    event: str = ""  # something odd in the connection itself, in the words of Suricata
    silent: bool = False  # it only leaves a mark for another rule
    usable: bool = True
    place: int = 0  # rules with the same number are about the same addresses and ports
    order: int = 1  # rules that leave marks come before those that look for them
    needs: frozenset[str] = frozenset()  # the parts that a message must have
    either: tuple[tuple[str, ...], ...] = ()  # and those where one of several is enough
    metadata: str = ""  # what its authors say about it
    references: list[str] = field(default_factory=list)

    @property
    def about(self) -> dict[str, list[str]]:
        """What its authors say about it. This is only read if the rule was true, because it takes much memory."""
        found: dict[str, list[str]] = {}
        for pair in self.metadata.split(","):
            word, _, says = pair.strip().partition(" ")
            if word:
                found.setdefault(word, []).append(says.strip())
        return found

    def finish(self) -> None:
        """Works out what is needed again and again."""
        does = {what for what, *_ in self.bits} | {what for what, *_ in self.marks}
        looks, leaves = bool(does & {"isset", "isnotset"}), bool(does & {"set", "unset", "toggle"})
        self.order = 2 + (not leaves) if looks else 0 if leaves else 1
        self.needs = frozenset(part.names[0] for part in self.parts if len(part.names) == 1)
        self.either = tuple(part.names for part in self.parts if len(part.names) > 1)

    def fits(self, protocol: str, back: bool, udp: bool) -> bool:
        """Is it about this kind of message at all?"""
        return (
            (self.back is None or self.back == back)
            and (self.protocol in ("ip", protocol) or self.protocol == ("udp" if udp else "tcp"))
            and all((protocol == language) == yes for language, yes in self.spoken)
        )

    def trick(self, message: Message) -> str:
        """The words that made the rule true, if the address of the page doesn't show them."""
        for part in self.parts:
            for piece in message.pieces(part.names[0], part.changes) if part.names[0] in HIDDEN else ():
                for check in reversed(part.checks):
                    if isinstance(check, Content | Regex) and not check.negated:
                        if end := next(check.places(Search(piece), 0), 0):
                            begin = max(piece.data.rfind(b"\n", 0, end) + 1, end - 80)
                            line = piece.data[begin : end + 80].splitlines()
                            return HIDDEN[part.names[0]] + shown(line[0], 160) if line else ""
        return ""

    def word(self) -> tuple[Part, bytes] | None:
        """The bytes that the big search looks for, and where. The rule is only checked if they are there."""
        best: tuple[tuple[bool, bool, int], Part, bytes] | None = None
        for part in self.parts:
            for check in part.checks:
                if isinstance(check, Decoded):
                    break
                if isinstance(check, Content) and not check.negated:
                    word = check.low[slice(*check.fast)] if check.fast and check.fast[1] else check.low
                    score = part.names[0] not in (PAYLOAD, PACKET), check.fast is not None, len(word)
                    if best is None or score > best[0]:
                        best = score, part, word
        return best and best[1:]


class Reader:
    """Turns lines of text into rules."""

    HEAD = regex.compile(
        r"\s*(\w+)\s+([\w.-]+)\s+(!?\[.*?\]|\S+)\s+(!?\[.*?\]|\S+)\s+(->|<>)\s+(!?\[.*?\]|\S+)\s+(!?\[.*?\]|\S+)\s*\((.*)\)\s*"
    )

    def __init__(self, variables: dict[str, str] | None = None) -> None:
        self.variables = VARIABLES | (variables or {})
        self.addresses: dict[str, Addresses] = {}  # thousands of rules share the same ones
        self.ports: dict[str, Ports] = {}
        self.places: dict[tuple[str, ...], int] = {}

    def rule(self, line: str) -> Rule:
        head = self.HEAD.fullmatch(line)
        if not head:
            raise NotSupported("not a rule")
        action, protocol, source, source_ports, way, target, target_ports, rest = head.groups()
        if action not in ("alert", "drop", "reject"):
            raise NotSupported("action " + action)
        if protocol not in PROTOCOLS:
            raise NotSupported("protocol " + protocol)
        for text in (source, target):
            if text not in self.addresses:
                self.addresses[text] = Addresses(text, self.variables)
        for text in (source_ports, target_ports):
            if text not in self.ports:
                self.ports[text] = Ports(text, self.variables)
        rule = Rule(
            "http" if protocol == "http1" else protocol.split("-")[0],
            self.addresses[source],
            self.ports[source_ports],
            self.addresses[target],
            self.ports[target_ports],
            way == "<>",
        )
        self._options(rule, rest, WHERE.get(protocol))
        if not rule.sid:
            raise NotSupported("no sid")
        rule.place = self.places.setdefault((source, source_ports, way, target, target_ports), len(self.places))
        rule.finish()
        return rule

    # Up to the next ";" that isn't between quotes. After a "\", every letter is just a letter
    OPTION = re.compile(r'[^;"\\]*(?:(?:\\.|"[^"\\]*(?:\\.[^"\\]*)*")[^;"\\]*)*;', re.S)

    @classmethod
    def options(cls, text: str) -> Iterator[tuple[str, str]]:
        """The pairs of name and value between the brackets."""
        end = 0
        while found := cls.OPTION.match(text, end):
            name, _, value = found[0][:-1].partition(":")
            yield name.strip(), value.strip()
            end = found.end()
        if text[end:].strip():
            raise NotSupported("the end is missing")

    def _options(self, rule: Rule, text: str, where: tuple[str, ...] | None) -> None:
        part = raw = Part((PAYLOAD,))
        parts, content, packets = [raw], None, False
        for name, value in self.options(text):
            name = OLD_NAMES.get(name, name)
            if name in BUFFERS:
                part, content = Part((name,)), None
                parts.append(part)
            elif name == "pkt_data":
                part, content = raw, None
            elif name in CHANGES:
                part.changes = (*part.changes, CHANGES[name])
            elif name == "content":
                content = Content(value)
                part.checks.append(content)
            elif content is not None and self._changes(content, name, value):
                pass
            elif name == "pcre":
                place, check = self._regex(value)
                if place in (None, part.names[0]):
                    part.checks.append(check)
                else:
                    parts.append(Part((place,), checks=[check]))
            elif name in CHECKS:
                part.checks.append(CHECKS[name](value))
            elif name == "urilen":
                size, _, how = value.partition(",")
                parts.append(Part(("http.uri.raw" if how.strip() == "raw" else "http.uri",), checks=[Size(size)]))
            elif name == "dsize":
                raw.checks.insert(0, Size(value))
                packets = True
            elif name == "flow":
                packets |= self._flow(rule, value)
            else:
                self._about(rule, name, value)
        # A place that is counted from the beginning can also mean the beginning of a packet
        rule.counted = any(
            one.starts or one.depth is not None or one.offset != 0
            if isinstance(one, Content)
            else isinstance(one, Regex) and one.text.startswith("^")
            for one in raw.checks
            if not one.relative
        )
        raw.names = where or ((PACKET,) if packets else (PAYLOAD, PACKET) if rule.counted or rule.sizes else (PAYLOAD,))
        rule.parts = [one for one in parts if one.checks]
        names = {name for one in rule.parts for name in one.names}
        if rule.back is None and (names & REQUEST or names & ANSWER):
            rule.back = not names & REQUEST

    @staticmethod
    def _changes(content: Content, name: str, value: str) -> bool:
        """The words after a content that say more about it."""
        if name == "nocase":
            content.nocase = True
        elif name == "startswith":
            content.starts = True
        elif name == "endswith":
            content.ends = True
        elif name == "fast_pattern":
            begin, comma, many = value.partition(",")
            content.fast = (int(begin), int(begin) + int(many)) if comma else (0, 0)
        elif name in ("offset", "depth"):
            setattr(content, name, numeral(value))
        elif name in ("distance", "within"):
            setattr(content, name, numeral(value))
            content.relative = True
        else:
            return False
        return True

    @staticmethod
    def _regex(value: str) -> tuple[str | None, Regex]:
        negated, text = value.startswith("!"), value.removeprefix("!").strip().removeprefix('"').removesuffix('"')
        begin, end = text.find("/"), text.rfind("/")
        if begin < 0 or end <= begin:
            raise NotSupported("pcre")
        flags = text[end + 1 :]
        place = next((LETTERS[letter] for letter in flags if letter in LETTERS), None)
        return place, Regex(text[begin + 1 : end], negated, flags)

    @staticmethod
    def _flow(rule: Rule, value: str) -> bool:
        """Which side, and whether only single packets count."""
        packets = False
        for word in (word.strip() for word in value.split(",")):
            if word in ("to_client", "from_server", "to_server", "from_client"):
                rule.back = word in ("to_client", "from_server")
            elif word == "established":
                rule.established = True
            elif word == "no_stream":
                packets = True
            elif word not in ("stateless", "only_stream", "no_frag"):
                raise NotSupported("flow " + word)
        return packets

    @staticmethod
    def _about(rule: Rule, name: str, value: str) -> None:
        words = [word.strip() for word in value.split(",")]
        if name == "msg":
            rule.message = value.strip('"').replace("\\", "")
        elif name == "sid":
            rule.sid = int(value)
        elif name == "classtype":
            rule.kind = value
        elif name == "reference":
            rule.references.append(value)
        elif name == "metadata":
            rule.metadata += value + ","
        elif name == "flowbits" and words[0] != "noalert":
            rule.bits.append((words[0], tuple(bit.strip() for bit in words[1].split("|"))))
        elif name == "xbits" and words[0] != "noalert":
            said = dict(word.split(None, 1) for word in words[2:])
            rule.marks.append((words[0], words[1], said.get("track", "ip_pair"), int(said.get("expire", 30))))
        elif name in ("noalert", "flowbits", "xbits"):
            rule.silent = True
        elif name in ("threshold", "detection_filter"):
            said = dict(word.split(None, 1) for word in words if word)
            kind = said.get("type", "filter").strip()
            if "seconds" not in said or kind not in ("limit", "threshold", "both", "filter"):
                raise NotSupported("threshold")
            rule.often = Often(
                kind, said.get("track", "by_src").strip(), int(said.get("count", 1)), int(said["seconds"])
            )
        elif name == "stream_size":
            if words[0] not in ("client", "server", "both", "either"):
                raise NotSupported("stream_size")
            rule.sizes.append((words[0], comparison("".join(words[1:]))))
        elif name == "flags" and value.replace(" ", "").split(",")[0] == "S" and not rule.back:
            rule.back = False  # it is only about the greeting, so every new call counts
        elif name == "app-layer-protocol" and value.removeprefix("!") in SPOKEN:
            rule.spoken.append((value.removeprefix("!"), not value.startswith("!")))
        elif name == "stream-event" and value in EVENTS:
            rule.event = value
        elif name not in IGNORED:
            raise NotSupported(name)
