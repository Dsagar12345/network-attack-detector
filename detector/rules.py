"""Looks for attacks that are already known, with tens of thousands of rules at once.

Checking every rule for every message would take forever. So the rarest word of each rule goes into
one big search that looks for all of them at the same time. Only the few rules whose word was found
are then checked exactly. language.py knows how a single rule is written and checked.
"""

import operator
import pathlib
import time
from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass, field

from ahocorasick_rs import BytesAhoCorasick

from .connections import Connection
from .language import LONGEST, PAYLOAD, SAME, NotSupported, Reader, Rule
from .text import Change, Exchange, Message

BUDGET = 0.2  # seconds for one message. After that it is given up, so that nobody can bring this to a halt
SLOW = LONGEST * 0.9  # so many seconds are too long for one rule. A little less, because clocks aren't exact
STRIKES = 5  # if a rule was too slow so many times, somebody is using it to do that. Then it is switched off
MOST = 200_000  # so many counters are kept
ORDER = operator.attrgetter("order")
Searches = tuple[list[Rule], list[tuple[tuple[Change, ...], BytesAhoCorasick, list[list[Rule]]]]]


@dataclass(slots=True)
class Finding:
    """A rule that was true."""

    rule: Rule
    connection: Connection
    time: float
    back: bool
    about: str  # the words that it was about, for people
    exchange: Exchange | None  # and the whole question and answer, if it was about a website
    trick: str = ""  # the words that made the rule true, if the address of the page doesn't show them
    sure: bool = True  # that it belongs to this connection. Several attacks can have the same consequence


@dataclass(slots=True)
class Talk:
    """Who talks with whom?"""

    source: bytes
    source_port: int
    target: bytes
    port: int
    time: float
    udp: bool = False
    established: bool = True
    bits: set[str] = field(default_factory=set)  # the marks that rules have left on this connection
    found: set[tuple[int, bool]] = field(default_factory=set)  # rules that were true for all that a side has said
    maybe: dict[tuple[int, bool], Rule] = field(default_factory=dict)  # and those whose word was there
    places: dict[tuple[int, bool], bool] = field(default_factory=dict)  # which rules are about these two computers


class Rules:
    """All rules together. Give them a message, and they say which of them are true for it."""

    def __init__(self, variables: dict[str, str] | None = None) -> None:
        self.variables, self.reader = variables, Reader(variables)
        self.paths: tuple[pathlib.Path, ...] = ()
        self.files: dict[pathlib.Path, float] = {}
        self.all: dict[int, Rule] = {}
        self.unusable: Counter[str] = Counter()  # why some rules can't be used here
        self.given_up = self.too_slow = 0  # so many messages, and so many rules
        self.strikes: Counter[int] = Counter()
        self.paused: list[Rule] = []
        self.longest = 0  # the longest word that the big search looks for in a payload
        self.events: dict[str, list[Rule]] = {}
        # Part of a message -> the rules that look for a word there: how the part is changed, the word, and the rule.
        # An empty word means that there is none for the big search
        self.words: dict[str, list[tuple[tuple[Change, ...], bytes, Rule]]] = {}
        self.searches: dict[tuple[str, str, bool, bool], Searches] = {}
        self.lists: dict[tuple[int, int], dict[int, list[Rule]]] = {}  # rules that only name addresses
        self.everywhere: list[Rule] = []  # rules that name neither words nor addresses
        self.counts: dict[tuple, tuple[float, int]] = {}  # for "so many times in so many seconds"
        self.marks: dict[tuple, float] = {}

    def add(self, text: Iterable[str]) -> int:
        """Reads rules, one in each line. Returns how many of them can be used."""
        before = len(self.all)
        for line in text:
            if (line := line.strip()) and not line.startswith("#"):
                try:
                    rule = self.reader.rule(line)
                    self.all[rule.sid] = rule
                except NotSupported as reason:
                    self.unusable[str(reason)] += 1
                except (ValueError, IndexError):
                    self.unusable["broken"] += 1
        return len(self.all) - before

    def load(self, *paths: pathlib.Path) -> "Rules":
        """Reads files, or all files in a folder. A folder that doesn't exist may come later."""
        self.paths, self.files = paths, self.find(paths)
        for file in self.files:
            with open(file, encoding="utf-8", errors="replace") as text:
                self.add(text)
        self.prepare()
        return self

    @staticmethod
    def find(paths: Iterable[pathlib.Path]) -> dict[pathlib.Path, float]:
        """The files, and when each was written."""
        files = [file for path in paths for file in ([path] if path.is_file() else sorted(path.rglob("*.rules")))]
        return {file: file.stat().st_mtime for file in files}

    def changed(self) -> bool:
        return self.find(self.paths) != self.files

    def prepare(self) -> None:
        """Sorts the rules by the fastest way to find out if they could be true."""
        self.words, self.searches, self.lists, self.everywhere, self.events = {}, {}, {}, [], {}
        for rule in self.all.values():
            if rule.event:
                self.events.setdefault(rule.event, []).append(rule)
            elif not rule.parts:
                self._list(rule)
            elif found := rule.word():
                part, word = found
                changes = tuple(change for change in part.changes if change not in SAME)
                if PAYLOAD in part.names:
                    self.longest = max(self.longest, len(word))
                for name in part.names:
                    self.words.setdefault(name, []).append((changes, word, rule))
            else:
                for name in rule.parts[0].names:
                    self.words.setdefault(name, []).append(((), b"", rule))

    def _search(self, name: str, protocol: str, back: bool, udp: bool) -> "Searches":
        """The big searches for one part of one kind of message. They are made when they are first needed."""
        wordless, words = list[Rule](), dict[tuple[Change, ...], dict[bytes, list[Rule]]]()
        for changes, word, rule in self.words.get(name, ()):
            if not rule.fits(protocol, back, udp):
                continue
            if word:
                words.setdefault(changes, {}).setdefault(word, []).append(rule)
            else:
                wordless.append(rule)
        return wordless, [
            (changes, BytesAhoCorasick(list(some)), list(some.values())) for changes, some in words.items()
        ]

    def _list(self, rule: Rule) -> None:
        for who in (rule.source, rule.target):
            if who.exact:
                for size, nets in who.yes.items():
                    table = self.lists.setdefault(size, {})
                    for net in nets:
                        table.setdefault(net, []).append(rule)
                return
        self.everywhere.append(rule)

    def about(self, talk: Talk) -> list[Rule]:
        """The rules that are only about who talks with whom, like lists of known attackers.

        "From a bad address to us" also means that one of us calls it, because then it answers. But "from
        us to a bad address" doesn't mean that it calls us.
        """
        found = dict.fromkeys(self.everywhere)
        for address in (talk.source, talk.target):
            number, bits = int.from_bytes(address), len(address) * 8
            for (size, prefix), nets in self.lists.items():
                if size == bits:
                    for rule in nets.get(number >> (bits - prefix), ()):
                        found[rule] = None
        calls = {rule.sid: rule for rule in found if rule.fits("", False, talk.udp)}
        answers = {rule.sid: rule for rule in found if rule.source.exact and rule.fits("", True, talk.udp)}
        return self._true(calls, Message("", False), talk) + self._true(answers, Message("", True), talk)

    def event(self, name: str, talk: Talk) -> list[Rule]:
        """The rules about something odd in the connection itself."""
        found = {rule.sid: rule for rule in self.events.get(name, ()) if rule.fits("", False, talk.udp)}
        return self._true(found, Message("", False), talk)

    def check(self, message: Message, talk: Talk) -> list[Rule]:
        """The rules that are true for this message."""
        found: dict[int, Rule] = {}
        for name in message.parts:
            if name not in self.words:
                continue
            kind = name, message.protocol, message.back, talk.udp
            if not (searches := self.searches.get(kind)):
                searches = self.searches[kind] = self._search(*kind)
            wordless, big = searches
            for rule in wordless:
                found[rule.sid] = rule
            for changes, search, rules in big:
                for piece in message.pieces(name, changes):
                    text = piece.low
                    if message.old and not changes:  # the rest was searched the last time
                        text = text[max(message.old - self.longest, 0) :]
                    for which in {which for which, _, _ in search.find_matches_as_indexes(text, overlapping=True)}:
                        for rule in rules[which]:
                            found[rule.sid] = rule
        if PAYLOAD in message.parts:  # the word was there before, and now there may be the rest
            for (sid, back), rule in talk.maybe.items():
                if back == message.back and rule.fits(message.protocol, back, talk.udp):
                    found[sid] = rule
            talk.maybe |= {
                (sid, message.back): rule for sid, rule in found.items() if (sid, message.back) not in talk.maybe
            }
        return self._true(found, message, talk) if found else []

    def _true(self, found: dict[int, Rule], message: Message, talk: Talk) -> list[Rule]:
        """Checks these rules exactly. Those that leave marks come first, and those that look for them last."""
        matches, whole, work = list[Rule](), PAYLOAD in message.parts, time.thread_time()
        now = time.perf_counter()
        until = now + BUDGET
        for rule in sorted(found.values(), key=ORDER) if len(found) > 1 else found.values():
            if whole and (rule.sid, message.back) in talk.found:
                continue
            true = self.true(rule, message, talk)
            before, now = now, time.perf_counter()
            if now - before > SLOW:
                before, work = work, time.thread_time()
                if work - before > SLOW / 2:  # other programs didn't cause it. On Windows, this clock is very rough
                    self.strike(rule)
            if true:
                if whole:
                    talk.found.add((rule.sid, message.back))
                self.leave_marks(rule, message, talk)
                if not rule.silent and self.often(rule, message, talk):
                    matches.append(rule)
            if now > until:
                self.given_up += 1
                break
        return matches

    def strike(self, rule: Rule) -> None:
        """This rule took too long. Once can be bad luck, but an attacker could also choose words that do that.

        So after a few times, it has a break until forget() is called, which is once an hour.
        """
        self.strikes[rule.sid] += 1
        if self.strikes[rule.sid] == STRIKES:
            rule.usable = False
            self.paused.append(rule)
            self.too_slow += 1

    def true(self, rule: Rule, message: Message, talk: Talk) -> bool:
        try:
            return rule.usable and self.fits(rule, message, talk) and all(part.true_for(message) for part in rule.parts)
        except NotSupported as reason:  # its regular expression turns out to be impossible
            self.unusable[str(reason).split(":")[0]] += 1
            rule.usable = False
            return False

    def fits(self, rule: Rule, message: Message, talk: Talk) -> bool:
        """Is the rule about these two computers, and does the message have what it asks for?"""
        one, two = (talk.source, talk.source_port), (talk.target, talk.port)
        if message.back:
            one, two = two, one
        there = talk.places.get((rule.place, message.back))
        if there is None:  # thousands of rules are about the same places
            there = self.between(rule, one, two) or (rule.both_ways and self.between(rule, two, one))
            talk.places[rule.place, message.back] = there
        if not there or (rule.established and not talk.established):
            return False
        if rule.counted and not message.first and PAYLOAD in message.parts:
            return False
        names = message.names()
        if not rule.needs <= names or not all(any(name in names for name in some) for some in rule.either):
            return False
        for who, test in rule.sizes:
            client, server = (test(size + 1) for size in message.said)  # Suricata counts the greeting, too
            if not {"client": client, "server": server, "both": client and server}.get(who, client or server):
                return False
        for what, bits in rule.bits:
            if what in ("isset", "isnotset") and any(bit in talk.bits for bit in bits) != (what == "isset"):
                return False
        for what, name, track, _ in rule.marks:
            there = self.marks.get(key(track, name, one[0], two[0]), 0) > talk.time
            if what in ("isset", "isnotset") and there != (what == "isset"):
                return False
        return True

    @staticmethod
    def between(rule: Rule, one: tuple[bytes, int], two: tuple[bytes, int]) -> bool:
        return (
            rule.target_ports.has(two[1])
            and rule.source_ports.has(one[1])
            and rule.target.has(two[0])
            and rule.source.has(one[0])
        )

    def leave_marks(self, rule: Rule, message: Message, talk: Talk) -> None:
        for what, bits in rule.bits:
            if what == "set":
                talk.bits.update(bits)
            elif what == "unset":
                talk.bits.difference_update(bits)
            elif what == "toggle":
                talk.bits.symmetric_difference_update(bits)
        source, target = (talk.target, talk.source) if message.back else (talk.source, talk.target)
        for what, name, track, seconds in rule.marks:
            if what == "set":
                self.marks[key(track, name, source, target)] = talk.time + seconds
            elif what == "unset":
                self.marks.pop(key(track, name, source, target), None)
        if len(self.marks) > MOST:
            self.forget(talk.time)

    def often(self, rule: Rule, message: Message, talk: Talk) -> bool:
        """Did it happen often enough, or not too often, for an alert?"""
        often = rule.often
        if not often:
            return True
        source, target = (talk.target, talk.source) if message.back else (talk.source, talk.target)
        place = key(often.by, rule.sid, source, target)
        begin, many = self.counts.get(place, (talk.time, 0))
        if talk.time - begin > often.seconds:
            begin, many = talk.time, 0
        many += 1
        if often.kind == "threshold" and many >= often.count:
            self.counts.pop(place, None)
            return True
        self.counts[place] = begin, many
        if len(self.counts) > MOST:
            self.forget(talk.time)
        if often.kind == "limit":
            return many <= often.count
        return many == often.count if often.kind == "both" else often.kind == "filter" and many > often.count

    def forget(self, now: float) -> None:
        """Drops what is too old to matter, or the older half if there is too much."""
        counts, marks = ([*all.items()][-MOST // 2 :] for all in (self.counts, self.marks))
        self.counts = {place: one for place, one in counts if one[0] > now - 86_400}
        self.marks = {place: until for place, until in marks if until > now}
        for rule in self.paused:
            rule.usable = True
        self.paused, self.strikes = [], Counter()

    def start_over(self) -> None:
        self.counts, self.marks = {}, {}


def key(track: str, name: object, source: bytes, target: bytes) -> tuple:
    """For whom is it counted?"""
    if track in ("ip_src", "by_src"):
        return name, source
    if track in ("ip_dst", "by_dst"):
        return name, target
    return (name,) if track == "by_rule" else (name, *sorted((source, target)))
