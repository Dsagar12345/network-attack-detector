"""Looks for attacks that are already known, with tens of thousands of rules at once.

Checking every rule for every message would take forever. So the rarest word of each rule goes into
one big search that looks for all of them at the same time. Only the few rules whose word was found
are then checked exactly. language.py knows how a single rule is written and checked.
"""

import pathlib
import time
from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass, field

from ahocorasick_rs import BytesAhoCorasick

from .language import LONGEST, PAYLOAD, SAME, NotSupported, Reader, Rule
from .text import Change, Message

BUDGET = 0.2  # seconds for one message. After that it is given up, so that nobody can bring this to a halt
STRIKES = 5  # if a rule was too slow so many times, somebody is using it to do that. Then it is switched off
MOST = 200_000  # so many counters are kept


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
        # Part of a message -> its big searches, and rules without a word for them
        self.searches: dict[str, list[tuple[tuple[Change, ...], BytesAhoCorasick, list[list[Rule]]]]] = {}
        self.wordless: dict[str, list[Rule]] = {}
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
        words: dict[tuple[str, tuple[Change, ...]], dict[bytes, list[Rule]]] = {}
        self.searches, self.wordless, self.lists, self.everywhere, self.events = {}, {}, {}, [], {}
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
                    words.setdefault((name, changes), {}).setdefault(word, []).append(rule)
            else:
                for name in rule.parts[0].names:
                    self.wordless.setdefault(name, []).append(rule)
        for (name, changes), some in words.items():
            search = BytesAhoCorasick(list(some))
            self.searches.setdefault(name, []).append((changes, search, list(some.values())))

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
        found = {rule.sid: rule for rule in self.everywhere}
        for address in (talk.source, talk.target):
            number, bits = int.from_bytes(address), len(address) * 8
            for (size, prefix), nets in self.lists.items():
                if size == bits:
                    for rule in nets.get(number >> (bits - prefix), ()):
                        found[rule.sid] = rule
        if not found:
            return []
        answers = {sid: rule for sid, rule in found.items() if rule.source.exact}
        return self._true(found, Message("", False), talk) + self._true(answers, Message("", True), talk)

    def event(self, name: str, talk: Talk) -> list[Rule]:
        """The rules about something odd in the connection itself."""
        return self._true({rule.sid: rule for rule in self.events.get(name, ())}, Message("", False), talk)

    def check(self, message: Message, talk: Talk) -> list[Rule]:
        """The rules that are true for this message."""
        found: dict[int, Rule] = {}
        for name in message.parts:
            for changes, search, rules in self.searches.get(name, ()):
                for piece in message.pieces(name, changes):
                    text = piece.low
                    if message.old and not changes:  # the rest was searched the last time
                        text = text[max(message.old - self.longest, 0) :]
                    for which in {which for which, _, _ in search.find_matches_as_indexes(text, overlapping=True)}:
                        for rule in rules[which]:
                            found[rule.sid] = rule
            for rule in self.wordless.get(name, ()):
                found[rule.sid] = rule
        if PAYLOAD in message.parts:  # the word was there before, and now there may be the rest
            found |= {sid: rule for (sid, back), rule in talk.maybe.items() if back == message.back}
            talk.maybe |= {
                (sid, message.back): rule for sid, rule in found.items() if (sid, message.back) not in talk.maybe
            }
        return self._true(found, message, talk) if found else []

    def _true(self, found: dict[int, Rule], message: Message, talk: Talk) -> list[Rule]:
        """Checks these rules exactly. Those that leave marks come first, and those that look for them last."""
        matches, whole, work = list[Rule](), PAYLOAD in message.parts, time.thread_time()
        now = time.monotonic()
        until = now + BUDGET
        for rule in sorted(found.values(), key=lambda rule: rule.order):
            if whole and (rule.sid, message.back) in talk.found:
                continue
            true = self.true(rule, message, talk)
            before, now = now, time.monotonic()
            if now - before > LONGEST and time.thread_time() - work > LONGEST:  # and not only because of other programs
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
        """Is the rule about this kind of connection, and about this side of it?"""
        if rule.back is not None and rule.back != message.back:
            return False
        if rule.protocol not in ("ip", message.protocol) and rule.protocol != ("udp" if talk.udp else "tcp"):
            return False
        if rule.established and not talk.established:
            return False
        if rule.counted and not message.first and PAYLOAD in message.parts:
            return False
        if not all(any(message.has(name) for name in part.names) for part in rule.parts):
            return False
        one, two = (talk.source, talk.source_port), (talk.target, talk.port)
        if message.back:
            one, two = two, one
        if not self.between(rule, one, two) and not (rule.both_ways and self.between(rule, two, one)):
            return False
        for who, test in rule.sizes:
            client, server = (test(size + 1) for size in message.said)  # Suricata counts the greeting, too
            if not {"client": client, "server": server, "both": client and server}.get(who, client or server):
                return False
        if any((message.protocol == language) != yes for language, yes in rule.spoken):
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
