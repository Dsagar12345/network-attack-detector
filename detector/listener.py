"""Listens to what is said on the network, and asks the rules about it."""

from collections.abc import Iterable, Iterator
from dataclasses import dataclass

from .connections import UDP, Connection
from .language import Rule
from .rules import Rules, Talk
from .text import Exchange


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


class Listener:
    def __init__(self, rules: Rules) -> None:
        self.rules, self.failed = rules, 0

    def listen(self, new: Iterable[Connection], heard: Iterable[tuple[Connection, bool]]) -> list[Finding]:
        """Checks who talks with whom in the new connections, and what is new in the others.

        The second value of "heard" says whether a connection is over.
        """
        findings = []
        for connection in new:
            findings += [
                Finding(rule, connection, connection.last, False, "", None)
                for rule in self.rules.about(talk(connection))
            ]
        for connection, over in heard:
            try:
                findings += self.read(connection, over)
            except Exception:  # noqa: BLE001 - an attacker chose these words, and must not be able to stop the sensor
                self.failed += 1
                connection.text = None
        return findings

    def read(self, connection: Connection, over: bool) -> Iterator[Finding]:
        text, about = connection.text, talk(connection)
        if text is None:
            return
        about.bits, about.found, about.maybe = text.bits, text.found, text.maybe
        if (text.client.twisted or text.server.twisted) and not text.told:
            text.told = True
            for rule in self.rules.event("reassembly_overlap_different_data", about):
                yield Finding(rule, connection, connection.last, False, "", None)
        for message in text.messages(over):
            if about.udp:
                about.established = all(message.said)
            for rule in self.rules.check(message, about):
                trick = "" if message.back else rule.trick(message)  # an answer may have secrets, so it isn't kept
                yield Finding(rule, connection, connection.last, message.back, message.about, message.exchange, trick)


def talk(connection: Connection) -> Talk:
    """A TCP connection doesn't count as established if the server has never accepted it."""
    c, (client, server) = connection, connection.begins
    established = client is None or server is not None
    return Talk(c.source, c.source_port, c.target, c.port, c.last, c.protocol == UDP, established)
