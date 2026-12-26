"""Somebody who knows this detector tries to hide from it, or to stop it.

The old tricks are from Ptacek and Newsham, who described in 1998 how a detector can be made to read
something else than the server: https://apps.dtic.mil/sti/citations/ADA391565
"""

import random
import time

import pytest
from handmade import ACK, CLIENT, PSH, SERVER, SYN, frame, speak

from detector import connections
from detector.connections import Meter
from detector.listener import Listener
from detector.rules import Rules
from detector.watch import RULES

APACHE = b"GET /cgi-bin/.%2e/.%2e/.%2e/etc/passwd HTTP/1.1\r\nHost: server\r\n\r\n"
HARMLESS = b"GET /cgi-bin/time?format=long&zone=kolkata HTTP/1.1\r\nHost: server\r\n\r\n"[: len(APACHE)]
TWINS = "There are two versions of the same words"


@pytest.fixture(scope="module")
def rules():
    return Rules().load(RULES)


def notice(rules, packets, step=1.0):
    """What the rules find in these packets, if they are asked once a second."""
    rules.start_over()
    meter, listener, found, turn = Meter(listens=True), Listener(rules), [], 0.0
    for when, data in packets:
        meter.add(when, data, len(data))
        if meter.now >= turn or meter.urgent:
            found += listener.listen(*meter.heard())
            meter.finished()
            turn = meter.now + step
    meter.finished(everything=True)
    found += listener.listen(*meter.heard())
    assert listener.failed == 0
    return [finding.rule.message for finding in found], meter


def attack(words):
    return any("CVE-2021-41773" in one for one in words)


def pieces(packet, size):
    """One packet as the network splits it if it is too big."""
    head, body = packet[:34], packet[34:]
    out = []
    for at in range(0, len(body), size):
        part, more = body[at : at + size], at + size < len(body)
        ip = bytearray(head[14:])
        ip[2:4] = (20 + len(part)).to_bytes(2)
        ip[6:8] = (at // 8 | (0x2000 if more else 0)).to_bytes(2)
        out.append(head[:14] + bytes(ip) + part)
    return out


def test_one_letter_in_each_packet(rules):
    assert attack(notice(rules, speak([(False, APACHE)], size=1))[0])


def test_packets_in_any_order(rules):
    packets = speak([(False, APACHE)], size=5)
    middle = packets[3:-3]
    random.Random(1).shuffle(middle)
    shuffled = [data for _, data in packets[:3] + middle + packets[-3:]]
    assert attack(notice(rules, [(1000 + i / 1000, data) for i, data in enumerate(shuffled)])[0])


@pytest.mark.parametrize("backwards", [False, True])
def test_packets_in_pieces(rules, backwards):
    packets = []
    for when, data in speak([(False, APACHE)]):
        some = pieces(data, 16) if len(data) > 100 else [data]
        packets += [(when, one) for one in (reversed(some) if backwards else some)]
    assert attack(notice(rules, packets)[0])


def test_two_versions_of_the_same_words(rules):
    """The first one is for the detector. The server throws it away, for example because its checksum is wrong."""
    packets = speak([(False, HARMLESS)])
    at = next(i for i, (_, data) in enumerate(packets) if HARMLESS in data)
    when, data = packets[at]
    packets.insert(at + 1, (when + 0.0002, data.replace(HARMLESS, APACHE)))
    found, _ = notice(rules, packets)
    assert TWINS in found and attack(found), "the detector reads both"


def test_two_versions_in_a_language_that_it_does_not_know(rules):
    made = Rules()
    made.add(['alert tcp any any -> any any (msg:"found"; content:"open the door now"; sid:1;)'])
    made.prepare()
    packets = speak([(False, b"xx please leave the door as it is"), (True, b"ok" * 40)], port=4444)
    when, data = packets[3]
    other = data.replace(b"xx please leave the door as it is", b"xx please open the door now......")
    assert notice(made, packets)[0] == []
    assert notice(made, [*packets[:4], (when + 0.0001, other), *packets[4:]])[0] == ["found"]


def test_the_same_words_twice_are_normal(rules):
    packets = speak([(False, HARMLESS)], size=20)
    late = [(when + 0.0005, data[:-1] + bytes([data[-1]])) for when, data in packets[3:9]]
    assert notice(rules, sorted(packets + late))[0] == []


def test_a_forged_sender(rules):
    """Anybody can write any address on a packet. But without seeing the answer, nobody can go on with the talk."""
    begin = [(1000.0, frame(flags=SYN, number=1000))]
    hello = {"source": SERVER, "target": CLIENT, "source_port": 80, "port": 50000}
    accepted = [*begin, (1000.1, frame(flags=SYN | ACK, number=3_000_000_000, got=1001, **hello))]
    words = {"flags": ACK | PSH, "number": 1001, "data": APACHE}
    assert notice(rules, [*begin, (1000.2, frame(got=1, **words))])[0] == []
    found, meter = notice(rules, [*accepted, (1000.2, frame(got=1, **words))])
    assert (found, meter.forged) == ([], 1)
    assert attack(notice(rules, [*accepted, (1000.2, frame(got=3_000_000_001, **words))])[0])


def trickle(first, more, count=30, rounds=20):
    """Many connections that send a lot, and then a few bytes every second."""
    packets, number = [], {}
    for one in range(count):
        about, when = {"source_port": 10_000 + one}, 1000 + one / 1000
        back = {"source": SERVER, "target": CLIENT, "source_port": 80, "port": 10_000 + one}
        packets += [(when, frame(flags=SYN, number=999, **about))]
        packets += [(when, frame(flags=SYN | ACK, number=4999, got=1000, **back))]
        for at in range(0, len(first), 1400):
            packets.append((when, frame(flags=ACK, number=1000 + at, got=5000, data=first[at : at + 1400], **about)))
        number[one] = 1000 + len(first)
    for turn in range(rounds):
        for one in range(count):
            data = frame(flags=ACK, number=number[one], got=5000, source_port=10_000 + one, data=more)
            packets.append((1002 + turn + one / 1000, data))
            number[one] += len(more)
    return packets


POST = b"POST /a HTTP/1.1\r\nHost: a\r\n"
SLOW = {
    "chunks": (POST + b"Transfer-Encoding: chunked\r\n\r\n" + b"1\r\na\r\n" * 20_000, b"1\r\na\r\n"),
    "headers": (POST + b"a: b\r\n" * 20_000, b"a: b\r\n"),
    "a long body": (POST + b"Content-Length: 9000000\r\n\r\n" + b"a" * 120_000, b"a"),
    "empty records": (b"\x16\x03\x01\0\0" * 24_000, b"\x16\x03\x01\0\0"),
    "tiny records": (b"\x16\x03\x01\0\1\0" * 20_000, b"\x16\x03\x01\0\1\0"),
    "nothing known": (b"\x01hello world 220 \n" * 7_000, b"a"),
    "blank lines": (b"GET / HTTP/1.1\r\n\r\n" + b"\r\n" * 60_000, b"\r\n"),
}


@pytest.mark.parametrize("trick", SLOW)
def test_nobody_can_keep_it_busy_with_a_few_bytes(rules, trick):
    packets = trickle(*SLOW[trick])
    begin = time.process_time()
    notice(rules, packets)
    assert time.process_time() - begin < 3, "each of these took up to half a minute before"


def test_garbage_in_tiny_packets(rules):
    packets = speak([(False, b"GET / HTTP/1.1\r\nHost: a\r\n\r\n"), (False, b"AAA " * 40_000)], size=4)
    begin = time.process_time()
    notice(rules, packets)
    assert time.process_time() - begin < 5


def test_unfinished_sentences_dont_fill_the_memory(rules, monkeypatch):
    """Whoever opens thousands of connections and says nothing to the end loses them. A short attack is still heard."""
    monkeypatch.setattr(connections, "MOST_TEXT", 1_000_000)
    first = POST + b"Content-Length: 9000000\r\n\r\n" + b"a" * 60_000
    packets = trickle(first, b"a", count=100, rounds=1)
    attack_now = speak([(False, APACHE)], begin=1000.05, source_port=9)
    found, meter = notice(rules, sorted(packets + attack_now, key=lambda packet: packet[0]))
    assert attack(found)
    assert meter.held < 1_100_000 and meter.unheard > 50


def test_late_packets_count_as_memory(rules):
    meter = Meter(listens=True)
    for i in range(100):
        meter.add(1000.0, data := frame(number=5000 + i * 2000, data=b"a" * 1000), len(data))
    (connection,) = meter.table.values()
    assert 0 < connection.text.size() <= 100_000 and meter.held >= connection.text.size()


@pytest.mark.parametrize("step", [1e-9, 1 / 64], ids=["exact clock", "rough clock of Windows"])
def test_a_rule_that_is_used_against_the_detector_gets_a_break(monkeypatch, step):
    exact = time.thread_time
    monkeypatch.setattr(time, "thread_time", lambda: exact() // step * step)
    slow = r'alert tcp any any -> any any (msg:"slow"; content:"start"; pcre:"/start(?:a|aa)+$/"; sid:1;)'
    good = 'alert tcp any any -> any any (msg:"good"; content:"/etc/passwd"; sid:2;)'
    made = Rules()
    made.add([slow, good])
    made.prepare()
    packets = []
    for i in range(20):
        packets += speak([(False, b"start" + b"a" * 400 + b"!" + b" /etc/passwd")], 1000 + i * 2, source_port=100 + i)
    begin = time.process_time()
    found, _ = notice(made, packets)
    assert found.count("good") == 20
    assert made.too_slow == 1 and not made.all[1].usable
    assert time.process_time() - begin < 3
    made.forget(2000)
    assert made.all[1].usable


def test_counters_dont_fill_the_memory(monkeypatch):
    monkeypatch.setattr("detector.rules.MOST", 1000)
    made = Rules()
    often = "threshold:type both, track by_src, count 5, seconds 60;"
    made.add([f'alert tcp any any -> any any (msg:"x"; flags:S; {often} sid:1;)'])
    made.prepare()
    for i in range(5000):
        begin = [(1000 + i / 1000, frame(source=f"10.{i >> 8}.{i & 255}.1", flags=SYN))]
        meter = Meter(listens=True)
        for when, data in begin:
            meter.add(when, data, len(data))
        Listener(made).listen(*meter.heard())
    assert len(made.counts) <= 1000
