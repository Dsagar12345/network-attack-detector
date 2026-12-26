"""Reading what is said: does it put the words together correctly, whatever an attacker does?"""

import gzip
import random
import time

import pytest
from handmade import CLIENT, SERVER, frame, speak
from hypothesis import given, settings
from hypothesis import strategies as st

from detector.connections import Meter
from detector.text import MOST, Side, Text, client_hello, dns, normal_uri, recognise, tls, uploads


def heard(packets, everything=True):
    """All messages in these packets."""
    meter = Meter(listens=True)
    for when, data in packets:
        meter.add(when, data, len(data))
    meter.finished(everything)
    _, news = meter.heard()
    return [message for connection, over in news for message in connection.text.messages(over)]


def web(words, **about):
    return [message for message in heard(speak(words, **about)) if message.about]


QUESTION = b"GET /prices?x=1 HTTP/1.1\r\nHost: Shop.example:8080\r\nUser-Agent: Test\r\nCookie: a=1\r\n\r\n"
ANSWER = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nServer: Test\r\n\r\nhello"


def test_question_and_answer():
    question, answer = web([(False, QUESTION), (True, ANSWER)])
    assert question.parts["http.method"] == [b"GET"]
    assert question.parts["http.uri"] == [b"/prices?x=1"]
    assert question.parts["http.host"] == [b"shop.example"]
    assert question.parts["http.cookie"] == [b"a=1"]
    assert b"Cookie" not in question.parts["http.header"][0]
    assert b"\r\nCookie\r\n" in question.parts["http.header_names"][0]
    assert answer.parts["http.stat_code"] == [b"200"]
    assert answer.parts["http.response_body"] == [b"hello"]
    assert question.exchange is answer.exchange
    assert question.exchange.request == "GET /prices?x=1 at Shop.example:8080"
    assert question.exchange.answer == "200 OK"


def test_every_size_of_packets_gives_the_same():
    whole = [(False, QUESTION + QUESTION), (True, ANSWER + ANSWER)]
    expected = [message.parts for message in web(whole)]
    assert len(expected) == 4
    for size in (1, 2, 3, 7, 50, 90):
        assert [message.parts for message in web(whole, size=size)] == expected


@given(st.integers(0, 10**9), st.integers(0, 2**32 - 1))
def test_order_and_repetitions_do_not_matter(seed, begin):
    chance, text = random.Random(seed), bytes(range(256)) * 4
    pieces, at = [], 0
    while at < len(text):
        size = chance.randint(1, 60)
        pieces.append((at, text[at : at + size]))
        at += size
    mixed = pieces + chance.sample(pieces, len(pieces) // 3)
    for i in range(0, len(mixed) - 5, 5):
        part = mixed[i : i + 5]
        chance.shuffle(part)
        mixed[i : i + 5] = part
    side = Side()
    side.next = begin
    for place, piece in mixed:
        side.add((begin + place) & 0xFFFFFFFF, piece)
    assert bytes(side.data) == text


def test_a_missing_packet_does_not_stop_it():
    side = Side()
    side.next = 0
    for i in range(1, 100):  # the first packet never comes
        side.add(i * 10, b"0123456789")
    assert len(side.data) > 300


def test_answers_in_pieces_and_packed():
    page = b"<h1>secret</h1>" * 50
    packed = gzip.compress(page)
    pieces = b"".join(
        b"%x\r\n%s\r\n" % (len(packed[i : i + 20]), packed[i : i + 20]) for i in range(0, len(packed), 20)
    )
    head = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Encoding: gzip\r\n\r\n"
    answers = web([(False, QUESTION * 2), (True, head + pieces + b"0\r\n\r\n" + ANSWER)])[2:]
    assert [answer.parts["file.data"][0] for answer in answers] == [page, b"hello"]


def test_a_small_page_that_unpacks_to_gigabytes():
    bomb = gzip.compress(bytes(300_000_000), 9)
    head = b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: %d\r\n\r\n" % len(bomb)
    begin = time.perf_counter()
    answer = web([(False, QUESTION), (True, head + bomb[:100_000])])[1]
    assert len(answer.parts["file.data"][0]) <= 256 * 1024
    assert time.perf_counter() - begin < 2


def test_after_a_big_download_it_goes_on_reading():
    big = b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % (3 * MOST) + bytes(3 * MOST)
    meter, answers = Meter(listens=True), []
    for when, data in speak([(False, QUESTION * 2), (True, big + ANSWER)]):
        meter.add(when, data, len(data))
        if meter.urgent:
            answers += [m for c, over in meter.heard()[1] for m in c.text.messages(over) if "http.stat_code" in m.parts]
            assert meter.news == {}
    meter.finished(everything=True)
    answers += [m for c, over in meter.heard()[1] for m in c.text.messages(over) if "http.stat_code" in m.parts]
    assert [len(answer.parts["http.response_body"][0]) < 2 * MOST for answer in answers] == [True, True]
    assert answers[1].parts["http.response_body"] == [b"hello"]


def test_a_proxy_only_passes_on():
    words = [
        (False, b"CONNECT mail.example:443 HTTP/1.1\r\nHost: mail.example:443\r\n\r\n"),
        (True, b"HTTP/1.1 200 Connection established\r\n\r\n"),
        (False, HELLO),
    ]
    assert [message.about for message in web(words)] == [
        "CONNECT mail.example:443 at mail.example:443",
        "200 Connection established",
        "TLS to shop.example",
    ]


def test_uploads():
    kind = b"multipart/form-data; boundary=xx"
    field = b'--xx\r\nContent-Disposition: form-data; name="a"\r\n\r\n1\r\n'
    file = b'--xx\r\nContent-Disposition: form-data; name="f"; filename="x.php"\r\n\r\n<?php\r\n--xx--'
    assert uploads(field + file, kind) == [b"<?php"]
    assert uploads(b"a=1", b"application/x-www-form-urlencoded") == []


@pytest.mark.parametrize(
    ("raw", "normal"),
    [
        (b"/a/../b", b"/b"),
        (b"/cgi-bin/.%2e/%2e%2e/etc/passwd", b"/etc/passwd"),
        (b"/a//b/./c?x=%2e%2e%2f+1", b"/a/b/c?x=../+1"),
        (b"http://h.example/x", b"/x"),
        (b"/..", b"/"),
        (b"\\a\\b", b"/a/b"),
        (b"/%u002e%u002e/x", b"/x"),
        (b"*", b"*"),
        (b"", b"/"),
    ],
)
def test_tricks_that_hide_an_address(raw, normal):
    assert normal_uri(raw) == normal


@pytest.mark.parametrize(
    ("asks", "says", "language"),
    [
        (b"GET / HTTP/1.1\r\n", b"", "http"),
        (b"JUNK /x HTTP/1.1\r\n", b"", "http"),
        (b"USER anna\r\n", b"220 ready\r\n", "ftp"),
        (b"EHLO here\r\n", b"220 mail\r\n", "smtp"),
        (b"SSH-2.0-x\r\n", b"SSH-2.0-y\r\n", "ssh"),
        (b"OPTIONS sip:a@b SIP/2.0\r\n", b"SIP/2.0 200 OK and much more text, so that it is clear enough\r\n", "other"),
        (b"\0\0\0\x55\xffSMBr", b"", "smb"),
        (b"\x03\0\0\x13\x0e\xe0", b"", "rdp"),
        (b"abc", b"", ""),
    ],
)
def test_languages(asks, says, language):
    client, server = Side(), Side()
    client.data += asks
    server.data += says
    assert recognise(client, server) == language


# A question to DNS for www.example.com, and the answer. The answer's name points back to the question
ASKED = b"\x12\x34\x01\0\0\1\0\0\0\0\0\0\3www\7example\3com\0\0\1\0\1"
SAID = b"\x12\x34\x81\x80\0\1\0\1\0\0\0\0\3www\7example\3com\0\0\1\0\1\xc0\x0c\0\1\0\1\0\0\0\x3c\0\4\x01\x02\x03\x04"


def test_dns():
    assert dns(ASKED, False).parts["dns.query"] == [b"www.example.com"]
    answer = dns(SAID, True)
    assert answer.parts["dns.answer"] == [b"1.2.3.4"]
    assert answer.about == "A www.example.com: 1 answers"
    circle = ASKED[:12] + b"\xc0\x0c\0\1\0\1"
    assert dns(circle, False) is None
    packets = [
        (1.0, frame(protocol=17, port=53, data=ASKED)),
        (1.1, frame(SERVER, CLIENT, 53, 50000, 0, 0, 17, data=SAID)),
    ]
    assert [m.about for m in heard(packets) if m.about] == ["A www.example.com", "A www.example.com: 1 answers"]


# The example of https://github.com/FoxIO-LLC/ja4/blob/main/technical_details/JA4.md
CIPHERS = "1301 1302 1303 c02b c02f c02c c030 cca9 cca8 c013 c014 009c 009d 002f 0035"
SIGNATURES = "0403 0804 0401 0503 0805 0501 0806 0601"


def hello():
    def extension(kind, data):
        return kind.to_bytes(2) + len(data).to_bytes(2) + data

    name = b"shop.example"
    signatures = bytes.fromhex(SIGNATURES)
    more = [
        extension(0x1B, b"\2\0\2"), extension(0, (len(name) + 3).to_bytes(2) + b"\0" + len(name).to_bytes(2) + name),
        extension(0x33, b""), extension(0x10, b"\0\x03\x02h2"), extension(0x4469, b""), extension(0x17, b""),
        extension(0x2D, b""), extension(0x0D, len(signatures).to_bytes(2) + signatures), extension(5, b""),
        extension(0x23, b""), extension(0x12, b""), extension(0x2B, b"\4\x03\x04\x03\x03"),
        extension(0xFF01, b"\0"), extension(0x0B, b"\1\0"), extension(0x0A, b"\0\2\0\x1d"), extension(0x15, bytes(5)),
    ]  # fmt: skip
    ciphers = b"\x1a\x1a" + bytes.fromhex(CIPHERS)
    body = b"\x03\x03" + bytes(32) + b"\0" + len(ciphers).to_bytes(2) + ciphers + b"\1\0"
    more = extension(0x2A2A, b"") + b"".join(more)
    return body + len(more).to_bytes(2) + more


BODY = hello()
HELLO = b"\x16\x03\x01" + (len(BODY) + 4).to_bytes(2) + b"\x01" + len(BODY).to_bytes(3) + BODY


def test_the_greeting_of_an_encrypted_connection():
    parts = client_hello(BODY)
    assert parts["tls.sni"] == [b"shop.example"]
    assert parts["tls.ja4"] == [b"t13d1516h2_8daaf6152771_e5627efa2ab1"]
    assert parts["tls.version"] == [b"1.3"]
    assert tls(HELLO[:40], False, False) == (None, 0)  # the rest is still on its way


def test_after_the_greeting_nothing_is_kept():
    meter = Meter(listens=True)
    for when, data in speak(
        [(False, HELLO), (True, b"\x16\x03\x03\0\x02\x02\x28"), (False, b"\x17\x03\x03" + bytes(90_000))], port=443
    ):
        meter.add(when, data, len(data))
        for connection, over in meter.heard()[1]:
            list(connection.text.messages(over))
            assert connection.text.size() < 5000


@settings(max_examples=300, deadline=None)
@given(
    st.lists(st.tuples(st.booleans(), st.binary(max_size=300)), max_size=6),
    st.sampled_from([b"", QUESTION, ANSWER, HELLO, ASKED]),
)
def test_nonsense_does_no_harm(words, begin):
    tcp, udp = Text(), Text()
    for back, data in [(False, begin), (True, ANSWER[:40]), *words]:
        side, other = (tcp.server, tcp.client) if back else (tcp.client, tcp.server)
        side.add(side.next or 0, data, other.total)
        udp.packet(back, data)
        for text in (tcp, udp):
            assert all(message.pieces(name) for message in text.messages(False) for name in message.parts)
    list(tcp.messages(True))
    assert tcp.size() == 0 or tcp.protocol not in ("http", "tls")


def test_damaged_messages():
    chance = random.Random(1)
    for original in (QUESTION, ANSWER, HELLO, ASKED, SAID):
        for _ in range(400):
            data = bytearray(original)
            for _ in range(chance.randint(1, 4)):
                data[chance.randrange(len(data))] = chance.randrange(256)
            dns(bytes(data), chance.random() < 0.5)
            tls(bytes(data), chance.random() < 0.5, True)
            heard(speak([(False, bytes(data)), (True, ANSWER)]))


def test_too_much_to_remember(monkeypatch):
    monkeypatch.setattr("detector.connections.MOST_TEXT", 1000)
    meter = Meter(listens=True)
    for port in range(20):
        for when, data in speak([(False, b"x" * 500)], source_port=1000 + port):
            meter.add(when, data, len(data))
    assert 0 < meter.unheard < 20
    assert len(meter.table) + len(meter.done) == 20
