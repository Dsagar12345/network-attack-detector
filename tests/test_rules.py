"""The rules: does this engine understand them the way Suricata does?

I compared both on recordings of 42 infected computers. Here are the details that such rules depend on.
"""

import pathlib
import socket
import time

import pytest

from detector.language import NotSupported, Reader
from detector.rules import Rules, Talk
from detector.text import Message, Piece

HOME = "10.0.0.0/8"


def address(text):
    return socket.inet_aton(text)


def talk(source="10.0.0.5", target="1.2.3.4", port=80, when=1000.0, **more):
    return Talk(address(source), 50000, address(target), port, when, **more)


def rules(*options, head="alert http any any -> any any"):
    """Rules that have these options, with the numbers 1, 2, 3 ..."""
    made = Rules({"HOME_NET": HOME, "EXTERNAL_NET": "!$HOME_NET"})
    lines = [f'{head} (msg:"{number}"; {one} sid:{number};)' for number, one in enumerate(options, 1)]
    assert made.add(lines) == len(lines), made.unusable
    made.prepare()
    return made


def true(options, data, name="http.request_body", back=False):
    message = Message("http", back, {name: [data]})
    return bool(rules(f"{name}; {options}").check(message, talk()))


@pytest.mark.parametrize(
    ("options", "data", "expected"),
    [
        ('content:"abc";', b"xxabcxx", True),
        ('content:"abc";', b"xxABCxx", False),
        ('content:"abc"; nocase;', b"xxABCxx", True),
        ('content:!"abc"; content:"x";', b"xxabcxx", False),
        ('content:"a|3a 20|b";', b"a: b", True),
        ('content:"a\\;b\\"c";', b'a;b"c', True),
        ('content:"abc"; offset:2;', b"abcabc", True),
        ('content:"abc"; offset:4;', b"abcabc", False),
        ('content:"abc"; depth:3;', b"xabc", False),
        ('content:"abc"; offset:1; depth:3;', b"xabc", True),
        ('content:"abc"; startswith;', b"xabc", False),
        ('content:"abc"; endswith;', b"abcxabc", True),
        ('content:"abc"; endswith;', b"abcx", False),
        ('content:!"abc"; endswith; content:"x";', b"abcx", True),
        ('content:"a"; content:"b"; distance:0;', b"ba", False),
        ('content:"a"; content:"b"; distance:1;', b"axb", True),
        ('content:"a"; content:"b"; distance:2;', b"axb", False),
        ('content:"a"; content:"b"; within:1;', b"axb", False),
        ('content:"a"; content:"b"; distance:1; within:1;', b"axb", True),
        ('content:"a"; content:"b"; within:1;', b"axab", True),  # the first a doesn't fit, but the second one does
        ('content:"b"; content:"a"; distance:-2;', b"ab", True),
        ('content:"a"; content:!"b"; within:3;', b"axxxb", True),
        ('content:"a"; content:!"b"; within:3;', b"axb", False),
        ('content:"a"; isdataat:2,relative;', b"abc", True),
        ('content:"a"; isdataat:3,relative;', b"abc", False),
        ('content:"c"; isdataat:!1,relative;', b"abc", True),
        ('content:"a"; bsize:3;', b"abc", True),
        ('content:"a"; bsize:>3;', b"abc", False),
        ('content:"a"; bsize:2<>4;', b"abc", True),
        ('pcre:"/^a.c$/";', b"abc", True),
        ('pcre:"/B/i";', b"abc", True),
        ('pcre:!"/b/"; content:"a";', b"abc", False),
        ('content:"a"; pcre:"/^c/R";', b"abac", True),
        ('content:"a"; pcre:"/^c/R";', b"abc", False),
        ('content:"n"; byte_test:1,>,4,0,relative;', b"n\x05", True),
        ('content:"n"; byte_test:1,>,5,0,relative;', b"n\x05", False),
        ('content:"n"; byte_test:2,=,258,0,relative;', b"n\x01\x02", True),
        ('content:"n"; byte_test:2,=,513,0,relative,little;', b"n\x01\x02", True),
        ('content:"n"; byte_test:1,&,4,0,relative;', b"n\x06", True),
        ('content:"n"; byte_test:1,!&,4,0,relative;', b"n\x06", False),
        ('content:"n"; byte_test:0,<,110,0,string,dec,relative;', b"n100", True),
        ('content:"n"; byte_test:2,=,255,0,string,hex,relative;', b"nff", True),
        ('content:"n"; byte_jump:1,0,relative; content:"x"; within:1;', b"n\x02abx", True),
        ('content:"n"; byte_jump:1,0,relative; content:"x"; within:1;', b"n\x01abx", False),
        ('content:"n"; byte_jump:1,0,relative,multiplier 2; content:"x"; within:1;', b"n\x01abx", True),
        ('content:"n"; byte_extract:1,0,size,relative; content:"x"; distance:size; within:1;', b"n\x02abx", True),
        ('byte_math:bytes 1, offset 0, oper +, rvalue 1, result sum; content:"x"; offset:sum;', b"\x02xax", True),
        ('content:"code="; base64_decode:relative; base64_data; content:"secret";', b"code=YSBzZWNyZXQ=", True),
        ('to_lowercase; content:"abc";', b"ABC", True),
        ('url_decode; content:"a b";', b"a%20b", True),
        ('strip_whitespace; content:"ab";', b"a b", True),
        ('to_md5; content:"|90 01 50 98 3c d2 4f b0 d6 96 3f 7d 28 e1 7f 72|";', b"abc", True),
    ],
)
def test_what_has_to_be_there(options, data, expected):
    assert true(options, data) is expected


def test_dots_keep_similar_names_apart():
    options = 'dotprefix; content:".evil.example"; endswith;'
    assert true(options, b"evil.example", "dns.query")
    assert true(options, b"www.evil.example", "dns.query")
    assert not true(options, b"notevil.example", "dns.query")


@pytest.mark.parametrize(
    ("head", "source", "target", "port", "back", "expected"),
    [
        ("alert http $HOME_NET any -> $EXTERNAL_NET any", "10.0.0.5", "1.2.3.4", 80, False, True),
        ("alert http $EXTERNAL_NET any -> $HOME_NET any", "10.0.0.5", "1.2.3.4", 80, False, False),
        ("alert http $EXTERNAL_NET any -> $HOME_NET any", "10.0.0.5", "1.2.3.4", 80, True, True),  # the answer
        ("alert http any any <> $HOME_NET any", "10.0.0.5", "1.2.3.4", 80, False, True),
        ("alert http any any -> any 80", "10.0.0.5", "1.2.3.4", 80, False, True),
        ("alert http any any -> any !80", "10.0.0.5", "1.2.3.4", 80, False, False),
        ("alert http any any -> any [1:79,81:]", "10.0.0.5", "1.2.3.4", 80, False, False),
        ("alert http any any -> [1.2.3.0/24,!1.2.3.4] any", "10.0.0.5", "1.2.3.4", 80, False, False),
        ("alert http any any -> [1.2.3.0/24,!1.2.3.4] any", "10.0.0.5", "1.2.3.5", 80, False, True),
        ("alert tls any any -> any any", "10.0.0.5", "1.2.3.4", 80, False, False),
        ("alert tcp any any -> any any", "10.0.0.5", "1.2.3.4", 80, False, True),
        ("alert udp any any -> any any", "10.0.0.5", "1.2.3.4", 80, False, False),
    ],
)
def test_who_talks_with_whom(head, source, target, port, back, expected):
    made = rules('http.header; content:"x";', head=head)
    message = Message("http", back, {"http.header": [b"x"]})
    assert bool(made.check(message, talk(source, target, port))) is expected


def test_marks_on_a_connection():
    made = rules(
        'flow:to_client; http.stat_code; content:"200"; flowbits:isset,asked;',
        'flow:to_server; http.method; content:"GET"; flowbits:set,asked; flowbits:noalert;',
    )
    answer, question = (
        Message("http", True, {"http.stat_code": [b"200"]}),
        Message("http", False, {"http.method": [b"GET"]}),
    )
    about = talk()
    assert made.check(answer, about) == []
    assert made.check(question, about) == []  # it only leaves a mark
    assert [rule.sid for rule in made.check(answer, about)] == [1]
    assert made.check(answer, talk()) == []  # this is another connection


def test_marks_on_two_computers():
    made = rules(
        'http.method; content:"PUT"; xbits:set,sent,track ip_pair,expire 60; noalert;',
        'http.method; content:"GET"; xbits:isset,sent,track ip_pair;',
    )
    put, get = (Message("http", False, {"http.method": [word]}) for word in (b"PUT", b"GET"))
    made.check(put, talk(when=1000))
    assert made.check(get, talk(when=1050))
    assert not made.check(get, talk(when=1050, target="1.2.3.5"))
    assert not made.check(get, talk(when=1100))


@pytest.mark.parametrize(
    ("often", "alerts"),
    [
        ("threshold:type limit,track by_src,count 2,seconds 60;", [1, 2]),
        ("threshold:type threshold,track by_src,count 3,seconds 60;", [3, 6]),
        ("threshold:type both,track by_src,count 3,seconds 60;", [3]),
        ("detection_filter:track by_src,count 3,seconds 60;", [4, 5, 6]),
    ],
)
def test_how_often(often, alerts):
    made = rules(f'http.uri; content:"x"; {often}')
    message = Message("http", False, {"http.uri": [b"x"]})
    assert [i for i in range(1, 7) if made.check(message, talk(when=1000 + i))] == alerts
    assert not made.counts or len(made.counts) == 1


def test_lists_of_addresses():
    made = Rules({"HOME_NET": HOME})
    made.add(
        [
            'alert ip $HOME_NET any -> [1.2.3.4,5.6.0.0/16] any (msg:"calls a bad address"; sid:1;)',
            'alert ip [7.7.7.7] any -> $HOME_NET any (msg:"a bad address calls"; sid:2;)',
        ]
    )
    made.prepare()
    assert made.about(talk(target="1.2.3.4"))
    assert made.about(talk(target="5.6.7.8", udp=True))
    assert not made.about(talk(target="1.2.3.5"))
    assert not made.about(talk(source="1.2.3.4", target="10.0.0.5"))
    assert made.about(talk(source="7.7.7.7", target="10.0.0.5"))
    assert made.about(talk(target="7.7.7.7"))  # it will answer


def test_single_packets_and_all_together():
    made = rules('dsize:3; content:"abc";', 'content:"abcdef";', head="alert tcp any any -> any any")
    assert [r.sid for r in made.check(Message("", False, {"packet": [b"abc"]}), talk())] == [1]
    about, everything = talk(), Message("", False, {"payload": [b"abcdef"]})
    assert [r.sid for r in made.check(everything, about)] == [2]
    assert made.check(Message("", False, {"payload": [b"abcdefghi"]}), about) == []  # this was said before


@pytest.mark.parametrize(
    ("line", "reason"),
    [
        ('alert icmp any any -> any any (msg:"x"; sid:1;)', "protocol icmp"),
        ('alert http any any -> any any (msg:"x"; luajit:x; sid:1;)', "luajit"),
        ('alert http $NOBODY any -> any any (msg:"x"; sid:1;)', "unknown variable"),
        ('alert http any any -> any any (msg:"x";)', "no sid"),
        ("nonsense", "not a rule"),
        ('alert http any any -> any any (msg:"x"; content:"|zz|"; sid:1;)', "content"),
        ('alert http 300.1.1.1 any -> any any (msg:"x"; sid:1;)', "address"),
    ],
)
def test_it_says_what_it_does_not_understand(line, reason):
    with pytest.raises(NotSupported, match=reason):
        Reader().rule(line)
    made = Rules()
    assert made.add([line, "# a comment", ""]) == 0
    assert sum(made.unusable.values()) == 1


def test_an_attacker_can_not_stop_it():
    """Some regular expressions can take hours, and so can many small words after each other."""
    slow = rules(
        r'http.uri; content:"a"; pcre:"/^(a+)+$/";',
        "http.uri; " + 'content:">"; distance:0; ' * 6 + 'content:"!"; distance:0;',
    )
    begin = time.perf_counter()
    assert slow.check(Message("http", False, {"http.uri": [b"a" * 5000 + b"!"]}), talk()) == []
    assert slow.check(Message("http", False, {"http.uri": [b">" * 100_000]}), talk()) == []
    assert time.perf_counter() - begin < 1


def test_new_rules_are_noticed(tmp_path):
    made = Rules().load(tmp_path / "later", tmp_path)
    assert not made.all and not made.changed()
    (tmp_path / "later").mkdir()
    (tmp_path / "later" / "new.rules").write_text(
        'alert http any any -> any any (msg:"x"; http.uri; content:"x"; sid:1;)\n'
    )
    assert made.changed()
    assert len(Rules().load(*made.paths).all) == 1


def test_small_letters_are_made_only_once():
    piece = Piece(b"ABC")
    assert piece.low is piece.low == b"abc"


def test_all_rules_of_this_project_can_be_used():
    made = Rules().load(pathlib.Path(__file__).parent.parent / "rules")
    assert len(made.all) > 500
    assert not made.unusable
