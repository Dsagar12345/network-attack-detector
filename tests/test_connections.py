"""Does the meter find the right connections, and does it survive everything an attacker can send?"""

import random

import pytest
from handmade import ACK, CLIENT, FIN, PSH, RST, SERVER, SYN, Meter, Talk, connections, frame
from hypothesis import given
from hypothesis import strategies as st

from detector import connections as rules
from detector.connections import BACK, TCP, UDP, Surroundings

ADDRESS = {CLIENT: bytes([10, 0, 0, 5]), SERVER: bytes([10, 0, 0, 80])}


def test_one_visit():
    (visit,), meter = connections(Talk().visit(question=300, answer=5000).packets)
    assert (visit.source, visit.target, visit.source_port, visit.port, visit.protocol) == (
        ADDRESS[CLIENT],
        ADDRESS[SERVER],
        50000,
        80,
        6,
    )
    assert sum(size for size, flags in zip(visit.sizes, visit.flags, strict=True) if not flags & BACK) == 300
    assert sum(size for size, flags in zip(visit.sizes, visit.flags, strict=True) if flags & BACK) == 5000
    assert len(visit.times) == meter.packets == 12 and not meter.table


@pytest.mark.parametrize(
    "about",
    [
        {"vlan": True},
        {"source": "fd00::5", "target": "fd00::80"},
        {"protocol": 17, "port": 53},
        {"protocol": 1, "source_port": 0, "port": 0},
    ],
    ids=["VLAN", "IPv6", "UDP", "ping"],
)
def test_other_kinds(about):
    found, meter = connections(Talk(**about).source(size=40).target(size=90).packets)
    assert len(found) == 1 and list(found[0].sizes) == [40, 90] and not meter.broken


def test_who_called_whom():
    """If the recording begins in the middle of a connection, the server is still the target."""
    for packets in (
        Talk().target(SYN | ACK).source(),
        Talk().target(PSH | ACK, 500).source(),
        Talk(protocol=17, port=53).target(size=90),
    ):
        (one,), _ = connections(packets.packets)
        assert one.target == ADDRESS[SERVER], packets


def test_copies():
    """Some switches hand over every packet twice. The second one must not count."""
    packets = Talk().visit().packets
    twice = packets + [(time + 4e-6, data) for time, data in packets]
    (one,), meter = connections(twice)
    assert len(one.times) == len(packets) == meter.copies


def test_retransmission_is_no_copy():
    """A program that really sends the same thing again does so much later."""
    first = (1000.0, frame(flags=SYN, number=7))
    found, meter = connections([first, (1001.0, first[1]), (1003.0, first[1])])
    assert len(found[0].times) == 3 and not meter.copies


def test_glued_packets():
    """Some network cards glue packets together. They have to be cut back to the size they had on the cable."""
    glued, _ = connections(Talk().source(SYN).target(SYN | ACK).target(ACK | PSH, 1460 * 3 + 700).packets)
    alone, _ = connections(
        Talk()
        .source(SYN)
        .target(SYN | ACK)
        .target(ACK, 1460)
        .target(ACK, 1460, 0)
        .target(ACK, 1460, 0)
        .target(ACK | PSH, 700, 0)
        .packets
    )
    assert list(glued[0].sizes) == list(alone[0].sizes) and list(glued[0].flags) == list(alone[0].flags)


def test_long_connection_is_cut():
    """A slow attack keeps its connections open for hours. The detector can't wait that long."""
    talk = Talk().source(SYN).target(SYN | ACK)
    for _ in range(20):
        talk.source(ACK | PSH, 10, after=10)
    found, _ = connections(talk.packets)
    assert len(found) == 4 and all(one.source == ADDRESS[CLIENT] for one in found)
    assert all(one.times[-1] - one.times[0] <= rules.LONGEST for one in found)
    assert sum(len(one.times) for one in found) == 22


def test_silence_ends_a_connection():
    found, _ = connections(Talk().source(size=10).source(size=10, after=rules.IDLE + 2).packets)
    assert len(found) == 2


def still_open(pause, words=4, back=False, **about):
    """A connection in which somebody says every now and then that he is still there."""
    talk = Talk(**about)
    if about.get("protocol") != UDP:
        talk.source(SYN).target(SYN | ACK)
    talk.source(size=10).target(size=10)
    for _ in range(words):
        (talk.target if back else talk.source)(size=10, after=pause)
        (talk.source if back else talk.target)(size=10)
    return talk


@pytest.mark.parametrize("protocol, pause, goes_on", [
    (TCP, 20, True), (TCP, 200, True), (TCP, 80_000, True), (TCP, 90_000, False), (UDP, 45, True), (UDP, 90, False)
])  # fmt: skip
@pytest.mark.parametrize("back", [False, True], ids=["the client speaks", "the server speaks"])
def test_a_silent_connection_is_still_the_same(protocol, pause, goes_on, back):
    """Chats and remote control keep a connection open for days. That is one call, and not one every minute."""
    found, _ = connections(still_open(pause, back=back, protocol=protocol, source_port=40000, port=45000).packets)
    assert len(found) >= 2 and [one.goes_on for one in found] == [False] + [goes_on] * (len(found) - 1)


def test_who_hangs_up_has_to_call_again():
    """The same ports, a few minutes later."""
    for before in (Talk().visit(), Talk().source(SYN).target(RST | ACK), still_open(200)):
        found, _ = connections(before.source(SYN, after=200).target(SYN | ACK).source(size=10).packets)
        assert not found[-1].goes_on


def test_somebody_else_is_no_part_of_it():
    """Its beginning is missing, but it has nothing to do with the silent connection of the other one."""
    other = Talk(1100, source_port=50001).source(size=10).target(size=10)
    found, _ = connections([*still_open(200).packets, *other.packets])
    assert [one.goes_on for one in found if one.source_port == 50001] == [False]


def test_a_scan_leaves_no_open_connections(monkeypatch):
    """Nobody has answered, so there is nothing that could go on. And if there is too much, the oldest has to go."""
    monkeypatch.setattr(rules, "MOST_ASLEEP", 100)
    scan = [packet for port in range(1, 500) for packet in Talk(1000 + port / 9, port=port).source(SYN).packets]
    _, meter = connections([*scan, *Talk(2000).visit().packets], everything=False)
    assert not meter.asleep[TCP]
    many = [packet for port in range(500) for packet in still_open(1, begin=1000 + port, port=port + 1).packets]
    _, meter = connections([*many, *Talk(2000).visit().packets], everything=False)
    assert len(meter.asleep[TCP]) == 100
    meter.start_over()
    assert not meter.asleep[TCP]


def test_same_ports_again():
    found, _ = connections(Talk().visit().visit().packets)
    assert len(found) == 2


def test_late_packets_make_no_new_connection():
    found, _ = connections(Talk().visit().target(ACK).source(RST).packets)
    assert len(found) == 1


def test_piece_of_a_packet():
    found, meter = connections([(1000.0, frame(fragment=100, size=50))])
    assert not found and meter.other == 1


def test_flood_does_not_fill_the_memory(monkeypatch):
    monkeypatch.setattr(rules, "MOST_CONNECTIONS", 500)
    monkeypatch.setattr(Surroundings.forget, "__defaults__", (500,))
    meter, chance = Meter(), random.Random(1)
    for number in range(5000):
        meter.add(
            1000 + number / 1e5,
            frame(
                source=f"11.{chance.randrange(256)}.{chance.randrange(256)}.{chance.randrange(1, 255)}",
                source_port=chance.randrange(1024, 65536),
                flags=SYN,
            ),
            60,
        )
    assert len(meter.table) <= 500
    assert len(meter.done) == 4500, "the oldest ones are handed out, not lost"
    meter.sweep()
    assert max(len(meter.surroundings.habits), len(meter.surroundings.started), len(meter.surroundings.callers)) <= 500


@given(st.binary(max_size=120))
def test_garbage(data):
    meter = Meter()
    for kind in (b"", bytes(12) + b"\x08\x00", bytes(12) + b"\x86\xdd", bytes(12) + b"\x81\x00"):
        meter.add(1000.0, kind + data, len(kind + data))
    meter.finished(everything=True)


@given(st.lists(st.tuples(st.floats(0, 200), st.binary(min_size=1, max_size=3), st.integers(0, 79)), max_size=60))
def test_damaged_packets(damage):
    """Real packets with a few wrong bytes, which is harder than pure garbage."""
    meter = Meter()
    for time, wrong, at in sorted(damage):
        data = frame(size=20)
        meter.add(1000 + time, data[:at] + wrong + data[at + len(wrong) :], len(data))
    found = meter.finished(everything=True)
    assert sum(len(one.times) for one in found) <= meter.packets * 50 and not meter.table


@given(
    st.lists(
        st.tuples(st.floats(0, 20), st.sampled_from("ab"), st.sampled_from("xyz"), st.integers(1, 3), st.booleans()),
        max_size=40,
    )
)
def test_surroundings(steps):
    """The fast way of counting has to give the same numbers as simply looking at everything again."""
    fast, now, calls, ends = Surroundings(), 1000.0, [], []
    for after, source, computer, port, finishes in steps:
        now += after
        fast.forget(now)
        calls, ends = [c for c in calls if c[0] >= now - rules.WINDOW], [e for e in ends if e[0] >= now - rules.WINDOW]
        service = (computer, port, 6)
        fast.start(now, source, service)
        calls.append((now, source, service))
        if finishes:
            fast.finish(now, source, service, 100, 0 if port == 1 else 500)
            ends.append((now, source, port == 1))
        mine, silent = [c for c in calls if c[1] == source], [e[2] for e in ends if e[1] == source]
        assert fast.of(source, service)[:5] == (
            sum(c[2] == service for c in mine),
            len({c[2] for c in mine}),
            len({c[2][0] for c in mine}),
            len({c[1] for c in calls if c[2] == service}),
            sum(c[2] == service for c in calls),
        )
        assert fast.of(source, service)[6] == pytest.approx(sum(silent) / len(silent) if silent else 0)


def test_scan_looks_like_a_scan():
    """200 ports, and every one says no."""
    packets = []
    for port in range(1, 201):
        packets += (
            Talk(1000 + port / 100, port=port, source_port=40000).source(SYN).target(RST | ACK, after=0.001).packets
        )
    found, _ = connections(packets)
    calls, services, computers = found[-1].around[:3]
    assert len(found) == 200 and services == 200 and computers == 1 and found[-1].around[6] > 0.9 and calls == 1


def habit(visits):
    """What the meter knows after somebody made these calls: (when, bytes sent, bytes received)"""
    packets = [
        packet
        for number, (when, sent, received) in enumerate(visits)
        for packet in Talk(1000 + when, source_port=40000 + number).visit(sent, received).packets
    ]
    return connections(packets)[0][-1].around[7:]


def test_a_program_and_a_person():
    chance = random.Random(3)
    calls, regular, gap, same = habit([(5 * i, 100, 200) for i in range(20)])
    assert calls == 20 and regular > 0.95 and gap == pytest.approx(5, abs=0.1) and same > 0.9
    when, visits = 0, []
    for _ in range(20):
        when += chance.expovariate(1 / 5)
        visits.append((when, chance.randrange(200, 900), chance.randrange(500, 90_000)))
    calls, regular, _, same = habit(visits)
    assert calls == 20 and regular < 0.6 and same < 0.2


def test_habit_ends_with_a_pause():
    assert habit([(0, 100, 200), (5, 100, 200), (10, 100, 200), (rules.PAUSE + 60, 100, 200)])[0] == 1


def test_goodbye():
    """After both sides said goodbye, the connection is handed out within two seconds."""
    talk = Talk().visit()
    later = (talk.time + 2.5, frame(source="10.0.0.9", flags=SYN | FIN))
    found, _ = connections([*talk.packets, later], everything=False)
    assert len(found) == 1
