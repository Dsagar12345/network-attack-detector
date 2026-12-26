"""Are the numbers right that the models see?"""

import itertools
import statistics

import numpy as np
from handmade import Talk, connections
from hypothesis import given, settings
from hypothesis import strategies as st

from detector.connections import BACK, FIN, RST, SYN
from detector.features import AROUND, CONNECTION, FIRST_PACKETS, NAMES, describe, first_packets

PACKETS = st.lists(
    st.tuples(st.booleans(), st.sampled_from([2, 4, 16, 17, 18, 24]), st.integers(0, 1400), st.floats(0.002, 5)),
    min_size=1,
    max_size=40,
)


def talk(steps, port):
    one = Talk(source_port=port)
    for from_source, flags, size, after in steps:
        (one.source if from_source else one.target)(flags, size, after)
    return one.packets


def slowly(c):
    """The same numbers, worked out one by one, without any tricks."""
    packets = list(zip(c.times, c.sizes, c.flags, strict=True))
    source, target = [p for p in packets if not p[2] & BACK], [p for p in packets if p[2] & BACK]

    def summary(values):
        return [statistics.fmean(values), statistics.pstdev(values), max(values)] if values else [0, 0, 0]

    def gaps(some):
        return summary([b[0] - a[0] for a, b in itertools.pairwise(some)])

    return [
        c.protocol == 6,
        c.protocol == 17,
        packets[0][2] & SYN > 0,
        any(p[2] & 18 == 18 for p in packets),
        any(p[2] & FIN for p in source),
        any(p[2] & FIN for p in target),
        any(p[2] & RST for p in source),
        any(p[2] & RST for p in target),
        packets[-1][0] - packets[0][0],
        len(source),
        len(target),
        sum(p[1] > 0 for p in source),
        sum(p[1] > 0 for p in target),
        sum(p[1] for p in source),
        sum(p[1] for p in target),
        *summary([p[1] for p in source if p[1]]),
        *summary([p[1] for p in target if p[1]]),
        *gaps(packets),
        *gaps(source),
        *gaps(target),
        *c.around,
    ]


@given(st.lists(PACKETS, min_size=1, max_size=5))
@settings(deadline=None)
def test_fast_and_slow_agree(talks):
    found, _ = connections([packet for number, steps in enumerate(talks) for packet in talk(steps, 40000 + number)])
    np.testing.assert_allclose(describe(found), np.array([slowly(c) for c in found], float), rtol=1e-4, atol=1e-4)


@given(st.lists(PACKETS, min_size=2, max_size=5))
@settings(deadline=None)
def test_neighbours_do_not_matter(talks):
    """A connection gets the same numbers whether it is described alone or together with others."""
    found, _ = connections([packet for number, steps in enumerate(talks) for packet in talk(steps, 40000 + number)])
    np.testing.assert_allclose(describe(found), np.concatenate([describe([c]) for c in found]), rtol=1e-4, atol=1e-4)


def test_first_packets():
    found, _ = connections(Talk().visit(answer=100_000).packets)
    sizes, gaps, flags = first_packets(found)
    assert sizes.shape == (1, FIRST_PACKETS) and sizes[0, 3] == 300 and gaps[0, 0] == 0 and flags[0, 0] == SYN
    np.testing.assert_allclose(gaps[0, 1:], 0.01, atol=1e-5)


def test_nothing_to_describe():
    assert describe([]).shape == (0, len(NAMES))


def test_no_cheating():
    """The models must not see who it was, which port it was, or when it was."""
    a, _ = connections(
        Talk(begin=1000, source="10.0.0.5", target="10.0.0.80", source_port=50000, port=80).visit().packets
    )
    b, _ = connections(
        Talk(begin=9e8, source="192.168.7.7", target="172.20.1.1", source_port=61234, port=8443).visit().packets
    )
    np.testing.assert_allclose(describe(a), describe(b), rtol=1e-4, atol=1e-4)
    assert not any(
        word in name for name in CONNECTION + AROUND for word in ("address", "port", "clock", "TTL", "window")
    )
