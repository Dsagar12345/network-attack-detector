"""Turns connections into the numbers that the models see.

What isn't here matters as much as what is. The models never see addresses, port numbers or
the time of day, nor anything that only gives away the operating system, like the window size
or the TTL. In a recording, those are perfect clues ("the attacker is 172.16.0.1"), and they
are worth nothing in another network.
"""

import numpy as np
from numpy.typing import NDArray

from .connections import ACK, BACK, FIN, RST, SYN, TCP, UDP, Connection

FIRST_PACKETS = 32  # as many packets as the 1D-CNN looks at

CONNECTION = [
    "is TCP",
    "is UDP",
    "beginning seen",
    "call accepted",
    "source said goodbye",
    "target said goodbye",
    "source hung up",
    "target hung up",
    "seconds",
    "packets from source",
    "packets from target",
    "data packets from source",
    "data packets from target",
    "bytes from source",
    "bytes from target",
    "packet size from source",
    "packet size varies, from source",
    "largest packet from source",
    "packet size from target",
    "packet size varies, from target",
    "largest packet from target",
    "gap between packets",
    "gap varies",
    "longest gap",
    "gap at source",
    "gap at source varies",
    "longest gap at source",
    "gap at target",
    "gap at target varies",
    "longest gap at target",
]
AROUND = [
    "calls to this service",
    "services called",
    "computers called",
    "callers of this service",
    "all calls to this service",
    "calls still open",
    "share without answer",
    "calls in a row",
    "how regular",
    "gap between calls",
    "same as the calls before",
]
NAMES = CONNECTION + AROUND
GROUPS = {  # numbers that belong together, for explaining an alert to a person
    "How the call went": CONNECTION[3:8],
    "How much was said": CONNECTION[9:21],
    "Timing": [CONNECTION[8], *CONNECTION[21:]],
    "How the caller used this service": [
        "calls to this service",
        "calls still open",
        "calls in a row",
        "how regular",
        "gap between calls",
        "same as the calls before",
    ],
    "What else the caller did": ["services called", "computers called", "share without answer"],
    "How busy the service is": ["callers of this service", "all calls to this service"],
}


def describe(connections: list[Connection]) -> NDArray[np.float32]:
    """One row for each connection, one column for each name in NAMES."""
    n = len(connections)
    if not n:
        return np.zeros((0, len(NAMES)), np.float32)
    packets = np.array([len(c.times) for c in connections])
    begins = packets.cumsum() - packets
    owner = np.repeat(np.arange(n), packets)
    times = np.frombuffer(b"".join([c.times for c in connections]))
    sizes = np.frombuffer(b"".join([c.sizes for c in connections]), np.uint16).astype(float)
    flags = np.frombuffer(b"".join([c.flags for c in connections]), np.uint16)
    protocol = np.array([c.protocol for c in connections])
    back = flags & BACK > 0
    source, target, data = ~back, back, sizes > 0

    def count(which: NDArray) -> NDArray:
        return np.bincount(owner[which], minlength=n)

    def summary(values: NDArray, whose: NDArray) -> tuple[NDArray, NDArray, NDArray]:
        """Mean, spread and largest value for each connection."""
        many = np.maximum(np.bincount(whose, minlength=n), 1)
        mean = np.bincount(whose, values, n) / many
        spread = np.sqrt(np.maximum(np.bincount(whose, values * values, n) / many - mean * mean, 0))
        largest = np.zeros(n)
        np.maximum.at(largest, whose, values)
        return mean, spread, largest

    def gaps(which: NDArray) -> tuple[NDArray, NDArray, NDArray]:
        """The same for the time between these packets."""
        whose, when = owner[which], times[which]
        same = whose[1:] == whose[:-1]
        return summary(np.maximum(np.diff(when), 0)[same], whose[1:][same])

    first = flags[begins]
    everything = np.ones(len(owner), bool)
    columns = [
        protocol == TCP,
        protocol == UDP,
        first & SYN > 0,
        count(flags & (SYN | ACK) == SYN | ACK) > 0,
        count(source & (flags & FIN > 0)) > 0,
        count(target & (flags & FIN > 0)) > 0,
        count(source & (flags & RST > 0)) > 0,
        count(target & (flags & RST > 0)) > 0,
        times[begins + packets - 1] - times[begins],
        count(source),
        count(target),
        count(source & data),
        count(target & data),
        np.bincount(owner, sizes * source, n),
        np.bincount(owner, sizes * target, n),
        *summary(sizes[source & data], owner[source & data]),
        *summary(sizes[target & data], owner[target & data]),
        *gaps(everything),
        *gaps(source),
        *gaps(target),
        *np.array([c.around for c in connections], float).T,
    ]
    return np.stack(columns, 1).astype(np.float32)


def first_packets(connections: list[Connection]) -> tuple[NDArray[np.uint16], NDArray[np.float32], NDArray[np.uint16]]:
    """What the 1D-CNN sees: size, gap and flags of the first packets of each connection."""
    shape = len(connections), FIRST_PACKETS
    sizes, gaps, flags = np.zeros(shape, np.uint16), np.zeros(shape, np.float32), np.zeros(shape, np.uint16)
    for row, c in enumerate(connections):
        many = min(len(c.times), FIRST_PACKETS)
        sizes[row, :many], flags[row, :many] = c.sizes[:many], c.flags[:many]
        gaps[row, 1:many] = np.diff(c.times[:many])
    return sizes, np.maximum(gaps, 0), flags
