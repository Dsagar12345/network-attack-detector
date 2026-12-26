"""Builds packets and recordings by hand, so that the tests know exactly what is in them."""

import io
import socket
import struct

from detector.connections import ACK, FIN, PSH, RST, SYN, Meter

CLIENT, SERVER = "10.0.0.5", "10.0.0.80"


def frame(
    source=CLIENT,
    target=SERVER,
    source_port=50000,
    port=80,
    flags=ACK,
    size=0,
    protocol=6,
    number=0,
    got=0,
    vlan=False,
    fragment=0,
    data=b"",
):
    """One Ethernet frame. The payload is only zeros, unless there is "data" to say.

    "number" counts the bytes that this side has sent, and "got" those that it got from the other one.
    """
    message, data = data, data or bytes(size)
    if protocol == 6:
        body = struct.pack(">HHIIBBHHH", source_port, port, number, got, 5 << 4, flags, 64000, 0, 0) + data
    elif protocol == 17:
        body = struct.pack(">HHHH", source_port, port, 8 + len(data), 0) + data
    else:
        body = message or bytes(8 + size)
    kind = b"\x81\x00\x00\x07" if vlan else b""
    if ":" in source:
        addresses = socket.inet_pton(socket.AF_INET6, source) + socket.inet_pton(socket.AF_INET6, target)
        return (
            bytes(12) + kind + b"\x86\xdd" + struct.pack(">IHBB", 6 << 28, len(body), protocol, 64) + addresses + body
        )
    addresses = socket.inet_aton(source) + socket.inet_aton(target)
    return (
        bytes(12)
        + kind
        + b"\x08\x00"
        + struct.pack(">BBHHHBBH", 0x45, 0, 20 + len(body), number & 0xFFFF, fragment, 64, protocol, 0)
        + addresses
        + body
    )


class Talk:
    """A conversation between two programs, packet by packet."""

    def __init__(self, begin=1000.0, **about):
        self.time, self.about, self.packets, self.number = begin, about, [], 0

    def source(self, flags=ACK, size=0, after=0.01):
        return self._add(flags, size, after, **self.about)

    def target(self, flags=ACK, size=0, after=0.01):
        about = {"source": CLIENT, "target": SERVER, "source_port": 50000, "port": 80} | self.about
        about["source"], about["target"], about["source_port"], about["port"] = (
            about["target"],
            about["source"],
            about["port"],
            about["source_port"],
        )
        return self._add(flags, size, after, **about)

    def _add(self, flags, size, after, **about):
        self.time += after
        self.number += 1
        self.packets.append((self.time, frame(flags=flags, size=size, number=self.number, **about)))
        return self

    def visit(self, question=300, answer=5000):
        """What a browser does: greeting, question, answer, goodbye."""
        self.source(SYN).target(SYN | ACK).source()
        self.source(ACK | PSH, question)
        while answer > 0:
            self.target(ACK | PSH, min(answer, 1460))
            answer -= 1460
        return self.source().source(ACK | FIN).target(ACK | FIN).source()


def speak(words, begin=1000.0, size=1400, **about):
    """The packets of a conversation. "words" are pairs: does the server say it, and what?"""
    about = {"source": CLIENT, "target": SERVER, "source_port": 50000, "port": 80} | about
    other = {
        "source": about["target"], "target": about["source"], "source_port": about["port"], "port": about["source_port"]
    }  # fmt: skip
    time, numbers, packets = begin, [1000, 5000], []

    def say(back, flags, data=b""):
        nonlocal time
        time += 0.001
        got = numbers[not back] if flags & ACK else 0
        packets.append(
            (time, frame(flags=flags, number=numbers[back], got=got, data=data, **(other if back else about)))
        )
        numbers[back] += len(data) + (1 if flags & (SYN | FIN) else 0)

    say(False, SYN)
    say(True, SYN | ACK)
    say(False, ACK)
    for back, data in words:
        for i in range(0, len(data), size):
            say(back, ACK | PSH, data[i : i + size])
            say(not back, ACK)
    say(False, FIN | ACK)
    say(True, FIN | ACK)
    say(False, ACK)
    return packets


def question(name, time, source=SERVER, target="10.0.0.53", source_port=40053):
    """A computer looks for the address of a name."""
    labels = b"".join(bytes([len(label)]) + label.encode() for label in name.split("."))
    asked = struct.pack(">6H", 7, 0x100, 1, 0, 0, 0) + labels + b"\0" + struct.pack(">2H", 1, 1)
    return time, frame(source, target, source_port, 53, protocol=17, data=asked)


def connections(packets, everything=True):
    """What the meter makes of these packets."""
    meter = Meter()
    for time, data in sorted(packets, key=lambda packet: packet[0]):
        meter.add(time, data, len(data))
    return meter.finished(everything), meter


def pcap(packets, order="<", nanoseconds=False, link=1):
    unit = 1e9 if nanoseconds else 1e6
    out = struct.pack(order + "IHHIIII", 0xA1B23C4D if nanoseconds else 0xA1B2C3D4, 2, 4, 0, 0, 65535, link)
    for time, data in packets:
        out += struct.pack(order + "IIII", int(time), round((time - int(time)) * unit), len(data), len(data)) + data
    return io.BytesIO(out)


def pcapng(packets, order="<", link=1):
    def block(kind, body):
        body += bytes(-len(body) % 4)
        return struct.pack(order + "II", kind, len(body) + 12) + body + struct.pack(order + "I", len(body) + 12)

    out = block(0x0A0D0D0A, struct.pack(order + "IHHq", 0x1A2B3C4D, 1, 0, -1))
    out += block(
        1, struct.pack(order + "HHI", link, 0, 0) + struct.pack(order + "HHB3x", 9, 1, 9) + bytes(4)
    )  # a clock in nanoseconds
    out += block(5, bytes(12))  # statistics, which nobody needs
    for time, data in packets:
        ticks = round(time * 1e9)
        out += block(6, struct.pack(order + "IIIII", 0, ticks >> 32, ticks & 0xFFFFFFFF, len(data), len(data)) + data)
    return io.BytesIO(out)


__all__ = [
    "ACK",
    "CLIENT",
    "FIN",
    "PSH",
    "RST",
    "SERVER",
    "SYN",
    "Meter",
    "Talk",
    "connections",
    "frame",
    "pcap",
    "pcapng",
    "question",
    "speak",
]
