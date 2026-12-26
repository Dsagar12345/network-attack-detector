"""Reads the packets of a recording, in both common formats (pcap and pcapng).

A recording can also be one that never ends: that's how the live detector gets its packets
from tcpdump. For each packet, this yields the time in seconds, its bytes starting with an
Ethernet header, and its length on the wire.
"""

import struct
from collections.abc import Iterator
from typing import BinaryIO

Packet = tuple[float, bytes, int]

ETHERNET = 1
LARGEST_PACKET = 1 << 18  # nothing real is bigger, so a bigger number means a damaged file


class NotARecording(ValueError):
    """The file is no pcap or pcapng, or it is damaged."""


def as_ethernet(link: int, frame: bytes) -> bytes:
    """Some recordings leave out the Ethernet header, or have another one. This makes them all look the same."""
    if link == ETHERNET:
        return frame
    if link == 113:  # "any" interface on Linux
        return bytes(12) + frame[14:16] + frame[16:]
    if link == 276:  # the same, in newer versions
        return bytes(12) + frame[0:2] + frame[20:]
    if link in (12, 14, 101, 228, 229):  # no header at all
        return bytes(12) + (b"\x86\xdd" if frame[:1] and frame[0] >> 4 == 6 else b"\x08\x00") + frame
    raise NotARecording(f"This recording is of a kind that the detector can't read (link type {link}).")


def exactly(file: BinaryIO, size: int) -> bytes | None:
    """The next bytes of the file, or None if it ends before that."""
    data = file.read(size)
    return data if len(data) == size else None


def read(file: BinaryIO) -> Iterator[Packet]:
    """Every packet of a recording. A recording that was cut off simply ends there."""
    magic = file.read(4)
    try:
        if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
            yield from _pcap(file, "<", 1e-6 if magic[0] == 0xD4 else 1e-9)
        elif magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
            yield from _pcap(file, ">", 1e-6 if magic[2] == 0xC3 else 1e-9)
        elif magic == b"\x0a\x0d\x0d\x0a":
            yield from _pcapng(file)
        else:
            raise NotARecording("This is not a pcap or pcapng file.")
    except (struct.error, IndexError):
        raise NotARecording("The recording is damaged.") from None


def _pcap(file: BinaryIO, order: str, unit: float) -> Iterator[Packet]:
    header = exactly(file, 20)
    if header is None:
        return
    link = struct.unpack(order + "16xI", header)[0] & 0xFFFF
    unpack = struct.Struct(order + "IIII").unpack
    while header := exactly(file, 16):
        seconds, fraction, size, length = unpack(header)
        if size > LARGEST_PACKET:
            raise NotARecording("The recording is damaged: one packet claims to be impossibly long.")
        frame = exactly(file, size)
        if frame is None:
            return
        yield seconds + fraction * unit, frame if link == ETHERNET else as_ethernet(link, frame), length


def _pcapng(file: BinaryIO) -> Iterator[Packet]:
    order, interfaces = "<", list[tuple[int, float, int]]()
    block_type = 0x0A0D0D0A
    while True:
        size_bytes = exactly(file, 4)
        if size_bytes is None:
            return
        if block_type == 0x0A0D0D0A:  # a new section, which says the byte order
            magic = exactly(file, 4)
            if magic is None:
                return
            order = "<" if magic == b"\x4d\x3c\x2b\x1a" else ">"
            interfaces = []
            size = struct.unpack(order + "I", size_bytes)[0] - 4
        else:
            size = struct.unpack(order + "I", size_bytes)[0]
        if not 12 <= size + 4 * (block_type == 0x0A0D0D0A) <= 2 * LARGEST_PACKET:
            raise NotARecording("The recording is damaged: one block has an impossible length.")
        body = exactly(file, size - 8)
        if body is None:
            return
        if block_type == 6:  # a packet
            number, high, low, kept, length = struct.unpack_from(order + "IIIII", body)
            link, unit, offset = interfaces[number]
            frame = body[20 : 20 + kept]
            yield (high << 32 | low) * unit + offset, frame if link == ETHERNET else as_ethernet(link, frame), length
        elif block_type == 1:  # a network card
            interfaces.append((struct.unpack_from(order + "H", body)[0], *_clock(body[8:-4], order)))
        next_type = exactly(file, 4)
        if next_type is None:
            return
        block_type = struct.unpack(order + "I", next_type)[0]


def _clock(options: bytes, order: str) -> tuple[float, int]:
    """The unit of a card's clock, and the seconds to add to it."""
    unit, offset = 1e-6, 0
    while len(options) >= 4:
        code, size = struct.unpack_from(order + "HH", options)
        value = options[4 : 4 + size]
        if code == 0:
            break
        if code == 9 and value:
            unit = 2.0 ** -(value[0] & 0x7F) if value[0] & 0x80 else 10.0 ** -value[0]
        elif code == 14 and len(value) == 8:
            offset = struct.unpack(order + "q", value)[0]
        options = options[4 + (size + 3 & ~3) :]
    return unit, offset
