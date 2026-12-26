"""Can the detector read every kind of recording, and does it survive damaged ones?"""

import io

import pytest
from handmade import Talk, frame, pcap, pcapng
from hypothesis import given, settings
from hypothesis import strategies as st

from detector.packets import NotARecording, read

PACKETS = Talk().visit().packets


@pytest.mark.parametrize(
    "recording",
    [
        pcap(PACKETS),
        pcap(PACKETS, ">"),
        pcap(PACKETS, nanoseconds=True),
        pcap(PACKETS, ">", nanoseconds=True),
        pcapng(PACKETS),
        pcapng(PACKETS, ">"),
    ],
    ids=[
        "pcap",
        "pcap, big-endian",
        "pcap, nanoseconds",
        "pcap, big-endian, nanoseconds",
        "pcapng",
        "pcapng, big-endian",
    ],
)
def test_every_format(recording):
    found = list(read(recording))
    assert [data for _, data, _ in found] == [data for _, data in PACKETS]
    assert [time for time, _, _ in found] == pytest.approx([time for time, _ in PACKETS], abs=2e-6)


@pytest.mark.parametrize(
    "link, cut",
    [
        (101, lambda f: f[14:]),
        (113, lambda f: bytes(14) + f[12:14] + f[14:]),
        (276, lambda f: f[12:14] + bytes(18) + f[14:]),
    ],
    ids=["no header", "Linux, any card", "Linux, any card, new"],
)
def test_other_headers(link, cut):
    """Whatever comes before the IP header, the rest has to look the same."""
    found = list(read(pcap([(time, cut(data)) for time, data in PACKETS], link=link)))
    assert [data[12:] for _, data, _ in found] == [data[12:] for _, data in PACKETS]


@pytest.mark.parametrize("make", [pcap, pcapng])
def test_cut_off(make):
    """A recording that is still being written, or was cut off, simply ends there."""
    whole = make(PACKETS).getvalue()
    for end in range(len(whole) - 400, len(whole)):
        assert len(list(read(io.BytesIO(whole[:end])))) in range(len(PACKETS) - 8, len(PACKETS) + 1)


def test_not_a_recording():
    for data in (b"", b"PK\x03\x04 a zip file", b"\xd4\xc3\xb2\xa1" + bytes(16) + b"\x01\x00\x00\x00" + b"\xff" * 16):
        with pytest.raises(NotARecording):
            list(read(io.BytesIO(data)))


@settings(max_examples=1000)
@given(
    kind=st.sampled_from(
        [
            b"\xd4\xc3\xb2\xa1",
            b"\xa1\xb2\x3c\x4d",
            b"\x0a\x0d\x0d\x0a",
            pcapng(PACKETS).getvalue()[:60],
            pcap(PACKETS).getvalue()[:200],
        ]
    ),
    garbage=st.binary(max_size=400),
)
def test_garbage(kind, garbage):
    """Whatever is in the file, the only thing that may come out is a packet or a clear message."""
    try:
        for _, data, _ in read(io.BytesIO(kind + garbage)):
            assert isinstance(data, bytes)
    except NotARecording:
        pass


def test_frame_is_right():
    """The packets that these tests build have to be real ones, so another program checks them."""
    scapy = pytest.importorskip("scapy.all")
    packet = scapy.Ether(frame(size=100))
    assert (packet[scapy.IP].src, packet[scapy.TCP].dport, len(packet[scapy.TCP].payload)) == ("10.0.0.5", 80, 100)
