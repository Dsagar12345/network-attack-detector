"""How fast is the detector? Lets it read a recording as fast as it can.

python -m training.speed recording.pcap
"""

import sys
import time

from detector.connections import Meter
from detector.model import Model
from detector.packets import read
from detector.watch import Detector


def measure(name: str) -> None:
    with open(name, "rb") as file:
        packets = list(read(file))
    size = sum(length for _, _, length in packets)

    meter, begin = Meter(), time.perf_counter()
    for packet in packets:
        meter.add(*packet)
    connections = meter.finished(everything=True)
    counting = time.perf_counter() - begin

    detector, begin = Detector(Model()), time.perf_counter()
    for at in range(0, len(connections), 500):
        detector.judge(connections[at : at + 500])
    judging = time.perf_counter() - begin

    print(f"{len(packets):,} packets, {size / 1e9:.2f} GB, {len(connections):,} connections")
    print(
        f"packets into connections: {len(packets) / counting:,.0f} packets/s = {size * 8 / counting / 1e9:.1f} Gbit/s"
    )
    print(f"judging connections: {len(connections) / judging:,.0f} connections/s")


if __name__ == "__main__":
    measure(sys.argv[1])
