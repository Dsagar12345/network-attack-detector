"""Makes computers far away, by holding back what they send for a while.

In the training lab, everybody sits in the same small network, where an answer takes a tenth of a
millisecond. Real visitors and real attackers are 5 to 250 milliseconds away. If all attackers in
the training data were close, the model would learn to recognise them by that.

So the others send their packets here, and this passes them on to where they wanted to go, later.
Every address gets a distance of its own, and another one every few minutes. A few packets get lost,
as on the real internet. Linux has a tool for this, netem, but many kernels come without it.
"""

import heapq
import random
import socket
import time

PLACES = [bytes([10, 30, 0, last]) for last in (10, 11, 250)]  # the two servers, and the one that gives orders
MOST = 20_000  # packets that wait here at the same time; a flood fills up the line, and the rest is lost


def main():
    arriving = socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(0x0800))
    arriving.bind(("eth0", 0x0800))
    arriving.setsockopt(socket.SOL_SOCKET, 33, 1 << 26)  # SO_RCVBUFFORCE: room for 64 MB
    arriving.settimeout(0.001)
    leaving = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
    waiting, distances, number = [], {}, 0
    while True:
        try:
            for _ in range(50):
                packet, (_, _, kind, _, _) = arriving.recvfrom(65535)
                now, sender = time.monotonic(), packet[12:16]
                if kind != socket.PACKET_HOST or packet[16:20] not in PLACES or len(waiting) > MOST:
                    continue
                far = distances.get(sender)
                if not far or now > far["until"]:
                    far = distances[sender] = {
                        "seconds": min(random.lognormvariate(-3.2, 0.9), 0.3),  # half of them below 40 ms
                        "wobble": random.choice([0.01, 0.05, 0.2]),
                        "lost": random.choice([0, 0, 0.001, 0.01]),
                        "until": now + random.uniform(60, 300),
                        "last": now,
                    }
                if random.random() < far["lost"]:
                    continue
                far["last"] = max(far["last"], now + far["seconds"] * (1 + random.random() * far["wobble"]))
                number += 1
                heapq.heappush(waiting, (far["last"], number, packet))
        except TimeoutError:
            pass
        now = time.monotonic()
        while waiting and waiting[0][0] <= now:
            packet = heapq.heappop(waiting)[2]
            try:
                leaving.sendto(packet, (socket.inet_ntoa(packet[16:20]), 0))
            except OSError:
                pass  # the line is full


if __name__ == "__main__":
    main()
