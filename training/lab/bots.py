"""Pretends that 20 computers are infected: each one asks another computer for orders, again and again.

Nothing here is dangerous. The orders are random letters, and nobody follows them. What counts
is only how such calls look on the network.
"""

import asyncio
import os
import random
import sys
import time

from people import FAILURES, go_far_away, own_addresses

BOSS, PORTS, MINUTES = "10.30.0.250", (80, 443, 4444, 8000, 8080, 9001), 25


async def give_orders(reader, writer):
    try:
        while question := await asyncio.wait_for(reader.read(4096), 120):
            answer = "".join(random.choices("abcdefgh \n", k=random.choice([0, 0, 2, 20, 150, 800])))
            if question[:4] in (b"GET ", b"POST"):
                writer.write(
                    f"HTTP/1.1 200 OK\r\nServer: nginx\r\nContent-Length: {len(answer)}\r\n"
                    f"Connection: close\r\n\r\n{answer}".encode()
                )
                break
            writer.write(answer.encode() + b"\n")
        await writer.drain()
    except FAILURES:
        pass
    writer.close()


async def bot(address, until):
    while time.time() < until:
        every, wobble, port, kind = (
            random.choice([1, 2, 5, 5, 10, 15, 30, 60]),
            random.choice([0, 0.05, 0.2, 0.4]),
            random.choice(PORTS),
            random.choice(["GET", "GET", "POST", "raw", "open"]),
        )
        name, end = (
            "".join(random.choices("abcdef0123456789", k=random.choice([8, 16, 64]))),
            time.time() + random.uniform(180, 420),
        )
        while time.time() < min(end, until):
            try:
                reader, writer = await asyncio.open_connection(BOSS, port, local_addr=(address, 0))
                for _ in range(random.randint(5, 40) if kind == "open" else 1):  # some keep one connection open instead
                    report = "".join(random.choices("abcdef0123456789", k=random.choice([0, 0, 40, 300])))
                    if kind in ("GET", "POST"):
                        writer.write(
                            f"{kind} /{name} HTTP/1.1\r\nHost: {BOSS}\r\nUser-Agent: python-requests/2.32\r\n"
                            f"Content-Length: {len(report)}\r\n\r\n{report}".encode()
                        )
                    else:
                        writer.write(f"{name} {report}\n".encode())
                    await reader.read(4096)
                    if kind == "open":
                        await asyncio.sleep(every * random.uniform(1 - wobble, 1 + wobble))
                writer.close()
            except FAILURES:
                pass
            await asyncio.sleep(every * random.uniform(1 - wobble, 1 + wobble))
        await asyncio.sleep(random.uniform(5, 60))


async def main():
    if sys.argv[1:] == ["orders"]:
        servers = [await asyncio.start_server(give_orders, "0.0.0.0", port) for port in PORTS]
        await asyncio.gather(*(server.serve_forever() for server in servers))
    if os.environ.get("FAR"):
        go_far_away()
    until = time.time() + 60 * MINUTES
    await asyncio.gather(*(bot(address, until) for address in own_addresses(211, 20)))


if __name__ == "__main__":
    asyncio.run(main())
