"""Pretends that 20 computers are infected: each one asks another computer for orders, again and again.

Nothing here is dangerous. The orders are random letters, and nobody follows them. What counts is
only how such calls look on the network. Real bots have nothing to do most of the time, so one call
looks like the other. Now and then there is an order, and the next call brings the result.
"""

import asyncio
import email.utils
import random
import re
import sys
import time

from people import FAILURES, move_around, own_addresses

BOSS, PORTS, MINUTES = "10.30.0.250", (80, 443, 4444, 8000, 8080, 9001), 30


def letters(many):
    return "".join(random.choices("abcdefgh \n", k=many)).encode()


async def give_orders(reader, writer):
    try:
        while question := await asyncio.wait_for(reader.read(4096), 120):
            if not (name := re.search(rb"[0-9a-f]{8,}", question)):
                continue  # the rest of a long result
            habits = random.Random(name[0])  # the same ones for the same bot
            answer = b"." * habits.choice([0, 2, 14, 14, 60, 250, 900])
            server = habits.choice(["nginx", "SimpleHTTP/0.6 Python/3.13.9", "Apache/2.4.66 (Debian)"])
            in_two_packets = habits.random() < 0.5
            if random.random() < 0.05:  # something to do
                answer = letters(random.randint(20, 1500))
            if question[:4] not in (b"GET ", b"POST"):
                writer.write(answer + b"\n")
                continue
            head = (
                f"HTTP/1.1 200 OK\r\nServer: {server}\r\nDate: {email.utils.formatdate(usegmt=True)}\r\n"
                f"Content-Type: text/plain\r\nContent-Length: {len(answer)}\r\nConnection: close\r\n\r\n"
            ).encode()
            if in_two_packets:
                writer.write(head)
                writer.write(answer)
            else:
                writer.write(head + answer)
            break
        await writer.drain()
    except FAILURES:
        pass
    writer.close()


async def bot(address, until):
    while time.time() < until:
        every, wobble = random.choice([1, 2, 5, 5, 10, 15, 30, 60]), random.choice([0, 0, 0.05, 0.2, 0.4])
        port, kind = random.choice(PORTS), random.choice(["GET", "GET", "POST", "raw", "open"])
        name = random.randbytes(random.choice([4, 8, 32])).hex()
        agent = random.choice(["curl/8.17.0", "python-requests/2.32.5", "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"])
        usual, result = letters(random.choice([0, 0, 0, 40, 300])), None
        end = time.time() + random.uniform(180, 420)
        while time.time() < min(end, until):
            try:
                reader, writer = await asyncio.open_connection(BOSS, port, local_addr=(address, 0))
                for _ in range(random.randint(5, 40) if kind == "open" else 1):  # some keep one connection open instead
                    report = result or usual
                    if kind in ("GET", "POST"):
                        head = f"{kind} /{name} HTTP/1.1\r\nHost: {BOSS}\r\nUser-Agent: {agent}\r\nAccept: */*\r\n"
                        writer.write(head.encode() + b"Content-Length: %d\r\n\r\n" % len(report) + report)
                    else:
                        writer.write(name.encode() + b" " + report + b"\n")
                    answer = await reader.read(-1 if kind in ("GET", "POST") else 4096)
                    order = answer.split(b"\r\n\r\n")[-1].strip(b".\n")  # dots mean that there is nothing to do
                    result = letters(random.randint(100, 3000)) if order else None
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
    until, moving = time.time() + 60 * MINUTES, asyncio.ensure_future(move_around())
    await asyncio.gather(*(bot(address, until) for address in own_addresses(211, 20)))
    moving.cancel()


if __name__ == "__main__":
    asyncio.run(main())
