"""Ordinary visitors of the two servers. Everybody is different, and nobody is regular.

people.py                   30 people, each with an address of their own
people.py --one-address     60 people behind one address, as in an office
"""

import argparse
import asyncio
import random
import struct
import subprocess
import time

import aiohttp

SERVERS = "10.30.0.10", "10.30.0.11"
FAILURES = (aiohttp.ClientError, OSError, asyncio.TimeoutError)


def own_addresses(first, many):
    """Gives this container more addresses, so that it can be many computers at once."""
    addresses = [f"10.30.0.{first + i}" for i in range(many)]
    for address in addresses:
        subprocess.run(["ip", "address", "add", f"{address}/24", "dev", "eth0"], check=False, stderr=subprocess.DEVNULL)
    return addresses


def go_far_away(far=True):
    """From now on, everything that this container sends goes through far.py, or not any more."""
    subprocess.run(["ethtool", "-K", "eth0", "tx", "off"], check=True, stdout=subprocess.DEVNULL)
    for place in ("10.30.0.10/31", "10.30.0.250/32"):
        way = ["replace", place, "via", "10.30.0.2"] if far else ["delete", place]
        subprocess.run(["ip", "route", *way], check=far, stderr=subprocess.DEVNULL)


async def move_around():
    """Every few minutes, the computers in this container are somewhere else: close to the servers, or far away."""
    while True:
        go_far_away(random.random() < 0.5)
        await asyncio.sleep(random.uniform(120, 300))


async def get(session, url, seen=None):
    """Asks for a page. A browser remembers what it has "seen", and only asks whether that has changed."""
    seen = {} if seen is None else seen
    try:
        async with session.get(url, headers={"If-None-Match": seen[url]} if url in seen else {}) as answer:
            await answer.read()
            if "ETag" in answer.headers:
                seen[url] = answer.headers["ETag"]
    except FAILURES:
        pass  # the server may be down, because it is being attacked


def browser():
    """What a browser sends along with every question: between 300 and 1,000 bytes."""
    system = random.choice(["Windows NT 10.0; Win64; x64", "Macintosh; Intel Mac OS X 10_15_7", "Linux; Android 16; K"])
    headers = {
        "User-Agent": f"Mozilla/5.0 ({system}) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36",
        "Accept": random.choice(["*/*", "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,*/*;q=0.8"]),
        "Accept-Language": random.choice(["en-IN,en;q=0.9", "en-US,en;q=0.9,hi;q=0.8,mr;q=0.7"]),
        "Sec-Fetch-Mode": "navigate",
    }
    if random.random() < 0.7:
        headers["Cookie"] = f"session={random.randbytes(random.randint(8, 300)).hex()}"
    return headers


async def look_up(address):
    """Asks for the address of a website, as every program does first."""
    name = f"{random.choice(['www', 'mail', 'api', 'cdn', 'static'])}{random.randrange(500)}.example"
    question = (
        struct.pack(">HHHHHH", random.randrange(65536), 0x0100, 1, 0, 0, 0)
        + b"".join(bytes([len(part)]) + part.encode() for part in name.split("."))
        + b"\0\0\1\0\1"
    )
    transport, _ = await asyncio.get_running_loop().create_datagram_endpoint(
        asyncio.DatagramProtocol, local_addr=(address, 0), remote_addr=("10.30.0.11", 53)
    )
    transport.sendto(question)
    await asyncio.sleep(0.2)
    transport.close()


async def person(address, until):
    """Reads pages as a browser does: first the page, then its pictures over a few connections at once."""
    parallel, keeps, secure = random.choice([1, 2, 6, 6, 6, 8]), random.random() < 0.7, random.random() < 0.5
    patience, headers, seen = random.choice([2, 5, 10, 25]), browser(), {}
    await asyncio.sleep(random.uniform(0, 40))
    while time.time() < until:
        site = f"http{'s' * secure}://{random.choice(SERVERS)}"
        await look_up(address)
        connector = aiohttp.TCPConnector(
            local_addr=(address, 0), limit_per_host=parallel, force_close=not keeps, ssl=False
        )
        timeout = aiohttp.ClientTimeout(total=30)
        async with aiohttp.ClientSession(connector=connector, timeout=timeout, headers=headers) as session:
            if random.random() < 0.5:
                await get(session, f"{site}/favicon.ico")  # every browser asks for it, but it isn't there
            for _ in range(random.randint(1, 10)):
                await get(session, f"{site}/p/{random.randint(1, 40)}.html", seen)
                await asyncio.gather(
                    *(
                        get(session, f"{site}/a/{random.randint(1, 200)}", seen)
                        for _ in range(random.choice([0, 2, 5, 12, 25]))
                    )
                )
                if random.random() < 0.03:
                    await get(session, f"{site}/big/{random.randint(1, 3)}")
                if random.random() < 0.15:  # a page that keeps asking for news
                    every = random.choice([0.5, 1, 3, 8])
                    for _ in range(random.randint(4, 25)):
                        await get(session, f"{site}/api/{random.randint(1, 20)}")
                        await asyncio.sleep(every)
                await asyncio.sleep(random.lognormvariate(0, 0.9) * patience)
        await asyncio.sleep(random.expovariate(1 / 30))


async def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--one-address", action="store_true")
    parser.add_argument("--minutes", type=float, default=30)
    args = parser.parse_args()
    addresses = ["10.30.0.50"] * 60 if args.one_address else own_addresses(101, 30)
    until, moving = time.time() + 60 * args.minutes, asyncio.ensure_future(move_around())
    await asyncio.gather(*(person(address, until) for address in addresses))
    moving.cancel()


if __name__ == "__main__":
    asyncio.run(main())
