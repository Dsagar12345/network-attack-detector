"""Harmless programs. They are as regular as a bot, or as fast as a small attack, and that's why they are here."""

import asyncio
import os
import random
import time

import aiohttp
from people import FAILURES, SERVERS, get, go_far_away, own_addresses

MINUTES = 25
PASSWORD = "{0}-Tr4in!ng-2026".format


def session(address, **options):
    """Programs say less than a browser. The shortest question has 60 bytes, and one with a long key 800."""
    headers = {"User-Agent": random.choice(["curl/8.17.0", "Go-http-client/1.1", "check", "python-requests/2.32.5"])}
    if random.random() < 0.3:
        headers["Authorization"] = f"Bearer {random.randbytes(random.randint(16, 350)).hex()}"
    return aiohttp.ClientSession(
        connector=aiohttp.TCPConnector(local_addr=(address, 0), ssl=False, **options),
        timeout=aiohttp.ClientTimeout(total=20),
        headers=headers,
        skip_auto_headers=random.choice([[], ["Accept"], ["Accept", "Accept-Encoding"]]),
    )


async def knock(address, server, port):
    """Is something listening there?"""
    try:
        _, writer = await asyncio.wait_for(asyncio.open_connection(server, port, local_addr=(address, 0)), 5)
        writer.close()
    except FAILURES:
        pass


async def run(*command):
    process = await asyncio.create_subprocess_exec(
        *command, stdin=asyncio.subprocess.DEVNULL, stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.DEVNULL
    )
    try:
        await asyncio.wait_for(process.wait(), 90)
    except TimeoutError:
        process.kill()


def ssh(address, user, server, command, password=None):
    return run(
        "sshpass",
        "-p",
        password or PASSWORD(user),
        "ssh",
        "-b",
        address,
        "-o",
        "StrictHostKeyChecking=no",
        "-o",
        "LogLevel=ERROR",
        f"{user}@{server}",
        command,
    )


async def monitoring(address, every):
    """Checks all services of both servers, again and again."""
    while True:
        async with session(address, force_close=True) as web:
            for _ in range(200 // every):  # after some minutes, it is another program
                for server in SERVERS:
                    await get(web, f"http://{server}/p/1.html")
                    await get(web, f"https://{server}/api/1")
                    for port in (22, 6379) if server.endswith(".10") else (21, 22, 53):
                        await knock(address, server, port)
                await asyncio.sleep(every)


async def health_check(address, every):
    while True:
        async with session(address, force_close=True) as web:
            for _ in range(300 // every):
                await get(web, f"http://{SERVERS[0]}:8080/api/2")
                await asyncio.sleep(every)


async def search_engine(address):
    """Reads the whole website, one page after the other."""
    while True:
        per_second = random.choice([3, 10, 30])
        async with session(address, force_close=random.random() < 0.6) as web:
            for _ in range(random.randint(150, 500)):
                await get(
                    web,
                    f"http://{random.choice(SERVERS)}/"
                    f"{random.choice('pa')}/{random.randint(1, 40)}{random.choice(['', '.html'])}",
                )
                await asyncio.sleep(random.expovariate(per_second))
        await asyncio.sleep(random.uniform(30, 90))


async def other_server(address):
    """A server that needs this one for each of its own visitors, so it calls all the time."""
    while True:
        per_second, until = random.choice([1, 5, 15, 30]), time.time() + random.uniform(60, 180)
        calls = set()
        async with session(address, force_close=random.random() < 0.8) as web:
            while time.time() < until:
                calls.add(asyncio.ensure_future(get(web, f"http://{SERVERS[0]}:8080/api/{random.randint(1, 20)}")))
                await asyncio.sleep(random.expovariate(per_second))
            await asyncio.sleep(2)


async def nightly_job(address):
    """Asks for a few hundred things as fast as it gets the answers, a few at a time."""
    while True:
        async with session(address, force_close=random.random() < 0.5, limit=random.choice([1, 2, 4])) as web:
            await asyncio.gather(
                *(get(web, f"https://{SERVERS[1]}/api/{random.randint(1, 20)}") for _ in range(random.randint(80, 300)))
            )
        await asyncio.sleep(random.uniform(40, 120))


async def cache(address):
    while True:
        try:
            reader, writer = await asyncio.open_connection(SERVERS[0], 6379, local_addr=(address, 0))
            for _ in range(random.choice([1, 1, 1, 50])):
                writer.write(f"SET key{random.randrange(100)} {'x' * random.randrange(10, 900)}\r\n".encode())
                await reader.readline()
                await asyncio.sleep(random.expovariate(5))
            writer.close()
        except FAILURES:
            pass
        await asyncio.sleep(random.expovariate(2))


async def administrator(address):
    """Signs in, looks around, and mistypes the password now and then."""
    while True:
        server = random.choice(SERVERS)
        for _ in range(random.choice([0, 0, 0, 1, 2])):
            await ssh(address, "admin", server, "true", password="mistyped")
            await asyncio.sleep(random.uniform(1, 5))
        await ssh(
            address,
            "admin",
            server,
            " ; ".join(
                f"ls -la /srv/www/a | head -{random.randint(5, 150)}; sleep {random.uniform(0.3, 6):.1f}"
                for _ in range(random.randint(1, 15))
            ),
        )
        await asyncio.sleep(random.expovariate(1 / 40))


async def automation(address):
    """Sets up servers over SSH, with one connection for each step."""
    while True:
        for _ in range(random.randint(5, 30)):
            await ssh(
                address,
                "deploy",
                random.choice(SERVERS),
                random.choice(["uptime", "df -h; free -m", "cat /etc/passwd", "head -c 200000 /dev/urandom | base64"]),
            )
            await asyncio.sleep(random.choice([0, 0, 1, 3]))
        await asyncio.sleep(random.uniform(40, 120))


async def backup(address):
    """Copies files with rsync, and with FTP, which opens a new connection to another port for every file."""
    while True:
        await run(
            "sshpass",
            "-p",
            PASSWORD("backup"),
            "rsync",
            "-a",
            "--ignore-times",
            "-e",
            f"ssh -b {address} -o StrictHostKeyChecking=no",
            f"backup@{SERVERS[1]}:/home/backup/many/",
            "/tmp/rsync/",
        )
        await asyncio.sleep(random.uniform(20, 60))
        await run(
            "lftp",
            "-c",
            f"set net:socket-bind-ipv4 {address}; set ftp:ssl-allow no; "
            f"open -u backup,{PASSWORD('backup')} {SERVERS[1]}; "
            f"mirror --parallel={random.choice([1, 2, 5])} many /tmp/ftp-{time.time():.0f}",
        )
        await asyncio.sleep(random.uniform(40, 120))


async def video_call(address, port):
    """Sound and pictures in both directions, over UDP."""
    while True:
        bits, size = random.choice([("64K", 160), ("300K", 600), ("1M", 1100), ("3M", 1200)])
        await run(
            *("iperf3", "--client", SERVERS[1], "--port", str(port), "--bind", address, "--udp", "--bidir"),
            *("--bitrate", bits, "--length", str(size), "--time", str(random.randint(15, 80))),
        )
        await asyncio.sleep(random.uniform(5, 60))


async def colleague(address):
    """Sends a file now and then, or fetches one, by hand."""
    place = f"ftp://backup:{PASSWORD('backup')}@{SERVERS[1]}"
    while True:
        await run("sh", "-c", f"head -c {random.choice([2_000, 90_000, 4_000_000])} /dev/urandom > /tmp/report")
        for number in random.sample(range(1, 100), random.randint(1, 3)):
            await run("curl", "-s", "--interface", address, "-T", "/tmp/report", f"{place}/report-{number}")
            await asyncio.sleep(random.uniform(2, 20))
            await run("curl", "-s", "--interface", address, "-o", "/dev/null", f"{place}/many/{number}")
        await asyncio.sleep(random.expovariate(1 / 60))


async def main():
    if os.environ.get("FAR"):
        go_far_away()
    own = iter(own_addresses(61, 20))
    jobs = [
        monitoring(next(own), 10),
        monitoring(next(own), 45),
        health_check(next(own), 5),
        health_check(next(own), 20),
        health_check(next(own), 60),
        search_engine(next(own)),
        other_server(next(own)),
        other_server(next(own)),
        nightly_job(next(own)),
        cache(next(own)),
        administrator(next(own)),
        administrator(next(own)),
        automation(next(own)),
        backup(next(own)),
        video_call(next(own), 5201),
        video_call(next(own), 5202),
        colleague(next(own)),
    ]
    await asyncio.wait([asyncio.ensure_future(job) for job in jobs], timeout=60 * MINUTES)


if __name__ == "__main__":
    asyncio.run(main())
