"""Reads the big recordings over the internet while they arrive, so that they never have to fit on the disk.

- CICIDS2017: five days in one office network, 52 GB. https://www.unb.ca/cic/datasets/ids-2017.html
- CSE-CIC-IDS2018: nine days in another one, with a recording from every computer. From each
  day, this takes the attacked computer and some others. https://www.unb.ca/cic/datasets/ids-2018.html
"""

import io
import random
import re
import time
import urllib.parse
import urllib.request
import zipfile

from detector.packets import read

URL_2017 = "https://huggingface.co/datasets/bencorn/CICIDS2017/resolve/main/pcaps/"
URL_2018 = "https://cse-cic-ids2018.s3.ca-central-1.amazonaws.com/Original Network Traffic and Log data/"
DAYS_2017 = {
    day: f"{day}-{'w' if day == 'Wednesday' else 'W'}orkingHours.pcap"
    for day in ("Monday", "Tuesday", "Wednesday", "Thursday", "Friday")
}


class Remote(io.RawIOBase):
    """A file on a web server, to be read like one on the disk. If the connection breaks, it goes on where it was."""

    def __init__(self, url):
        self.url, self.position, self.answer = urllib.parse.quote(url, safe=":/"), 0, None
        with urllib.request.urlopen(urllib.request.Request(self.url, method="HEAD"), timeout=60) as head:
            self.size = int(head.headers["Content-Length"])

    def readable(self):
        return True

    def seekable(self):
        return True

    def tell(self):
        return self.position

    def seek(self, offset, whence=0):
        position = offset + (0, self.position, self.size)[whence]
        if position != self.position:
            self.position, self.answer = position, None
        return position

    def readinto(self, buffer):
        if self.position >= self.size:
            return 0
        for attempt in range(8):
            try:
                if self.answer is None:
                    request = urllib.request.Request(self.url, headers={"Range": f"bytes={self.position}-"})
                    self.answer = urllib.request.urlopen(request, timeout=60)
                got = self.answer.readinto(buffer)
                if got:
                    self.position += got
                    return got
            except OSError:
                pass
            self.answer = None
            time.sleep(2**attempt)
        raise OSError(f"The server stopped answering: {self.url}")


def packets_2017(day):
    """Every packet of one day, as the switch saw it."""
    yield from read(io.BufferedReader(Remote(URL_2017 + DAYS_2017[day]), 4 << 20))


def archive_2018(day):
    """The recordings of one day: a zip file with one recording for each computer."""
    return zipfile.ZipFile(io.BufferedReader(Remote(f"{URL_2018}{day}/pcap.zip"), 1 << 20))


def choose_2018(archive, victims, others, seed):
    """The recordings of the attacked computers, and of some others: {file name: address}"""
    found = {name: re.search(r"172\.31\.\d+\.\d+", name) for name in archive.namelist() if not name.endswith(".lnk")}
    addresses = {
        name: match[0] for name, match in found.items() if match
    }  # one file without an address is a copy from another day
    wanted = [name for name, address in addresses.items() if address in victims]
    rest = sorted(name for name in addresses if name not in wanted and archive.getinfo(name).file_size > 1e6)
    return {name: addresses[name] for name in wanted + random.Random(seed).sample(rest, others)}
