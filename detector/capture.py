"""Gets the packets of a network card from a program that was made for it.

That is tcpdump, or on Windows dumpcap, which comes with Wireshark. Only that program needs the
right to see the network's traffic. The detector itself runs without any special rights.
"""

import os
import pathlib
import re
import shutil
import signal
import subprocess
import threading
from typing import BinaryIO, cast

HEADERS = 128  # without rules, only the first bytes of each packet. Then the detector never sees what people write
WHOLE = 262_144


def command(card: str, whole: bool = False) -> list[str]:
    size = str(WHOLE if whole else HEADERS)
    if tcpdump := shutil.which("tcpdump"):
        return [tcpdump, "-i", card, "-n", "-s", size, "-B", "65536", "-U", "-w", "-"]
    program = shutil.which("dumpcap") or str(
        pathlib.Path(os.environ.get("ProgramFiles", "/usr/bin"), "Wireshark", "dumpcap.exe")
    )
    if not pathlib.Path(program).exists():
        raise FileNotFoundError("To watch a network card, install tcpdump, or on Windows Wireshark.")
    return [program, "-i", card, "-q", "-s", size, "-B", "64", "-w", "-"]


class Capture:
    def __init__(self, card: str, whole: bool = False) -> None:
        self.process = subprocess.Popen(  # noqa: S603 - the program is fixed, and no shell reads the card's name
            command(card, whole), stdout=subprocess.PIPE, stderr=subprocess.PIPE, bufsize=1 << 20
        )
        self.packets, self.lost = cast(BinaryIO, self.process.stdout), 0
        self.messages: list[str] = []
        threading.Thread(target=self._listen, daemon=True).start()

    def _listen(self) -> None:
        for line in cast(BinaryIO, self.process.stderr):
            text = line.decode(errors="replace").strip()
            if match := re.search(r"(\d+) packets? dropped by kernel", text):
                self.lost = int(match[1])
            elif text:
                self.messages = [*self.messages[-9:], text]

    def ask_for_losses(self) -> None:
        """tcpdump answers this signal with its statistics. On Windows, there is no such signal."""
        if os.name == "posix" and self.process.poll() is None:
            self.process.send_signal(signal.SIGUSR1)

    def stop(self) -> None:
        self.process.terminate()
