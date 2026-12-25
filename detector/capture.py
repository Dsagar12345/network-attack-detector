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

HEADERS = 128                   # of each packet, only the first bytes. The detector never sees what people write or read


def command(card):
    if program := shutil.which("tcpdump"):
        return [program, "-i", card, "-n", "-s", str(HEADERS), "-B", "65536", "-U", "-w", "-"]
    program = shutil.which("dumpcap") or str(pathlib.Path(os.environ.get("ProgramFiles", "/usr/bin"), "Wireshark", "dumpcap.exe"))
    if not pathlib.Path(program).exists():
        raise FileNotFoundError("To watch a network card, install tcpdump, or on Windows Wireshark.")
    return [program, "-i", card, "-q", "-s", str(HEADERS), "-B", "64", "-w", "-"]


class Capture:
    def __init__(self, card):
        self.process = subprocess.Popen(command(card), stdout=subprocess.PIPE, stderr=subprocess.PIPE, bufsize=1 << 20)
        self.packets, self.lost, self.messages = self.process.stdout, 0, []
        threading.Thread(target=self._listen, daemon=True).start()

    def _listen(self):
        for line in self.process.stderr:
            text = line.decode(errors="replace").strip()
            if match := re.search(r"(\d+) packets? dropped by kernel", text):
                self.lost = int(match[1])
            elif text:
                self.messages = [*self.messages[-9:], text]

    def ask_for_losses(self):
        """tcpdump answers this signal with its statistics. On Windows, there is no such signal."""
        if os.name == "posix" and self.process.poll() is None:
            self.process.send_signal(signal.SIGUSR1)

    def stop(self):
        self.process.terminate()
