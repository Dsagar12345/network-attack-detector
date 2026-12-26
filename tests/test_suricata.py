"""Does the real Suricata read our rules the same way? This needs Suricata, so it only runs where it is installed.

The variable SURICATA can say how to start it, for example "docker run --rm -v /tmp:/tmp some-image suricata".
"""

import base64
import json
import os
import pathlib
import shlex
import shutil
import subprocess

import pytest
from handmade import pcap, speak

from detector.connections import Meter
from detector.listener import Listener
from detector.rules import Rules
from detector.watch import RULES

COMMAND = shlex.split(os.environ.get("SURICATA", "suricata"))
ATTACKS = json.loads((pathlib.Path(__file__).parent / "recordings" / "known-attacks.json").read_text())
NOT_FOUND = b"HTTP/1.1 404 Not Found\r\nContent-Length: 9\r\n\r\nnot found"
PASSWORDS = b"HTTP/1.1 200 OK\r\nContent-Length: 32\r\n\r\nroot:x:0:0:root:/root:/bin/bash\n"
DIFFERENT = {
    "1230049661": "The attack on CVE-2023-4966 has a header with 24,812 letters, and Suricata gives up on it.",
    "1210442285": "Suricata notices this one only after it has looked at the answer, so it can't say that it worked.",
    "1220354051": "The same.",
}


@pytest.mark.skipif(not shutil.which(COMMAND[0]), reason="Suricata isn't installed")
def test_the_same_alerts(tmp_path):
    """Every known attack once, on a connection of its own. Every third one works."""
    packets = []
    for i, attack in enumerate(ATTACKS.values()):
        words = [(False, base64.b64decode(attack)), (True, NOT_FOUND if i % 3 else PASSWORDS)]
        packets += speak(words, 1.8e9 + i, source_port=20000 + i)
    tmp_path.chmod(0o777)
    (tmp_path / "attacks.pcap").write_bytes(pcap(packets).read())
    (tmp_path / "our.rules").write_text("".join(file.read_text() for file in sorted(RULES.glob("*.rules"))))
    subprocess.run(
        [*COMMAND, "-r", tmp_path / "attacks.pcap", "-S", tmp_path / "our.rules", "-l", tmp_path, "-k", "none"],
        check=True,
        capture_output=True,
        timeout=300,
    )
    events = [json.loads(line) for line in (tmp_path / "eve.json").read_text().splitlines()]
    alerts = [event for event in events if event["event_type"] == "alert"]
    theirs = {
        (event["alert"]["signature_id"], max(event["src_port"], event["dest_port"]))  # the client has the higher port
        for event in alerts
    }

    meter, listener = Meter(listens=True), Listener(Rules().load(RULES))
    for when, data in packets:
        meter.add(when, data, len(data))
    meter.finished(everything=True)
    ours = {(finding.rule.sid, finding.connection.source_port) for finding in listener.listen(*meter.heard())}

    log = (tmp_path / "suricata.log").read_text() if (tmp_path / "suricata.log").exists() else ""
    assert "Error" not in log, log
    assert len(ours) > len(ATTACKS)
    assert theirs - ours == set()
    assert {port for _, port in ours - theirs} <= {20000 + list(ATTACKS).index(sid) for sid in DIFFERENT}
