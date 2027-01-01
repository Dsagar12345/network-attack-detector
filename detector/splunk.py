"""Sends every alert to Splunk, in the format of my Active Directory lab. So its dashboard shows both.

    python -m detector.splunk --database detector.db

It needs SPLUNK_PASSWORD, and SPLUNK_ADDRESS if Splunk isn't on this computer. If Splunk is off
for a while, the alerts wait.
"""

import argparse
import base64
import json
import os
import pathlib
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

from .alerts import KINDS
from .store import Store

HERE = {"localhost", "127.0.0.1", "::1", "host.docker.internal"}  # names of this computer
WAIT = 10  # seconds after an alert was raised. By then, it can say more than "3 calls"


def opener(address: str) -> urllib.request.OpenerDirector:
    """Splunk makes its own certificate, which nobody can check. That is fine if it never leaves this computer.

    But if Splunk is somewhere else, somebody on the way could read the password. Then the certificate has to be
    good. SPLUNK_CERTIFICATE can be a file with the one that your company has made. In the lab, it says "none",
    because Splunk has a name of its own there, but is still on this computer.
    """
    context, url = ssl.create_default_context(), urllib.parse.urlparse(address)
    own = os.environ.get("SPLUNK_CERTIFICATE", "")
    if url.hostname in HERE or own == "none":
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    elif url.scheme != "https":
        raise ValueError("Splunk isn't on this computer, so its address has to begin with https://")
    elif own:
        context.load_verify_locations(own)
    return urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=context))


def message(alert: dict[str, Any]) -> dict[str, Any]:
    return {
        "rule": KINDS[alert["kind"]].name,
        "technique": KINDS[alert["kind"]].technique,
        "src": alert["source"],
        "account": "",
        "detail": alert["detail"],
        "first_seen": alert["first_seen"],
        "sensor": "network",
        "dest": alert["target"],
        "score": round(alert["score"], 2),
        "urgent": alert["urgent"],
    }


def send(alert: dict[str, Any], address: str, password: str) -> None:
    where = urllib.parse.urlencode({"index": "alerts", "sourcetype": "lab:alert", "source": "network-attack-detector"})
    login = base64.b64encode(f"admin:{password}".encode()).decode()
    request = urllib.request.Request(  # noqa: S310 - the address comes from whoever starts this program
        f"{address}/services/receivers/simple?{where}",
        json.dumps(message(alert)).encode(),
        {"Authorization": "Basic " + login},
    )
    with opener(address).open(request, timeout=20):
        pass


def step(store: Store, address: str, password: str, now: float | None = None) -> int:
    """Sends what is waiting, the oldest first. Returns how many alerts that were."""
    waiting = store.unsent((now or time.time()) - WAIT)
    for alert in waiting:
        send(alert, address, password)
        store.sent(alert["id"])  # only now, so that nothing gets lost if Splunk is off
    return len(waiting)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--database", type=pathlib.Path, default=pathlib.Path("detector.db"))
    args = parser.parse_args()
    address, password = os.environ.get("SPLUNK_ADDRESS", "https://127.0.0.1:8089"), os.environ["SPLUNK_PASSWORD"]
    try:
        opener(address)
    except (OSError, ValueError) as error:  # a file that isn't there, or isn't a certificate
        sys.exit(f"The password stays here: {error}")
    store = Store(args.database)
    working: bool | None = None  # nobody knows before the first alert
    print("Waiting for alerts.", flush=True)
    while True:
        works, problem = working, ""
        try:
            if step(store, address, password):
                works = True
        except (urllib.error.URLError, OSError) as error:
            works, problem = False, f"{error}"
        if works != working:
            print(
                "Splunk gets every alert." if works else f"Splunk doesn't answer, so the alerts wait: {problem}",
                flush=True,
            )
            working = works
        time.sleep(5)
