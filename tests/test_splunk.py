"""Do the alerts reach Splunk, once each, even if it is off for a while? A small web server plays Splunk here."""

import base64
import http.server
import json
import threading
import urllib.error
import urllib.parse

import pytest
from test_page import fill, store  # noqa: F401

from detector.splunk import WAIT, step

LATER = 1.8e9 + 5 + WAIT + 1


@pytest.fixture
def splunk():
    class Splunk(http.server.BaseHTTPRequestHandler):
        got, off = [], False

        def do_POST(self):
            body = self.rfile.read(int(self.headers["Content-Length"]))
            if not Splunk.off:
                Splunk.got.append((self.path, self.headers["Authorization"], json.loads(body)))
            self.send_response(503 if Splunk.off else 200)
            self.end_headers()

        def log_message(self, *_):
            pass

    server = http.server.HTTPServer(("127.0.0.1", 0), Splunk)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield Splunk, f"http://127.0.0.1:{server.server_port}"
    server.shutdown()


def test_every_alert_once(store, splunk):  # noqa: F811
    server, address = splunk
    fill(store)
    assert step(store, address, "secret", LATER) == 1 and step(store, address, "secret", LATER) == 0
    ((path, login, alert),) = server.got
    assert urllib.parse.parse_qs(urllib.parse.urlparse(path).query) == {
        "index": ["alerts"],
        "sourcetype": ["lab:alert"],
        "source": ["network-attack-detector"],
    }
    assert base64.b64decode(login.split()[1]) == b"admin:secret"
    assert {"rule", "technique", "src", "account", "detail", "first_seen"} <= alert.keys(), (
        "the dashboard of the Active Directory lab needs all of these"
    )
    assert alert["rule"] == "Password guessing" and alert["src"] == "10.0.0.9"


def test_not_too_early(store, splunk):  # noqa: F811
    fill(store)
    assert step(store, splunk[1], "secret", now=1.8e9 + 6) == 0


def test_splunk_is_off(store, splunk):  # noqa: F811
    server, address = splunk
    fill(store)
    server.off = True
    with pytest.raises(urllib.error.HTTPError):
        step(store, address, "secret", LATER)
    server.off = False
    assert step(store, address, "secret", LATER) == 1 and len(server.got) == 1
