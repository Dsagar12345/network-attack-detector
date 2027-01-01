"""Do the alerts reach Splunk, once each, even if it is off for a while? A small web server plays Splunk here."""

import base64
import http.server
import json
import ssl
import threading
import urllib.error
import urllib.parse
import urllib.request

import pytest
from test_page import fill, store  # noqa: F401

from detector.splunk import WAIT, opener, step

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


@pytest.mark.parametrize(
    ("address", "certificate", "checked"),
    [
        ("https://127.0.0.1:8089", "", False),
        ("https://[::1]:8089", "", False),
        ("https://splunk:8089", "none", False),
        ("https://splunk:8089", "", True),  # a company can have a server with this name
        ("https://splunk.example.com:8089", "", True),
        ("https://[2001:db8::5]:8089", "", True),
        ("https://167837955:8089", "", True),  # another way to write 10.1.2.3
    ],
)
def test_the_password_only_goes_to_the_real_splunk(address, certificate, checked, monkeypatch):
    """On this computer, Splunk has a certificate that nobody can check. Anywhere else, it has to be a good one."""
    monkeypatch.setenv("SPLUNK_CERTIFICATE", certificate)
    (secure,) = [one for one in opener(address).handlers if isinstance(one, urllib.request.HTTPSHandler)]
    assert (secure._context.verify_mode == ssl.CERT_REQUIRED and secure._context.check_hostname) == checked


def test_everybody_could_read_the_password(monkeypatch):
    monkeypatch.delenv("SPLUNK_CERTIFICATE", raising=False)
    with pytest.raises(ValueError, match="https"):
        opener("http://splunk.example.com:8089")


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
