"""The page in a real browser. It says more about itself than the client of the other tests does."""

import functools
import http.server
import os
import threading
import time

import pytest
import uvicorn
from test_page import fill, store  # noqa: F401 - the other tests use it too

from detector.page import make_app

playwright = pytest.importorskip("playwright.sync_api", reason="a job on GitHub does this, and it needs Playwright")


@pytest.fixture(scope="module")
def browser():
    with playwright.sync_playwright() as program:
        try:
            one = program.chromium.launch()
        except playwright.Error:
            try:
                one = program.chromium.launch(channel="chrome")  # GitHub's computers already have this one
            except playwright.Error:
                if "GITHUB_ACTIONS" in os.environ:
                    raise
                pytest.skip("Playwright has no browser here")
        yield one
        one.close()


@pytest.fixture
def address(store):  # noqa: F811
    server = uvicorn.Server(uvicorn.Config(make_app(store.path), port=0, log_level="warning"))
    thread = threading.Thread(target=server.run)
    thread.start()
    while not server.started:
        time.sleep(0.05)
    yield f"http://localhost:{server.servers[0].sockets[0].getsockname()[1]}"
    server.should_exit = True
    thread.join()


@pytest.fixture
def tab(browser):
    tab = browser.new_page()
    tab.set_default_timeout(10_000)
    yield tab
    tab.close()


@pytest.mark.parametrize("button, says", [("attack", "You said that it is an attack"), ("harmless", "it is harmless")])
def test_a_person_decides(store, address, tab, button, says):  # noqa: F811
    alert = fill(store)
    tab.goto(address)
    tab.click(f"a[href='/alert/{alert.id}']")
    tab.fill("textarea[name=note]", "I asked the administrator.")
    tab.click(f"button[value={button}]")
    tab.wait_for_selector(f"text={says}")
    assert [store.alert(alert.id)[key] for key in ("verdict", "note")] == [button, "I asked the administrator."]


def test_a_person_teaches_it(store, address, tab):  # noqa: F811
    """Both forms on the other page arrive, too."""
    fill(store)
    tab.goto(f"{address}/learned")
    tab.fill("input[name=source]", "10.20.0.30")
    tab.click("form[action='/missed'] button")
    tab.wait_for_selector("text=The detector remembers no connection that 10.20.0.30 began in that time.")


def test_another_website_decides_nothing(store, address, tab, tmp_path):  # noqa: F811
    """A page somewhere on the internet, which clicks on the button as soon as somebody opens it."""
    alert = fill(store)
    form = f'<form method="post" action="{address}/alert/{alert.id}"><input name="verdict" value="harmless"></form>'
    (tmp_path / "index.html").write_text(form + "<script>document.forms[0].submit()</script>")
    handler = functools.partial(http.server.SimpleHTTPRequestHandler, directory=tmp_path)
    with http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler) as evil:
        threading.Thread(target=evil.serve_forever).start()
        tab.goto(f"http://127.0.0.1:{evil.server_port}/")
        tab.wait_for_selector("text=Only this page can save a decision.")
        evil.shutdown()
    assert store.alert(alert.id)["verdict"] is None


def test_what_an_attacker_wrote_never_runs(store, address, tab):  # noqa: F811
    evil = "<script>document.title = 'mine'</script><img src=x onerror=\"document.title = 'mine'\">"
    alert, problems = fill(store, detail=evil), []
    tab.on("console", lambda message: problems.append(message.text))
    for path in ("/", f"/alert/{alert.id}", "/learned"):
        tab.goto(address + path)
        assert tab.title() != "mine" and not problems
    tab.goto(f"{address}/alert/{alert.id}")
    assert evil in tab.inner_text("body"), "but everybody can read it"
