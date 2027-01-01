"""The page with the alerts. It only reads what the sensor has written, and saves what a person decides.

python -m detector.page                      http://localhost:8090
python -m detector.page --export site        writes the pages into a folder, to publish them
"""

import argparse
import datetime
import ipaddress
import json
import math
import pathlib
import shutil
import sqlite3
import statistics
import sys
import time
from collections.abc import Awaitable, Callable, Iterable
from typing import Annotated, Any

import jinja2
import uvicorn
from fastapi import Depends, FastAPI, Form, Header, HTTPException, Path, Request, Response
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles

from .alerts import BY_DAYS, BY_RULES, KINDS, SERVICES, duration, local
from .features import FIRST_PACKETS
from .memory import MOST
from .patient import KEPT, USUAL, pause, service
from .store import Store

WEB = pathlib.Path(__file__).parent / "web"
ORDINARY = json.loads((WEB / "ordinary.json").read_text(encoding="utf-8"))  # harmless connections, to compare with
SILENT = 30  # seconds without a sign of life from the sensor
SHOWN = 40  # so many findings on the page of an alert
LEARNS = [kind for kind in KINDS if kind not in BY_RULES + BY_DAYS]
FORM_TIME = "%Y-%m-%dT%H:%M"  # as browsers want it
LEARNING = 600  # seconds. If the program that learns has been silent for longer, it isn't running
Number = Annotated[int, Path(lt=2**63)]  # of an alert. The database has no room for longer ones
AGAIN = 90  # days. After that, somebody should look at it again
ONLY_FROM_HERE = "; ".join(
    [
        "default-src 'none'",
        *(f"{what}-src 'self'" for what in ("style", "script", "font", "img", "connect")),
        "form-action 'self'",
        "frame-ancestors 'none'",
        "base-uri 'none'",
    ]
)


def bars(packets: list, middle: float) -> list[dict[str, Any]]:
    """One connection as a drawing: a bar for each packet, up if the caller sent it, and down if it came back."""
    drawn = []
    for side, size, _ in packets:
        tall = 2 + (middle - 3) * math.log1p(size) / math.log1p(1460) if size else middle / 4.5
        look = ("sent" if side > 0 else "received") + ("" if size else " empty")
        top = middle - 0.5 - tall if side > 0 else middle + 0.5
        drawn.append({"look": look, "top": round(top, 1), "tall": round(tall, 1)})
    return drawn


def clock(when: float, seconds: bool = False) -> str:
    return time.strftime("%H:%M:%S" if seconds else "%H:%M", local(when))


def day(when: float) -> str:
    return f"{time.strftime('%A', local(when))} {date(when)} {time.strftime('%Y', local(when))}"


def date(when: float) -> str:
    return time.strftime("%d %B", local(when)).removeprefix("0")


def door(alert: dict[str, Any]) -> str:
    """Which ports an alert is about."""
    ports = {port for *_, port in alert["reasons"].get("places", [])}
    if alert["kind"] == "scan" or (alert["kind"] == "slow scan" and len(ports) > 1):
        return "many ports"
    return service(alert["port"]) if alert["port"] else ""


def again(alert: dict[str, Any]) -> str:
    """What has to happen again, so that a person's "harmless" counts for that too."""
    kind, thing, source, target = (alert[key] for key in ("kind", "thing", "source", "target"))
    if kind == "control" or thing.startswith("beacon to "):
        return f"calls to {target}, port {alert['port']}, from any computer"
    if thing.endswith(("by many strangers", "by many computers")):
        return f"{KINDS[kind].name.lower()} by many {thing.split()[-1]}"
    if thing.endswith("to many"):
        return f"regular calls by {source} to many strangers"
    if kind == "beacon":
        return f"regular calls by {source} to {target if len(alert['targets']) == 1 else 'these addresses'}"
    if kind in ("scan", "slow scan"):
        return f"a port scan by {source}"
    if kind == "upload":
        return f"an upload by {source} to {target}"
    if kind == "spread":
        return f"sign-ins by {source} at these computers"
    if kind in BY_RULES and kind != "exploit":
        return f"this rule and {target if ' at ' in thing else source}"
    return f"{source} and port {alert['port']} of {target}"


def number(value: float) -> str:
    """10,000 and 0.35, but never 0.3500001 or 1e-05."""
    if value >= 100 or value == int(value):
        return f"{value:,.0f}"
    if value >= 0.01:
        return f"{value:.1f}" if value >= 10 else f"{value:.2f}"
    return f"{value:.4f}".rstrip("0").rstrip(".") or "0"


def amount(size: float) -> str:
    for unit in ("bytes", "kB", "MB"):
        if size < 1000:
            return f"{size:,.0f} {unit}" if unit == "bytes" or size >= 100 else f"{size:.1f} {unit}"
        size /= 1000
    return f"{size:,.1f} GB"


def since(date: str) -> str:
    """2021-11-03 as November 2021"""
    return time.strftime("%B %Y", time.strptime(date, "%Y-%m-%d"))


def level(count: int) -> int:
    """How dark a minute is: one step for each power of ten."""
    return min(5, int(math.log10(count)) + 1) if count else 0


TEMPLATES = jinja2.Environment(
    loader=jinja2.FileSystemLoader(WEB), autoescape=True, trim_blocks=True, lstrip_blocks=True
)
TEMPLATES.globals.update(
    KINDS=KINDS, BY_RULES=BY_RULES, BY_DAYS=BY_DAYS, SERVICES=SERVICES, FIRST_PACKETS=FIRST_PACKETS, LIMIT=SILENT,
    again=again, amount=amount, bars=bars, clock=clock, date=date, day=day, door=door, level=level, number=number,
    pause=pause, since=since, ordinary_pauses=ORDINARY["pauses"], duration=duration, KEPT=KEPT, USUAL=USUAL,
)  # fmt: skip
TEMPLATES.filters["median"] = statistics.median


def state(store: Store) -> dict[str, Any]:
    """What the sensor says about itself. The learning part writes there too, and it may have started first."""
    sensor = store.sensor()
    if "seen" not in sensor:
        return {"sensor": {}, "silent": None}
    return {"sensor": sensor, "silent": time.time() - sensor["seen"]}


def names(alert: dict[str, Any], findings: list[dict[str, Any]]) -> list[str]:
    """The attacks that the rules have noticed. The alert's text names the worst ones first, so these come first."""
    attacks = [one for one in findings if one["cve"] or not one["worked"]] or findings
    found = dict.fromkeys(one["cve"].split(",")[0] or one["title"] for one in attacks)
    return sorted(found, key=lambda name: (name not in alert["detail"], alert["detail"].find(name)))


def important(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """What the page has room for. If that isn't all, the attacks that worked come first."""

    def request(one: dict[str, Any]) -> tuple:
        return tuple(one[part] for part in ("source", "source_port", "target", "port", "asked"))

    worked = {request(one) for one in findings if one["worked"]}
    return findings if len(findings) <= SHOWN else sorted(findings, key=lambda one: request(one) not in worked)[:SHOWN]


def overview(store: Store, **look: Any) -> str:
    alerts = store.alerts()
    for alert in alerts[:50]:
        whole = store.alert(alert["id"]) or {"evidence": [], "findings": []}
        alert["evidence"] = whole["evidence"][:3]
        alert["names"] = names(alert, whole["findings"])
    page = TEMPLATES.get_template("overview.html")
    seen = {"traffic": store.traffic(), "totals": store.totals(), "unsure": store.unsure()}
    return page.render(alerts=alerts, **seen, **state(store), **look)


def one_alert(store: Store, number: int, **look: Any) -> str | None:
    alert = store.alert(number)
    if alert is None:
        return None
    page, ordinary, kind = TEMPLATES.get_template("alert.html"), ORDINARY.get(str(alert["port"])), KINDS[alert["kind"]]
    techniques = [kind.technique, *sorted({one["technique"] for one in alert["findings"]} - {"", kind.technique})]
    today = datetime.date.today()
    days = {"today": today, "suggested": today + datetime.timedelta(AGAIN), "latest": today + datetime.timedelta(MOST)}
    shown = {"alert": alert, "findings": important(alert["findings"]), "before": store.before(number), **days}
    most = max((size for _, size in alert["reasons"].get("days", [])), default=0)
    return page.render(**shown, most=most, kind=kind, techniques=techniques, ordinary=ordinary, **state(store), **look)


def learned(store: Store, problem: str = "", given: dict[str, str] | None = None, **look: Any) -> str:
    """What the model has learned from people, and a form to tell it about an attack that it has missed."""
    now, sensor = time.time(), store.sensor()
    today = {name: time.strftime(FORM_TIME, local(when)) for name, when in (("begin", now - 3600), ("end", now))}
    shown = {"trainings": store.trainings(), "learner": now - sensor.get("learner", 0) < LEARNING, "kinds": LEARNS}
    page = TEMPLATES.get_template("learned.html")
    return page.render(**shown, problem=problem, given=today | (given or {}), **state(store), **look)


def export(store: Store, to: pathlib.Path) -> None:
    """The same pages as plain files, for a website that only shows them."""
    look = {"static": "static", "home": "index.html", "link": "alert-{}.html".format, "recorded": "Recorded in the lab"}
    shutil.copytree(WEB / "static", to / "static", dirs_exist_ok=True)
    (to / "index.html").write_text(overview(store, **look), encoding="utf-8")
    for alert in store.alerts():
        (to / f"alert-{alert['id']}.html").write_text(one_alert(store, alert["id"], **look) or "", encoding="utf-8")


def metrics(store: Store) -> str:
    """For Prometheus, so that a company can watch the detector itself."""
    sensor, alerts = store.sensor(), store.alerts()
    values = [
        ("packets_total", "counter", sensor.get("packets", 0), "Packets that the sensor has seen"),
        ("packets_lost_total", "counter", sensor.get("lost", 0), "Packets lost because the sensor was too slow"),
        ("packets_broken_total", "counter", sensor.get("broken", 0), "Packets that made no sense"),
        ("connections_open", "gauge", sensor.get("open", 0), "Connections that are still going on"),
        ("seen_seconds", "gauge", round(sensor.get("seen", 0)), "When the sensor last gave a sign of life"),
        ("connections_total", "counter", sensor.get("connections", 0), "Connections that the model has judged"),
        ("suspicious_total", "counter", sensor.get("suspicious", 0), "Connections that it found suspicious"),
        ("unsure_total", "counter", sensor.get("unsure", 0), "Connections that it wasn't sure about"),
        ("rules", "gauge", sensor.get("rules", 0), "Rules for known attacks that are in use"),
        (
            "messages_given_up_total",
            "counter",
            sensor.get("given_up", 0),
            "Messages that took the rules too long, or made no sense at all",
        ),
        ("connections_unheard_total", "counter", sensor.get("unheard", 0), "Connections that were too much to read"),
        ("packets_forged_total", "counter", sensor.get("forged", 0), "Packets that didn't belong to their connection"),
        ("rules_paused_total", "counter", sensor.get("too_slow", 0), "Rules that were too slow, so they got a break"),
        ("pairs_forgotten_total", "counter", sensor.get("no_room", 0), "Who called whom, forgotten for lack of room"),
    ]
    lines = []
    for name, kind, value, about in values:
        lines += [f"# HELP detector_{name} {about}", f"# TYPE detector_{name} {kind}", f"detector_{name} {value}"]
    lines += ["# HELP detector_alerts Alerts that are kept, by kind", "# TYPE detector_alerts gauge"]
    for kind in KINDS:
        lines.append(f'detector_alerts{{kind="{kind}"}} {sum(alert["kind"] == kind for alert in alerts)}')
    return "\n".join(lines) + "\n"


def make_app(database: str | pathlib.Path, hosts: Iterable[str] = ("localhost", "127.0.0.1")) -> FastAPI:
    store = Store(database)
    app = FastAPI(title="Network attack detector", docs_url=None, redoc_url=None)
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=list(hosts))  # not for other websites
    app.mount("/static", StaticFiles(directory=WEB / "static"), name="static")

    @app.middleware("http")
    async def only_from_here(request: Request, call_next: Callable[[Request], Awaitable[Response]]) -> Response:
        answer = await call_next(request)
        answer.headers["Content-Security-Policy"] = ONLY_FROM_HERE
        answer.headers["X-Content-Type-Options"] = "nosniff"
        # Only this page may know where somebody comes from. With "no-referrer", a browser doesn't even tell this page
        answer.headers["Referrer-Policy"] = "same-origin"
        return answer

    @app.get("/", response_class=HTMLResponse)
    def everything() -> str:
        return overview(store)

    @app.get("/alert/{number}", response_class=HTMLResponse)
    def one(number: Number) -> str:
        if page := one_alert(store, number):
            return page
        raise HTTPException(404, "There is no alert with this number.")

    def from_this_page(sec_fetch_site: str = Header(""), origin: str = Header(""), host: str = Header("")) -> None:
        """A browser says where a click comes from, and no website can change that. Other programs say nothing."""
        if sec_fetch_site:
            here = sec_fetch_site == "same-origin"
        else:  # old browsers only say the origin
            here = not origin or origin.partition("://")[2] == host
        if not here:
            raise HTTPException(403, "Only this page can save a decision.")

    @app.post("/alert/{number}", dependencies=[Depends(from_this_page)])
    def decide(
        number: Number,
        verdict: str = Form(pattern="^(attack|harmless)$"),
        note: str = Form("", max_length=2000),
        again: str = Form("", pattern="^(yes)?$"),
        until: Annotated[datetime.date | None, Form()] = None,
    ) -> Response:
        today = datetime.date.today()
        if again and not (until and today <= until <= today + datetime.timedelta(MOST)):
            raise HTTPException(422, "Nobody can say for more than a year that something is harmless.")
        if not store.decide(number, verdict, note.strip(), until.isoformat() if again and until else None):
            raise HTTPException(404, "There is no alert with this number.")
        return RedirectResponse(f"/alert/{number}", status_code=303)

    @app.get("/learned", response_class=HTMLResponse)
    def what_it_has_learned() -> str:
        return learned(store)

    @app.post("/missed", dependencies=[Depends(from_this_page)])
    def missed(
        begin: Annotated[datetime.datetime, Form()],
        end: Annotated[datetime.datetime, Form()],
        source: str = Form(max_length=45),
        target: str = Form("", max_length=45),
        kind: str = Form(pattern=f"^({'|'.join(LEARNS)})$"),
        note: str = Form("", max_length=2000),
    ) -> Response:
        given = {"source": source, "target": target, "kind": kind, "note": note}
        given |= {"begin": begin.strftime(FORM_TIME), "end": end.strftime(FORM_TIME)}
        try:
            who, whom = (str(ipaddress.ip_address(one.strip())) if one.strip() else "" for one in (source, target))
        except ValueError:
            return HTMLResponse(learned(store, "An address looks like 10.20.0.30.", given), 422)
        try:
            first, last = begin.timestamp(), end.timestamp() + 59  # the form knows only minutes
        except (OSError, OverflowError, ValueError):  # Windows doesn't know times before 1970
            return HTMLResponse(learned(store, "This time can't be right.", given), 422)
        number = store.tell(kind, who, first, last, note.strip(), whom)
        if number is None:
            problem = f"The detector remembers no connection that {who} began in that time."
            return HTMLResponse(learned(store, problem, given), 404)
        return RedirectResponse(f"/alert/{number}", status_code=303)

    @app.post("/forget", dependencies=[Depends(from_this_page)])
    def forget() -> Response:
        store.forget_lessons()
        return RedirectResponse("/learned", status_code=303)

    @app.get("/api/alerts")
    def for_programs() -> list[dict[str, Any]]:
        return store.alerts()

    @app.get("/api/alerts/{number}")
    def with_proof(number: Number) -> dict[str, Any]:
        """One alert, with everything that the page shows about it. Attackers have chosen some of these words."""
        if alert := store.alert(number):
            return alert
        raise HTTPException(404, "There is no alert with this number.")

    @app.get("/api/version")
    def version() -> list[float]:
        """Changes whenever there is something new to see."""
        alerts = store.alerts()
        return [len(alerts), max((alert["last_seen"] for alert in alerts), default=0), store.totals()["connections"]]

    @app.get("/metrics", response_class=PlainTextResponse)
    def for_prometheus() -> str:
        return metrics(store)

    @app.get("/health")
    def health() -> Response:
        """200 if the sensor is alive, and 503 if it isn't."""
        alive = time.time() - store.sensor().get("seen", 0) < SILENT
        return JSONResponse({"sensor": "alive" if alive else "silent"}, status_code=200 if alive else 503)

    return app


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--database", type=pathlib.Path, default=pathlib.Path("detector.db"))
    parser.add_argument("--host", default="127.0.0.1", help="the default can only be reached from this computer")
    parser.add_argument("--export", type=pathlib.Path, help="write the pages into this folder instead")
    args = parser.parse_args()
    try:
        if args.export:
            export(Store(args.database), args.export)
        else:
            app = make_app(args.database)
            print("The page is at http://localhost:8090", flush=True)
            uvicorn.run(app, host=args.host, port=8090, log_level="warning", use_colors=False)
    except sqlite3.OperationalError as error:
        sys.exit(f"{args.database}: {error}")
