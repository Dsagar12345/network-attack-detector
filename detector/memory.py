"""What a person has said about the same thing before, and whether it counts again.

I tried this on a million decisions of real companies (docs/learning.md). A program that forgets a whole kind of
alert after one "harmless" would have hidden half of all attacks. With these rules, it is one of 400:

- It has to be exactly the same, with nothing new in it.
- After one "it is an attack", nothing that this computer does is harmless anymore.
- If a kind of alert is often an attack, a person has to look at every single one.
- One of ten comes back to a person anyway, or nobody would notice a mistake.
- Everything ends, at the latest after a year.
"""

import datetime
import json
import secrets
from collections.abc import Mapping
from typing import Any

SAMPLE = 10  # one of so many comes to a person, although the same was harmless before
RARE = 0.05  # if more of the alerts of one kind were attacks, it isn't enough that the same was harmless before
MOST = 365  # days. Nobody can say for longer that something is harmless

# What people have decided about the same thing, the newest first. What the detector has taken over doesn't count.
SAME = """
SELECT * FROM alerts WHERE thing = :thing AND verdict IS NOT NULL AND repeats IS NULL
ORDER BY coalesce(decided, raised) DESC LIMIT 100
"""

# Whether somebody has found out since then that this computer attacks others.
ATTACKED_LATER = """
SELECT 1 FROM alerts
WHERE source = :source AND verdict = 'attack' AND repeats IS NULL AND coalesce(decided, raised) > :since LIMIT 1
"""

# How many alerts of this kind people have judged, and how many of them were attacks.
KIND = """
SELECT count(*) AS judged, coalesce(sum(verdict = 'attack'), 0) AS attacks FROM alerts
WHERE kind = :kind AND verdict IS NOT NULL AND repeats IS NULL
"""


def news(before: Mapping[str, Any], now: Mapping[str, Any]) -> list[str]:
    """What is different this time. Nothing, if it is the same again."""
    found, known = [], {*json.loads(before["targets"]), *tried(before)}
    more = [one for one in (*json.loads(now["targets"]), *tried(now)) if one not in known]
    if more:
        found.append("this is new: " + ", ".join(more[:3]) + (f" and {len(more) - 3} more" if len(more) > 3 else ""))
    adds_up = now["kind"] in ("control", "beacon")  # regular calls only become more and more
    if not adds_up and now["connections"] >= 10 * before["connections"]:
        found.append(f"there were {before['connections']:,} connections then, and {now['connections']:,} now")
    if now["urgent"] > before["urgent"]:
        found.append("it is more urgent than then")
    return found


def tried(alert: Mapping[str, Any]) -> list[str]:
    """The weaknesses that somebody tried, if it is about that."""
    reasons = json.loads(alert["reasons"])
    return [*reasons.get("weaknesses", []), *reasons.get("unnumbered", [])]


def still(until: str | None, now: float) -> bool:
    return until is not None and datetime.date.fromtimestamp(now).isoformat() <= until


def sample() -> bool:
    """Nobody can guess which alert this will be, and an attacker neither."""
    return secrets.randbelow(SAMPLE) == 0
