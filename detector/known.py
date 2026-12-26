"""What does it mean when a rule is true? An alert, or only a hint that may explain another alert.

The free rules of the community also say "this computer uses Dropbox" or "this looks unusual". In
Suricata, that makes thousands of alerts a day, and nobody can read them. Here, only a rule that is
sure about an attack raises one. And all attacks of one computer on another are the same alert, with
the most important question answered first: did it work?
"""

import json
import re
from collections import Counter
from dataclasses import dataclass, field
from typing import Any

from .alerts import KINDS, SERVICES, Alert, address, duration
from .language import Rule
from .rules import Finding

# Suricata's classes of rules, as far as they are about attacks
MEANING = {
    "web-application-attack": "exploit",
    "attempted-admin": "exploit",
    "attempted-user": "exploit",
    "successful-admin": "exploit",
    "successful-user": "exploit",
    "shellcode-detect": "exploit",
    "trojan-activity": "malware",
    "command-and-control": "malware",
    "domain-c2": "malware",
    "coin-mining": "malware",
    "exploit-kit": "malware",
    "targeted-activity": "malware",
    "credential-theft": "phishing",
    "social-engineering": "phishing",
}
# The community sorts its rules into groups, and these say more than the class
GROUPS = {
    "malware": {"MALWARE", "MOBILE_MALWARE", "COINMINER", "WORM", "EXPLOIT_KIT", "CNC"},
    "phishing": {"PHISHING"},
    "exploit": {
        "EXPLOIT", "WEB_SERVER", "WEB_SPECIFIC_APPS", "WEB_CLIENT", "SQL", "ACTIVEX", "ATTACK_RESPONSE", "SHELLCODE",
        "NETBIOS", "RPC", "SCADA", "DOS", "FTP", "IMAP", "POP3", "SMTP", "VOIP", "TELNET", "TFTP", "SNMP", "MISC",
    },
}  # fmt: skip
# Groups of rules in the community's collection that are about habits, or about addresses that call everybody
WEAK = {
    "INFO", "HUNTING", "POLICY", "GAMES", "CHAT", "P2P", "FILE_SHARING", "DYN_DNS", "TA_ABUSED_SERVICES", "TOR", "CINS",
    "DROP", "COMPROMISED", "DNS", "JA3", "ADWARE_PUP", "USER_AGENTS", "REMOTE_ACCESS", "INAPPROPRIATE", "SCAN", "ICMP",
}  # fmt: skip
WORKED = {"successful-admin", "successful-user"}
RECENT = 100  # so many requests are remembered for each alert, in case one of them turns out to have worked
REFUSED = re.compile(r"30[1278]|40[013456]|41[0457]|421|501|505")  # the server says no, or that there is no such page


def category(rule: Rule) -> str:
    words = rule.message.split(None, 2)
    return words[1] if len(words) > 2 and words[0] in ("ET", "ETPRO", "GPL") else ""


def meaning(rule: Rule) -> str | None:
    """The kind of alert, or None if it is only a hint."""
    severity = rule.about.get("signature_severity", ["Major"])[0]
    group = category(rule)
    if group in WEAK or severity not in ("Major", "Critical") or rule.about.get("confidence") == ["Low"]:
        return None
    kind = MEANING.get(rule.kind)
    if kind:
        kind = next((name for name, groups in GROUPS.items() if group in groups), kind)
    if kind == "exploit" and rule.back and rule.kind not in WORKED:  # here, the server attacks its visitor
        return "trap" if rule.about.get("confidence") == ["High"] else None
    return "listed" if kind and not rule.parts and rule.kind not in WORKED else kind


def title(rule: Rule) -> str:
    """What the rule is about, without the groups and numbers in front of it."""
    text = rule.message.split(None, 2)[2] if category(rule) else rule.message
    return re.sub(r"^CVE-\d+-\d+ (?:attack|worked), ", "", text)


def cves(rule: Rule) -> list[str]:
    named = [name.replace("_", "-") for name in rule.about.get("cve", [])]
    named += [
        "CVE-" + one.split(",")[1].strip().removeprefix("CVE-") for one in rule.references if one.startswith("cve,")
    ]
    return sorted(set(named))


def technique(rule: Rule) -> str:
    """Its number in MITRE ATT&CK, like T1059.004."""
    return rule.about.get("mitre_technique_id", [""])[0].replace("_", ".")


@dataclass(slots=True)
class Tally:
    """Counts everything that the rules have found for one alert, because an alert keeps only some of it.

    Otherwise, somebody could hide the one attack that works behind hundreds that don't.
    """

    level: int = 0  # 3 if an attack worked, 2 if that isn't clear, 1 if the server refused all of them
    requests: int = 0
    weaknesses: Counter[str] = field(default_factory=Counter)
    titles: Counter[str] = field(default_factory=Counter)
    unnumbered: Counter[str] = field(default_factory=Counter)  # attacks on weaknesses without a CVE number
    recent: dict[int, list[Finding]] = field(default_factory=dict)  # what was found for each of the last requests

    def add(self, finding: Finding, alert: Alert) -> None:
        weaknesses, words = cves(finding.rule), title(finding.rule)
        self.weaknesses.update(weaknesses)
        self.titles[words] += 1
        if not weaknesses and finding.rule.kind not in WORKED:
            self.unnumbered[words] += 1
        request = id(finding.exchange or finding.connection)
        if request not in self.recent:
            self.requests += finding.sure  # or it is only the consequence of one that was counted already
            if len(self.recent) >= RECENT:
                del self.recent[next(iter(self.recent))]
        same = self.recent.setdefault(request, [])
        same.append(finding)
        level = self.level_of(finding)
        if level == 3 or level > self.level:  # this has to be kept, together with the attack that it belongs to
            kept = {id(one) for one in alert.items}
            more = [one for one in same if id(one) not in kept]
            alert.items += more[: 2 * alert.KEEP - len(alert.items)]
        elif len(alert.items) < alert.KEEP:
            alert.items.append(finding)
        self.level = max(self.level, level)

    @staticmethod
    def level_of(finding: Finding) -> int:
        if finding.rule.kind in WORKED:
            return 3
        if not finding.exchange:
            return 0  # nobody can say what the server made of it
        return 1 if REFUSED.match(finding.exchange.answer) else 2


def add(finding: Finding, alert: Alert) -> None:
    if alert.tally is None:
        alert.tally = Tally()
    alert.tally.add(finding, alert)


def urgent(alert: Alert) -> int:
    """How soon should somebody look at it? 3 is now, and 1 is when there is time."""
    return (alert.tally.level or 2) if alert.kind == "exploit" else KINDS[alert.kind].urgent


def names(alert: Alert) -> list[str]:
    """The weaknesses, or what the rules call it. The most frequent one comes first."""
    found = alert.tally.weaknesses if alert.tally.weaknesses and alert.kind == "exploit" else alert.tally.titles
    return [name for name, _ in found.most_common()]


def some(names: list[str], most: int = 4) -> str:
    """a, b and c"""
    if len(names) > most:
        return ", ".join(names[: most - 1]) + f" and {len(names) - most + 1} others"
    return " and ".join([", ".join(names[:-1]), names[-1]] if len(names) > 1 else names)


def success(alert: Alert, port: int, once: bool) -> str:
    """Which of the attacks worked, and how can one know? The sign belongs to a request, or at least to a connection."""
    worked = next(finding for finding in alert.items if finding.rule.kind in WORKED)
    call = f": {worked.trick}" if worked.trick else ""  # the server called somebody
    if once:
        return f"It worked{call}."
    if not worked.sure:
        return f"One of them worked{call}."
    same = [one for one in alert.items if one.exchange is worked.exchange and one.connection is worked.connection]
    found = list(dict.fromkeys(name for one in same for name in cves(one.rule)))
    where = "" if worked.connection.port == port else f" on port {worked.connection.port}"
    whom = f" for {address(worked.connection.source)}" if len(alert.sources) > 1 else ""
    return f"{some(found) if found else 'One of them'} worked{where}{whom}{call}."


def detail(alert: Alert) -> str:
    """What happened, in a few sentences."""
    source, target, port = alert.usual()
    service = f"port {port}" + (f" ({SERVICES[port]})" if port in SERVICES else "")
    took, what = duration(alert.last - alert.first), some(names(alert))
    if alert.kind == "exploit":
        once, level = alert.tally.requests <= 1, urgent(alert)
        if level == 3:
            end = success(alert, port, once)
        elif level == 1:
            end = "The server refused it." if once else "The server refused all of them."
        else:
            end = f"It is not clear whether {'it' if once else 'one of them'} worked."
        times = "" if once else f" {alert.tally.requests:,} times in {took}"
        who = source if len(alert.sources) == 1 else f"{len(alert.sources):,} addresses"
        return f"{who} attacked {service} of {target}{times}: {what}. {end}"
    whom = f"{target}, {service}" if len(alert.targets) == 1 else f"{len(alert.targets):,} addresses, such as {target}"
    times = "" if alert.count == 1 else f", {alert.count:,} times in {took}"
    if alert.kind == "malware":
        return f"{source} talked with {whom}{times}. A rule knows this as malware: {what}."
    if alert.kind == "trap":
        return f"{source} got something dangerous from {target}, {service}{times}: {what}."
    if alert.kind == "phishing":
        return f"{source} opened a page at {target} that looks like one for stealing passwords: {what}."
    return f"{source} called {whom}{times}. This is on a list of bad addresses: {what}."


def thing(alert: Alert) -> str:
    """What a person has to judge only once."""
    source, target, port = alert.usual()
    if alert.kind == "exploit":
        return f"exploit by {source if len(alert.sources) == 1 else 'many'} at {target} port {port}"
    return f"{alert.kind} rule {alert.items[0].rule.sid} " + (
        f"at {target}" if len(alert.targets) == 1 else f"on {source}"
    )


def row(alert: Alert) -> dict[str, Any]:
    """What the database keeps. Other programs want to know all weaknesses, also if there are hundreds."""
    tried = {"weaknesses": sorted(alert.tally.weaknesses), "unnumbered": sorted(alert.tally.unnumbered)}
    told = {"thing": thing(alert), "detail": detail(alert), "urgent": urgent(alert), "score": 1.0}
    return told | {"reasons": json.dumps(tried if alert.kind == "exploit" else {})}


def evidence(finding: Finding, source: str, target: str) -> tuple:
    """One thing that a rule has noticed, as the page shows it."""
    rule, connection, exchange = finding.rule, finding.connection, finding.exchange
    return (
        finding.time,
        source,
        connection.source_port,
        target,
        connection.port,
        rule.sid,
        title(rule),
        ",".join(cves(rule)),
        technique(rule),
        rule.kind in WORKED,
        rule.about.get("exploited_since", [""])[0].replace("_", "-"),
        rule.about.get("ransomware") == ["Known"],
        exchange.request if exchange else finding.about,
        finding.trick,
        exchange.answer if exchange else "",
        exchange.server if exchange else "",
    )
