"""Writes a rule for every known weakness that is used in real attacks, as far as that is possible.

    python3 -m training.cves nuclei-templates known_exploited_vulnerabilities.json

CISA, the cyber defence agency of the USA, keeps a list of the weaknesses that attackers really use. For
many of them, the Nuclei project has a template: the requests that show whether a server has this
weakness. An attacker has to ask for the same page and put the same kind of trick into the same place.
So that is what a rule looks for: the page, the place and the kind of trick, but not the exact words
of the template, because every attacker chooses other ones.

A template that only looks at a version number gives no rule, because visitors do the same.
"""

import argparse
import base64
import binascii
import json
import pathlib
import re
import urllib.parse
from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import Any

import yaml

from detector.rules import Rules, Talk
from detector.text import normal_uri, web_request

OUTPUT = pathlib.Path(__file__).parents[1] / "rules" / "known-exploited.rules"
EXAMPLES = pathlib.Path(__file__).parents[1] / "tests" / "recordings" / "known-attacks.json"
GAP = "\0"  # stands for something that can be different every time
MOST = 6  # rules for one weakness

# The kinds of tricks. Each has a name for people and a regular expression. In an address, a plus can be a space
SPACE = r"(?:[\s+]|%20|/\*.*?\*/)"
TRICKS = {
    "a path that leads outside": r"(?:\.|%2e|%252e|%u002e){2}(?:[/\\;]|%2f|%5c|%252f|%255c|%c0%af)",
    "Java's JNDI": r"\$\{[^\r\n]{0,200}?(?:jndi|lower:|upper:|::-)|jndi:(?:ldap|rmi|dns|iiop)",
    "a command": (
        r"(?:[;|&`\n]|\$\(|%0a|\$IFS)\s*\+?(?:/usr)?(?:/s?bin/)?(?:id|cat|ls|uname|whoami|ping|curl|wget|nslookup|nc|"
        r"sleep|echo|expr|touch|cmd|powershell|certutil|bash|sh|busybox|ifconfig|type|dig|telnetd|python\d?|perl|chmod)"
        r"(?=\W|$|_)|(?:[=:\"'(]|^)\s*(?:/usr)?(?:/s?bin/)?(?:cat|curl|wget|ping|nslookup|sleep|bash|sh|touch|echo|nc|"
        r"certutil|powershell)(?:[\s+]|%20|\$\{?IFS)+[^\s=&]|/bin/(?:ba|da)?sh|cmd(?:\.exe|\s*/c)"
    ),
    "SQL": (
        rf"union{SPACE}+(?:all{SPACE}+)?select|(?:pg_)?sleep{SPACE}*\(|benchmark{SPACE}*\(|waitfor{SPACE}+delay|"
        r"extractvalue\s*\(|updatexml\s*\(|xp_cmdshell|information_schema|gtid_subset|"
        rf"['\")]{SPACE}*(?:or|and|\|\|){SPACE}+[\w'\"(]+{SPACE}*(?:=|like|between|\()|"
        rf"[;(]{SPACE}*(?:select|insert|update|delete|drop|exec){SPACE}+[^&]{{0,60}}(?:from|into|set|table|\()"
    ),
    "a script in a page": (
        r"<(?:script|img|svg|iframe|body|details|input|video)\b|\bon(?:error|load|mouseover|focus)\s*=|"
        r"alert\s*\(|document\.(?:domain|cookie)|javascript:"
    ),
    "an XML document that reads files": (
        r"<!(?:ENTITY|DOCTYPE)[^>]{0,300}(?:SYSTEM|PUBLIC|\[)|<xi:include|<xsl:|<\?xml-stylesheet"
    ),
    "PHP code": (
        r"<\?(?:php|=)|phpinfo\s*\(|\b(?:eval|system|assert|passthru|shell_exec|exec|file_put_contents|md5|print_r|"
        r"base64_decode|call_user_func(?:_array)?)\s*\(|php://(?:input|filter)|allow_url_include|auto_prepend_file"
    ),
    "Java code": (
        r"java\.(?:lang|util|io|net|nio)\.|javax\.|ProcessBuilder|getRuntime|\bRuntime\b|class\.?Loader|com\.sun\.|"
        r"org\.(?:apache|springframework|codehaus)\.|@org\.|\bognl\b|<java\b|<%[@!=]|#_memberAccess|#context|T\(java"
    ),
    "a template": (
        r"[$%#@*]\{[^}\r\n]{3,}|\{\{[^}\r\n]{3,}\}\}|<#assign|#set\s*\(|\$class\.|\{(?:php|if|system)\b|"
        r"__import__"
    ),
    "a packed object": (
        r"rO0AB|\xac\xed\x00\x05|aced0005|O:\d+:(?:\"|%22)|a:\d+:\{|AAEAAAD/{2}|gASV|TzoxO|YToy|ysoserial"
    ),
    ".NET code": (
        r"System\.(?:Diagnostics|Windows|Reflection|Workflow|Data|Web)\b|ObjectDataProvider|ResourceDictionary|"
        r"__VIEWSTATE|Runat=|<%@"
    ),
    "a file of the system": (
        r"/etc/(?:passwd|shadow|hosts|issue)|(?:win|system|boot)\.ini|/proc/(?:self|version)|WEB-INF|"
        r"web\.config|wp-config|\.\w*/id_rsa|\\windows\\"
    ),
    "an address inside": (
        r"(?:https?|gopher|dict|ftp):(?:%2f|/){2}(?:127\.|localhost|0\.0\.0\.0|169\.254|\[::)|"
        r"file:(?:%2f|/){2,3}"
    ),
}
KNOWN = {name: re.compile(pattern, re.I | re.S) for name, pattern in TRICKS.items()}
# These are so rare that they are enough without a page.
SURE = {"Java's JNDI", "Java code", "a packed object", "PHP code", ".NET code", "a template"}
QUIET = {
    "host",
    "connection",
    "content-length",
    "content-type",
    "accept",
    "accept-encoding",
    "accept-language",
    "origin",
}


@dataclass
class Request:
    method: str
    path: str
    query: str = ""
    headers: list[tuple[str, str]] = field(default_factory=list)
    body: str = ""

    def header(self, name: str) -> str:
        return next((value for key, value in self.headers if key.lower() == name), "")


@dataclass
class Place:
    """Where a trick is: in the path, in one field of the address, of a header or of the body."""

    where: str
    name: str
    text: str


@dataclass
class Weakness:
    cve: str
    title: str
    known: dict[str, Any]  # what CISA says about it
    requests: list[Request]


# Reading the templates


def fill(text: str, values: dict[str, str], deep: int = 0) -> str:
    """Puts in the values that are always the same, and a GAP for all others."""

    def one(found: re.Match) -> str:
        return calculate(found[1].strip(), values, deep)

    text = re.sub(r"\{\{(?:BaseURL|RootURL|Scheme)\}\}", "", text)
    for _ in range(6):  # a placeholder can be inside of another one
        text, many = re.subn(r"\{\{((?:(?!\{\{).)*?)\}\}", one, text)
        if not many:
            break
    return text


def calculate(word: str, values: dict[str, str], deep: int) -> str:
    if deep > 5:
        return GAP
    if word in values:
        return fill(str(values[word]), values, deep + 1)
    if re.fullmatch(r"\"(?:[^\"\\]|\\.)*\"|'(?:[^'\\]|\\.)*'", word):
        return word[1:-1].replace('\\"', '"').replace("\\'", "'").replace("\\n", "\n")
    call = re.fullmatch(r"(\w+)\((.*)\)", word, re.S)
    if not call:
        return GAP
    inside = calculate(call[2].strip(), values, deep + 1)
    if GAP in inside and call[1] not in ("url_encode", "urlencode", "to_lower"):
        return GAP
    try:
        if call[1] in ("url_encode", "urlencode"):
            return GAP.join(urllib.parse.quote(part) for part in inside.split(GAP))
        if call[1] == "base64":
            return base64.b64encode(inside.encode()).decode()
        if call[1] == "base64_decode":
            return base64.b64decode(inside).decode("latin-1")
        if call[1] == "hex_decode":
            return binascii.unhexlify(inside).decode("latin-1")
    except (ValueError, binascii.Error):
        return GAP
    return inside.lower() if call[1] == "to_lower" else GAP


def raw_request(text: str) -> Request | None:
    """A request as it is written in a template."""
    text = re.sub(r"\A(?:\s*@[\w-]+:?.*\n)+", "", text).lstrip()  # notes for Nuclei
    head, _, body = text.replace("\r\n", "\n").partition("\n\n")
    first, *lines = head.split("\n")
    words = re.fullmatch(r"(\S+)\s+(.*?)(?:\s+HTTP/[\d.]+)*\s*", first)
    if not words:
        return None
    path, _, query = re.sub(r"^https?://[^/]*", "", words[2]).partition("?")
    headers = [(name.strip(), value.strip()) for name, colon, value in (line.partition(":") for line in lines) if colon]
    return Request(words[1], path, query, headers, body.strip("\n"))


def requests_of(template: dict[str, Any]) -> Iterator[Request]:
    values = {str(name): str(value) for name, value in (template.get("variables") or {}).items()}
    for group in template.get("http") or []:
        fixed = {
            name: some[0] for name, some in (group.get("payloads") or {}).items() if isinstance(some, list) and some
        }
        known = values | {name: str(value) for name, value in fixed.items()}
        for text in group.get("raw") or []:
            if request := raw_request(fill(text, known)):
                yield request
        for text in group.get("path") or []:
            path, _, query = fill(text, known).partition("?")
            headers = [(str(name), fill(str(value), known)) for name, value in (group.get("headers") or {}).items()]
            yield Request(group.get("method", "GET"), path, query, headers, fill(str(group.get("body") or ""), known))


def weaknesses(templates: pathlib.Path, known: pathlib.Path) -> Iterator[Weakness]:
    listed = {one["cveID"]: one for one in json.loads(known.read_text(encoding="utf-8"))["vulnerabilities"]}
    for file in sorted(templates.glob("http/cves/*/CVE-*.yaml")):
        cve = re.match(r"CVE-\d+-\d+", file.stem.upper())
        if cve and cve[0] in listed:
            template = yaml.safe_load(file.read_text(encoding="utf-8"))
            title = str(template["info"]["name"])
            yield Weakness(cve[0], title, listed[cve[0]], list(requests_of(template)))


# Finding the tricks


def decoded(text: str) -> str:
    return urllib.parse.unquote(urllib.parse.unquote(text.replace("+", " ")))


def fields(text: str) -> Iterator[tuple[str, str]]:
    """a=1&b=2"""
    for part in text.split("&"):
        name, equals, value = part.partition("=")
        yield (name, value) if equals else ("", part)


def places(request: Request) -> Iterator[Place]:
    yield Place("path", "", request.path)
    for name, value in fields(request.query):
        yield Place("query", name, value)
    for name, value in request.headers:
        if name.lower() not in QUIET or KNOWN["Java's JNDI"].search(value) or KNOWN["a template"].search(value):
            yield Place("header", name, value)
    if request.body:
        kind = request.header("content-type").lower()
        if "multipart" in kind:
            for name, more, value in re.findall(
                r'name="([^"\n]*)"([^\n]*)\n(?:[^\n]+\n)*\n(.*?)(?=\n--|\Z)', request.body, re.S
            ):
                yield Place("part", name, value)
                if "filename" in more:
                    yield Place("part", name, more)
        elif re.match(r"[\w.\[\]%\0-]+=", request.body) and "json" not in kind and "xml" not in kind:
            for name, value in fields(request.body):
                yield Place("form", name, value)
        else:
            yield Place("body", "", request.body)


def tricks(place: Place) -> list[str]:
    """Which kinds of tricks are in this place?"""
    texts = {place.text.replace(GAP, "x")}
    if place.where not in ("body", "part"):
        texts.add(decoded(place.text).replace(GAP, "x"))
    return [name for name, pattern in KNOWN.items() if any(pattern.search(text) for text in texts)]


# Writing the rules


def quoted(text: str) -> str:
    """Letters for a content. Everything special is written in hexadecimal."""
    plain = " /.-_=&?<>[](){}@#+*,!~^%'"
    return "".join(c if c.isalnum() or c in plain else f"|{ord(c):02x}|" for c in text).replace("||", " ")


def content(text: str, more: str = "") -> str:
    return f'content:"{quoted(text)}"; nocase;{more}'


def pattern(text: str, flags: str) -> str:
    """A regular expression for a rule. In there, quotes, semicolons and slashes need care."""
    safe = text.replace('\\"', '"').replace('"', "\\x22").replace(";", "\\x3b").replace(":", "\\x3a")
    safe = re.sub(r"\(\?\\x3a", "(?:", safe)
    safe = re.sub(r"(?<!\\)/", r"\/", safe)
    return f'pcre:"/{safe}/{flags}";'


def pieces(path: str) -> list[str]:
    """The parts of a path that every attacker has to use."""
    found = [part for part in re.split(r"[\0]+", path) if len(part.strip("/")) >= 4 and re.search(r"[a-zA-Z]{3}", part)]
    return sorted(found, key=len, reverse=True)[:2]


COMMON = re.compile(
    r"(?i)/?(?:index\.(?:php|html?|jsp|aspx?)|login|admin|api|home|default\.aspx|graphql|v\d|users?|search|main|cgi-bin)?/?"
)


def rule_options(request: Request, place: Place) -> str | None:
    """What has to be there: the page, the place and the kind of trick."""
    found = tricks(place)
    trick = "|".join(TRICKS[name] for name in found[:3])
    if not found:
        return None
    clean = normal_uri(request.path.encode("latin-1", "replace")).decode("latin-1")
    page = [piece for piece in pieces(clean) if not COMMON.fullmatch(piece) and "%" not in piece]
    if place.where == "path":
        before = re.split(r"\.\.|%|;|:|\\|\$|\{", place.text)[0]
        if begin := KNOWN[found[0]].search(place.text.replace(GAP, "x")):
            before = before[: begin.start()]
        before = [piece for piece in pieces(before) if not COMMON.fullmatch(piece)]
        if not before and found[0] not in SURE:
            return None
        return f"http.uri.raw; {' '.join(content(p) for p in before[:1])} {pattern(trick, 'i')}"
    name = urllib.parse.unquote(place.name)
    if GAP in name:
        name = max(name.split(GAP), key=len)
    if not page and not (name and found[0] in SURE):
        return None  # this could be anywhere, so it says too little
    where = f"http.uri; {' '.join(content(p) for p in page)} " if page else ""
    anchor = re.escape(name).replace("\\ ", " ").replace("/", "\\/")
    line = r"[^\r\n]*?"
    if place.where == "query":
        more = pattern(rf"\?{line}(?:{trick})", "i")
        if name:
            more = f"{content(f'{name}=')} {pattern(f'[?&]{anchor}={line}(?:{trick})', 'i')}"
        return f"{where or 'http.uri; '}{more}"
    if place.where == "form":
        more = pattern(trick, "is")
        if name:
            more = f"{content(f'{name}=')} {pattern(f'(?:^|&){anchor}=.*?(?:{trick})', 'is')}"
        return f"{where}http.request_body; url_decode; {more}"
    if place.where == "part":
        title, inside = f'name="{name}"', f'name="{anchor}".*?(?:{trick})'
        return f"{where}http.request_body; {content(title)} {pattern(inside, 'is')}"
    if place.where == "header":
        low = name.lower()
        if low == "cookie":
            cookie = re.match(r"\s*([\w.-]+)=", place.text)
            more = content(cookie[1] + "=") if cookie else ""
            return f"{where}http.cookie; {more} {pattern(trick, 'i')}"
        if low == "user-agent":
            return f"{where}http.user_agent; {pattern(trick, 'i')}"
        return f"{where}http.header; {content(f'{name}:')} {pattern(f'^{anchor}:{line}(?:{trick})', 'mi')}"
    spot = re.search(trick, place.text.replace(GAP, "x"), re.I | re.S)
    words = re.findall(r"[A-Za-z_][\w.:-]{3,40}", place.text.replace(GAP, "x")[: spot.start()] if spot else "")
    words = [word for word in words[-3:] if not KNOWN[found[0]].search(word)]
    more = pattern(trick, "is")
    if words:
        more = f"{content(words[-1])} {pattern(f'{re.escape(words[-1])}.{{0,300}}?(?:{trick})', 'is')}"
    return f"{where}http.request_body; {more}"


def head(weakness: Weakness, number: int, options: str, worked: bool = False) -> str:
    """The whole line. The number of the rule is made of the CVE, so it stays the same forever."""
    year, count = weakness.cve[4:].split("-")
    known, cve = weakness.known, weakness.cve.removeprefix("CVE-")
    title = re.sub(r"[^\w .,/<>=&()+'-]", "", weakness.title).strip()
    about = {
        "cve": f"CVE_{cve.replace('-', '_')}",
        "affected_product": re.sub(r"\W+", "_", f"{known['vendorProject']} {known['product']}").strip("_"),
        "exploited_since": known["dateAdded"].replace("-", "_"),
        "ransomware": known.get("knownRansomwareCampaignUse", "Unknown"),
        "mitre_technique_id": "T1190",
        "signature_severity": "Critical" if worked else "Major",
    }
    bits = f"flowbits:isset,{weakness.cve};" if worked else f"flowbits:set,{weakness.cve}; flowbits:set,attacked;"
    return " ".join(
        (
            f'alert http any any -> any any (msg:"{weakness.cve} {"worked" if worked else "attack"}, {title}";',
            f"flow:established,{'to_client' if worked else 'to_server'};",
            bits,
            re.sub(r"\s+", " ", options).strip(),
            f"reference:cve,{cve}; classtype:{'successful-admin' if worked else 'web-application-attack'};",
            f"sid:{1 + len(count) // 7}{year[2:]}{count[-6:]:0>6}{number}; rev:1;",  # numbers end at 4,294,967,295
            f"metadata:{', '.join(f'{name} {value}' for name, value in about.items())};)",
        )
    )


@dataclass
class Signs:
    """What a person has chosen in rules/by-hand.txt."""

    attack: dict[str, list[str]] = field(default_factory=dict)
    worked: dict[str, list[str]] = field(default_factory=dict)
    tries: dict[str, list[bytes]] = field(default_factory=dict)  # attacks, where the template has none


def by_hand() -> Signs:
    signs = Signs()
    for line in (OUTPUT.parent / "by-hand.txt").read_text(encoding="utf-8").splitlines():
        if line.startswith("CVE-"):
            cve, rest = line.split(None, 1)
            word, _, more = rest.partition(" ")
            if word == "try":
                text = more.encode().decode("unicode_escape")
                text = re.sub(r"(\w)\{(\d+)\}", lambda many: many[1] * int(many[2]), text)  # A{2500} is a lot of A
                signs.tries.setdefault(cve, []).append(text.encode("latin-1"))
            elif word == "worked":
                signs.worked.setdefault(cve, []).append("http.response_body; " + more.strip())
            else:
                signs.attack.setdefault(cve, []).append(rest.strip())
    return signs


@dataclass
class Made:
    """A rule, and an attack that it notices."""

    cve: str
    line: str
    example: bytes | None


# Trying them out


def render(request: Request, host: str = "server.example") -> bytes:
    """The request as an attacker would send it, with something in every gap."""
    query = f"?{request.query}" if request.query else ""
    path = request.path if request.path.startswith(("/", "*")) else "/" + request.path
    body = request.body.replace(GAP, "a1b2c3d4").encode("latin-1", "replace")
    named = request.header("host")
    lines = [f"{request.method} {path.replace(' ', '%20')}{query.replace(' ', '%20')} HTTP/1.1"]
    lines.append(f"Host: {named if named and GAP not in named else host}")
    lines += [f"{name}: {value}" for name, value in request.headers if name.lower() not in ("host", "content-length")]
    if body and not request.header("transfer-encoding"):
        lines.append(f"Content-Length: {len(body)}")
    return "\r\n".join(lines).replace(GAP, "a1b2c3d4").encode("latin-1", "replace") + b"\r\n\r\n" + body


def true_for(line: str, attacks: list[bytes]) -> bytes | None:
    """The first of these attacks that the rule notices."""
    rules = Rules()
    if not rules.add([line]):
        raise ValueError(f"{next(iter(rules.unusable))}: {line}")
    rules.prepare()
    for attack in attacks:
        message, _, _ = web_request(bytearray(attack), 0, True)
        if message and rules.check(message, Talk(bytes(4), 50000, bytes(4), 80, 0.0)):
            return attack
    return None


def rules_for(weakness: Weakness, signs: Signs) -> Iterator[Made]:
    """All rules for one weakness. Those that don't even notice the attack of the template are left out."""
    attacks = [render(request) for request in weakness.requests] + signs.tries.get(weakness.cve, [])
    chosen = signs.attack.get(weakness.cve)
    if not chosen:
        found = (rule_options(request, place) for request in weakness.requests for place in places(request))
        chosen = list(dict.fromkeys(options for options in found if options))[:MOST]
    number = 0
    for options in chosen:
        line = head(weakness, number + 1, options)
        example = true_for(line, attacks)
        if example:
            number += 1
            yield Made(weakness.cve, line, example)
        elif weakness.cve in signs.attack:
            raise ValueError(f"This rule doesn't notice the attack: {line}")
    if number:
        for i, options in enumerate(signs.worked.get(weakness.cve, []), 8):
            yield Made(weakness.cve, head(weakness, i, options, worked=True), None)


ABOUT = """\
# Rules for {cves} known weaknesses that attackers really use.
# Don't change them here: python3 -m training.cves writes them.
#
# The list of weaknesses is from CISA ({version}), {listed:,} in all. {web} of them have a web template in
# Nuclei's collection (github.com/projectdiscovery/nuclei-templates, MIT license), which shows how they are attacked.
"""


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("templates", type=pathlib.Path, help="a copy of github.com/projectdiscovery/nuclei-templates")
    parser.add_argument("known", type=pathlib.Path, help="known_exploited_vulnerabilities.json from cisa.gov")
    args = parser.parse_args()
    catalog, signs = json.loads(args.known.read_text(encoding="utf-8")), by_hand()
    found = list(weaknesses(args.templates, args.known))
    made = [rule for weakness in found for rule in rules_for(weakness, signs)]
    cves = {rule.cve for rule in made}
    about = ABOUT.format(cves=len(cves), version=catalog["catalogVersion"], listed=catalog["count"], web=len(found))
    OUTPUT.write_text(about + "".join(f"\n{rule.line}" for rule in made) + "\n", encoding="utf-8")
    numbered = [(re.search(r"sid:(\d+)", rule.line), rule.example) for rule in made]
    # In base64, because virus scanners would take this file for an attack
    examples = {sid[1]: base64.b64encode(example).decode() for sid, example in numbered if sid and example}
    EXAMPLES.write_text(json.dumps(examples, indent=0, ensure_ascii=True) + "\n", encoding="utf-8")
    missing = [weakness.cve for weakness in found if weakness.cve not in cves]
    print(f"{len(made)} rules for {len(cves)} weaknesses. No rule for {len(missing)} others: {', '.join(missing)}")


if __name__ == "__main__":
    main()
