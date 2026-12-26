"""Shows the rules a million harmless requests, and says which rules are too eager.

    python -m training.harmless legitimate.zip                     our own rules
    python -m training.harmless legitimate.zip --rules somewhere   others

The requests are from the open-appsec project. People and programs used 692 websites and apps for them,
from shops to code hosting: https://github.com/openappsec/waf-comparison-project
"""

import argparse
import collections
import json
import multiprocessing
import pathlib
import time
import zipfile

from detector.rules import Rules, Talk
from detector.text import MOST, web_request
from detector.watch import RULES

LEFT_OUT = {"content-length", "transfer-encoding", "content-encoding"}  # the texts in the files are unpacked already


def raw(request: dict) -> bytes:
    """A request, as it was on the network."""
    body = (request.get("data") or "").encode("utf-8", "replace")
    lines = [f"{request['method']} {request['url'].replace(' ', '%20')} HTTP/1.1"]
    lines += [f"{name}: {text}" for name, text in request["headers"].items() if name.lower() not in LEFT_OUT]
    if body:
        lines.append(f"Content-Length: {len(body)}")
    return "\r\n".join(lines).encode("utf-8", "replace") + b"\r\n\r\n" + body


def prepare(folders: list[pathlib.Path], archive: pathlib.Path) -> None:
    """Every process reads the rules once."""
    global rules, requests
    rules, requests = Rules().load(*folders), zipfile.ZipFile(archive)


def visit(name: str) -> tuple[int, list[tuple[str, str]]]:
    """All requests to one website: how many, and which rules were wrong about which of them."""
    many, wrong = 0, []
    for request in json.loads(requests.read(name)):
        found = web_request(bytearray(raw(request)[:MOST]), 0, True)
        if found[0] is None:
            continue
        many += 1
        talk = Talk(bytes(4), 1, bytes(4), 80, 0.0)
        wrong += [(rule.message, f"{name}: {request['url'][:200]}") for rule in rules.check(found[0], talk)]
    return many, wrong


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("archive", type=pathlib.Path)
    parser.add_argument("--rules", type=pathlib.Path, action="append")
    args = parser.parse_args()
    begin, total, wrong = time.time(), 0, collections.defaultdict(list)
    names = [name for name in zipfile.ZipFile(args.archive).namelist() if name.endswith(".json")]
    with multiprocessing.Pool(initializer=prepare, initargs=(args.rules or [RULES], args.archive)) as pool:
        for many, some in pool.imap_unordered(visit, names):
            total += many
            for message, where in some:
                wrong[message].append(where)
    for message, places in sorted(wrong.items(), key=lambda one: -len(one[1])):
        print(f"{len(places):6,}  {message}, for example {places[0]}")
    print(f"{total:,} harmless requests to {len(names)} websites in {time.time() - begin:.0f} s.", end=" ")
    print(f"{len(wrong)} rules were wrong about them.")


if __name__ == "__main__":
    main()
