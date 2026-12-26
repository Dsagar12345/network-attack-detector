"""Gets the newest rules of the community, which knows tens of thousands of attacks and kinds of malware.

    python -m detector.update                    puts them into rules/community
    python -m detector.update --to /data/rules   or into another folder

They come from Emerging Threats, who write new ones every day. The sensor takes them over within a
minute, without a break. If anything about the download is wrong, the old rules stay.
"""

import argparse
import io
import pathlib
import sys
import tarfile
import urllib.request

from .rules import Rules

ADDRESS = "https://rules.emergingthreats.net/open/suricata-7.0.3/emerging.rules.tar.gz"
ENOUGH = 20_000  # there have been more than 50,000 for a long time, so fewer would mean that something is broken
MOST = 300_000_000  # bytes, unpacked


def download(address: str = ADDRESS) -> bytes:
    with urllib.request.urlopen(address, timeout=60) as answer:  # noqa: S310 - the address is fixed
        return answer.read(MOST)


def unpack(archive: bytes) -> str:
    """All rules in one text. Nothing from the archive is written to the disk, whatever its files are called."""
    texts, size = [], 0
    with tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as files:
        for one in files:
            size += one.size
            if size > MOST:
                raise ValueError("The download is much bigger than usual, so the old ones stay.")
            if one.isfile() and one.name.endswith(".rules") and (file := files.extractfile(one)):
                texts.append(file.read().decode("utf-8", "replace"))
    return "\n".join(line for text in texts for line in text.splitlines() if line.startswith("alert "))


def update(archive: bytes, folder: pathlib.Path) -> Rules:
    text = unpack(archive)
    rules = Rules()
    if rules.add(text.splitlines()) < ENOUGH:
        raise ValueError(f"Only {len(rules.all):,} rules in the download, so the old ones stay.")
    folder.mkdir(parents=True, exist_ok=True)
    new = folder / "community.new"
    new.write_text(text + "\n", encoding="utf-8")
    new.replace(folder / "community.rules")  # in one step, so the sensor never sees half of it
    return rules


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    folder = pathlib.Path(__file__).parent.parent / "rules" / "community"
    parser.add_argument("--to", type=pathlib.Path, default=folder)
    args = parser.parse_args()
    try:
        rules = update(download(), args.to)
    except (OSError, ValueError, tarfile.TarError) as error:
        sys.exit(f"No new rules: {error}")
    others = sum(rules.unusable.values())
    print(f"{len(rules.all):,} rules are ready. {others} others need something that this detector can't do.")


if __name__ == "__main__":
    main()
