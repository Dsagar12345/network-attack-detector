"""Getting the rules of the community: what if the download is broken, or somebody has changed it?"""

import io
import tarfile

import pytest

from detector.update import update

RULE = 'alert http any any -> any any (msg:"{0}"; http.uri; content:"/{0}"; sid:{0};)'


def archive(files):
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w:gz") as tar:
        for name, text in files.items():
            about = tarfile.TarInfo(name)
            about.size = len(text.encode())
            tar.addfile(about, io.BytesIO(text.encode()))
    return out.getvalue()


@pytest.fixture(autouse=True)
def few_are_enough(monkeypatch):
    monkeypatch.setattr("detector.update.ENOUGH", 10)


def test_new_rules(tmp_path):
    many = "\n".join(RULE.format(i) for i in range(1, 21))
    rules = update(
        archive({"rules/a.rules": many + "\n# a comment", "rules/readme.txt": "alert nobody"}), tmp_path / "new"
    )
    assert len(rules.all) == 20
    assert (tmp_path / "new" / "community.rules").read_text().count("alert ") == 20


def test_too_few_rules_change_nothing(tmp_path):
    (tmp_path / "community.rules").write_text("the old ones")
    with pytest.raises(ValueError, match="the old ones stay"):
        update(archive({"a.rules": RULE.format(1)}), tmp_path)
    assert (tmp_path / "community.rules").read_text() == "the old ones"


def test_names_that_lead_outside(tmp_path):
    many = "\n".join(RULE.format(i) for i in range(1, 21))
    update(archive({"../../outside.rules": many, "/tmp/absolute.rules": ""}), tmp_path / "in")
    assert [file.name for file in tmp_path.rglob("*") if file.is_file()] == ["community.rules"]


def test_a_download_that_never_ends(tmp_path, monkeypatch):
    monkeypatch.setattr("detector.update.MOST", 1000)
    with pytest.raises(ValueError, match="much bigger than usual"):
        update(archive({f"{i}.rules": "# nothing" * 20 for i in range(20)}), tmp_path)


def test_a_broken_download(tmp_path):
    with pytest.raises(tarfile.TarError):
        update(b"<html>We are down</html>", tmp_path)
