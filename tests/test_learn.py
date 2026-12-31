"""Learning from people: does the detector learn the right things, and can nobody lead it astray?"""

import gzip
import hashlib
import json
import pathlib
import time

import numpy as np
import pytest

pytest.importorskip("sklearn", reason="only needed for learning: pip install -r requirements-learning.txt")
pytest.importorskip("skl2onnx")

from test_page import EVIDENCE, ROW, fill, page, store  # noqa: F401 - these two are fixtures

from detector import learn, watch
from detector.features import NAMES
from detector.learn import Learner, Lesson, examine, train, vary, worse
from detector.model import FOLDER, Model
from detector.store import Store

RECORDINGS = pathlib.Path(__file__).parent / "recordings"
CALLS = NAMES.index("calls to this service")


def some(size, calls, rows=40, seed=0):
    """Connections of one kind. Here, only their size and the number of calls matter."""
    numbers = np.random.default_rng(seed).lognormal(0, 0.3, (rows, len(NAMES))).astype(np.float32)
    numbers[:, learn.SIZES] *= size
    numbers[:, learn.COUNTS] = calls
    return numbers


# Somebody who sends little is harmless here, and somebody who sends a lot is scanning
SAMPLE = {
    "numbers": np.concatenate([some(100, 5, 400), some(10_000, 5, 400, 1)]),
    "family": np.repeat([0, 1], 400).astype(np.int8),
    "weight": np.ones(800, np.float32),
}
FLOOD = some(1_000_000, 900, seed=2)


@pytest.fixture(scope="module")
def original(tmp_path_factory):
    """A small model, as the program could come with it, and everything that belongs to it."""
    folder = tmp_path_factory.mktemp("original")
    learn.save(train(SAMPLE, [], trees=20), folder / "detector.onnx")
    np.savez(folder / "sample.npz", **SAMPLE)
    ends, scans = np.arange(90.0), np.repeat(["", "first scan", "second scan", "third scan"], (60, 10, 10, 10))
    exam = {"numbers": np.concatenate([some(100, 5, 60, 5), some(10_000, 5, 30, 6)]), "begin": ends, "end": ends}
    exam |= {"source": np.char.add("10.0.0.", np.unique(scans, return_inverse=True)[1].astype(str))}
    exam |= {"target": np.full(90, "10.0.0.9"), "port": np.full(90, 80), "place": np.zeros(90, int)}
    exam |= {"family": (ends >= 60) * 1, "attack": scans}
    np.savez(folder / "exam.npz", **exam)
    card = json.loads((FOLDER / "card.json").read_text(encoding="utf-8"))
    card |= {"sha256": hashlib.sha256((folder / "detector.onnx").read_bytes()).hexdigest()}
    (folder / "card.json").write_text(json.dumps(card), encoding="utf-8")
    return folder


def judged(store, numbers, verdict, kind="dos", **changes):  # noqa: F811
    """An alert about these connections, and what a person has said about it."""
    alert = fill(store, kind=kind, thing=str(numbers.sum()), **changes)
    with store.open() as database:
        database.execute("DELETE FROM evidence WHERE alert = ?", [alert.id])
        rows = [(alert.id, *EVIDENCE[:-1], one.tobytes()) for one in numbers]
        database.executemany("INSERT INTO evidence VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", rows)
    store.decide(alert.id, verdict, "", now=time.time() - 3600)
    return alert.id


def suspicious(model, numbers):
    return float((1 - model.ask(numbers)[:, 0] > 0.8).mean())


def test_an_attack_that_was_missed_is_found_the_next_time(store, original, tmp_path):  # noqa: F811
    assert suspicious(Model(original), some(1_000_000, 900, seed=3)) > 0.9, "it is a bit like the scan"
    slow = some(300, 60, seed=4)
    assert suspicious(Model(original), slow) == 0, "but nobody would notice this one"
    judged(store, slow, "attack", "guessing")
    learner = Learner(store, tmp_path / "model", original, trees=20)
    assert learner.look() and not learner.look(), "only once for the same decisions"
    report = store.trainings()[0]["report"]
    assert report["used"] and report["attacks"] == 1 and report["right"] == 1
    new = Model(tmp_path / "model")
    assert suspicious(new, some(300, 60, seed=5)) > 0.9 and suspicious(new, some(100, 5, seed=6)) == 0
    assert (
        new.card["learned"] == {"attacks": 1, "harmless": 0} and new.card["original"] == Model(original).card["sha256"]
    )


def test_what_a_person_calls_harmless(store, original, tmp_path):  # noqa: F811
    backup = some(3_000_000, 2, seed=7)
    assert suspicious(Model(original), backup) > 0.9
    judged(store, backup, "harmless")
    assert Learner(store, tmp_path / "model", original, trees=20).look()
    new = Model(tmp_path / "model")
    assert suspicious(new, some(3_000_000, 2, seed=8)) == 0 and suspicious(new, some(10_000, 5, seed=9)) > 0.9


def test_a_model_that_has_become_blind_is_not_used(store, original, tmp_path):  # noqa: F811
    """Somebody has called every scan harmless."""
    learner = Learner(store, tmp_path / "model", original, trees=20)
    for seed in range(5):
        judged(store, some(10_000, 5, 200, seed + 20), "harmless", "scan")
    assert learner.look()
    report = store.trainings()[0]["report"]
    assert not report["used"] and "attacks of the kind “scan”" in report["why"] and not (tmp_path / "model").exists()


def test_it_waits_until_nobody_decides_anymore(store, original, tmp_path):  # noqa: F811
    learner = Learner(store, tmp_path / "model", original, trees=5)
    assert not learner.look(), "nobody has decided anything"
    number = judged(store, FLOOD, "attack")
    store.decide(number, "attack", "")
    assert not learner.look() and learner.look(now=time.time() + 100)
    assert store.sensor()["learner"] > time.time() - 10


def test_changing_ones_mind_and_forgetting(store, original, tmp_path):  # noqa: F811
    learner = Learner(store, tmp_path / "model", original, trees=5)
    number = judged(store, some(300, 60), "attack")
    assert learner.look() and [lesson.family for lesson in learner.lessons()] == [3]
    store.decide(number, "harmless", "", now=time.time() - 1000)
    assert [lesson.family for lesson in learner.lessons()] == [0] and learner.look()
    assert (tmp_path / "model" / "card.json").exists() and len(list((tmp_path / "model").glob("*.onnx"))) == 1
    store.forget_lessons()
    assert not learner.lessons() and learner.look() and not (tmp_path / "model").exists()


def test_the_sensor_takes_over_a_new_model(store, original, tmp_path, monkeypatch):  # noqa: F811
    monkeypatch.setattr(watch, "MODEL", original)
    learned, said = tmp_path / "model", []
    sensor = watch.Sensor(watch.Detector(watch.find_model(learned)), store, "eth0", said.append, learned)
    judged(store, some(300, 60), "attack")
    learner = Learner(store, learned, original, trees=5)
    learner.look()
    sensor.look_for_model()
    sensor.look_for_model()
    sensor.save()
    assert store.sensor()["learned"] == 1
    store.forget_lessons()
    sensor.save()
    assert not learner.lessons(), "what the sensor writes down every second must not bring them back"
    learner.look()
    sensor.look_for_model()
    assert said == ["The model has learned from 1 decision.", "The model is the original one again."]


def test_a_training_that_was_stopped_is_not_repeated_for_ever(store, original, tmp_path, monkeypatch):  # noqa: F811
    """If the computer has too little memory, Linux stops the program, and Docker starts it again."""

    def killed(*_):
        raise KeyboardInterrupt

    judged(store, some(300, 60), "attack")
    monkeypatch.setattr(learn, "train", killed)
    with pytest.raises(KeyboardInterrupt):
        Learner(store, tmp_path / "model", original).look()
    assert store.trainings()[0]["report"]["begun"]
    again = Learner(store, tmp_path / "model", original)
    assert not again.look() and "has stopped the training" in store.trainings()[0]["report"]["why"]
    monkeypatch.undo()
    judged(store, some(300, 60, seed=1), "attack")
    assert Learner(store, tmp_path / "model", original, trees=5).look() and store.trainings()[0]["report"]["used"]
    assert len(store.trainings()) == 2


def test_only_the_latest_decisions_count(store, original, tmp_path, monkeypatch):  # noqa: F811
    monkeypatch.setattr("detector.store.LESSONS", 3)
    numbers = [judged(store, some(300, 60, seed=i), "attack") for i in range(5)]
    assert [lesson.alert for lesson in Learner(store, tmp_path / "model", original).lessons()] == numbers[-3:]


def test_what_the_detector_has_decided_itself_teaches_nothing(store, original, tmp_path):  # noqa: F811
    first = fill(store)
    store.decide(first.id, "harmless", "", "2099-01-01", now=time.time() - 3600)
    fill(store)
    assert [alert["repeats"] for alert in store.alerts()].count(first.id) == 1
    assert len(store.judged()) == 1


def test_an_exam_is_about_attacks_and_false_alerts():
    exam = {"original": {"attacks": {"scan": 9, "web": 5}, "noticed": {"scan": 9, "web": 3}, "false alerts": 1}}[
        "original"
    ]
    assert not worse(exam | {"noticed": {"scan": 8, "web": 3}}, exam), "one more or less is only chance"
    assert "7 of 9 attacks of the kind “scan”, and not 9" in worse(exam | {"noticed": {"scan": 7, "web": 5}}, exam)
    assert "it would raise 9 false alerts, and not 1" in worse(exam | {"false alerts": 9}, exam)


def test_the_real_exam():
    """The model that comes with the program has to pass its own exam, and it says the same as in docs/learning.md."""
    with np.load(FOLDER / "exam.npz") as file:
        exam = {key: file[key] for key in file.files}
    result = examine(Model().ask, exam, 0.8)
    assert result["attacks"] == {"scan": 14, "guessing": 134, "dos": 17, "web": 19, "control": 25}
    assert result["noticed"]["scan"] == 14 and result["noticed"]["control"] >= 23 and result["false alerts"] <= 2


def test_variations_stay_possible():
    numbers = some(300, 60)
    more = vary(numbers, np.random.default_rng(0), 10)
    assert more.shape == (400, len(NAMES)) and (more >= 0).all() and (more[:, CALLS] >= 1).all()
    assert (more[:, CALLS] == np.round(more[:, CALLS])).all(), "nobody calls two and a half times"
    same = [NAMES.index(name) for name in ("is TCP", "source hung up", "share without answer")]
    assert (more[:, same] == np.repeat(numbers, 10, 0)[:, same]).all()


def test_a_hundred_decisions_do_not_outweigh_the_rest():
    lessons = [Lesson(i, 1, some(10_000, 5, 100, i)) for i in range(100)]
    begin = time.time()
    train(SAMPLE, lessons, trees=2)
    assert time.time() - begin < 60


# The sensor


def test_the_sensor_uses_only_a_model_that_fits(store, original, tmp_path, monkeypatch, capsys):  # noqa: F811
    monkeypatch.setattr(watch, "MODEL", original)
    judged(store, some(300, 60), "attack")
    Learner(store, tmp_path / "model", original, trees=5).look()
    assert "learned" in watch.find_model(tmp_path / "model").card
    assert "learned" not in watch.find_model(None).card and "learned" not in watch.find_model(tmp_path / "other").card
    (file,) = (tmp_path / "model").glob("*.onnx")
    now = watch.find_model(tmp_path / "model")
    assert watch.find_model(tmp_path / "model", now) is now, "it isn't read again"
    file.write_bytes(file.read_bytes() + b"more")
    for problem in ("This isn't the model that its card describes.", ""):  # it says so only once
        assert "learned" not in watch.find_model(tmp_path / "model").card
        assert problem in (said := capsys.readouterr().err) and bool(said) == bool(problem)
    monkeypatch.setattr(watch, "REFUSED", set())
    monkeypatch.setattr(watch, "MODEL", FOLDER)
    assert "learned" not in watch.find_model(tmp_path / "model").card, "the program has a new original model"


def test_telling_the_detector_about_an_attack(tmp_path):
    """The sensor remembers the connections of the last days, so a person can say later that they were an attack."""
    store = Store(tmp_path / "test.db")  # noqa: F811
    sensor = watch.Sensor(watch.Detector(Model()), store, "test", tell=lambda text: None)
    with gzip.open(RECORDINGS / "3-password-guessing.pcap.gz", "rb") as file:
        sensor.recording(file)
    with store.open() as database:
        rows = database.execute("SELECT source, target, port, count(*) AS many FROM connections GROUP BY 1, 2, 3")
        most = max(rows, key=lambda row: row["many"])
        begin, end = database.execute("SELECT min(begin), max(begin) FROM connections").fetchone()
    number = store.tell("web", most["source"], begin, end, "It was in the log.", most["target"])
    alert = store.alert(number)
    assert alert["verdict"] == "attack" and alert["told"] and alert["kind"] == "web"
    assert alert["connections"] == most["many"] and alert["target"] == most["target"]
    assert len(alert["evidence"]) == min(200, most["many"]) and store.judged() == [(number, "web", "attack")]
    assert {len(one) for one in store.numbers(number)} == {4 * len(NAMES)}
    assert store.tell("web", "10.99.99.99", begin, end, "") is None
    assert store.tell("web", most["source"], begin - 1000, begin - 900, "") is None


def test_only_some_of_a_flood_is_kept(tmp_path):
    detector = watch.Detector(Model())
    with gzip.open(RECORDINGS / "5-denial-of-service.pcap.gz", "rb") as file:
        sensor = watch.Sensor(detector, Store(tmp_path / "test.db"), "test", tell=lambda text: None)
        sensor.recording(file)
    with sensor.store.open() as database:
        kept = database.execute("SELECT count(*) FROM connections").fetchone()[0]
    assert 0 < kept < detector.judged["connections"]
    alert = next(alert for alert in sensor.store.alerts() if alert["kind"] == "dos")
    sensor.store.decide(alert["id"], "attack", "")
    assert len(sensor.store.numbers(alert["id"])) == min(200, alert["connections"])


# The page


def test_the_page_about_learning(store, page, original, tmp_path):  # noqa: F811
    text = page.get("/learned").text
    assert "The program that learns isn't running." in text and "Nothing yet." in text
    judged(store, some(300, 60), "attack")
    Learner(store, tmp_path / "model", original, trees=5).look()
    text = page.get("/learned").text
    assert "The new model passed. It judges this alert like you." in text and "isn't running" not in text
    judged(store, some(100, 5), "harmless")
    Learner(store, tmp_path / "model", original, trees=5).look()
    assert "The new model passed. It judges 2 of these 2 alerts like you." in page.get("/learned").text
    assert page.post("/forget").status_code == 303 and not store.judged()


def test_the_form_for_a_missed_attack(store, page):  # noqa: F811
    connection = (ROW["first_seen"], ROW["last_seen"], *EVIDENCE[1:-1], FLOOD[0].tobytes())
    store.save([], [], {"source": "eth0", "seen": time.time()}, connections=[connection] * 5)
    when = [time.strftime("%Y-%m-%dT%H:%M", time.localtime(ROW["first_seen"] + shift)) for shift in (-60, 60)]
    form = {"source": " 10.0.0.9 ", "begin": when[0], "end": when[1], "kind": "guessing", "note": "It was <b>me</b>."}
    answer = page.post("/missed", data=form)
    text = page.get(answer.headers["location"]).text
    assert "The detector had missed this attack, and you told it" in text and "&lt;b&gt;me&lt;/b&gt;" in text
    assert "10.0.0.9 called port 22 (SSH) of 10.0.0.1 5 times" in text
    nobody = page.post("/missed", data=form | {"source": "10.0.0.77"})
    assert nobody.status_code == 404 and "remembers no connection that 10.0.0.77 began" in nobody.text
    wrong = page.post("/missed", data=form | {"source": "<script>"})
    assert (
        wrong.status_code == 422
        and "An address looks like" in wrong.text
        and "<script>" not in wrong.text.split("<main>")[1]
    )
    assert page.post("/missed", data=form | {"kind": "exploit"}).status_code == 422
    assert page.post("/missed", data=form | {"begin": "0001-01-01T00:00"}).status_code in (303, 422)
    assert page.post("/missed", data=form | {"begin": "yesterday"}).status_code == 422
    for path in ("/missed", "/forget"):
        assert page.post(path, data=form, headers={"Origin": "http://evil.example"}).status_code == 403
