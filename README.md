# Network attack detector

[![Tests](https://github.com/Dsagar12345/network-attack-detector/actions/workflows/tests.yml/badge.svg)](https://github.com/Dsagar12345/network-attack-detector/actions/workflows/tests.yml)

A sensor that watches a network and raises an alert when somebody attacks. It never looks inside the messages. A machine learning model decides from their size, timing and direction, so it works for encrypted connections too.

One command starts it in Docker, together with a small network to try it on: a server, an office, and an attacker with five attacks.

![The page with one alert for each of the five attacks](docs/alerts.png)

It is the counterpart to my [Active Directory lab](https://github.com/Dsagar12345/ad-attack-detection-lab). That one finds attackers in Windows logs, with rules that I wrote. This one finds them on the network, with a model that learned from almost 400 million packets.

## Results

<!-- results -->
| Attack | Caught | Alert after | What the alert said |
| --- | --- | ---: | --- |
| 1. Port scan | yes | 2 s | 10.20.0.30 tried 10,000 ports of 10.20.0.10 in less than a second. 10,000 of 10,000 calls got no data back. |
| 2. Attack on the website | yes | 2 s | 10.20.0.30 sent about 4,615 requests to port 80 (web) of 10.20.0.10 in less than a second, over 68 connections. |
| 3. Password guessing | yes | 22 s | 10.20.0.30 called port 22 (SSH) of 10.20.0.10 13 times in 54 s. |
| 4. Remote control | yes | 13 s | 10.20.0.10 keeps calling 10.20.0.30, port 8000: 25 times in 2 min. |
| 5. Denial of service | yes | 23 s | 10.20.0.30 called port 80 (web) of 10.20.0.10 900 times in 91 s. 532 of these calls got no data back. |

The ordinary work at the office raised no alerts. In total, the sensor saw 12,161 connections (62,790 packets, 159 MB). Measured on 26 December 2026.
<!-- end results -->

"Alert after" counts from the start of the attack. The lab's attacks weren't in the training. The model learned from other tools or other settings, in other networks.

This is one alert. Each small picture is one of the connections that the model found suspicious, with a bar for every packet. Password guessing looks like the same conversation, again and again:

![The alert about password guessing, with the shape of each connection](docs/alert.png)

## How it works

```mermaid
flowchart LR
    network["<b>Network</b><br/>every packet"] --> meter["<b>1. Meter</b><br/>packets into<br/>connections"]
    meter --> numbers["<b>2. Numbers</b><br/>41 for each<br/>connection"]
    numbers --> model["<b>3. Model</b><br/>200 decision<br/>trees vote"]
    model --> alerts["<b>4. Alerts</b><br/>3 suspicious ones<br/>in 10 minutes"]
    alerts --> page["<b>Page</b>"]
    alerts --> splunk["<b>Splunk</b>"]
```

1. **The meter** puts the packets of each connection together, and notes for each one how big it was, when it came and who sent it. It is written in plain Python, and it still goes through more than 500,000 packets a second on one processor core.
2. **41 numbers** describe a connection, for example how much the packet sizes vary. 11 of them are about what happened around it: how many computers did the same address call in the last minute? How regular are its calls? The model gets no address, no port and no time of day, because it would only learn those of the training data by heart.
3. **A random forest** says which kind of attack this is, or that it is harmless. It is an old and simple kind of model, but [two neural networks weren't clearly better](#which-model-is-the-best).
4. **An alert** needs three suspicious connections within ten minutes. Everything that follows goes into the same alert, so an attack with 60,000 connections is one alert and not 60,000.

The page shows for each alert what happened, which numbers made the model suspicious, and what to do first. [docs/attacks.md](docs/attacks.md) explains the five kinds of attack, and what the detector misses.

Other programs get the alerts from `/api/alerts`. `/metrics` is for Prometheus, and `/health` says whether the sensor is still alive. The sensor has only one right, which is to read packets, and nothing can connect to it.

## Which model is the best?

Most projects like this one report 99%, and on data like their own, that is easy. A flood has thousands of connections that are almost the same, so if some of them are in the training and others in the test, the model already knows the answers.

I asked something else: how good is a model in a network that it has never seen? Each model learned from a network that I built and recorded, and from one of two public ones: an office from 2017, and a company in the cloud from 2018. Then it watched the other one, which is five or nine days of recordings, and also people in Prague who do nothing wrong.

The answer depends on how many mistakes it may make. So this is how many of the attacks each model noticed, if it may report no harmless thing at all, up to 10 or up to 100 in all these networks together:

<!-- models -->
| Harmless things that it may report | Random forest | Dense network (DNN) | 1D-CNN |
| --- | ---: | ---: | ---: |
| none | 19 of 32 | 6 of 32 | 16 of 32 |
| up to 10 | 22 of 32 | 23 of 32 | 19 of 32 |
| up to 100 | 23 of 32 | 23 of 32 | 22 of 32 |
<!-- end models -->

If it may make no mistakes, the forest is the best. If it may make a few, the dense network is as good, but only with exactly the right threshold. With 0.995 it noticed 23 attacks, and with 0.998 only 14. In a new network, nobody can tell which one is right. The forest doesn't need such luck, so the detector uses it.

None of them is good enough for a network that it doesn't know, because a third of the attacks went unnoticed. [docs/model.md](docs/model.md) has the details.

## What I found

- **Real attackers were labelled as harmless.** The computers in the recordings of 2018 could be reached from the whole internet. In nine days, 223 addresses tried to sign in to their Remote Desktop 665,286 times. The labels say nothing about it, so a model that believes them learns to ignore it. Mine noticed 17 of 398 such visits. Now it also learns from these attackers. Of 125 visits by others, whom it has never seen, it notices 123.
- **The public datasets aren't enough.** They have almost no harmless visitors from outside, so a model that only knows them takes visitors for attackers. In my own network, the forest found a third of all harmless connections suspicious, and the dense network half of them. That is why I built and recorded a third network, with ordinary visitors, monitoring and backups.
- **A model learns every mistake in its data.** At first, all harmless visitors in my network sent questions of about 150 bytes, and only the attack tools sent shorter ones. So the model learned that a short question is an attack. [How it was made](docs/how-it-was-made.md) has more mistakes like this, and how I found them.
- **One good run proves nothing.** I thought that the detector was finished, because it had caught all five attacks several times. Then came a run in which the attack on the website went unnoticed. It had come a few seconds after the port scan, and the model had never seen an attacker who does two things in a row. So I gave it one to learn from. Then I recorded ten rounds in random order and with random pauses, six of them while the office was at work. All 50 attacks raised an alert of their own within 24 seconds, and nothing else did.
- **Rules and models see different things.** [Suricata](https://suricata.io) is one of the best-known free detectors, and it works with rules. With 52,874 of them, it raised 47 alerts about four of the five attacks, and none on the ordinary day. It missed the denial of service. It reads the messages, so it can say which page was attacked. But if the messages are encrypted, it can't do that. A company should have both.
- **The model's program called home.** ONNX Runtime, which runs the model, [sends usage data to Microsoft](https://github.com/microsoft/onnxruntime/blob/main/docs/Privacy.md) by default. A sensor that watches a private network shouldn't call anybody. So this is off, and a test checks it.

## Run it

You need [Docker Desktop](https://docs.docker.com/desktop/setup/install/windows-install/), Git and about 5 GB of free disk space. In Command Prompt:

```
git clone https://github.com/Dsagar12345/network-attack-detector
cd network-attack-detector
start-lab.cmd
```

On Linux or a Mac, use `docker compose build` and `docker compose up -d` instead of `start-lab.cmd`.

Then open http://localhost:8090 and run these one after the other:

```
docker compose exec office normal-day
docker compose exec kali attack 1
docker compose exec kali attack 2
docker compose exec kali attack 3
docker compose exec kali attack 4
docker compose exec kali attack 5
docker compose exec office report
```

`normal-day` is ordinary work, which must not raise an alert. `report` compares the attacks with the alerts and updates the table above.

- `docker compose stop` stops the lab, and `start-lab.cmd` starts it again.
- `docker compose down -v` deletes the lab and its alerts.

### With the Active Directory lab

If my [Active Directory lab](https://github.com/Dsagar12345/ad-attack-detection-lab) lies next to this folder and is on, `start-lab.cmd` also sends the alerts to its Splunk. They appear in its dashboard, in the same list as the alerts from the Windows logs. The search `index=alerts sensor=network` finds only these.

### Watch your own network

You need Python 3.11 or newer, and [Wireshark](https://www.wireshark.org/download.html) on Windows or `tcpdump` on Linux:

```
pip install -r requirements.txt
python -m detector.watch "Wi-Fi"
```

In a second terminal, start the page with `python -m detector.page`.

`python -m detector.watch recording.pcap` goes through a recording instead, for example one from Wireshark.

Only watch networks that are yours, or where you have permission. Nobody's messages are read, but the page shows who talks to whom.

### If something goes wrong

- **The page says that the sensor is silent.** `docker compose logs sensor` says why.
- **"address already in use" or "port is already allocated".** Something else uses port 8090. Change the first 8090 in [docker-compose.yml](docker-compose.yml) to another number.
- **An attack raises no alert.** If the same attack was less than ten minutes ago, it was added to the old alert. The page shows it there.
- **The page says that packets were lost.** The computer is too slow for this network, or busy with something else. The detector doesn't see everything then.
- **There is an alert for something harmless.** Open the alert and choose "It is harmless". The detector remembers that, and doesn't ask you about the same thing again. For remote control, that goes for every computer that calls the same service.

## What is in the repo

| File or folder | What it is |
| --- | --- |
| [detector](detector) | The sensor and the page: `connections.py` is the meter, `features.py` the 41 numbers, `alerts.py` the rule for alerts |
| [model](model) | The trained model, and a card that says what it learned from |
| [lab](lab), [docker-compose.yml](docker-compose.yml) | The network to try it on: the server, the office and the five attacks |
| [training](training) | How the model was made: labels, models, comparison, and the network that I built to learn from |
| [tests](tests) | Recordings of the lab, and what the detector should say about them |
| [docs](docs) | [The five kinds of attack](docs/attacks.md), [the model](docs/model.md) and [how it was made](docs/how-it-was-made.md) |

To run the tests: `pip install -r requirements.txt`, then `pip install -r requirements-tests.txt`, then `python -m pytest`. GitHub runs them after every change, and once a week it starts the whole lab and runs all five attacks.

## Limits

- **It only notices what looks unusual from outside.** A single request that breaks into a website looks like any other request, so it stays unnoticed. So does Heartbleed, which is one of the attacks in the test.
- **It misses patient attackers.** Fewer than three suspicious connections in ten minutes never raise an alert.
- **A lone monitoring program looks like a bot.** If it is the only one to call a service every few seconds, it may raise an alert. Tell the detector once that it is harmless.
- **Your network may be too different.** The model has learned from three networks, and yours is a fourth one. The page shows how often the model is unsure, and warns you if that is too often.
- **It has never run in a real company.** I tested it in this lab and on recordings, some of them eight years old or more.
- **It only sees what passes its network card.** On a laptop, that is the traffic of this laptop. To watch a whole network, it has to be connected to a mirror port of the switch.
- **It doesn't block anything.** It tells a person, who decides.

The attacks only work inside this lab, on computers and passwords made for it. Never try them on a network that isn't yours.
