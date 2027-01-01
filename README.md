# Network attack detector

[![Tests](https://github.com/Dsagar12345/network-attack-detector/actions/workflows/tests.yml/badge.svg)](https://github.com/Dsagar12345/network-attack-detector/actions/workflows/tests.yml)

A sensor that watches a network and raises an alert when somebody attacks. It has three ways to notice that:

- **Rules read what is said.** They know 456 weaknesses that attackers really use, like Log4Shell, and what an attack on each of them looks like. The detector also understands the 53,000 free rules of [Suricata](https://suricata.io)'s community.
- **A machine learning model looks from outside**, at the size, timing and direction of the packets. It learned from almost 400 million of them, and it works for encrypted connections too.
- **A memory knows who has called whom in the last 30 days.** So it also notices attackers who take their time: somebody who tries one port every half hour, or a program that calls its owner once an hour.

One command starts it in Docker, together with a small network to try it on: a server, an office, and an attacker with six attacks.

![The page with one alert for each of the six attacks](docs/alerts.png)

It is the counterpart to my [Active Directory lab](https://github.com/Dsagar12345/ad-attack-detection-lab). That one finds attackers in Windows logs. This one finds them on the network.

## Results

<!-- results -->
| Attack | Caught | Alert after | What the alert said |
| --- | --- | ---: | --- |
| 1. Port scan | yes | 2 s | 10.20.0.30 tried 10,000 ports of 10.20.0.10 in 21 s. 10,000 of 10,001 calls got no data back. |
| 2. Attack on the website | yes | 2 s | 10.20.0.30 sent about 4,615 requests to port 80 (web) of 10.20.0.10 in less than a second, over 58 connections. |
| 3. Password guessing | yes | 20 s | 10.20.0.30 called port 22 (SSH) of 10.20.0.10 14 times in 54 s. |
| 4. Remote control | yes | 13 s | 10.20.0.10 keeps calling 10.20.0.30, port 8000: 25 times in 2 min. |
| 5. Denial of service | yes | 23 s | 10.20.0.30 called port 80 (web) of 10.20.0.10 772 times in 60 s. 554 of these calls got no data back. |
| 6. Attack on known weaknesses | yes | 0 s | 10.20.0.30 attacked port 80 (web) of 10.20.0.10 7 times in 4 s: CVE-2021-41773, CVE-2021-44228, CVE-2014-6271 and 3 others. CVE-2021-41773 worked on port 8080. |

The ordinary work at the office raised no alerts. In total, the sensor saw 12,161 connections (62,919 packets, 159 MB). Measured on 1 January 2027.
<!-- end results -->

"Alert after" counts from the start of the attack. The lab's attacks weren't in the training. The model learned from other tools or other settings, in other networks.

This is the alert about the known weaknesses. The attacker tried five of them on the website, which has none. But somebody forgot an old Apache on port 8080, and there, one of them worked. So this is the alert that a person should look at first:

![The alert about known weaknesses, with what was asked and what the server said](docs/alert.png)

## How it works

```mermaid
flowchart LR
    network["<b>Network</b><br/>every packet"] --> meter["<b>1. Meter</b><br/>packets into<br/>connections"]
    meter -->|what was said| rules["<b>2. Rules</b><br/>for known<br/>attacks"]
    meter -->|41 numbers| model["<b>3. Model</b><br/>200 decision<br/>trees vote"]
    meter -->|who called<br/>whom| memory["<b>4. Memory</b><br/>of the last<br/>30 days"]
    rules --> alerts["<b>5. Alerts</b><br/>one for each<br/>attack"]
    model --> alerts
    memory --> alerts
    alerts --> page["<b>Page</b>"]
    alerts --> splunk["<b>Splunk</b>"]
    page -->|what you<br/>decide| learn["<b>6. Learning</b><br/>with an<br/>exam"]
    learn --> model
```

1. **The meter** puts the packets of each connection together, and notes for each one how big it was, when it came and who sent it. It also puts together what was said, and understands websites, DNS, mail, file sharing and the beginning of encrypted connections.
2. **The rules** say what a known attack looks like. They also read the answer, and notice if the server calls the attacker afterwards, so the alert says whether the attack worked. [docs/rules.md](docs/rules.md) explains where the rules come from, and what is different from Suricata.
3. **The model** gets no words, only 41 numbers about each connection, for example how much the packet sizes vary. 11 of them are about what happened around it: how many computers did the same address call in the last minute? How regular are its calls? It is a random forest, an old and simple kind of model, but [two neural networks weren't clearly better](#which-model-is-the-best).
4. **The memory** keeps who has called whom, when, and how much was said. Once an hour, it looks at the last days as a whole. [More about that below](#it-notices-patient-attackers).
5. **The alerts.** A rule that is sure about an attack raises one at once. The model needs three suspicious connections within ten minutes. Everything that belongs together is one alert, so an attack with 60,000 connections is one alert and not 60,000.
6. **It learns from you.** You say on the page whether an alert was an attack. The model is trained again with that, and has to pass an exam before the detector uses it. [More about that below](#it-learns-from-you).

The page shows for each alert what happened, how urgent it is, why the detector thinks so, and what to do first. [docs/attacks.md](docs/attacks.md) explains the kinds of attack, and what the detector misses.

Other programs get the alerts from `/api/alerts`, and one of them with all its proof from `/api/alerts/3`. `/metrics` is for Prometheus, and `/health` says whether the sensor is still alive. The sensor has only one right, which is to read packets, and nothing can connect to it.

## It notices patient attackers

The model only knows the last ten minutes, so an attacker just has to be slow. That is why the detector also has a memory. It looks for five things: somebody tries one closed port after the other, or one password every half hour. A program calls a stranger as regularly as a clock. A computer sends much more out of the network than on any day before, or it suddenly signs in at many others.

I played three attacks of the lab in slow motion. This is how long each of them went on until there was an alert:

<!-- patience -->
| Pause between two connections | Port scan | Password guessing | Remote control |
| --- | ---: | ---: | ---: |
| 10 seconds | 51 s | 44 s | 41 s |
| 60 seconds | 61 min | 6 min | 4 min |
| 5 minutes | 2 h | 6 h | 25 min |
| 30 minutes | 12 h | 6 h | 16 h |
| 60 minutes | 24 h | 12 h | 17 h |
| 2 hours | 47 h | 24 h | 34 h |
| 4 hours | no alert | 2 days | no alert |
<!-- end patience -->

With pauses of up to a few minutes, the model notices them. Everything slower is the memory's work.

To find slow attackers is the easy part. The hard part is to say nothing about ordinary programs, because they are slow and regular too: they look for updates, fetch mail and make backups. So the detector asks two questions. Is that new here? And does anybody else do it? I tried it on weeks of recorded calls, with real attackers, real malware and ordinary people:

<!-- weeks -->
| Where | What happened there | What the detector said |
| --- | --- | --- |
| A small company that was built for an exercise, 41 days | Real attackers took their time, in 6 ways | It noticed 5 of them, after half an hour to 16 hours. 3 other alerts were wrong |
| A university, 9 days, 608 computers a day | 10 of them were infected | It noticed 10 of these. There were 60 alerts about others, and 51 of them say that they can wait |
| 161 recordings of computers with real malware | In 102 of them, it called a rare address in 16 different hours | It noticed 88 of these, usually after 16 hours |
| Inside a real company, 14 days, 604 computers a day | Nobody knows of an attack | 8 alerts |
<!-- end weeks -->

[docs/patient.md](docs/patient.md) has the details, and what it still misses.

## It learns from you

No model fits every network. So when you have looked into an alert, you say what it was, and the detector learns from it in two ways:

- **It remembers the alert.** If you want that, exactly the same alert is harmless again, until a day that you choose. If there is anything new in it, you get it anyway.
- **The model learns.** A second program trains it again, with a tenth of the old training data and everything that you have decided. That takes about a minute. If the detector missed an attack, you can tell it who attacked and when.

Learning can go wrong, because people make mistakes, and somebody may even want the detector to go blind. So every new model has to pass an exam, with attacks and harmless connections that no model has learned from. If it finds less than the original one, it isn't used.

I tried it out in three experiments:

<!-- learning -->
| What I tried | What came out of it |
| --- | --- |
| It doesn't know one kind of attack. A person tells it about ten of them | It finds 55 of 84 others. Before, it was 4 |
| It doesn't know a whole network. A person calls 2 of its false alerts harmless | There were 191 false alerts in nine days, and now there are none. It finds as many attacks as before |
| A person calls one attack after the other harmless | One such mistake does no harm. After 5 or 15 of them, the model gets worse in 4 of 10 cases, and then it isn't used |
<!-- end learning -->

[docs/learning.md](docs/learning.md) has the details, and what a million decisions of real companies say about the first part.

## How good are the rules?

| Test | Result |
| --- | --- |
| Does every rule notice its own attack? | Yes, all 513. 44 more notice that an attack has worked |
| 1,040,240 harmless requests to 692 websites | No alert |
| 24 hours of harmless traffic from Prague, with 53,000 rules | No alert. The real Suricata raised 3,935 with the same rules |
| Recordings of 42 computers with real malware | Every attack that the real Suricata found with the same rules was found here too |
| CISA's list of 1,867 weaknesses that attackers use | My rules know 456 of them, and 125 of these have no free rule elsewhere |

Many of the other weaknesses on this list can't be seen on the network, because they are in programs like Office or Windows. [docs/rules.md](docs/rules.md#how-they-were-tested) has the details, also about what went wrong at first.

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
- **Rules and models see different things.** The first version had only the model. I let it watch while somebody looked for known weaknesses, one request after the other, and it noticed nothing. Suricata has only rules, and it missed the denial of service, because every single visit was harmless. So this detector has both now.
- **Regular isn't suspicious.** Malware calls its owner as regularly as a clock, so that is what I looked for first. But in two weeks at a real company, 2,334 pairs of a computer and a service were just as regular, and nobody knows of an attack there. Only 225 of them were new, and only 21 of these were also rare. So the detector asks these two questions now.
- **The answer says more than the question.** Every server on the internet gets attacks on known weaknesses all day long, and almost all of them fail. A detector that reports them all the same way is soon ignored. This one reads what the server answered, and notices if the server calls the attacker afterwards. Only an attack that worked is urgent.
- **A rule needs harmless requests even more than attacks.** All my rules noticed their attacks from the beginning. But four of them also raised alerts about ordinary websites, and I only found that with a million harmless requests.
- **A detector is a target too.** When everything worked, I attacked the detector itself. 20 connections that sent a few bytes every second were enough to keep it busy, and 2 MB of garbage in tiny packets blinded it for nine seconds. Now it copes with [every trick that I know](docs/rules.md#somebody-who-knows-this-detector), and tests repeat them after every change.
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
docker compose exec kali attack 6
docker compose exec office report
```

`normal-day` is ordinary work, which must not raise an alert. `report` compares the attacks with the alerts and updates the table above.

Then open some of the alerts and say what they were. A minute later, the page "Learned" shows what came out of it. That page also has the form for an attack that the detector missed.

- `docker compose run --rm update` gets the free rules of the community, about 53,000 of them. The sensor starts to use them within a minute. It needs about 450 MB of memory then.
- `docker compose stop` stops the lab, and `start-lab.cmd` starts it again.
- `docker compose down -v --remove-orphans` deletes the lab and its alerts.

### With the Active Directory lab

If my [Active Directory lab](https://github.com/Dsagar12345/ad-attack-detection-lab) lies next to this folder and is on, `start-lab.cmd` also sends the alerts to its Splunk. They appear in its dashboard, in the same list as the alerts from the Windows logs. The search `index=alerts sensor=network` finds only these. The container that sends them goes on after `docker compose stop`, until you type `docker stop detector-splunk-sender`.

### Watch your own network

You need Python 3.11 or newer, and [Wireshark](https://www.wireshark.org/download.html) on Windows or `tcpdump` on Linux:

```
pip install -r requirements.txt
python -m detector.watch "Wi-Fi"
```

In a second terminal, start the page with `python -m detector.page`. If the model should learn from you, also run `pip install -r requirements-learning.txt` and `python -m detector.learn`.

`python -m detector.watch recording.pcap` goes through a recording instead, for example one from Wireshark. `python -m detector.update` gets the rules of the community.

For the detector, your network is everything with a private address, like 192.168.1.20. If your computers also have others, as with IPv6, name all of your networks: `--home 192.168.1.0/24,2001:db8:7::/48`. Otherwise, it can't tell who is a stranger.

Only watch networks that are yours, or where you have permission. The rules read what isn't encrypted, and an alert shows the request that it is about. With `--no-rules`, nothing is read. Then only the model and the memory decide.

### If something goes wrong

- **The page says that the sensor is silent.** `docker compose logs sensor` says why.
- **"address already in use" or "port is already allocated".** Something else uses port 8090. Change the first 8090 in [docker-compose.yml](docker-compose.yml) to another number.
- **An attack raises no alert.** If the same attack was less than ten minutes ago, it was added to the old alert. The page shows it there.
- **The page says that packets were lost.** The computer is too slow for this network, or busy with something else. The detector doesn't see everything then.
- **There is an alert for something harmless.** Open the alert and choose "It is harmless". If the same will happen again, also say until when it is harmless. For remote control, that goes for every computer that calls the same service.
- **The page says that the memory is full.** It has room for a million pairs of a computer and a service. If your network isn't very big, somebody may be calling from made-up addresses, so that the detector forgets him.
- **It has learned something wrong.** Open the alert again and change your answer. The button "Forget what it has learned" on the page "Learned" brings back the original model.

## What is in the repo

| File or folder | What it is |
| --- | --- |
| [detector](detector) | The sensor and the page: `connections.py` is the meter, `text.py` understands what is said, `rules.py` finds known attacks, `model.py` asks the model, `patient.py` remembers who has called whom, `alerts.py` makes the alerts, `memory.py` remembers what you said about them, and `learn.py` trains the model again |
| [rules](rules) | The rules for known attacks |
| [model](model) | The trained model, a card that says what it learned from, and the data for training it again and for the exam |
| [lab](lab), [docker-compose.yml](docker-compose.yml) | The network to try it on: the server, the office and the six attacks |
| [training](training) | How the model and the rules were made: labels, models, comparison, the network that I built to learn from, the program that writes the rules, and the weeks of recorded calls for the memory |
| [tests](tests), [notebooks](notebooks) | Recordings of the lab, what the detector should say about them, and a notebook that repeats the measurements |
| [docs](docs) | [The kinds of attack](docs/attacks.md), [the rules](docs/rules.md), [the model](docs/model.md), [the memory](docs/patient.md), [how it learns](docs/learning.md), [what the research says](docs/research.md) and [how it was made](docs/how-it-was-made.md) |

[![Open in Colab](https://colab.research.google.com/assets/colab-badge.svg)](https://colab.research.google.com/github/Dsagar12345/network-attack-detector/blob/main/notebooks/check.ipynb) repeats the measurements of the model on one of Google's computers, from the recorded packets to the alerts, and compares them with the numbers here. `python -m training.weeks --help` says how to repeat those of the memory.

To run the tests: `pip install -r requirements.txt`, then the same with `requirements-learning.txt` and `requirements-tests.txt`, then `python -m pytest`. GitHub runs them after every change, also with a real Suricata next to them. Once a week, it starts the whole lab and runs all six attacks, and looks for packages with known weaknesses.

## Limits

- **Inside an encrypted connection, only the model and the memory can help.** The rules read the greeting, and nothing after it. If a website is encrypted, connect the sensor behind the server that decrypts it.
- **Something new has no rule.** The model may notice it, but only if it looks unusual from outside. A single request doesn't.
- **There is always somebody more patient.** Whoever tries fewer than 20 ports in three days stays unnoticed, and so does a program that calls its owner only every four hours. Ordinary programs do the same, and there are too many of them.
- **It needs three days to know your network.** Before that, it can't say what is new. Its alerts about regular calls say then that they can wait.
- **A lone monitoring program looks like a bot.** If it is the only one to call a service every few seconds, it may raise an alert. Tell the detector that it is harmless, and until when.
- **Your network may be too different.** The model has learned from three networks, and yours is a fourth one. The page shows how often the model is unsure, and warns you if that is too often. It also learns from you, but only about the alerts that you have judged.
- **Everybody who can open the page can teach it.** So the page only answers on the computer that it runs on. A company would need a sign-in there.
- **It keeps who talked with whom.** For 30 days, it remembers which computer has called which other one, when, and how many bytes that were. To learn from an attack that it missed, it also keeps the last 300,000 connections. Neither of the two has anything that was said. If you watch a network that isn't only yours, the others have a right to know that.
- **It has never run in a real company.** I tested it in this lab and on recordings, some of them eight years old or more.
- **It only sees what passes its network card.** On a laptop, that is the traffic of this laptop. To watch a whole network, it has to be connected to a mirror port of the switch.
- **It isn't made for a big network.** With all rules, one processor core can read about 100 Mbit/s. A big Suricata reads a hundred times more.
- **It doesn't block anything.** It tells a person, who decides.

The attacks only work inside this lab, on computers and passwords made for it. Never try them on a network that isn't yours.
