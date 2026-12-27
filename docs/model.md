# The model

What the detector's model is, what it learned from, and how far you can trust it. The tables on this page come from [results](../results) and [model/card.json](../model/card.json). `python -m training.report` writes them.

## What it does

It is a random forest: 200 decision trees that vote. It gets 41 numbers about one connection, and says how sure it is that the connection is harmless, a port scan, password guessing, a denial of service, an attack on a website or remote control.

A connection is suspicious if the model is less than 20% sure that it is harmless, so its score is above 0.8. One suspicious connection is never an alert. It takes three within ten minutes, from the same address, or for a denial of service, against the same computer.

The file is [model/detector.onnx](../model). ONNX is a format for models that can only calculate. The usual format of scikit-learn can run any program when it is loaded, so nobody should download a model like that.

## The numbers it sees

30 numbers describe the connection itself, and 11 what happened around it. The model doesn't get to see any address, port or time of day, because it would only learn the addresses of the training data by heart. It would also be right for the wrong reason: in the recordings of 2017, all attacks from outside come from the same address.

| | Numbers |
| --- | --- |
| How it went | TCP or UDP, whether it was accepted, and how each side ended it |
| How much was sent | packets and bytes from each side, and how big the packets are and how much that varies |
| When | how long it took, and the gaps between the packets, for each side |
| Around it, in the last minute | how many computers and services this computer called, how many of its calls got no data back, how many others call this service, and how many calls are open at the same time |
| Around it, in the last ten minutes | how many times it called this service in a row, how regularly, and whether these calls all looked the same |

These are the ones that help the model most. A share of 10% means that a tenth of what the trees learned comes from this number:

<!-- importance -->
| Number | Share |
| --- | ---: |
| Calls still open | 10% |
| Services called | 10% |
| Calls to this service | 8% |
| All calls to this service | 6% |
| Bytes from source | 5% |
| Calls in a row | 5% |
| Packet size from target | 5% |
| Same as the calls before | 4% |
<!-- end importance -->

[detector/features.py](../detector/features.py) has them all.

## What it learned from

| Network | What it is | Where it comes from |
| --- | --- | --- |
| 2017 | An office with 13 computers, attacked over five days | [CICIDS2017](https://www.unb.ca/cic/datasets/ids-2017.html), 52 GB of recorded packets |
| 2018 | A company with hundreds of computers in Amazon's cloud, attacked over ten days | [CSE-CIC-IDS2018](https://www.unb.ca/cic/datasets/ids-2018.html), one recording for each computer. I used the attacked computers and 40 others of each day. One day is missing, because its file can't be read piece by piece over the internet. |
| Own | Two servers, 90 people, 17 harmless programs, 20 bots and four attackers with 59 different attacks | [training/lab](../training/lab), recorded for 30 minutes |
| Prague | Harmless traffic only: people visit hundreds of websites, one shares files, one chats for 22 hours. **Only for the test.** | [The Stratosphere lab](https://www.stratosphereips.org/datasets-normal) of the Czech Technical University |

From these recordings, the training takes 2.1 million connections. Every network counts the same, and so do harmless connections and attacks.

The labels of 2017 and 2018 have many mistakes. I used the times and addresses that [Liu, Engelen and others](https://intrusion-detection.distrinet-research.be/CNS2022/) corrected, and left out what stays unclear: calls that got nowhere, and what an attacker's computer does besides attacking.

Those two networks have almost no harmless visitors who come from outside, no monitoring programs and no backups. A detector that only knows them would take all of these for attacks. That's why I made a third one. Its computers move around: every few minutes, they are either next to the servers, or up to 300 milliseconds away. The model also learns from each of them as if there were no others, because many networks are quiet. And it learns from the four attackers as if they were one, because a real attacker scans a server and attacks its website a minute later.

### Real attackers

The computers of 2018 could be reached from the whole internet, and strangers tried passwords on their Remote Desktop all day long. The labels don't mention them. A model that learns from these labels learns that this is harmless.

I looked into nine of the recordings. Some of these addresses try one user name after the other. Neighbouring addresses even share a list: one tries the names that start with A, another one those with D and E. So every address that made at least 100 new calls to the Remote Desktop of one computer in a day counts as password guessing here. These are 223 addresses with 665,286 attempts. The same rule leaves out the researchers, who used Remote Desktop to look after their computers. They made a few long calls.

## How good is it?

### In a network that it knows

The last 30% of every attack, and 30% of the harmless traffic, were kept out of the training. Neighbours among the real attackers are either all in the training or all in the test.

<!-- test -->
| Kind | Attacks with an alert | Their connections | Found |
| --- | ---: | ---: | ---: |
| Port scan | 14 of 14 | 110,086 | 97.8% |
| Password guessing | 18 of 18 | 247,608 | 99.9% |
| Denial of service | 17 of 17 | 223,726 | 99.5% |
| Attack on a website | 18 of 19 | 1,490 | 96.5% |
| Remote control | 24 of 25 | 44,443 | 99.7% |

These attacks raised no alert: Heartbleed (2017 Wednesday), SQL injection (2018 Friday-23-02-2018), bot 10.30.0.226 (own lab).

Of 1,704,352 harmless connections, 8 looked suspicious. They raised one alert.

The 66 real attackers in the test came back on several days, so there were 125 chances to notice one. The detector noticed 123.
<!-- end test -->

### In a network that it has never seen

This is the harder question, and the one that matters. So I trained each model on my own network and one of the two public ones, and let it watch the other one, and Prague too.

Each model has its own threshold here: the lowest one at which it reports at most ten harmless things in all of these networks together. A thing is what a person has to judge once, for example "this computer calls that service". It can raise many alerts. The [README](../README.md#which-model-is-the-best) also shows what happens with none and with 100.

<!-- networks -->
|  | Random forest | Dense network (DNN) | 1D-CNN | Random forest, each connection on its own |
| --- | ---: | ---: | ---: | ---: |
| Threshold | 0.8 | 0.995 | 0.998 | 0.998 |
| Attacks noticed in the office of 2017 | 13 of 15 | 13 of 15 | 12 of 15 | 3 of 15 |
| Attacks noticed in the cloud of 2018 | 9 of 17 | 10 of 17 | 7 of 17 | 4 of 17 |
| Real attackers noticed there | 0 of 398 | 31 of 398 | 2 of 398 | 0 of 398 |
| False alerts in both | 193, about 3 things | 9, about 8 things | 3, about 3 things | 0 |
| False alerts in Prague | 0 | 0 | 1, about 1 thing | 3, about 2 things |
<!-- end networks -->

The 193 false alerts of the forest show why I count things. 191 of them are about the same one: 169.254.169.254, the address where every computer in Amazon's cloud asks for its settings, again and again. To a model that has never seen a cloud, this looks like remote control. Somebody has to say once that it is harmless.

"Each connection on its own" is the forest without the 11 numbers about what happened around a connection. It is almost useless, so these numbers are the most important part of the detector.

I made this comparison before the last change to the training data, which added the attacker who does everything.

Then I turned it around: the models learned only from the two public networks, and watched mine. With the same thresholds as above:

<!-- public -->
|  | Random forest | Dense network (DNN) | 1D-CNN | Random forest, each connection on its own |
| --- | ---: | ---: | ---: | ---: |
| Harmless connections that look suspicious | 34% | 48% | 0% | 0% |
| False alerts in 30 minutes | 14 | 30 | 3 | 0 |
| Attacks noticed | 70 of 154 | 119 of 154 | 19 of 154 | 0 of 154 |
<!-- end public -->

No model is any good here. The first two take harmless visitors for attackers, because the public networks have almost no visitors from outside. The other two notice almost nothing. That is why the detector has learned from my network too. It also means that the detector can fail in a network that is very different from all three.

### Attacks that it has never seen

What if somebody attacks in a way that wasn't in the training at all? I left out one kind of attack at a time, and let the model watch it.

<!-- unknown -->
| Kind that was left out | Noticed anyway |
| --- | ---: |
| Port scan | 0 of 46 |
| Password guessing | 1 of 37 |
| Denial of service | 10 of 36 |
| Attack on a website | 6 of 50 |
| Remote control | 0 of 25 |
<!-- end unknown -->

So don't count on it for something new. It finds what is similar to what it knows.

## When it stops being right

Networks change, and yours isn't one of those that the model learned from. So the page shows how many harmless connections the model is unsure about, which means a score between 0.3 and 0.8. In the test above, that is almost none:

<!-- unsure -->
|  | Harmless connections | Unsure | False alerts |
| --- | ---: | ---: | ---: |
| The networks from the training | 1,704,352 | 0.30% | 1 |
| Prague, which the model has never seen | 551,149 | 0.46% | 0 |
<!-- end unsure -->

From 2% on, the page warns you. Then the model doesn't know networks like yours, and you should expect false alarms and missed attacks.

## Train it again

```
pip install -r requirements.txt
pip install -r requirements-learning.txt
pip install -r requirements-training.txt
python -m training.dataset 2017 Monday          # and so on, five days
python -m training.dataset 2018 Friday-16-02-2018    # and so on, nine days
training/lab/record.sh data                     # on Linux, takes 40 minutes
python -m training.dataset own lab
python -m training.train
```

[training/days.py](../training/days.py) has the names of all days. The recordings are read over the internet while they arrive, so they don't need space on the disk, but it takes a few hours. The prepared data needs 1 GB of disk space, and the training 8 GB of memory.

`python -m training.compare` makes the comparison above, which takes about three hours without a graphics card. It also needs `python -m training.dataset prague all`.
