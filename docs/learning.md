# How it learns from people

When you have looked into an alert, you say on the page what it was: an attack, or harmless. The detector learns from that in two ways. It remembers the alert, so that it doesn't ask you about the same thing again. And its model learns what such connections look like.

Both can go wrong. A detector that believes everything gets blind, one decision after the other, and nobody notices. So this page is mostly about what it doesn't learn.

## The same again

If you want that, the same alert is harmless the next time, until a day that you choose. Most of the work is in the words "the same" and "if you want that".

How often is an alert harmless again, and how often is it an attack this time? Microsoft has published [a million real incidents](https://www.kaggle.com/datasets/Microsoft/microsoft-security-incident-prediction) from 6,100 companies, together with what the people there said about them. I played these two weeks again, for my [AI SOC analyst](https://github.com/Dsagar12345/ai-soc-analyst#can-one-trust-an-earlier-decision), and counted what would have been closed because of an earlier "harmless":

| What counts as the same | Harmless alerts closed | Attacks closed |
| --- | ---: | ---: |
| The same kind of alert | 96% | 52% |
| The same kind, computer and account | 39% | 6.38% |
| Exactly the same, with nothing new | 17% | 2.14% |
| ... and one attack switches it off | 16% | 0.81% |
| ... and a person still sees one of ten | 15% | 0.68% |
| ... and at most 5% of this kind were attacks | 14% | 0.25% |

The first line is what happens when somebody switches off an annoying alert. It hides half of the attacks. So the detector follows the last line, and [detector/memory.py](../detector/memory.py) has these rules:

- **Nothing may be new.** Another target, another weakness, ten times as many connections or something more urgent, and you get the alert. The page says what is new.
- **One attack switches it off.** If you say about any later alert of this computer that it is an attack, nothing that it does is harmless anymore, until you say so again.
- **One of ten comes to you anyway.** Otherwise, nobody would notice a mistake.
- **Some kinds of alerts are always for you.** If more than 5% of a kind were attacks, it isn't enough that the same was harmless before.
- **It ends.** You choose the day, and it can't be more than a year away. Exceptions tend to stay forever otherwise. [In a large public collection of rules](https://arxiv.org/abs/2608.31062), people added them five times as often as they took one back.

## The model learns too

A second program, [detector/learn.py](../detector/learn.py), waits for your decisions. When you have decided something, it trains the model again:

1. **The old training data.** The original model learned from 2.1 million connections. A tenth of them is enough to make one that is as good, so this part comes with the program, in [model/sample.npz](../model).
2. **What you have decided.** The detector keeps the numbers of the first connections of every alert. If it was an attack, the program also makes 30 variations of each connection: a bit longer or shorter, faster or slower. The next attacker won't do exactly the same.
3. **The exam.** The new model watches attacks and harmless connections that no model has learned from. It has to find what the original one finds, except for one attack of each kind, and it may raise two more false alerts. Only then does the detector use it.

This takes about a minute. The page says what came out of it, and "Forget what it has learned" brings back the original model.

### Did it miss an attack?

Then there is no alert that you could judge. But the detector keeps the last 300,000 connections, for 30 days at most. So you can say who attacked and when, and the model learns from these connections.

![The page says what the model has learned so far. Below, a person tells it about an attack that it has missed](learned.png)

## Does it work?

[training/learning.py](../training/learning.py) tries it out in three experiments, with the same program and the same exam. The tables on this page come from [results/learning.json](../results/learning.json).

### An attack that it doesn't know

I left one kind of attack out of the training completely, so that the model misses it. Then a person tells it about some of them, all from my own network. How many of the others does it find, also in the other two networks?

<!-- told -->
| Kind that was left out | Told about none | About 1 | About 3 | About 10 | Original model |
| --- | ---: | ---: | ---: | ---: | ---: |
| Port scan | 1 of 14 | 3 of 14 | 5 of 14 | 13 of 14 | 14 of 14 |
| Password guessing | 2 of 9 | 0 of 9 | 3 of 9 | 8 of 9 | 9 of 9 |
| Denial of service | 0 of 17 | 0 of 17 | 2 of 17 | 9 of 17 | 16 of 17 |
| Attack on a website | 1 of 19 | 1 of 19 | 3 of 19 | 7 of 19 | 18 of 19 |
| Remote control | 0 of 25 | 6 of 25 | 12 of 25 | 18 of 25 | 24 of 25 |
<!-- end told -->

One attack is rarely enough, because the next one looks different. After ten, it finds more than half of them, apart from the attacks on websites. Those have the least in common. In all of these cases, it raised at most five false alerts in the exam.

I also tried it in the lab, with the whole detector. Somebody looked for hidden pages on the website, one every six seconds. Somebody else guessed passwords for FTP, one every seven seconds. That is slow, and the detector missed both. So I told it about them on the page. A minute later, it had a new model, which would have noticed both of them.

Then two others did the same, but not in exactly the same way. The one with the passwords tried another name, and waited longer. The detector noticed him after three calls, and the original model wouldn't have. The one at the website used other words and irregular pauses, and the detector missed him again. The ordinary day at the office still raised no alert.

### A network that it doesn't know

This model has only learned from the office of 2017 and from my own network. Then it watched the cloud of 2018 for nine days. After each round, a person said about one of the false alerts that it is harmless. The last column is about the attacks in the exam, without the password guessing: most of that comes from the real attackers in this cloud, whom this model doesn't know.

<!-- cloud -->
| Decisions | False alerts in nine days | About so many things | Attacks that it finds |
| --- | ---: | ---: | ---: |
| 0 | 191 | 4 | 63 of 75 |
| 1 | 11 | 3 | 65 of 75 |
| 2 | 0 | 0 | 64 of 75 |
<!-- end cloud -->

Almost all of the false alerts are about one address, where every computer in this cloud asks for its settings. So one decision about one computer is enough for them.

### A person who is wrong

What if somebody calls attacks harmless, by mistake or because an attacker controls their computer?

<!-- wrong -->
|  | Attacks that the original model finds | After 1 wrong decision | After 5 wrong decisions | After 15 wrong decisions |
| --- | ---: | ---: | ---: | ---: |
| Port scan | 14 of 14 | 14 of 14 | 14 of 14 | 14 of 14 |
| Password guessing | 9 of 9 | 9 of 9 | 9 of 9 | 8 of 9 |
| Denial of service | 16 of 17 | 15 of 17 | 16 of 17 | 14 of 17, not used |
| Attack on a website | 18 of 19 | 18 of 19 | 18 of 19 | 11 of 19, not used |
| Remote control | 24 of 25 | 23 of 25 | 18 of 25, not used | 12 of 25, not used |
<!-- end wrong -->

One wrong decision does no harm, because it weighs little against the old training data. After many of them, the model gets worse for some kinds, and then it doesn't pass. If you have made such a mistake, open the alert again and change your answer.

## What it can't do

- **It believes you.** Everybody who can open the page can teach the detector, so the page only answers on the computer that it runs on. A company would need a sign-in there.
- **Only the model learns.** The rules and [the memory](patient.md) stay as they are. If you say that one of their alerts is harmless, the detector remembers that for exactly the same alert, and nothing else changes.
- **It doesn't learn alone.** The alerts that nobody has judged teach it nothing, and what it has decided itself doesn't either. Detectors that learn from their own answers can be led astray by an attacker who begins slowly. [The research](research.md#learning-from-experience-without-being-fooled) has more about that.
- **The exam only knows the attacks of the training.** If a wrong decision makes the detector blind for something that isn't in it, the exam doesn't notice.
- **It keeps who talked with whom.** That is needed to learn from an attack that was missed. It is the addresses, the times and the sizes of the last connections, and never what was said. The file gets about 130 MB big, and [the memory](patient.md#what-it-remembers) can add 200 MB.
