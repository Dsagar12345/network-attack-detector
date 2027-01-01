# How it was made

The detector is simple now, but it didn't start that way. This page is about what didn't work, and what changed because of it. The numbers here are from those earlier versions. The current ones are in the [README](../README.md) and in [model.md](model.md).

It is about the model, which came first. [rules.md](rules.md#what-went-wrong) says the same about the rules.

## Why not just take the ready-made files?

CICIDS2017 is the dataset that most projects use. It comes as a table with about 80 numbers for each connection, and many people report 99% on it. I started from the recorded packets instead, all 52 GB of them, for three reasons:

- **A sensor can't use a table.** It gets packets, so it has to compute the numbers itself. If the training data come from another program, the two never quite agree, and the model gets something else than it learned from. Here, the same code makes the numbers for the training and for the sensor.
- **Many labels are wrong.** [Liu, Engelen and others](https://intrusion-detection.distrinet-research.be/CNS2022/) went through the recordings and found that. They published the right times and addresses. My labels follow theirs, and I compared the result with their files: for 14 of 15 attacks, the meter finds every connection that they list.
- **The usual test is too easy.** It puts connections at random into the training or the test. But a flood has 100,000 connections that are almost the same, so the model has already seen the test.

## What was in the recordings

I only trusted the data after I had looked at the packets myself. Three things were wrong with them:

- **Some packets are there twice.** The switch of 2017 recorded every packet between two inside computers when it came in and when it went out again. Those are 3 to 5% of all packets, and never one from the attacker outside. A model that counts packets could learn to recognise attacks by that. Now the meter leaves out the copies.
- **Some packets are too big to exist.** Network cards glue packets together to save work, and the recording shows them glued. The meter cuts them again.
- **The attacker's other calls are labelled as harmless.** My first model raised 296 false alarms, and 295 of them were about the same computer. It was scanning the network at that time. Only the scan had a label, not the rest of what it did. Such connections don't count as anything now.

## Three models

I trained a dense neural network and a 1D-CNN with PyTorch, and a random forest to have something simple to compare them with. The CNN doesn't get any numbers, but the first 32 packets of each connection, so it can find its own patterns.

On data from the same network, all three were almost perfect. Then I trained them in one network and tested them in the other. The CNN found 12 of 15 attacks, but it also raised 72 false alerts. The forest found 12 of 15 without a single one.

The dense network came closer, with 10 attacks and one false alert. I tried five changes that should make it better in a new network. It found a few more attacks then, and raised 11 false alerts at best. So the detector uses the forest. With the better training data that came later, the dense network caught up, and [the last comparison](../README.md#which-model-is-the-best) is much closer.

Two ideas helped all models:

- **What happens around a connection matters more than the connection.** One knock on a door looks harmless. A thousand of them don't. Without the numbers about the last minute, the forest found 8 of 15 attacks instead of 12, and raised 64 false alerts instead of none.
- **The model must not learn how far away the attacker is.** All attacks of 2017 come from the next room, so their answers are fast. I tested that by making all times up to 100 times shorter, or 10 times longer. The forest found only 8 to 10 attacks then. Now the training stretches and squeezes the times at random, and it finds 12 again.

## The first exam

Then I ran the detector live, in its own lab, with five attacks. It caught three. It missed the password guessing and the remote control, and on an ordinary day at the office, everything looked slightly suspicious.

The reason was in the training data. Nobody in the recordings of 2017 and 2018 visits a website of the company from outside. There is no monitoring program, no backup and no search engine. The model had never seen a server doing its ordinary work.

So I built [a third network](../training/lab) and recorded it. 90 people visit two servers, there are programs that are as regular as a bot or as fast as an attack, and attackers use 59 different commands. Four new numbers count how often a computer called the same service in the last ten minutes, and how regularly. After that, the detector caught all five.

In Docker, an answer takes a tenth of a millisecond, and over the internet it takes a few hundred times longer. So a small program holds back what the visitors, bots and attackers send, as if they were up to 300 milliseconds away. Every few minutes, they move closer or away again.

## A quiet day that wasn't

All five attacks raised an alert now, and the ordinary day didn't. But then I looked at the scores of that day. The model was unsure about 94% of the harmless connections, and close to a false alarm. In the networks from the training, it was almost never unsure. There were two reasons:

- **The office was alone.** In my training network, at least nine computers called each service at the same time. In the lab, only the office uses the website, and the model had never seen a harmless computer that is alone with a server. Now it also learns from each computer as if there were no others.
- **Only the attackers were brief.** All my harmless visitors sent questions of about 150 bytes, because they used the same library, and only the attack tools sent shorter ones. So the model learned that a short question is an attack. Real browsers send 300 to 1,000 bytes, and small programs less than 100. I gave the visitors both and recorded the network again.

The office looked normal after that. But now the remote control went unnoticed, and that was my mistake too. My bots had been too busy. They sent something else in every call, while real bots have nothing to do most of the time, so that every call looks like the one before. The model had learned that whoever repeats himself is harmless. So I gave the bots less to do and recorded it once more.

One thing stays ambiguous. If a program makes the same small call every ten seconds, to a service that nobody else uses, it may be monitoring or a bot. On the network, there is no difference. So this may raise an alert, and a person has to find out what it is. When they say on the page that it is harmless, the detector remembers it.

This is why the page shows how often the model is unsure. Of everything that I tried, it is the clearest warning that a network is too different from the training. Before that, the page compared the 41 numbers one by one, with an index that banks use. But it said about every network that 37 of them are different, so it was no help.

## The attackers that nobody had labelled

When I tested the model in the network of 2018, it sometimes raised alerts about computers that weren't in the list of attackers. They weren't false alarms. The computers of 2018 stood in the open internet, and strangers tried passwords on them all day long. The labels say that this traffic is harmless.

I looked into the packets of nine computers. The calls bring user names, one after the other. "avalon", "arktest", "ap", "angela" come from one address, and "denver", "dispatch2", "ecadmin" from its neighbour, so somebody had split the alphabet between them.

This was the hardest test so far, and the model failed it. An address that calls the Remote Desktop of one computer at least 100 times in a day is guessing. That happened 398 times, and the model noticed 17 of them. It had learned what password guessing looks like for SSH and FTP, but not for Remote Desktop.

So now it learns from real attackers too. Almost a third of them were kept for the test, together with their neighbours, and it recognises most of these as well. Real attackers aren't in any lab, so I think this is the most useful part of the training data.

## Alerts

A model that is right for 99.99% of all connections still raises 40 false alarms on a day with 400,000 connections. Nobody reads that. Three rules turn the model's answers into something that a person can work with:

- **Three suspicious connections within ten minutes.** An attack rarely consists of a single connection, and a mistake of the model rarely comes three times in a row. At first, I gave them only five minutes. But among the real attackers in the training part, 32 of 273 visits were too slow for that.
- **Everything that belongs together is one alert.** At first, a flood raised thousands of them.
- **What is harmless for one computer is harmless for all.** When the model didn't know the cloud of 2018, it raised 193 false alerts there in nine days. 191 of them were about the same address, where every computer in Amazon's cloud asks for its settings. At first, somebody would have had to say "harmless" for each of the 61 computers that did this. Now once is enough.

## Passing by luck

I thought that the detector was finished, because it had caught all five attacks several times. Then I did everything once more from a fresh copy, and the attack on the website raised no alert. My report still said "caught", because one more connection had joined the older alert about the port scan. So the first mistake was in the report. Now an alert only counts if it began with the attack, or if it is of the right kind, and a test checks that.

Then I repeated these two attacks and looked at the scores. The connections of the website attack got between 0.73 and 0.84, and an alert needs 0.8. So it was luck when it was caught. And without the port scan a few seconds before, the same attack got 0.92, and was caught every time.

In my training network, every kind of attack has its own computer. So the model had never seen anybody who scans a server and then attacks its website, which is what most attackers do. I didn't need a new recording for that. The training now also reads the old one as if one computer did everything that the four attackers do. After that, the website attack got 0.95.

One run had been too little to notice this, so I recorded ten rounds of all five attacks, in random order and with random pauses. They found another mistake. If the website attack came soon after the denial of service, it was added to that alert, because of a rule for the leftovers of a flood. Now that rule only takes connections that began during the flood.

With both changes, each of the 50 attacks raised its own alert within 24 seconds. In six of the rounds, the office was at work at the same time, and it raised none. The tests now also play the recordings four times slower and four times faster, because other computers aren't as fast as mine.

## Compared with Suricata

I recorded the ordinary day and the five attacks a second time while the detector was watching them, with everything that was in the packets. Then [Suricata](https://suricata.io) 7.0.10 read these recordings, with its default settings and the free [ET Open](https://rules.emergingthreats.net/open/) rules of 26 December 2026.

| | Alerts of Suricata | What they say |
| --- | ---: | --- |
| Ordinary day | 0 | |
| 1. Port scan | 5 | Suspicious calls to a few of the 10,000 ports, for example MySQL |
| 2. Attack on the website | 14 | Somebody asks for `.htpasswd`, `phpinfo` and other names that attackers look for |
| 3. Password guessing | 3 | Many SSH connections in a short time, made with a library that attack tools use |
| 4. Remote control | 25 | One for each call, because `curl` called an address without a name |
| 5. Denial of service | 0 | |

A professional would switch off some rules, change others and add their own, so this isn't the best that Suricata can do.

Neither of the two saw everything. So the next step was to give this detector rules as well.

## Learning from people

A model that learns from what people decide needs three things that I didn't have at first: little data, few examples and a way to notice when it goes wrong.

**A tenth of the data is enough.** The original model learned from 2.1 million connections, and nobody wants to download those. With 84,000 of them, a new model found as many attacks, but it raised six false alerts in the test instead of one. With 220,000, it was as good as the original.

**One example is not an attack.** I left password guessing out of the training, and then gave the model one attack to learn from. It found none of six others, because it had learned this one by heart: exactly this pace, and exactly this many calls. Now the program makes 30 variations of each connection, a bit longer or shorter, faster or slower. After that, one example was enough for one of the six, and three examples for two. With port scans, it was four of ten instead of one. After ten examples, the variations don't matter anymore.

I also tried to vary how regular the calls are. It didn't help with the others, and with remote control it made things worse, because that is how one recognises it.

**The exam has to stay the same.** It would be obvious to compare each new model with the one before. But then somebody could lead the detector astray in many small steps, and every step would pass. So it is always compared with the original one.

## Attackers who take their time

The model needs three suspicious connections within ten minutes, so a patient attacker gets past it. The memory should change that. To find slow attackers was easy. The hard part was to say nothing about all the others.

**Regular calls are ordinary.** My first version raised an alert about every program that calls a rare address as regularly as a clock. In six weeks of a small company, those were 69 alerts, and almost all of them were about browsers, chats and updates. [patient.md](patient.md#regular-isnt-suspicious) says what helped: to ask whether something is new, to look at the neighbours of an address, and to put everything that one computer does into one alert. Then there were 11.

**The recorder had a clock of its own.** In the recordings of the real company, one computer after the other seemed to call the same server exactly every 30 minutes. They didn't. Their connections stayed open all day, and the company's routers wrote each of them down again every half hour. Now the parts of a connection count as one call.

**My own meter did the same.** When a connection has been silent for 30 seconds, the meter calls it finished. If somebody says something after that, it begins a new one. For the model, that is right. But a chat keeps its connection open all day, and says every few minutes that it is still there. To the memory, that looked like a call every few minutes, as regular as a clock. None of my measurements had shown this, because they put the parts of a connection together themselves. Now the meter keeps in mind for a day which connections are still open.

**An answer can look like a call.** If a recorder misses the question, it writes down the answer as if the server had called. So some servers seemed to try thousands of closed ports. Now such pairs are turned around, or left out.

**Two alerts about one attack are one too many.** The memory also finds a fast port scan, an hour later. So it now looks first whether the model has said it already.

**Sending a file looked like a closed port.** FTP opens another port for every file. If somebody sends one, the server only says that it got it, and that isn't counted as data. So for the memory, a computer that sends 20 files had tried 20 closed ports. I only noticed that when I tried a real slow scan in the lab: the alert said 32 ports, and I had tried 30. Now a port counts as open if it accepts the call.

**I took one check out again.** The detector also looked for regular calls between two computers in the same network, because an infected computer may get its orders from another one. In the real company, that raised about three false alerts a day, and no change made it much better. None of my recordings has such an attack, so I couldn't even say what it was good for.

**A weekend made everything new.** At the end, I asked myself what happens if the sensor is off for a few days. Then everything that had begun in the meantime looked new to it, and the alerts said "before that, nobody here had called it". But the sensor couldn't know that. Now it needs three days again after a break, and its alerts say so.

**The tests were green, and there were still mistakes.** Before I called this finished, I read every line again. I also gave the detector 13 million damaged packets, while its clock jumped back and forth. That is how I found the mistake with the chats, and four more:

- An upload in the last hour of a day went unnoticed, because the detector looked only at the new day by then.
- Somebody in the network could have filled the disk with made-up computers.
- The memory wrote down how full it was, under a name in the database that already meant something else: when a person had told the model to forget everything. So a second later, the model would have remembered it again.
- A recording with an impossible time, long after the year 2106, stopped the detector.

Each of them has a test now.

**The buttons on the page didn't work.** My very last check was to click on everything in a real browser. Every decision was refused, and that had been so for six days. The page only accepts a click that comes from the page itself. Otherwise, any website could say that an attack is harmless. But I had also told the browser to keep to itself where somebody comes from, so it said "null" even for the page's own buttons. All tests were green, because their client isn't a browser. Now some of them click in a real one.
