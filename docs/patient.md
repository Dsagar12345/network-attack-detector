# Attackers who take their time

The model needs three suspicious connections within ten minutes. An attacker who knows that only has to be patient. He tries one port every five minutes, or one password every half hour. A program on an infected computer calls its owner once an hour. All of that takes days, and for the model, nothing ever happens.

So the detector also has a memory. It remembers who has called whom, and once an hour, it looks at the last days as a whole. The program for it is [patient.py](../detector/patient.py).

## What it remembers

For each computer and each service that it calls, the detector keeps for 30 days:

- when it called for the first time and for the last time, how often, and whether it ever got an answer,
- the last 48 visits: when that was, and how many bytes went in both directions,
- in which of the last 60 hours it called.

It also adds up how much each computer sends out of the network on a day. It keeps nothing of what was said.

There is room for a million pairs of a computer and a service, which is usually about 200 MB. A look at all of them takes less than a second. If there is no more room, the detector first forgets what is older than three days, beginning with those who have called only once. That does little harm, because hardly anybody needs to know who opened a website two weeks ago. But if it has to forget somebody who called in the last three days, the page says so.

## What it looks for

| What | When it is an alert |
| --- | --- |
| **Slow port scan** | Somebody tried 20 ports in three days that never answered him |
| **Slow password guessing** | At least 12 calls to a service where people sign in, in six different hours. Most of them said the same, and got the same answer |
| **Regular calls to a stranger** | A program called the same address in 16 different hours, as regularly as a clock, and hardly anybody else here ever called it. Or at least three computers began to do that |
| **Unusual upload** | A computer sent 100 MB out of the network in one day, and five times more than on the busiest day before |
| **Sign-ins at many new computers** | In one day, a computer signed in at ten others that it had never called before |

[attacks.md](attacks.md#what-the-memory-finds) explains each of them, and what to do first.

If the model has already raised an alert about the same thing, there is no second one. And if something goes on for days, it stays the same alert.

## Regular isn't suspicious

My first idea was simple. A program that calls the same address every few minutes is a bot, because people aren't so regular. Then I looked at two weeks in a real company, and counted who does that:

<!-- regular -->
| Pairs of a computer and a service | Number |
| --- | ---: |
| As regular as a clock | 2,334 |
| ... and new, because they weren't there in the first three days | 225 |
| ... and rare, because hardly any other computer calls this service | 21 |
<!-- end regular -->

Nobody knows of an attack there, so these are ordinary programs that do their work. Almost all of them had done that from the beginning, or many other computers did the same. So these are the two questions that count: **has it always been like that, and does anybody else do it?**

That is why the detector says less in its first three days. It can't know yet what is new, so its alerts about regular calls say "It can wait". It says nothing at all about sign-ins from inside. If the detector was off for more than a day, it needs three days again, because something may have begun in the meantime.

Two more things made a big difference:

- **Neighbours count.** Google and the other big services have thousands of addresses, and today's address may be one that nobody here has called before. So the detector asks how many computers have called this address *or one next to it*.
- **Everything that one computer does is one alert.** A file sharing program can call a hundred strangers, each of them once an hour.

With the first version, six weeks in a small company raised 69 alerts. Now there are 11, and it still notices the same attacks.

## Does it work?

The recordings with packets that taught the model are only a few hours long each. For this, I needed weeks. There are such recordings, but without packets. They only say who called whom, when, and how much was said, and the memory needs no more than that. So [training/weeks.py](../training/weeks.py) plays them into it, hour by hour. The numbers on this page come from [results/weeks.json](../results/weeks.json), which also has every single alert.

### Six weeks with real attackers

Researchers in Arizona built a small company in the cloud, with programs that work like its employees. Then a team of students attacked it, and took weeks for it. This is what the detector noticed:

<!-- exercise -->
| Attack | Noticed |
| --- | ---: |
| One port every five minutes, for four days | after 2 hours |
| One port every 23 minutes, for three days | after 8 hours |
| An infected computer calls its owner once or twice a minute, for 11 days | after 15 hours |
| A second one does the same | after 16 hours |
| It opens a second way in every two hours, for a day | no |
| The first one looks for others in the network | after half an hour |
<!-- end exercise -->

<!-- exercise wrong -->
In these 41 days, 3 other alerts were wrong. That is one every 14 days.
<!-- end exercise wrong -->

Two of them were about the same chat. The third one was about several of these programs, which opened the same website every minute.

![The alert about the first infected computer. Its calls have the same pause again and again. A person who comes back to a website looks different](patient.png)

The recording has labels for most of these attacks, but hardly for the last one. The computer tried 253 others in 14 minutes, and only for one of them, the label says "attack".

### A university

In August 2011, researchers in Prague recorded whom the computers of their university called, for nine days with a weekend in between. They had added ten infected computers on purpose. The others belonged to people who were just working.

<!-- university -->
|  | Number |
| --- | ---: |
| Computers on one day | 608 |
| Infected ones | 10 |
| Infected ones that were noticed | 10 |
| Alerts about others: regular calls to a stranger | 44 |
| Alerts about others: slow port scan | 9 |
| Alerts about others: unusual upload | 7 |
| Alerts about others that say "It can wait" | 51 |
<!-- end university -->

That is about seven alerts a day about others, for 600 computers. Most of them can wait. Because of the weekend, the detector had watched for three days without a break only at the end. Before that, it couldn't say what was new.

### Real malware

The same researchers let real malware run on computers in their laboratory, some of it for more than two months. Many of these programs called nobody, or only for a short time. So what counts is who called a rare address in 16 different hours.

<!-- malware -->
|  | Number |
| --- | ---: |
| Recordings of 20 hours or more | 161 |
| All of them together, in days | 2,674 |
| Recordings in which a computer called a rare address in 16 different hours | 102 |
| Noticed | 88 |
| Usual time until the alert, in hours | 16 |
<!-- end malware -->

Most of the others don't call like a clock, or they don't always say the same.

### A real company

A laboratory in Los Alamos has published who called whom inside its own network, with made-up names. I took what every 40th computer did in two weeks. Nobody has said that there was an attack, so I count everything as a mistake.

<!-- company -->
|  | Number |
| --- | ---: |
| Computers on one day | 604 |
| Days | 14 |
| Alerts: slow password guessing | 6 |
| Alerts: sign-ins at many new computers | 2 |
<!-- end company -->

This recording has no calls to the internet, and many of its routers wrote down only one direction. So it says nothing about regular calls to strangers, or about closed ports.

### With real packets

The recordings above have no packets. So the whole detector also went through the harmless recordings from Prague that I had used before: 12 million packets of people who visit websites and share files, and a chat of 22 hours. There was no alert.

### The lab in slow motion

For the last test, I played three attacks of my own lab in slow motion. The packets are the recorded ones. Only the pauses between two connections are longer. Before each attack, the detector had already watched for four days. The table shows how long the attack went on until there was an alert:

<!-- patience in detail -->
| Pause between two connections | Port scan | Password guessing | Remote control |
| --- | ---: | ---: | ---: |
| 10 seconds | 51 s, model | 44 s, model | 41 s, model |
| 60 seconds | 61 min, memory | 6 min, model | 4 min, model |
| 5 minutes | 2 h, memory | 6 h, memory | 25 min, model |
| 30 minutes | 12 h, memory | 6 h, memory | 16 h, memory |
| 60 minutes | 24 h, memory | 12 h, memory | 17 h, memory |
| 2 hours | 47 h, memory | 24 h, memory | 34 h, memory |
| 4 hours | no alert | 2 days, memory | no alert |
<!-- end patience in detail -->

Without the memory, there would be an alert only where the table says "model".

I also tried it with a real Nmap in the running lab, one port a minute, for half an hour. The model noticed nothing. The memory raised an alert at its next look, and said which ports were open.

## What it can't do

- **There is always somebody more patient.** Whoever tries fewer than 20 ports in three days, or calls his owner only every few hours, stays unnoticed. Ordinary programs do that too, and there are too many of them.
- **It doesn't look inside for regular calls.** An infected computer may get its orders from another one in the same network. But in the real company, this check alone raised about three alerts a day about ordinary programs. So I took it out.
- **A single connection that stays open for days** is only one call.
- **Many attackers who each try one password** look like many people who each forgot theirs. [Javed and Paxson](https://www.icir.org/vern/papers/dist-ssh-det.ccs13.pdf) found such attacks, but only with the logs of the servers.
- **Hiding behind a big service works.** If the malware gets its orders from a file at Google, the detector sees a computer that calls Google.
- **A single computer can't be compared with others.** If the detector watches only one laptop, every program on it that calls regularly looks rare. There is one alert for all of them, and you have to say once whether you know them.
- **An attacker can make his address look ordinary.** If he first sends a few people here an e-mail with a picture from his server, it isn't a stranger anymore.
- **What was there first looks usual.** If a computer was infected before the detector came, its calls are among the alerts of the first days that can wait. So look at these too.
- **Somebody can fill the memory.** If he calls from hundreds of thousands of made-up addresses, the detector has to forget something, and a slow port scan may be among it. It can't prevent that, but the page says when it happens.
