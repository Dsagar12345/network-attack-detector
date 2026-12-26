# The rules for known attacks

The model looks at a connection only from outside. That is not enough: a single request that breaks into a server looks like any other request. To notice it, somebody has to read what is said, and has to know what such an attack looks like. The rules do that.

This page says where they come from, what is different from Suricata, and how they were tested. The papers behind it are in [research.md](research.md).

## One rule

This is what the detector knows about CVE-2021-41773, a weakness of the web server Apache:

```
alert http any any -> any any (msg:"CVE-2021-41773 attack, Apache 2.4.49 - Path Traversal and Remote Code Execution";
  flow:established,to_server; flowbits:set,attacked;
  http.uri.raw; pcre:"/^\/[^?]*(?:\.%2e|%2e\.|%2e%2e)\/(?:\.|%2e){2}\//i"; content:"%2e"; nocase;
  metadata:exploited_since 2021_11_03, ransomware Known, mitre_technique_id T1190; ...)
```

In words: somebody asks for a page whose address leads out of the website's folder, and hides the dots behind `%2e`. Attackers have used this since 2021, also for ransomware.

It is written in the language of [Suricata](https://suricata.io), the best-known free detector. So this project can use the rules that the community shares, and anybody with a Suricata can use mine.

## Where the rules come from

| Rules | How many | What they notice |
| --- | ---: | --- |
| [known-exploited.rules](../rules/known-exploited.rules) | 543 | Attacks on 456 weaknesses that attackers really use |
| [loot.rules](../rules/loot.rules) | 15 | Answers that a server only gives if an attack has worked, like its list of users. One is about [hiding](#somebody-who-knows-this-detector) |
| The community's rules, if you want them | about 53,000 | Malware, bad addresses and many more weaknesses. They are free, from [Emerging Threats](https://rules.emergingthreats.net/open/) |

`docker compose run --rm update` gets the community's rules. Run it every day, because new ones come every day. The sensor notices them within a minute and doesn't have to stop for that. They aren't in this repo, because they aren't mine.

### From a weakness to a rule

CISA, the cyber defence agency of the USA, keeps [a list](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) of the weaknesses that attackers really use. On 23 December 2026, it had 1,867. For 564 of them, the [Nuclei project](https://github.com/projectdiscovery/nuclei-templates) shows how a website is attacked.

[training/cves.py](../training/cves.py) reads both and writes the rules. It doesn't copy the words of the example, because the next attacker uses others. Instead, it asks three questions:

1. **Which page** has the weakness? For example `/cgi-bin/masterCGI`.
2. **Where** in the request is the trick? For example in the field `user`.
3. **What kind of trick** is it? There are 13 kinds, for example a command for the server, a piece of a database query, or a path that leads outside.

A rule needs all three, so an ordinary visit to the same page doesn't raise an alert. For 253 weaknesses, this wasn't enough, because the trick doesn't look like one. For them, I chose the signs one by one. They are in [by-hand.txt](../rules/by-hand.txt).

For 108 of the 564, there is no rule. Either the attack looks exactly like an ordinary visit, or it needs several steps.

## What is different from Suricata

Suricata reports every rule that is true. With all free rules, that makes thousands of alerts a day, even if nobody attacks. This detector uses the same rules in another way:

- **Only what is certainly an attack raises an alert.** The community says about each of its rules how sure and how serious it is. The weak ones are only hints here. If there is an alert about the same two computers, its page shows them, because they may explain it.
- **One attacker is one alert.** An attack tool tries hundreds of weaknesses in a minute. That is one alert with a list, not hundreds.
- **It says whether the attack worked.** The detector also reads what the server answered. If it said "not found" to everything, there is time until tomorrow. If the answer has the list of all users, it is urgent. In Suricata, both raise the same alert about the same request, and a person has to find out the rest.
- **It notices attacks that show nothing in the answer.** With Log4Shell and many others, the server gets an order: fetch this program from there. The page that comes back looks as always. So for ten minutes after an attack, the detector waits for the server to call the attacker, or an address or a name from the words of the attack. If the server has never called there before, the attack worked. The rules can't do this alone, so it has a program of its own, [calls.py](../detector/calls.py).
- **It says why it matters.** The alert shows since when attackers use this weakness, whether ransomware uses it, and its number in MITRE ATT&CK.
- **The rules aren't alone.** The model looks at the same connections, also at the encrypted ones.

This is what both have, and what is missing here:

| | Suricata | This detector |
| --- | --- | --- |
| Rules in Suricata's language | all | 99.7% of the community's |
| Takes apart what is said, on any port | about 20 languages | websites, DNS and the beginning of TLS |
| Only recognises | | SSH, mail, FTP, Windows file sharing and Remote Desktop |
| Recognises programs by how they encrypt (JA3, JA4) | yes | yes |
| Lists of bad addresses | yes | yes |
| "So many times in so many seconds" | yes | yes |
| Remembers what happened before on a connection | yes | yes |
| New rules without a break | yes | yes |
| Makes one alert out of many, and says whether the attack worked | no | **yes** |
| Finds attacks without a rule | no | **yes**, with the model |
| Blocks attacks | yes | no. A person decides |
| HTTP/2 and QUIC | yes | no |
| Keeps files that were sent | yes | no |
| Keeps a record of everything | yes | not yet |
| Speed | about four times as fast on the same computer, and it can use many cores | 100 to 200 Mbit/s with all rules, on one core |

## How they were tested

**Does every rule notice its own attack?** Yes, all 513. The other 30 notice that an attack has worked. [A test](../tests/test_known.py) checks this after every change.

**Do they stay silent when nothing happens?** This is the harder question.

- [open-appsec](https://github.com/openappsec/waf-comparison-project) recorded what people do on 692 websites. My rules read all 1,040,240 requests, and none of them raised an alert.
- The Stratosphere lab in Prague recorded people who only do harmless things, 12 million packets in 24 hours. With my rules and the community's together, there was no alert. The real Suricata raised 3,935 about the same recordings with the same rules, for example because somebody used Spotify or Dropbox. That isn't a mistake of Suricata. It expects that a professional first switches off what nobody needs.
- The first time, it wasn't like that. [Below](#what-went-wrong) is what I had to change.

**Does the detector read the rules like Suricata?** I gave both the same rules and recordings of 42 computers with real malware, also from Prague. If a rule about an attack was true for Suricata in a recording, it was true here too, 46 times out of 46. Five more were only true here. All of them are about a computer that somebody controlled with njRAT, a well-known spying program.

The real Suricata also reads my rules. It raises the same alerts for all attacks except one, whose request is too long for it. [A test](../tests/test_suricata.py) on GitHub checks that with a real Suricata.

**Do they work in the lab?** Attack 6 tries five weaknesses on the lab's website, which has none of them. Then it finds an Apache from 2021 that somebody forgot, and there, one of them works. The alert says which one. In the end, it uses the same weakness without showing anything in the answer. The server fetches a file from the attacker instead, and the alert says that too.

**Does it notice when a real worm gets in?** Researchers at the Czech Technical University in Prague [recorded](https://mcfp.felk.cvut.cz/publicDatasets/) how the worms WannaCry and NotPetya went from one Windows computer to the next, seven times. Once, they also gave WannaCry a computer that it can't infect. The answers look the same every time. But a new victim attacks others in turn, and the first computer is one of them. With the community's rules, the alert says for six of the seven that the attack worked. In the seventh, the worm switched itself off before it attacked anybody, so the alert says that it isn't clear. It says the same about the attack that failed.

## Somebody who knows this detector

A detector reads what attackers send, so it is a target itself. In 1998, [Ptacek and Newsham](https://apps.dtic.mil/sti/citations/ADA391565) showed how to hide from one, and how to stop one. After everything else worked, I tried their tricks and some others on my detector.

| Trick | What happens now |
| --- | --- |
| Send one letter in each packet, or the packets in any order, or each packet in pieces | It puts everything together again |
| Send two versions of the same words, one for the detector and one for the server | It reads both |
| Write somebody else's address on the packets, so that an innocent computer is blamed | It ignores them, because whoever does that can't know what the server has answered |
| Make up thousands of attackers, so that nobody finds the real one | The first ten get their own alerts, and the others share one. If an attack works, that alert becomes urgent |
| Hide the one attack that works behind hundreds that don't | It counts all of them, and always keeps, names and shows the one that worked |
| Open many connections and send only a few bytes a second | It reads every byte only once |
| Begin thousands of long messages and never end them | It forgets the longest ones, so short ones are still read |
| Find words that take one of the rules very long | After five times, this rule gets a break of an hour |

The last five were real problems at first. An alert kept 200 attacks, so if number 250 worked, it still said that the server had refused all of them. 20 connections that sent a few bytes a second kept the detector busy for seven seconds. And 2 MB of garbage in tiny packets blinded it for nine seconds. [These tests](../tests/test_hiding.py) repeat all of it after every change. I also damaged 11 million packets at random, and none of them made it stop.

It can still be blinded by somebody who sends more than it can read. The page says so, because it shows how many packets were lost.

## Which weaknesses are covered

These are the weaknesses on CISA's list, by the year in which they were added to it:

| Added | On the list | Only the community has a rule | Both | Only this project | Together |
| --- | ---: | ---: | ---: | ---: | ---: |
| 2024 | 186 | 31 | 57 | 5 | 93 |
| 2025 | 245 | 41 | 60 | 15 | 116 |
| 2026 | 383 | 52 | 48 | 43 | 143 |
| All years | 1,867 | 286 | 331 | 125 | 742 |

Many of the others can't be seen from here. They are in programs on a computer, like Windows, Office or a browser. Somebody has to open a file or a website for that, and it is usually encrypted.

## What went wrong

- **Four rules were too eager.** One looked for `${`, because attacks on a certain Java program begin with it. But so do the templates of many ordinary websites. Another one found an attack in the search for a book. Without the million harmless requests, I would never have noticed.
- **The examples exaggerate.** Nuclei's templates also say how to see that an attack has worked. Many of these signs are on every page of the product. I kept 30 of them, and wrote 14 rules for what no ordinary page ever shows, like the list of all users.
- **An attacker chooses what the sensor reads.** One rule of the community needed 66 milliseconds for a single message, if the message was chosen badly. A few hundred of those, and the sensor is blind. So every search has a time limit now, and there is a faster way for this kind of rule. If something still goes wrong while it reads a message, the sensor skips this message and counts it.
- **Reading isn't free.** At first, the detector managed 276 packets a second with all rules. It asked 1,318 of them about every message, although most of them are only about addresses. Now those are in a table, and one big search finds the rarest word of every rule at once. That makes it a hundred times faster.
- **Rules of the community can be wrong too.** On the harmless recordings, three rules said that a website attacked its visitor with a tool called BeEF. It was only a page with a lot of JavaScript. A rule like this raises an alert now only if the community is very sure about it.

## What the rules can't do

- **Encrypted connections stay closed.** The rules can read the greeting: which website is called, who signed its certificate, and which program is calling. A company can put the sensor behind the server that decrypts everything.
- **Whoever writes an attack differently enough isn't noticed.** The rules know the usual ways to hide something. There are others.
- **Something new has no rule.** Some weaknesses are attacked before anybody has written a rule for them. That is what the model is for, and it isn't good at it yet: [it finds what is similar to what it knows](model.md#attacks-that-it-has-never-seen).
