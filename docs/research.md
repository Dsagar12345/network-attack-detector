# What the research says

Before the detector got its rules, and before an AI looks at its alerts, there was one question: what do others already know about this? This page has the papers and reports that decided how the project goes on, what each of them found, and what follows for this detector.

Papers from arXiv often haven't been checked by other researchers yet. So nothing here is copied blindly. If the project uses an idea, it is tested here again.

## How attackers get in

Two companies look into thousands of break-ins every year, and both come to the same result: most often, the attacker used a known weakness in a program.

| Report | Break-ins that began with a weakness |
| --- | ---: |
| [Verizon, Data Breach Investigations Report 2026](https://www.verizon.com/business/resources/reports/dbir/) | 31% |
| [Mandiant, M-Trends 2026](https://cloud.google.com/security/resources/m-trends) | 32% |

**What follows.** The first version of this detector looked at packets only from outside, so it couldn't see such an attack at all. That is why the rules came next, and why they begin with the weaknesses that attackers really use. The US agency CISA keeps [a list of them](https://www.cisa.gov/known-exploited-vulnerabilities-catalog).

## How network detectors work

There are four ways to find an attack in network traffic. No product uses only one of them, because each one is blind to something.

| Way | Known examples | What it can't see |
| --- | --- | --- |
| **Rules** say what an attack looks like, word for word | [Suricata](https://suricata.io), [Snort](https://www.snort.org) | Everything new, and everything encrypted |
| **Records** keep who talked with whom, and about what | [Zeek](https://zeek.org) | It only writes things down. Somebody has to look for the attack |
| **Habits** over hours and days, for example calls as regular as a clock | [RITA](https://github.com/activecm/rita) | Everything fast |
| **A model** that learned from recorded attacks | This detector's first version | Attacks that don't look like those in its training |

The rules and the model are in the detector now. Records and habits come next. These papers show how:

| Attack | How it is found | Paper |
| --- | --- | --- |
| An infected computer calls home every hour | Its calls are more regular than people are, and few others call the same address | BAYWATCH, DSN 2016. [MORTON](https://arxiv.org/abs/2008.02003), 2020 |
| Data leaves the company hidden in DNS questions | Many long names that nobody has asked for before, all under the same domain | [Nadler and others](https://arxiv.org/abs/1709.08395), 2017 |
| Somebody copies the company's files | A computer sends far more than it did before, to an address that is new | [Marchetti and others](https://doi.org/10.1016/j.comnet.2016.05.018), 2016 |
| The attacker moves from one computer to the next | Sign-ins that this person never made before | [Hopper](https://arxiv.org/abs/2105.13442), 2021 |

Attackers know all of these ways, too. In 1998, [Ptacek and Newsham](https://apps.dtic.mil/sti/citations/ADA391565) described how to hide from a detector, for example by sending two versions of the same words. Their tricks still work against careless ones. So [they are among the tests](rules.md#somebody-who-knows-this-detector).

Two older papers warn about machine learning in this field, and the first version already followed them. [Sommer and Paxson](https://doi.org/10.1109/SP.2010.25) wrote in 2010 why models that work in the laboratory fail in real networks. [Arp and others](https://arxiv.org/abs/2010.09470) list the ten mistakes that make results look too good. That is why the model was tested in networks that it had never seen.

## From a weakness to a rule

More than 48,000 new weaknesses were published in 2025. Nobody can write rules for all of them by hand. So several teams let a program do it:

- **[RuleForge](https://arxiv.org/abs/2604.01977)** (Amazon, 2026) reads [Nuclei's templates](https://github.com/projectdiscovery/nuclei-templates), which show how a weakness is attacked, and an AI writes rules from them. Another AI judges the rules. That took away 67% of the false alarms that were left after tests with made-up examples. The authors still want a person to read each rule, because the AI is too sure of itself.
- **[GRIDAI](https://arxiv.org/abs/2510.13257)** (2025), **[GenTI](https://arxiv.org/abs/2606.05844)** and **[RuleAutoPilot](https://arxiv.org/abs/2609.16231)** (both 2026) follow the same idea.

**What follows.** The detector uses the same source, but no AI writes the rules. A small program does it, always in the same way. Then every rule has to pass two tests: it must notice its own attack, and it must be silent on a million harmless requests. [How that works](rules.md).

## AI that looks at alerts

A company's detectors raise more alerts than its people can read. So the question is whether an AI can sort them. The answers of the last months are sobering, and very useful:

- **Usual ways of using an AI dismiss real attacks.** [Tsegai and others](https://arxiv.org/abs/2610.10608) (2026) gave 1,247 alerts to five kinds of AI analysts. Each of them dismissed at least 40.4% of the attacks.
- **An empty search is the most dangerous answer.** The more searches found nothing, the more often the AI said "harmless". But nothing found is no proof. Perhaps it searched in the wrong place.
- **"Check your answer again" makes it worse.** In [a second study](https://arxiv.org/abs/2612.08243) with 24,960 investigations, the AI that revised its own answer was the worst one in five of six comparisons. When it changed its mind, it had usually been right before. More computing time didn't help either.
- **A strict procedure helps.** The first study also tried another way. One AI proposes an answer. Another one, which doesn't see how the first one came to it, argues against it. A third one decides. And whoever wants to close an alert needs proof that it is harmless. With that, only 3.1% of the attacks were missed.
- **Small models are enough.** In the same procedure, a free model that runs on an ordinary computer (Qwen 3.5 with 9 billion parameters) did almost as well as a big one.
- **Yesterday's cases help.** Microsoft's [Copilot for Security](https://arxiv.org/abs/2407.09017) shows an analyst similar cases from before, and what people decided then. It does so for thousands of companies.

**What follows.** My [AI SOC analyst](https://github.com/Dsagar12345/ai-soc-analyst) reads the alerts of this detector now. It needs proof before it closes one, too. But it doesn't let three AIs argue. Its AI never decides anything: it only reads what people have written, and code compares that with the alert.

## Training or looking up?

There are models that learned a lot about security. [Foundation-Sec-8B](https://arxiv.org/abs/2504.21039) from Cisco knows as much about some topics as a model that is nine times bigger. [RedSage](https://arxiv.org/abs/2601.22159) is another one.

But a model only knows what was written before its training, and a new weakness may be used for attacks on the same day. [Fayyazi and others](https://arxiv.org/abs/2401.00280) compared two ways to find out which step of MITRE ATT&CK an attack is: training small models for it, or letting a bigger one look it up. Looking it up was better, most of all if it found the right page.

**What follows.** The AI analyst looks things up: in CISA's list, in the official records of the weaknesses (CVE) and in MITRE ATT&CK. These lists can be updated in a minute. A model that was trained for security can still be used in its place later, and the tests there would show whether that is better.

## Learning from experience, without being fooled

A detector that learns by itself sounds perfect, but an attacker can teach it too. Two kinds of attacks are known:

- **Slow poisoning.** Some detectors learn from their own answers, like [AOC-IDS](https://arxiv.org/abs/2402.01807) (2024). That needs no people. But if an attacker begins very slowly, and nobody notices, then the detector learns that this is normal.
- **False memories.** An AI that remembers what it has read can be fed. One sentence on a website, in an e-mail or in a file is enough, and it changes what the AI does the next time. [Dash and others](https://arxiv.org/abs/2606.04329) (2026) describe six kinds of this attack, and found that the usual protection doesn't cover it. [Sui and others](https://arxiv.org/abs/2612.13381) (2026) show how hard it is to clean up afterwards: simple repairs left up to 31.6% of the attacks working, or threw away up to 75% of the good memories.

People can make a detector blind too, without any attacker. If a rule raises too many false alarms, somebody adds an exception. [A study](https://arxiv.org/abs/2608.31062) looked at nine years of Sigma, a big public collection of rules. Exceptions were added 1,642 times, and taken back 304 times. Three years later, most of them were still there.

**What follows.** Five rules for everything here that learns:

1. It learns only from what a person has confirmed, never from its own guesses.
2. Words that an attacker could have chosen never go into the memory. Only facts do, like the number of the rule and what the person decided.
3. Every memory says where it came from, so it can be taken back.
4. A new model replaces the old one only if it passes an exam, and it is always compared with the original one.
5. Everything ends. Whoever says that something is harmless also says until when.

[docs/learning.md](learning.md) says how that works, and how well.
