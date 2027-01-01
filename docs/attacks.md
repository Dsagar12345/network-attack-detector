# The kinds of attack

This page explains what each kind of attack looks like on the network, what can fool the detector, and what to do first when it raises an alert.

The rules find the first five kinds, the model the next five, and the memory the last five.

- [Attack on a known weakness](#attack-on-a-known-weakness), [known malware](#known-malware), [phishing](#phishing), [dangerous website](#dangerous-website), [call to a known bad address](#call-to-a-known-bad-address)
- [Port scan](#port-scan), [attack on a website](#attack-on-a-website), [password guessing](#password-guessing), [remote control](#remote-control), [denial of service](#denial-of-service)
- [Slow port scan](#slow-port-scan), [slow password guessing](#slow-password-guessing), [regular calls to a stranger](#regular-calls-to-a-stranger), [unusual upload](#unusual-upload), [sign-ins at many new computers](#sign-ins-at-many-new-computers)

The page says which alerts to look at first. "Look at it now" means that an attack has worked, that somebody may be inside already, or that a server may be down. "It can wait" means that the server has refused every attack, or that the detector hasn't watched for long enough to know whether something is new. Everything else should be looked at on the same day.

## What the rules find

A rule knows what an attack looks like, word for word. So one connection is enough for an alert. But the rules can only read what isn't encrypted. [rules.md](rules.md) explains them.

### Attack on a known weakness

**The attack.** Send a request that uses a mistake in a program. Such a mistake has a number, like CVE-2021-44228, and a program for the attack is often on the internet a few days later. ([T1190](https://attack.mitre.org/techniques/T1190/))

**What the rules look at.** Which page is asked for, and whether there is a trick in the request that belongs to this weakness. Then they read what the server answers. After that, the detector waits for ten minutes whether the server calls the attacker, or an address from the attack.

**False alarms.** Companies that search the whole internet for weak servers, some of them with good intentions. The alert is right, but it isn't urgent. A security test of your own looks the same.

**What it misses.** Attacks on encrypted websites, if the sensor sits in front of the server that decrypts them. Weaknesses that nobody has written a rule for.

**If it fires**

1. Read what the server answered, and whom it called. If the alert says that the attack worked, disconnect the server now, and look for new files, programs and users.
2. If it is unclear, find out whether the server has this program, and in which version.
3. Install the update that closes the weakness, even if the attack failed this time.

### Known malware

**The attack.** A program that somebody has already examined, and that talks in a way that only it does. ([T1071](https://attack.mitre.org/techniques/T1071/))

**What the rules look at.** The words that this malware uses to report to its owner, the certificate of its owner's server, or the way in which it encrypts. These rules come from the community, so [get them first](../README.md#run-it).

**False alarms.** Rare, because the community marks which rules are sure. A researcher who examines malware on purpose raises them too.

**If it fires**

1. Disconnect the computer from the network, but don't switch it off. What is in its memory is evidence.
2. Look for others that talk with the same address.
3. Change the passwords of everybody who has used this computer.

### Phishing

**The attack.** A page that looks like the sign-in of a bank or of Microsoft, and that keeps the password. ([T1566](https://attack.mitre.org/techniques/T1566/))

**If it fires.** Ask the person whether they typed in a password. If they did, change it now, and look for sign-ins with it from elsewhere.

### Dangerous website

**The attack.** A page that attacks the browser of whoever opens it. ([T1189](https://attack.mitre.org/techniques/T1189/))

**False alarms.** Pages with a lot of hidden JavaScript look similar. So only rules that the community is very sure about raise an alert here.

**If it fires.** Ask the person what they opened, and whether they installed something. Update the browser.

### Call to a known bad address

**The attack.** A computer calls an address that is known for controlling malware.

**What the rules look at.** Only the address. So this works for encrypted connections too.

**False alarms.** An address can belong to somebody else a week later. That is why the lists have to be new.

**If it fires.** Find out which program made the call. If nobody knows it, disconnect the computer.

## What the model finds

The model never sees what is inside a packet. It sees how big the packets are, who sent them, how they are spread over time, and what else the same computer did in the last ten minutes. That has a good and a bad side:

- It works for encrypted connections too.
- An attack that hides in a single, ordinary-looking connection stays hidden.

An alert needs at least three suspicious connections within ten minutes. Everything that follows is added to the same alert, until nothing happens for ten minutes.

### Port scan

**The attack.** Knock on every door of a computer, or on one door of every computer, to see which ones open. It is harmless by itself, but almost every break-in starts with it. ([T1046](https://attack.mitre.org/techniques/T1046/))

**On the network.** Thousands of connections with one or two packets each. Most of them are refused or never answered.

**What the model looks at.** How many services a computer called in the last minute, and how many of its calls got no data back.

**False alarms.** Vulnerability scanners and monitoring programs that check many ports. FTP opens a new port for every file, so a big backup looks a little like a scan. There are such backups in the training data, so that the model knows them.

**What it misses.** Somebody patient, who tries one port every few minutes. [The memory](#slow-port-scan) notices most of them. Or a scan that is spread over many addresses.

**If it fires**

1. Find out which computer it is. If it belongs to your own network, it may be infected.
2. Ask whether anybody is checking the network on purpose.
3. Look at the ports that answered. Does each of them have to be open?

### Attack on a website

**The attack.** Search a website for forgotten pages, or type things into its forms that it doesn't expect, like a piece of a database query. ([T1190](https://attack.mitre.org/techniques/T1190/), [T1595.003](https://attack.mitre.org/techniques/T1595/003/))

**On the network.** A few connections with hundreds of short questions each, and answers that are almost all the same size, because most of them say "not found".

**What the model looks at.** How big the packets are, how much they vary, and whether the calls look like the ones before.

**False alarms.** A search engine that reads the whole website, or a program that asks an API a few hundred times.

**What it misses.** Everything that depends on the content. One single request with a database query in it looks like any other request. This is the model's weakest kind. The rules help if the weakness is known, and a web application firewall or the web server's log knows more.

**If it fires**

1. Read the web server's log for this address. It shows what was asked, and which questions got an unusual answer.
2. If a page answered that shouldn't exist, remove it.
3. If something was typed into a form, check whether the program behind it can handle that.

### Password guessing

**The attack.** Try one password after the other. ([T1110](https://attack.mitre.org/techniques/T1110/))

**On the network.** The same short conversation, again and again. It works for encrypted services like SSH and Remote Desktop too, because the sizes give it away: a wrong password always looks the same.

**What the model looks at.** How often the same service was called, how regular the calls are, and whether they all look the same.

**False alarms.** A program that still uses an old password and tries it every few seconds. That is worth an alert anyway. Tools like Ansible, which open many short SSH connections one after the other, are in the training data.

**What it misses.** Somebody who tries only a few passwords an hour, but [the memory](#slow-password-guessing) may notice him. Or somebody who uses a new address for every try.

**If it fires**

1. Look in the log of the server for a sign-in from this address that worked. If there is one, reset that password first.
2. Block the address.
3. Find out whether this service has to be reachable from there at all, and whether it could ask for a key or a second factor.

### Remote control

**The attack.** A program on an infected computer asks another computer for orders, again and again. ([T1071](https://attack.mitre.org/techniques/T1071/))

**On the network.** Small calls to the same address, often as regular as a clock.

**What the model looks at.** How regular the calls are, how big, and whether anybody else calls the same service.

**False alarms.** A monitoring program that calls a service which nobody else uses looks exactly like a bot. Mail programs, and everything that looks for updates, are regular too. So are computers in the cloud, which ask the provider for their settings again and again. In the 2017 recordings, a rule that only looks for regular calls would have raised 24 false alarms a day.

**What it misses.** Bots that call only every hour, but [the memory](#regular-calls-to-a-stranger) may notice them. Bots that keep a single connection open, or hide behind a well-known service.

**If it fires**

1. Disconnect the computer that makes the calls, but don't switch it off yet. What is in its memory is evidence.
2. Find the program that makes the calls.
3. Search the whole network for others that call the same address.

### Denial of service

**The attack.** Keep a server so busy that nobody else gets an answer. Either with very many requests, or with a few hundred that never end. ([T1499](https://attack.mitre.org/techniques/T1499/))

**On the network.** Thousands of connections that all look the same, or hundreds that stay open and send almost nothing.

**What the model looks at.** How many calls a service gets, how many of them stay open, and whether they all look the same.

**False alarms.** A very busy day, if all visitors come from the same address, for example through a proxy. A load test.

**What it misses.** A single packet that crashes the server. Also, if a flood is bigger than the network card can take, the sensor loses packets as well. The page says so.

**If it fires**

1. Check whether the server still answers.
2. If the attack comes from a few addresses, block them. If it comes from thousands, ask the internet provider for help.
3. Limit how many connections one address may open, and how long the server waits for a slow visitor.

## What the memory finds

The model only knows the last ten minutes. The memory knows for 30 days who has called whom. Once an hour, it looks for attackers who take their time. An alert comes after hours, or after a day, and it goes on growing as long as the attack does.

What counts here is always the same: is it new, and does anybody else do it? So the detector says less in its first three days, because it can't know yet what is new. [patient.md](patient.md) explains how it works, and how often it is wrong.

### Slow port scan

**The attack.** The same as a [port scan](#port-scan), but with pauses of minutes or hours, so that nobody notices. ([T1046](https://attack.mitre.org/techniques/T1046/))

**On the network.** Single calls that nobody answers, a few of them each hour.

**What the detector looks at.** Whether somebody has tried 20 services in three days that never gave him an answer. If the attacker is inside of the network, every service in the network counts, and also every computer that doesn't answer a ping. Outside, only a few services count that worms and spam programs look for, because file sharing programs try thousands of others.

**False alarms.** Programs that look for printers and other devices. Programs that still look for a server that was switched off long ago. In the university in Prague, about one computer in a hundred did something like that.

**What it misses.** Fewer than 20 ports in three days. Ports that were tried from many different addresses.

**If it fires**

1. Find out which program does it, or who is checking the network on purpose.
2. Read in the alert which ports did answer. That is what the attacker knows now.
3. If nobody can explain it, disconnect the computer. If it is a stranger from outside, block its address.

### Slow password guessing

**The attack.** Try a password, wait for half an hour, and try the next one. Many servers only count the wrong passwords of the last few minutes. ([T1110](https://attack.mitre.org/techniques/T1110/))

**On the network.** The same short conversation again and again, for a day or longer.

**What the detector looks at.** At least 12 calls in six different hours to a service where people sign in, like SSH, Remote Desktop or a database. Most of them said the same, got the same answer, and were short. If the attacker is inside of the network, this must also be new.

**False alarms.** Programs that fetch a small file or ask a database every few minutes. If that is new, it looks the same from outside. In the real company, that was six alerts in two weeks.

**What it misses.** Mail, because every mail program asks for new mail all day long. Attackers who use a new address for every try.

**If it fires**

1. Look in the log of the server whether these sign-ins failed.
2. If one of them worked after many others had failed, reset that password first.
3. Block the address.

### Regular calls to a stranger

**The attack.** A program on an infected computer asks its owner for orders, but only every few minutes, or once an hour. ([T1071](https://attack.mitre.org/techniques/T1071/))

**On the network.** Calls to the same address, all day and all night, with almost the same pause and almost the same size.

**What the detector looks at.** Whether a program has called the same address in 16 different hours, how much the pauses vary, and whether it always says the same. Then the two questions that matter most: has anybody else here called this address or one next to it, and is that new?

If at least three computers begin to call the same new address like that, there is one alert for all of them, and it shouldn't wait.

**False alarms.** Every program that only one person here uses, and that looks for updates or news. In the university in Prague, there were about five of them a day.

**What it misses.** Programs that call at random times, or only every few hours. Programs that get their orders from a well-known service, or from another computer in the same network.

**If it fires**

1. Find out which program on this computer makes the calls.
2. If somebody knows it, say that it is harmless, and until when.
3. If nobody knows it, disconnect the computer, but don't switch it off. What is in its memory is evidence.

### Unusual upload

**The attack.** Copy the files of a company to a computer outside, to sell them or to threaten the company with them. ([T1048](https://attack.mitre.org/techniques/T1048/))

**On the network.** A computer sends much more out of the network than it usually does.

**What the detector looks at.** Whether a computer has sent more than 100 MB in one day, and five times more than on any day before.

**False alarms.** Somebody shares a video, or a new backup program sends everything for the first time.

**What it misses.** An attacker who takes only a little every day. A computer that always sends a lot.

**If it fires**

1. Ask the person at this computer what they have sent.
2. If they don't know anything about it, disconnect the computer.
3. Find out which files it can read. Then you know what may be gone.

### Sign-ins at many new computers

**The attack.** An attacker who has the password of one person tries it on every computer in the network. Ransomware does the same before it encrypts everything. ([T1021](https://attack.mitre.org/techniques/T1021/))

**On the network.** A computer signs in at others that it has never called before, with Remote Desktop, SSH or the file sharing of Windows.

**What the detector looks at.** Whether a computer did that with ten others in one day.

**False alarms.** The computer of an administrator, or a new program that installs updates everywhere. In the real company, there were two such alerts in two weeks.

**What it misses.** An attacker who takes only one computer a day.

**If it fires**

1. Ask who uses this computer. An administrator can explain it in a minute.
2. If nobody can, disconnect it now. This is often the last step before the damage.
3. Look in the logs of the others for what it did there.
