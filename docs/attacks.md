# The five kinds of attack

This page explains what each kind of attack looks like on the network, what can fool the detector, and what to do first when it raises an alert.

The model never sees what is inside a packet. It sees how big the packets are, who sent them, how they are spread over time, and what else the same computer did in the last ten minutes. That has a good and a bad side:

- It works for encrypted connections too, and nobody's messages are read.
- An attack that hides in a single, ordinary-looking connection stays hidden.

An alert needs at least three suspicious connections within ten minutes. Everything that follows is added to the same alert, until nothing happens for ten minutes.

## Port scan

**The attack.** Knock on every door of a computer, or on one door of every computer, to see which ones open. It is harmless by itself, but almost every break-in starts with it. ([T1046](https://attack.mitre.org/techniques/T1046/))

**On the network.** Thousands of connections with one or two packets each. Most of them are refused or never answered.

**What the model looks at.** How many services a computer called in the last minute, and how many of its calls got no data back.

**False alarms.** Vulnerability scanners and monitoring programs that check many ports. FTP opens a new port for every file, so a big backup looks a little like a scan. There are such backups in the training data, so that the model knows them.

**What it misses.** Somebody patient, who tries one port every few minutes. Or a scan that is spread over many addresses.

**If it fires**

1. Find out which computer it is. If it belongs to your own network, it may be infected.
2. Ask whether anybody is checking the network on purpose.
3. Look at the ports that answered. Does each of them have to be open?

## Attack on a website

**The attack.** Search a website for forgotten pages, or type things into its forms that it doesn't expect, like a piece of a database query. ([T1190](https://attack.mitre.org/techniques/T1190/), [T1595.003](https://attack.mitre.org/techniques/T1595/003/))

**On the network.** A few connections with hundreds of short questions each, and answers that are almost all the same size, because most of them say "not found".

**What the model looks at.** How big the packets are, how much they vary, and whether the calls look like the ones before.

**False alarms.** A search engine that reads the whole website, or a program that asks an API a few hundred times.

**What it misses.** Everything that depends on the content. One single request with a database query in it looks like any other request. This is the detector's weakest kind, and a web application firewall or the web server's log knows more.

**If it fires**

1. Read the web server's log for this address. It shows what was asked, and which questions got an unusual answer.
2. If a page answered that shouldn't exist, remove it.
3. If something was typed into a form, check whether the program behind it can handle that.

## Password guessing

**The attack.** Try one password after the other. ([T1110](https://attack.mitre.org/techniques/T1110/))

**On the network.** The same short conversation, again and again. It works for encrypted services like SSH and Remote Desktop too, because the sizes give it away: a wrong password always looks the same.

**What the model looks at.** How often the same service was called, how regular the calls are, and whether they all look the same.

**False alarms.** A program that still uses an old password and tries it every few seconds. That is worth an alert anyway. Tools like Ansible, which open many short SSH connections one after the other, are in the training data.

**What it misses.** Somebody who tries a few passwords a day, or who uses a new address for every try.

**If it fires**

1. Look in the log of the server for a sign-in from this address that worked. If there is one, reset that password first.
2. Block the address.
3. Find out whether this service has to be reachable from there at all, and whether it could ask for a key or a second factor.

## Remote control

**The attack.** A program on an infected computer asks another computer for orders, again and again. ([T1071](https://attack.mitre.org/techniques/T1071/))

**On the network.** Small calls to the same address, often as regular as a clock.

**What the model looks at.** How regular the calls are, how big, and whether anybody else calls the same service.

**False alarms.** A monitoring program that calls a service which nobody else uses looks exactly like a bot. Mail programs, and everything that looks for updates, are regular too. So are computers in the cloud, which ask the provider for their settings again and again. In the 2017 recordings, a rule that only looks for regular calls would have raised 24 false alarms a day.

**What it misses.** Bots that wait for hours, keep a single connection open, or hide behind a well-known service.

**If it fires**

1. Disconnect the computer that makes the calls, but don't switch it off yet. What is in its memory is evidence.
2. Find the program that makes the calls.
3. Search the whole network for others that call the same address.

## Denial of service

**The attack.** Keep a server so busy that nobody else gets an answer. Either with very many requests, or with a few hundred that never end. ([T1499](https://attack.mitre.org/techniques/T1499/))

**On the network.** Thousands of connections that all look the same, or hundreds that stay open and send almost nothing.

**What the model looks at.** How many calls a service gets, how many of them stay open, and whether they all look the same.

**False alarms.** A very busy day, if all visitors come from the same address, for example through a proxy. A load test.

**What it misses.** A single packet that crashes the server. Also, if a flood is bigger than the network card can take, the sensor loses packets as well. The page says so.

**If it fires**

1. Check whether the server still answers.
2. If the attack comes from a few addresses, block them. If it comes from thousands, ask the internet provider for help.
3. Limit how many connections one address may open, and how long the server waits for a slow visitor.
