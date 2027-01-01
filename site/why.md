---
title: Why La Brea
description: "Why La Brea works the way it does: impose cost on AI attack bots, pull them in, learn from them, shut them out of your app and share IOCs with context."
permalink: /why/
---
# Why La Brea

La Brea is a honeypot and tarpit for AI attack bots. Most of what it does comes from a small number of decisions about how defenders should deal with those bots. This page goes through each of those decisions and the reasoning behind it. Each section links to the part of the docs that shows how the feature works, so you can check every claim against the code.

## Why active countermeasures are more important than ever

Attackers used to need a person at the keyboard for the more difficult or interesting parts of an intrusion. That is no longer true, now that an AI agent can scan, try logins, exploit a flaw and move to the next host on its own. When the attacker's time drops out of the equation, each attempt gets cheaper, and the attacker can simply try more targets. A defense that only blocks does very little about that, because a blocked bot just moves on to the next address at almost no cost to whoever runs it.

The answer is to [**impose maximum cost**](https://www.vectra.ai/topics/pyramid-of-pain) on the attacker, and that is why active countermeasures are more important than ever. A bot pays for every step it takes in time and compute, and when a language model drives it, it burns through tokens on every one of those steps as well. La Brea is built to make those steps gradually slow over time, and to give the bot a lot of them. It poses as a whole company and lets the bot break in, and every host the bot breaks into leads deeper. The deeper it goes, the longer each reply takes, with random jitter so that no two waits look exactly the same.

**None of this means hacking back.** La Brea never runs what attackers send and never fetches their payloads, and everything it does to the attacker happens inside infrastructure you own. [Architecture]({{ '/architecture/' | relative_url }}) shows how the parts fit together.

## Why you want attackers redirected into La Brea

A honeypot sitting on an address of its own mostly sees the bots that scan the whole internet and find it by chance. Some of that traffic is useful, but a lot of it is research scanners, short-lived cloud hosts and shared addresses, and none of it tells you who is actually after you. The attackers that matter to you are the ones already looking at your own site, and La Brea is designed to pull those ones in.

Lures are how it does that. A lure kit is a fake leaked config file on your own web site, placed on paths that only scanners ask for. Its login works only at La Brea under a DNS name you control, so nobody but the person who took it from the leak has a reason to use it. The 404 seep relays the scans that hit your web app to La Brea and writes La Brea's answer back through your app's own response. The visitor only ever sees your site, and real users send nothing to La Brea in normal use.

An adversary that arrives through a lure found you first, and La Brea tracks it as its own adversary and logs which lure or seep site brought it in. [Lures]({{ '/lures/' | relative_url }}) has the setup and [the 404 seep]({{ '/lures/' | relative_url }}#the-404-seep) explains the relay. [DNS for the company]({{ '/docs/deploy/' | relative_url }}#dns-for-the-company) shows how to give the fake company a domain that resolves.

## Why La Brea watches attackers and builds intel

Blocking an attacker when they encounter production systems is the obvious move. The problem is that a block on its own teaches you nothing about the attacker's tools or what it planned to do next, and that is exactly the information other defenders need. La Brea lets bots in on purpose so it can watch them work, distracts them from your production systems, and then only blocks them once they are distracted.

Every action a bot takes becomes a JSON event, and every secret an adversary sees is issued to that adversary alone. When another session later uses one of those secrets, La Brea links the two, which is how related adversaries end up in one cluster even when they come from different addresses. Plug-ins map what each adversary does to MITRE ATT&amp;CK techniques, and files that attackers drop are inspected and hashed but never run, with the URLs, hosts and wallets inside them turned into indicators. All of it lands in one IOC store that keeps the first and last sighting of each observable, a count, the adversaries that used it and the highest stage they reached.

With an AlienVault OTX key, La Brea also looks up the first address of each new adversary in OTX, once. If no OTX pulse has that address, the adversary is marked 0-Day, because OTX did not know the address when La Brea first saw it. [Architecture]({{ '/architecture/' | relative_url }}#adversary-tracker) explains the tracker and the IOC store, and [0-Day adversaries]({{ '/docs/status-page/' | relative_url }}#0-day-adversaries) shows the mark on the status page.

## Why La Brea shuts them out of your app but keeps them attacking the distraction

Attackers that have found your real application are a risk for every minute they stay there, so you want to shut them out as soon as possible after they arrive. Blocking them everywhere at once has a cost of its own, though. An attacker that learns it was caught either moves on or comes back from new addresses, and either way you lose sight of it.

La Brea keeps those two things apart. Auto Blocking puts the addresses of lured adversaries on a block list at your edge, in front of your own site, and with the feed push that happens about a minute after La Brea sees them. La Brea itself blocks nothing on your site and keeps answering, so the adversary keeps attacking the distraction. It spends its time and compute on a company that does not exist, while La Brea records everything it does. Your app is closed to it and the intel keeps coming in.

By default Auto Blocking blocks only lured adversaries. They have already shown interest in you and there are few of them, so the chance of blocking a real user stays low. [Auto Blocking]({{ '/auto-blocking/' | relative_url }}) has the rules and the AWS WAF package, and [why only lured adversaries]({{ '/auto-blocking/' | relative_url }}#why-only-lured-adversaries) explains the default.

## Why La Brea shares IOCs with context

Collective defense only works if the intel we share is something other defenders can act on, and a lot of shared intel is still IPs with no context. A bare address is a weak thing to act on. Addresses change hands, cloud and proxy addresses rotate, and the next user of an address can easily be a real customer. A bare IP also says nothing about what it did or when, so you cannot judge it and you cannot hunt for the same attacker with it.

La Brea's threat intelligence feed is STIX 2.1 over TAXII 2.1, which you can pull or have pushed to you, and it reports only hostile adversaries. Each indicator comes with a sighting that has the first and last time it was seen and a count, along with a confidence and an expiry. The feed carries the ATT&amp;CK techniques the adversary used, the CVE IDs it exploited when the plug-in names them, and a grouping for each cluster of linked adversaries that ties their addresses, files and tools together. It also marks adversaries that came in through a lure and the ones OTX did not know. Beyond addresses, it carries the SHA-256 of dropped programs, cryptocurrency wallets, odd user agents and SSH clients, client fingerprints and the fingerprints of SSH keys that attackers plant.

For public sharing, La Brea can add attacking addresses, the SHA-256 of files attackers dropped or ran, and the Bitcoin payout addresses of cryptominers to an AlienVault OTX pulse of yours, at most once an hour. Each indicator gets a short description of what the address did and its network, and none of them name the sensor. Passwords that bots try stay in your own telemetry and never go into the feed. The [LaBrea Network]({{ '/network/' | relative_url }}), which is planned and not built yet, would let operators share IOCs anonymously in one public feed. [Threat intelligence feed]({{ '/docs/deploy/' | relative_url }}#threat-intelligence-feed) has the setup and the [feed reference]({{ '/docs/reference/' | relative_url }}#threat-intelligence-feed-stix-21--taxii-21) describes every object.

## Why La Brea randomizes the world without an LLM behind every answer

A honeypot that looks the same on every install is easy to spot. Public tools already check for the signs, like the same default certificate as every other install or the same login challenge every time. Once a bot can spot one install it can spot all of them. La Brea avoids this by making its company from a random seed that it writes on the first start. The seed renames everything the persona names and decides which hosts and services exist, the site's paths and layout, and which services answer on the public address, so each install is a different company.

Random does not mean unstable, though. Keep the seed and the same company comes back after a restart, so a bot that returns sees what it saw before. Each session also gets its own copy of the world, so a file a bot writes is still there when it looks again. That determinism is the point, because a honeypot that answers the same question two different ways has given itself away.

It would be easy to put a language model behind every reply, and some folks do exactly that. The problem is cost and determinism. Every command would be a model call. A model can also answer the same command two ways, or invent a host or a secret that the world does not hold, and either one tells a bot the host is fake. In La Brea the emulators answer first, from data, with Linux and Windows shells, a SQL engine, Active Directory, and Kubernetes and cloud APIs. Only a command that no emulator knows goes to a model, and only if you turn the model fallback on.

La Brea checks each model answer against the world, throws away what does not fit and never runs it. Calls are capped per adversary, per address per day and for the whole process per day. An accepted answer is shared, so another session that runs the same command on the same records gets the same output without a new model call. [Seeded world]({{ '/architecture/' | relative_url }}#seeded-world) and [Model fallback]({{ '/architecture/' | relative_url }}#model-fallback) have the details, and [Plug-ins]({{ '/plugins/' | relative_url }}) is where to start if you want to add an emulated product.

## Next

The [Quickstart]({{ '/quickstart/' | relative_url }}) builds La Brea and runs it on your own machine, on loopback, which is the easiest way to see the company it makes before you deploy it anywhere.
