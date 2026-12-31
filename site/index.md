---
title: Home
description: "La Brea is a honeypot and tarpit for AI attack bots. It poses as a whole fake company, lets the bots break in, and keeps them busy."
permalink: /
scripts: [/assets/counter.js]
---
<section class="hero" aria-labelledby="hero-title">
<div>
<h1 id="hero-title"><img class="hero-logo" src="{{ '/assets/mark.webp' | relative_url }}" alt="" width="112" height="112"><span>La Brea by LangGuard</span></h1>
<p class="tag">A honeypot and tarpit for AI attack bots (like ARTEX), that also actively defends</p>
<div class="stats">
<p class="stat"><span class="stat-n">{{ site.data.stats.adversaries | delimit }}+</span> <span class="stat-l">adversaries found</span></p>
<p class="stat"><span class="stat-n">{{ site.data.stats.hours_wasted | delimit }}</span> <span class="stat-l">hours wasted</span></p>
</div>
<p class="sub">It poses as a whole company and lets bots break in. The deeper they get, the slower it answers, and what they do becomes threat intelligence.</p>
<div class="cta"><a class="btn primary" href="{{ '/quickstart/' | relative_url }}">Quickstart</a><a class="btn" href="{{ '/architecture/' | relative_url }}">How it works</a></div>
</div>
{% include hero-art.html %}
</section>

## What it does

<div class="grid">
<div class="card"><h3>A random company, made on demand</h3><p>On its first start La Brea writes a random seed, and the seed generates the whole company: its name, people, hosts, files and data. Keep the seed and the same company comes back after every restart, so a bot that returns finds what it saw last time. Delete it and the next start is a brand new company.</p></div>
<div class="card"><h3>A maze with no bottom</h3><p>Every host a bot breaks into points at one or two more. They're made when the bot gets there and stay put once found. A few hosts deep in the maze lead into another company, with its own staff, domain and maze, and that one can lead into another.</p></div>
<div class="card"><h3>Lots of protocols</h3><p>Web, SSH, Remote Desktop, the Windows domain's protocols, DNS, a database, Kubernetes and cloud APIs, and whatever plug-ins add. A deployment puts only a few of them on the internet. The rest are reached from inside.</p></div>
<div class="card"><h3>Slow on purpose</h3><p>One scheduler holds every reply. The deeper a bot gets, the longer it waits, with jitter so no two waits match. You set the minimum.</p></div>
<div class="card"><h3>Lures</h3><p>A lure kit is a fake leaked config file for your own web site. Its credentials only work at La Brea, so each scanner that uses them shows up as its own adversary, tied to the leak. The 404 seep relays the scans that hit your web app to La Brea through a package in the app, so those scanners show up too.</p><p class="more"><a href="{{ '/lures/' | relative_url }}">How lures work</a></p></div>
<div class="card"><h3>Every action logged</h3><p>Each request, login, command and dropped file is one JSON event. Ship them to a collector or a webhook.</p></div>
<div class="card"><h3>IOCs and ATT&amp;CK</h3><p>Source addresses, tools and hashes of dropped programs. URLs, host names and addresses from programs and scripts. Fingerprints of planted SSH keys and of HTTP clients with a false browser User-Agent. La Brea maps what attackers do to MITRE ATT&amp;CK technique IDs.</p></div>
<div class="card"><h3>STIX 2.1 and TAXII 2.1</h3><p>Your threat intel platform pulls the feed over TAXII, or La Brea pushes it to a collection of yours. Each object carries a TLP marking.</p></div>
<div class="card"><h3>Plug-ins</h3><p>New weaknesses, products and hosts are plug-ins: YAML, recordings and files, no code. Their tests run at every start.</p><p class="more"><a href="{{ '/plugins/' | relative_url }}">Write a plug-in</a></p></div>
<div class="card"><h3>A private status page</h3><p>The adversaries, a map of the company, the path each one took, the plug-ins, and settings you can change without editing a file. It is only on the management address.</p><p class="more"><a href="{{ '/status-page/' | relative_url }}">See the status page</a></p></div>
<div class="card"><h3>A model, if you want one</h3><p>When a bot runs a command no emulator knows, La Brea can ask a language model for the output. Anything that contradicts the world is thrown away. Off unless you turn it on.</p></div>
</div>

## How it stays safe

- It never runs what attackers send. Shells, SQL, web shells and dropped programs are emulated from data.
- Nothing gets out. Outbound attempts fail inside the emulation, and the host firewall drops new outbound connections anyway.
- It doesn't host payloads. An uploaded file is kept as a size and a hash.
- Parsers run in sandboxed child processes, and they're fuzzed.
- Plug-ins can't run code.
- Fake credentials are issued per session. Real secrets come from environment variables, never from flags.
- Passwords that bots try stay in your telemetry and never go into the feed.

## Who it's for

Security teams and researchers who want indicators from bots that are attacking right now, and who don't mind wasting those bots' time. Give it a host of its own, away from your real networks. [Deploy]({{ '/deploy/' | relative_url }}) has the setup.

