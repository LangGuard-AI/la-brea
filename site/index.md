---
title: Home
description: "La Brea is a tarpit: a deception server that poses as a whole fake company and keeps attack bots busy."
permalink: /
---
<div class="hero">
<div>
<h1>La Brea</h1>
<p class="tag">A tarpit for attack bots.</p>
<p>La Brea is a deception server. It poses as a whole fake company on the internet: a web site, a Windows domain, Linux servers, databases, a Kubernetes cluster and a cloud tenant. Each part has weaknesses that an attack bot can find and exploit. Each exploit works just well enough to lead to the next step, and every step is slow. The bot spends its time and money on a company that does not exist. La Brea records everything it does and turns it into threat intelligence.</p>
<div class="cta"><a class="btn primary" href="{{ '/quickstart/' | relative_url }}">Quickstart</a><a class="btn" href="{{ '/docs/' | relative_url }}">Documentation</a></div>
</div>
<img src="{{ '/assets/mark.webp' | relative_url }}" alt="" width="220" height="220">
</div>

## Features

<div class="grid">
<div class="card"><h3>A seeded fake company</h3><p>One seed file makes one consistent company: its names, people, hosts, files and data. The same seed gives the same company after every restart, so a returning attacker finds what it saw before. Each deployment gets its own company.</p></div>
<div class="card"><h3>An endless maze</h3><p>Each host a bot breaks into points to one or two more. They are made on demand, stay the same once found, and lead further in. The bot never reaches the end.</p></div>
<div class="card"><h3>Many protocol fronts</h3><p>A web site, SSH, Remote Desktop, the Windows domain's protocols, DNS, a database, and Kubernetes and cloud APIs. Plug-ins add services. A deployment shows only a few of them on the internet; the rest are reached from inside.</p></div>
<div class="card"><h3>Slow on purpose</h3><p>One scheduler holds every reply. Delays grow as an attacker goes deeper, vary with jitter, and never drop below a minimum the operator sets.</p></div>
<div class="card"><h3>Every action recorded</h3><p>Each request, login, command and dropped file is one JSON event. Send the events to a collector or a webhook.</p></div>
<div class="card"><h3>IOCs and ATT&amp;CK</h3><p>La Brea records what attackers bring: addresses, tools, hashes of dropped programs, and the URLs inside them. It maps what they do to MITRE ATT&amp;CK technique IDs.</p></div>
<div class="card"><h3>STIX 2.1 and TAXII 2.1</h3><p>Your threat intelligence platform pulls the feed over TAXII 2.1, or La Brea pushes it to a collection of yours. Every object carries a TLP marking.</p></div>
<div class="card"><h3>A private status page</h3><p>The operator's page shows listeners, adversaries, their path through the company, and event counts. It runs on a management address only.</p></div>
<div class="card"><h3>Optional model fallback</h3><p>For a command no emulator covers, La Brea can ask a language model to write the output. Each answer is checked against the world and dropped if it invents anything. Off by default.</p></div>
</div>

## Safety

- It never runs attacker input. Shells, SQL, web shells and dropped programs are emulated from data.
- It has no real egress. Outbound attempts fail inside the emulation, and the host firewall drops new outbound traffic.
- It never hosts a payload. An uploaded file is kept only as its size and hash.
- Parsers run in sandboxed child processes, and they are fuzzed.
- Plug-ins are data only: YAML, recordings and files, never code.
- Fake credentials are issued per session. Secrets come from the environment, never from flags.
- Passwords that attackers try stay in the operator's telemetry. They never go into the threat intelligence feed.

## Who it is for

Security teams and researchers who want to study automated attacks, collect fresh indicators, and waste attackers' time. You run it on a host of its own, away from your real networks. See [Deploy]({{ '/deploy/' | relative_url }}).

## Licence

La Brea is licensed under the Server Side Public License, version 1 (SSPL). The full text is in `LICENSE` in the source. Files copied from upstream software keep their upstream licences. `THIRD_PARTY_NOTICES.md` lists them.
