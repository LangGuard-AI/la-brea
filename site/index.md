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
<p class="sub">La Brea lures attackers into a different, simulated company. The deeper they get, the slower it answers, and what they do becomes threat intelligence..</p>
<div class="cta"><a class="btn" href="{{ '/why/' | relative_url }}">Why</a><a class="btn primary" href="{{ '/quickstart/' | relative_url }}">Quickstart</a><a class="btn" href="{{ '/architecture/' | relative_url }}">How it works</a></div>
</div>
{% include hero-art.html %}
</section>

<section class="wide diff" aria-labelledby="what-makes-la-brea-different">
<p class="diff-eyebrow">Compared with other honeypots</p>
<h2 id="what-makes-la-brea-different">What makes La Brea different</h2>
<p class="diff-intro">Most honeypots copy one service each and wait for a bot to knock. La Brea builds one whole company, lets bots in, slows them down, and turns what they do into blocks and threat intelligence.</p>
<div class="diff-panels">
<div class="diff-panel">
<div class="diff-head"><h3>A typical honeypot stack</h3><span class="diff-pill diff-pill-warn">about 30 separate decoys</span></div>
{% include diff-stack.html %}
<div class="diff-ports">{% include diff-ports.html lit="all" %}<p>Ports on the address: every one answers.</p></div>
<p class="diff-note">Each decoy copies one service on its usual port. None of them knows about the others, so a bot that looks around finds a set of strangers, not a company.</p>
</div>
<div class="diff-panel diff-panel-lb">
<div class="diff-head"><h3>La Brea</h3><span class="diff-pill diff-pill-ok">one connected company</span></div>
{% include diff-company.html %}
<div class="diff-ports">{% include diff-ports.html lit="few" %}<p>Ports on the address: a few common ones. Which ones changes from one install to the next.</p></div>
<p class="diff-note">One company, made from a seed: people, hosts, files and data that agree with each other. Every host a bot breaks into leads deeper, and some lead into another company.</p>
</div>
</div>
<div class="diff-tiles">
<div class="diff-tile">
<div class="diff-fig">{% include diff-slow.html %}</div>
<h3>Slow on purpose</h3>
<p>One scheduler holds every reply. The deeper a bot gets, the longer it waits, with jitter so that no two waits match. You set the minimum.</p>
<p class="diff-others"><span>Others:</span> answer at once, or stall in the same way every time, which tools can spot.</p>
</div>
<div class="diff-tile">
<div class="diff-fig">{% include diff-memory.html %}</div>
<h3>Remembers each bot</h3>
<p>Each session gets its own copy of the world. A file that a bot writes is there when it looks again. Keep the seed, and the same company comes back after a restart.</p>
<p class="diff-others"><span>Others:</span> one shared fake file system for every visitor, or no memory from one command to the next.</p>
</div>
<div class="diff-tile">
<div class="diff-fig">{% include diff-model.html %}</div>
<h3>Model last, not first</h3>
<p>Emulators answer first. Only a command that no emulator knows goes to a model, and only if you turn it on. La Brea checks the answer against the world, throws away what does not fit, and caps the calls.</p>
<p class="diff-others"><span>Others:</span> send every line to a model, with weak or no limits on cost.</p>
</div>
<div class="diff-tile">
<div class="diff-fig">{% include diff-contain.html %}</div>
<h3>Nothing gets out</h3>
<p>La Brea never runs what attackers send and never fetches their payloads. A download fails inside the emulation, and its address becomes an indicator. The host firewall drops new outbound connections anyway.</p>
<p class="diff-others"><span>Others:</span> some fetch the payload from the attacker's own server.</p>
</div>
<div class="diff-tile">
<div class="diff-fig">{% include diff-lure.html %}</div>
<h3>Finds who is after you</h3>
<p>A lure kit plants a fake leaked login on your own site, and the 404 seep relays the scans that hit your web app. A bot that comes in that way is after you. La Brea marks it, and Auto Blocking blocks it at your edge.</p>
<p class="diff-more"><a href="{{ '/auto-blocking/' | relative_url }}">How Auto Blocking works</a></p>
<p class="diff-others"><span>Others:</span> see only the bots that scan the whole internet and find the honeypot by chance.</p>
</div>
<div class="diff-tile">
<div class="diff-fig">{% include diff-intel.html %}</div>
<h3>Threat intel built in</h3>
<p>Every action is a JSON event. La Brea keeps its own IOC store, maps what bots do to ATT&amp;CK, and serves a STIX 2.1 feed over TAXII 2.1, or pushes it to you.</p>
<p class="diff-others"><span>Others:</span> ship logs to dashboards, and you build the feed yourself.</p>
</div>
</div>
<h3 class="diff-sub" id="hard-to-tell-from-a-real-company">Hard to tell from a real company</h3>
<p class="diff-lead">Public tools and research lists check for the signs that give a honeypot away. La Brea is built so that these signs do not show.</p>
<div class="diff-scroll" tabindex="0" role="region" aria-labelledby="hard-to-tell-from-a-real-company">
<table class="diff-table" aria-labelledby="hard-to-tell-from-a-real-company">
<thead>
<tr><th scope="col">Sign</th><th scope="col">Typical honeypots</th><th scope="col">La Brea</th></tr>
</thead>
<tbody>
<tr><th scope="row">Dozens of services on one address</th><td class="diff-often">Often</td><td class="diff-avoided">Avoided</td></tr>
<tr><th scope="row">Every port answers</th><td class="diff-often">Often</td><td class="diff-avoided">Avoided</td></tr>
<tr><th scope="row">Every web path answers 200 OK</th><td class="diff-often">Often</td><td class="diff-avoided">Avoided</td></tr>
<tr><th scope="row">Any password logs in</th><td class="diff-often">Often</td><td class="diff-avoided">Avoided</td></tr>
<tr><th scope="row">The same default certificate as every other install</th><td class="diff-often">Often</td><td class="diff-avoided">Avoided</td></tr>
<tr><th scope="row">The same login challenge every time</th><td class="diff-often">Often</td><td class="diff-avoided">Avoided</td></tr>
<tr><th scope="row">Replies faster than a real server could</th><td class="diff-often">Often</td><td class="diff-avoided">Avoided</td></tr>
<tr><th scope="row">Management ports on the public address</th><td class="diff-often">Often</td><td class="diff-avoided">Avoided</td></tr>
</tbody>
</table>
</div>
<p class="diff-foot">We compared La Brea with the open-source honeypots, such as Cowrie, Dionaea, Beelzebub, Galah and endlessh. Each one does its own job well. None of them builds a whole company.</p>
</section>

## How it stays safe

- It never runs what attackers send. Shells, SQL, web shells and dropped programs are emulated from data.
- Nothing gets out. Outbound attempts fail inside the emulation, and the host firewall drops new outbound connections anyway.
- It doesn't host payloads. An uploaded file is kept as a size and a hash.
- Parsers run in sandboxed child processes, and they're fuzzed.
- Plug-ins can't run code.
- Fake credentials are issued per session. Real secrets come from environment variables, never from flags.
- Passwords that bots try stay in your telemetry and never go into the feed.

## Who it's for

Security teams and researchers who want indicators from bots that are attacking right now, and who don't mind wasting those bots' time. Give it a host of its own, away from your real networks. [Deploy]({{ '/docs/deploy/' | relative_url }}) has the setup.

