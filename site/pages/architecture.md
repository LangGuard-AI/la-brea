# Architecture

La Brea is one static Go binary. It serves every protocol itself, keeps the fake company in memory, and writes what attackers do as events and as a threat intelligence feed.

<figure class="wide">
<div class="diagram" tabindex="0" role="group" aria-label="Architecture diagram">
<svg viewBox="0 0 930 660" role="img" aria-labelledby="arch-title arch-desc" xmlns="http://www.w3.org/2000/svg">
<title id="arch-title">La Brea architecture</title>
<desc id="arch-desc">Attack bots send requests to the listeners. The listeners hand each request to the adversary tracker, which passes it to the plug-in router. The router sends it to the emulators, which answer from the seeded world, and, for commands no emulator covers, to the optional model fallback. The tracker hands the reply to the delay scheduler, which holds it and sends it back slowly through the listener. The tracker also writes telemetry events and records IOCs and ATT&amp;CK techniques. The IOC store becomes a STIX 2.1 feed, served by a TAXII 2.1 server. The TAXII server and the status page listen on the management address only.</desc>
<defs>
<marker id="ah" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path class="d-head" d="M0 0L10 5L0 10z"/></marker>
</defs>
<rect class="d-box" x="40" y="24" width="220" height="62" rx="10"/>
<text class="d-t" x="150" y="47" text-anchor="middle">Attack bots</text>
<text class="d-s" x="150" y="66" text-anchor="middle">on the internet</text>
<rect class="d-key" x="40" y="130" width="530" height="76" rx="10"/>
<text class="d-t" x="305" y="155" text-anchor="middle">Listeners: the protocol fronts</text>
<text class="d-s" x="305" y="175" text-anchor="middle">web, SSH, RDP, SMB, Kerberos, LDAP, WinRM, DNS, plug-in services</text>
<text class="d-s" x="305" y="195" text-anchor="middle">one TLS front does every TLS handshake</text>
<rect class="d-box" x="40" y="245" width="240" height="70" rx="10"/>
<text class="d-t" x="160" y="270" text-anchor="middle">Delay scheduler</text>
<text class="d-s" x="160" y="289" text-anchor="middle">holds each reply,</text>
<text class="d-s" x="160" y="306" text-anchor="middle">then drip-feeds it</text>
<rect class="d-key" x="320" y="245" width="250" height="70" rx="10"/>
<text class="d-t" x="445" y="270" text-anchor="middle">Adversary tracker</text>
<text class="d-s" x="445" y="289" text-anchor="middle">fingerprints, stages 0 to 5,</text>
<text class="d-s" x="445" y="306" text-anchor="middle">linked sessions, clusters</text>
<rect class="d-box" x="40" y="355" width="240" height="70" rx="10" stroke-dasharray="6 5"/>
<text class="d-t" x="160" y="380" text-anchor="middle">Model fallback (optional)</text>
<text class="d-s" x="160" y="399" text-anchor="middle">for commands no emulator covers;</text>
<text class="d-s" x="160" y="416" text-anchor="middle">answers checked against the world</text>
<rect class="d-box" x="320" y="355" width="250" height="70" rx="10"/>
<text class="d-t" x="445" y="380" text-anchor="middle">Plug-in router</text>
<text class="d-s" x="445" y="399" text-anchor="middle">picks the module that answers;</text>
<text class="d-s" x="445" y="416" text-anchor="middle">plug-ins are data, never code</text>
<rect class="d-key" x="40" y="465" width="240" height="70" rx="10"/>
<text class="d-t" x="160" y="490" text-anchor="middle">Seeded world</text>
<text class="d-s" x="160" y="509" text-anchor="middle">persona and deployment seed,</text>
<text class="d-s" x="160" y="526" text-anchor="middle">the maze, the DNS registry</text>
<rect class="d-box" x="320" y="465" width="250" height="70" rx="10"/>
<text class="d-t" x="445" y="490" text-anchor="middle">Emulators</text>
<text class="d-s" x="445" y="509" text-anchor="middle">shells, SQL, AD, Kubernetes, cloud;</text>
<text class="d-s" x="445" y="526" text-anchor="middle">parsers in a seccomp sandbox</text>
<rect class="d-box" x="640" y="130" width="240" height="76" rx="10"/>
<text class="d-t" x="760" y="155" text-anchor="middle">Telemetry</text>
<text class="d-s" x="760" y="175" text-anchor="middle">JSON events: file, export,</text>
<text class="d-s" x="760" y="195" text-anchor="middle">webhook, spool</text>
<rect class="d-box" x="640" y="245" width="240" height="70" rx="10"/>
<text class="d-t" x="760" y="270" text-anchor="middle">IOC and ATT&amp;CK store</text>
<text class="d-s" x="760" y="289" text-anchor="middle">observables, sightings,</text>
<text class="d-s" x="760" y="306" text-anchor="middle">technique IDs</text>
<rect class="d-key" x="640" y="355" width="240" height="70" rx="10"/>
<text class="d-t" x="760" y="380" text-anchor="middle">STIX 2.1 feed</text>
<text class="d-s" x="760" y="399" text-anchor="middle">indicators, groupings,</text>
<text class="d-s" x="760" y="416" text-anchor="middle">attack patterns, TLP</text>
<rect class="d-zone" x="622" y="458" width="276" height="190" rx="12"/>
<rect class="d-box" x="640" y="474" width="240" height="56" rx="10"/>
<text class="d-t" x="760" y="497" text-anchor="middle">TAXII 2.1 server</text>
<text class="d-s" x="760" y="516" text-anchor="middle">pull, one bundle, push</text>
<rect class="d-box" x="640" y="548" width="240" height="56" rx="10"/>
<text class="d-t" x="760" y="571" text-anchor="middle">Status page</text>
<text class="d-s" x="760" y="590" text-anchor="middle">listeners, adversaries, map</text>
<text class="d-z" x="760" y="630" text-anchor="middle">Management address only</text>
<path class="d-line" d="M110 86V128" marker-end="url(#ah)"/>
<text class="d-s" x="104" y="112" text-anchor="end">requests</text>
<path class="d-line" d="M200 130V88" marker-end="url(#ah)"/>
<text class="d-s" x="208" y="112">slow replies</text>
<path class="d-line" d="M445 206V243" marker-end="url(#ah)"/>
<path class="d-line" d="M320 280H282" marker-end="url(#ah)"/>
<path class="d-line" d="M160 245V208" marker-end="url(#ah)"/>
<path class="d-line" d="M445 315V353" marker-end="url(#ah)"/>
<path class="d-line" d="M445 425V463" marker-end="url(#ah)"/>
<path class="d-line" d="M320 500H282" marker-start="url(#ah)" marker-end="url(#ah)"/>
<path class="d-dash" d="M320 390H282" marker-start="url(#ah)" marker-end="url(#ah)"/>
<path class="d-line" d="M570 262H605V168H638" marker-end="url(#ah)"/>
<path class="d-line" d="M570 290H638" marker-end="url(#ah)"/>
<path class="d-line" d="M760 315V353" marker-end="url(#ah)"/>
<path class="d-line" d="M760 425V472" marker-end="url(#ah)"/>
<path class="d-line" d="M880 168H914V576H882" marker-end="url(#ah)"/>
</svg>
</div>
<figcaption>How a request moves through La Brea, and where the records go. The management side never listens on a tarpit address.</figcaption></figure>

## A request, end to end

1. A listener accepts the connection. The tracker finds the adversary by its session cookie, its TLS or SSH client fingerprint, and its address.
2. The router picks the plug-in module that matches. It answers from the world. Anything parsed is parsed in the sandbox.
3. The tracker records what the answer revealed (issued secrets, the stage, IOCs and ATT&amp;CK techniques) and logs the request.
4. The scheduler computes the delay. The reply holds most of it before the first byte, then drip-feeds the rest.

## The parts

**Listeners.** Each protocol has its own listener in the same process: the web site over HTTP or TLS, SSH, Remote Desktop, the Windows domain's protocols, DNS, the Kubernetes API, and plug-in services on addresses of their own. One TLS front does the handshake for every TLS listener and keeps each client hello for fingerprinting. A deployment serves only some of these on the internet; the others are reached from inside the fake network.

**Adversary tracker.** It keys each client by its fingerprint and address. Each adversary climbs stages from recon (0) to the whole domain (5), and a stage never goes down. Every secret an adversary sees is issued to it alone, so when another session uses it, the two are linked. Related adversaries share a cluster. With a seed file, the tracker is saved and survives a restart.

**Seeded world engine.** A persona is one fake company: a YAML world store (hosts, files, users, processes, the database, the domain, the cluster, the cloud tenant, DNS), seeded choices, and site templates. The deployment seed renames everything the persona names and decides which hosts and services exist, so each deployment is a different company. The same seed always gives the same company. The maze adds hosts on demand as an attacker reaches them, and the DNS registry keeps the names it has given out.

**Plug-ins and emulators.** Plug-ins are data only: YAML, recordings and files. They map requests to modules and modules to triggers, stages and ATT&amp;CK techniques. The emulators answer from the world: Linux and Windows shells, a PostgreSQL-compatible SQL engine, Active Directory and its protocols, Kubernetes and cloud APIs. Parsers run in a pool of seccomp-confined child processes. Each start runs every plug-in's tests first and refuses the ones that fail.

**Delay scheduler.** Only the core sets delays. Plug-ins give per-stage parameters, and the core clamps them. A shared load factor makes the whole company look busy, and jitter makes every reply vary.

**Model fallback.** Optional and off by default. For a command no emulator covers, La Brea asks a language model to write the output from the host's records. The answer is checked against the world and dropped if it invents an address, host, account, path or secret. It is cached for the session and never run.

**Telemetry events.** One JSON object a line, to a file or stdout. Export sends every event to a collector as batched NDJSON. A webhook posts selected events, signed with HMAC if you set a secret. A spool resends what a receiver refused. Sending never holds up a reply.

**IOC and ATT&amp;CK recording.** The listeners feed one store: per observable its first and last sighting, count, services, the adversaries that used it and their highest stage. Plug-ins map their triggers to MITRE ATT&amp;CK technique IDs, and the core refuses a plug-in that names an unknown technique. Only hostile adversaries are reported. Operator traffic, private and reserved ranges, known scanning services and the world's own names never are.

**STIX 2.1 and TAXII 2.1 feed.** The store becomes STIX 2.1: an indicator and a sighting per observable, a grouping per cluster of adversaries, an attack pattern per technique, and the relationships between them, each with a TLP marking. A read-only TAXII 2.1 server serves it, with a token of its own. The whole feed is also one bundle, can be pushed to a TAXII collection you own, and can be written offline.

**Status page.** The operator's page: listeners, plug-ins, queues, event counts, recent events, the adversaries and a map of the company as an attacker meets it. It and the TAXII server listen only on the management address, and La Brea refuses an address that a tarpit listener uses.

**Egress guard.** At start the process makes its default dialer and resolver refuse everything. The host firewall is the real control; this is a second layer. The only clients that can leave, for the model, the export, the webhook and the feed push, are each pinned to one host.

## Code map

| Path | What |
|---|---|
| `cmd/labrea` | The binary: flags, listeners, offline tools |
| `internal/core` | Listeners, tracker, delay scheduler, plug-in loader and self-test, SSH server, telemetry, IOC store, STIX and TAXII, status page, egress guard |
| `internal/world` | World store, identity rewriter, seeded choices, the maze |
| `internal/salt` | The deployment seed |
| `internal/dnsz` | The world's DNS zones |
| `internal/sandbox` | The pool of confined child processes |
| `internal/shell`, `internal/winshell` | Linux and Windows shell emulators |
| `internal/sqlengine` | The SQL engine |
| `internal/proto` | Windows network protocol parsers and builders |
| `internal/k8s`, `internal/azure` | Kubernetes and cloud APIs |
| `internal/model` | Model fallback client |
| `internal/outbound` | HTTP clients pinned to one host |
| `personas/` | Fake companies: world, choices, layouts, pages |
| `plugins/` | Plug-ins, data only |
| `deploy/` | Firewall, Docker egress rule, cloud script, package, installer, systemd unit |
