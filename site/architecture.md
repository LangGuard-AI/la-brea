---
title: "Architecture: how the tarpit works"
description: "How La Brea is built: listeners, tracker, world, telemetry and the threat intelligence feed."
permalink: /architecture/
---
# Architecture

La Brea is one static Go binary. It serves every protocol itself and keeps the fake company in memory. What attackers do is written down twice: as events, and as a threat intelligence feed.

{% include architecture-diagram.html %}

## A request, start to finish

1. A listener accepts the connection. The tracker works out which adversary it is from its session cookie, its TLS or SSH client fingerprint, and its address.
2. The router picks the plug-in module that matches, and the module answers from the world. Anything that needs parsing is parsed in the sandbox.
3. The tracker records what the answer gave away (issued secrets, the new stage, IOCs, ATT&amp;CK techniques) and logs the request.
4. The scheduler works out the delay. The reply waits out most of it before the first byte, then drip-feeds the rest.

## The parts

### Listeners

Each protocol has its own listener in the same process: the web site over HTTP or TLS, SSH, Remote Desktop, the Windows domain's protocols, DNS, the Kubernetes API, and plug-in services on addresses of their own. One TLS front does the handshake for every TLS listener and keeps each client hello for fingerprinting. A deployment puts only some of these on the internet. The others are reached from inside the fake network. A private seep listener, with its own TLS, takes the route misses that your own web apps relay ([Lures]({{ '/lures/' | relative_url }}#the-404-seep)). Only those apps' addresses can reach it.

### Adversary tracker

The tracker keys each client by its fingerprints and address. An adversary climbs stages from recon (0) to the whole domain (5), and never goes back down. Every secret an adversary sees is issued to it alone, so when a different session uses that secret, the two get linked. Related adversaries end up in one cluster. With a seed file, the tracker is saved and survives a restart.

HTTP header order is one cluster rule. The rule reads HTTP/1.x requests that have a User-Agent, to the web site or to a Node.js or Vite plug-in service. The tracker hashes the header names in the order the client sent them. The hash also covers the method, the number of headers, whether Cookie and Referer are present, and the exact User-Agent. Another adversary can send the same hash from the same IPv4 /24 or IPv6 /48. If it does so within one hour of the last sighting, it joins the cluster of the last sender. The order never links without the User-Agent, because HTTP libraries share header orders. HTTP/2 requests, requests with no headers and requests that come through the seep listener give no hash. A request that comes through an SSH tunnel links nothing. A hash that has linked 64 clients links no more.

A planted SSH key is also a cluster rule. When a session writes an SSH public key to the `authorized_keys` file of an account with a login shell on a fake Linux host, the key is pinned to that adversary until 72 hours after the last time that adversary wrote it. The SSH server then accepts that key for that account on that host. A session that logs on with it, after its signature is checked, joins the planter's cluster but stays its own adversary: a public key does not prove that the planter holds the private key. The first planter keeps the pin, and another adversary that writes the same key does not take it over. The pin ends when the planter removes the key from the account's `authorized_keys` files. The tracker keeps at most 4096 pins, and 64 for each planter. A key that has linked 64 clients links no more.

### Seeded world

A persona is the template for a fake company: a YAML world (hosts, files, users, processes, the database, the domain, the cluster, the cloud tenant, DNS), seeded choices, and site templates. The deployment seed is 32 random bytes, written on the first start. It renames everything the persona names and decides which hosts and services exist, so every deployment is a different company, and the same seed always gives the same one back. Delete the seed and the next start generates a new one, and a new company with it.

The maze is the part attackers never finish. It adds hosts as an attacker reaches them, one or two more behind each, and the DNS registry remembers every name it has handed out.

The `worlds` plug-in, on by default, makes a few hosts deep in the maze into gateways to another company: the same persona loaded under a seed of its own, so a different brand, staff, addresses, site and maze, with gateways of its own that lead further. Every credential over there is issued in that company's own realms, so a password from one company never works at another. `labrea -identity -worlds 2` lists the companies a deployment holds, two levels down.

### Plug-ins and emulators

Plug-ins are data only: YAML, recordings and files. They map requests to modules, and modules to triggers, stages and ATT&amp;CK techniques. The emulators answer from the world: Linux and Windows shells, a PostgreSQL-compatible SQL engine, Active Directory and its protocols, and Kubernetes and cloud APIs. Parsers run in a pool of seccomp-confined child processes. Every start runs each plug-in's tests first and refuses the ones that fail. [Plug-ins]({{ '/plugins/' | relative_url }}) has the details.

### Delay scheduler

Only the core sets delays. Plug-ins give per-stage parameters and the core clamps them. A shared load factor makes the whole company look busy at once, and jitter keeps any two replies from taking the same time.

### Model fallback

Off unless you turn it on. For a command no emulator covers, La Brea asks a language model to write the output from the host's records. The answer is checked against the world and thrown away if it invents an address, host, account, path or secret. It is never run. Answers are shared and kept across restarts in `answers.jsonl`: two visitors get the same output for a command only when the model was given the same records for it, byte for byte, and each answer is checked again before another visitor sees it. An answer that shows the clock is never shared or kept.

### Telemetry

One JSON object per line, to a file or stdout. Export sends every event to a collector as batched NDJSON. A webhook posts the events you pick, signed with HMAC if you set a secret. A spool resends whatever a receiver refused. Sending never holds up a reply.

### IOCs and ATT&amp;CK

All the listeners feed one store. For each observable it keeps the first and last sighting, a count, the services, the adversaries that used it, and their highest stage. Plug-ins map their triggers to MITRE ATT&amp;CK technique IDs, and the core refuses any plug-in that names a technique it doesn't know. Only hostile adversaries get reported. Operator traffic, private and reserved ranges, known scanning services and the world's own names never do.

### STIX 2.1 and TAXII 2.1

The store becomes STIX 2.1: an indicator and a sighting per observable, a grouping per cluster of adversaries, an attack pattern per technique, and the relationships between them, each with a TLP marking. A read-only TAXII 2.1 server serves it, with its own token. The whole feed is also available as one bundle, can be pushed to a TAXII collection of yours, and can be written offline. [Deploy]({{ '/docs/deploy/' | relative_url }}#threat-intelligence-feed) has the setup.

A plug-in module can name the CVE IDs of the product flaw it emulates. When a hostile adversary exploits that module (it sets off a trigger that maps to ATT&amp;CK technique T1190), the feed also gets a vulnerability object for each of those CVE IDs, at most 16 for each adversary, with the CVE ID as its name and external reference. Each indicator of that adversary is `related-to` the vulnerability, and the grouping of its cluster lists it. Once sent, a vulnerability stays in the feed.

### Status page

The operator's page shows the adversaries, a map of the company as an attacker meets it, each adversary's path, the listeners and plug-ins, the outbound queues and recent events, and changes settings. Flags changed there, `-seep-listen` among them, apply at the next start. A change on the Model fallback card applies at once. On the 404 seep card, when you add, change or remove a seep site or make a new generation of its key, the change applies with no restart. The status page and the TAXII server listen only on the management address, and La Brea refuses an address that a tarpit listener uses. [Status page]({{ '/docs/status-page/' | relative_url }}) has screenshots.

### Egress guard

At start, the process makes its default dialer and resolver refuse everything. This is a second layer; the host firewall is the real control. The only clients that can leave, for the model, the export, the webhook and the feed push, are each pinned to one host.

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
| `personas/` | Company templates: world, choices, layouts, pages |
| `plugins/` | Plug-ins, data only |
| `deploy/` | Firewall, Docker egress rule, cloud script, package, installer, systemd unit |
