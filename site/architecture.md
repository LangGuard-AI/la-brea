---
title: Architecture
description: "How La Brea is built: listeners, tracker, world, telemetry and the threat intelligence feed."
permalink: /architecture/
---
# Architecture

La Brea is one static Go binary. It serves every protocol itself, keeps the fake company in memory, and writes what attackers do as events and as a threat intelligence feed.

{% include architecture-diagram.html %}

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
