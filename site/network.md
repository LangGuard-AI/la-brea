---
title: LaBrea Network (coming soon)
description: "A planned, opt-in network to share IOCs anonymously on a public TAXII feed."
permalink: /network/
---
# Contribute to the LaBrea Network <span class="badge">Coming soon</span>

<p class="lead">A planned feature. Operators could choose to share their IOCs, anonymously, into one public TAXII feed, and everyone would see more of the bots that are active right now.</p>

<div class="note"><p><strong>Not built yet.</strong> There is no sign-up, no endpoint and no data collection. This page collects nothing, and La Brea sends nothing anywhere you haven't set up yourself. The design isn't decided.</p></div>

## What would be shared

Only what the feed already reports about hostile adversaries:

- IOCs:
  - source addresses
  - unusual user agents, SSH clients and RDP clients, and fingerprints of HTTP clients with a false browser User-Agent
  - hashes of dropped programs and attack requests
  - URLs, domains, addresses and wallets from programs, scripts and exploit commands
  - the fingerprints and comments of SSH keys that attackers plant
- The MITRE ATT&CK technique IDs those adversaries showed.
- The CVE IDs those adversaries exploited.

Nothing else.

## What would never be shared

- Who you are. No operator name, organisation or contact.
- Where your sensor is. Not its public address, not its management address, and no name you point at it.
- Your sensor name (`-sensor`), which the feed's identity carries.
- How your deployment is set up. No persona, seed, host names, ports, configuration or world data.
- Secrets. No passwords, issued credentials or lure kit passwords, which La Brea already keeps out of its feed.
- Raw telemetry. No events, commands or request bodies.

## Opt-in

Sharing would be off by default. You would turn it on yourself, and you could turn it off at any time.

## How it could work

La Brea can already push its feed to a TAXII 2.1 collection of yours (see [Deploy]({{ '/docs/deploy/' | relative_url }}#threat-intelligence-feed)). A shared network could build on that, with anything that identifies the sensor taken out before it leaves the host. That's one option. Nothing is decided.

## Status

Planned. This page changes when the design is decided.
