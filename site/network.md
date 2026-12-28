---
title: LaBrea Network
description: "A planned, opt-in network to share IOCs anonymously on a public TAXII feed."
permalink: /network/
---
# Contribute to the LaBrea Network <span class="badge">Coming soon</span>

<p class="lead">A planned feature. Operators could choose to share their IOCs, anonymously, to one public TAXII feed. Everyone would get a wider view of the bots that are active right now.</p>

<div class="note"><p><strong>Not built yet.</strong> There is no sign-up, no endpoint and no data collection. This page collects nothing, and La Brea sends nothing anywhere you have not set up yourself. The design is not decided.</p></div>

## What would be shared

Only what the feed already reports about hostile adversaries:

- **IOCs.** Source addresses, unusual user agents and SSH clients, hashes of dropped programs, and the URLs and domains read from those programs.
- **ATT&CK technique IDs.** The MITRE ATT&CK techniques those adversaries showed.

Nothing else.

## What would never be shared

- **Your identity.** No operator name, organisation or contact.
- **Your sensor's address.** Not its public address, not its management address, and no name you point at it.
- **Your deployment details.** No persona, seed, host names, ports, configuration or world data.
- **Secrets.** No passwords, issued credentials or lure kit passwords. La Brea already keeps these out of its feed.
- **Raw telemetry.** No events, commands or request bodies.

## Opt-in

Sharing would be off by default. An operator turns it on, and can turn it off at any time.

## How it could work

La Brea can already push its feed to a TAXII 2.1 collection of yours (see [Documentation]({{ '/docs/' | relative_url }}#threat-intelligence-feed-stix-21--taxii-21)). A shared network could build on that, with the sensor's identity taken out before anything leaves the host. This is one option, not a decision.

## Status

Planned. This page will change when the design is decided.
