---
title: "Docs: deploy, status page and reference"
description: "The La Brea docs: the deployment guide, the status page the operator works in, and the operator reference built from the source."
permalink: /docs/
scripts: [/assets/docs-anchors.js]
---
# Docs

The docs have three parts: how to deploy La Brea, how to use its status page, and the operator reference. To try it on your own machine first, start with the [Quickstart]({{ '/quickstart/' | relative_url }}).

## Deployment

The [Deploy guide]({{ '/docs/deploy/' | relative_url }}) starts with how to keep La Brea away from anything real, then covers a local run, Docker and AWS EC2, with the size and monthly cost of an EC2 host. It also covers the sensor name, DNS for the company, HTTPS for its site and the threat intelligence feed.

## UI

The [Status page]({{ '/docs/status-page/' | relative_url }}) is the operator's page inside La Brea, on the management address only. It shows the adversaries, a map of the company and each adversary's path, and it changes settings. It ends with the reference for the Settings view.

## Reference

The [Operator reference]({{ '/docs/reference/' | relative_url }}) holds sections of the operator docs in the La Brea source, rebuilt with the site so that they match the code: Docker, telemetry export and the webhook, the STIX 2.1 and TAXII 2.1 feed, the configuration reference, and the isolation, prerequisites, inputs and delete steps of the AWS EC2 script. Anything that would help someone spot a running La Brea is left out.

## Related guides

- [Lures]({{ '/lures/' | relative_url }}): plant lure kits on your own web site, and connect your web apps with the 404 seep.
- [Auto Blocking]({{ '/auto-blocking/' | relative_url }}): block the adversaries that came in through a lure, in front of your own site.
- [Plug-ins]({{ '/plugins/' | relative_url }}): add weaknesses, products and hosts.
