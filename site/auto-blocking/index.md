---
title: Auto Blocking of lured adversaries
description: "Block the adversaries that came in through a lure, from La Brea's threat intelligence feed, in front of your own site."
permalink: /auto-blocking/
---
# Auto Blocking

Auto blocking puts the addresses of the adversaries that came in through a lure on a block list in front of your own site. La Brea finds these adversaries and reports them in its threat intelligence feed, with a mark. A blocker reads the feed and counts or blocks the requests from the marked addresses. With the feed push, this takes about a minute after La Brea sees the adversary.

{% include autoblock-diagram.html %}

## What auto blocking is

A [lure]({{ '/lures/' | relative_url }}) catches adversaries that found your own site. A lure kit puts fake leaked logins on your web site. The 404 seep relays the scans that hit your web app to La Brea. An adversary that comes in through a lure found you first, and auto blocking uses this:

1. A lured adversary reaches La Brea. It logs in with a lure login, or it probes your app through the 404 seep.
2. La Brea reports the adversary's address in its threat intelligence feed (STIX 2.1), with the lure mark `x_labrea_lure`.
3. A blocker gets the feed over TAXII 2.1 and keeps a list of the marked addresses.
4. The blocker counts or blocks the requests from those addresses, in front of your site. When the adversary comes back to your site, the blocker counts or blocks it.

La Brea itself blocks nothing on your site. The blocker does it, in your own systems.

## Why only lured adversaries

By default, auto blocking blocks only lured adversaries: those that used a leaked lure login or probed your own web app through the 404 seep. Most adversaries at La Brea scan the whole internet and find La Brea by chance. Many of them are research scanners, short-lived cloud hosts, or addresses that many people share. A lured adversary found your own web site or web app: it used a login that it took from your site, or it probed your app. That shows interest in you, not only in any address. Lured adversaries are also few, so the risk of blocking a real user stays low.

A blocker can also block every address in the feed. The AWS WAF package does this with `BlockWhich=all`.

## How the feed marks them

La Brea gives each address indicator that a lured adversary showed the property `x_labrea_lure`. Its value is a sorted list with one or both of these values:

- `credential`: the adversary logged in with a lure login, from a lure kit or from a 404 seep bait file.
- `seep`: the adversary probed a 404 seep site.

La Brea also plants logins inside its own fake hosts, for example a password in a backup script on a fake file server. An adversary that uses one of those found it by scanning La Brea, not through a lure, so its addresses get no mark. This is also true when it is the same account as in a bait file, but the adversary found it inside La Brea.

The seep site's name never goes into the feed. Your own traffic (`-operator-nets`) never goes into the feed, so it never gets the mark. Other indicators and other objects do not have the property. When the value changes, La Brea sends the indicator again as a new version.

The mark needs a La Brea release that sends `x_labrea_lure`. An older release sends no mark, so a blocker that blocks only lured adversaries blocks nothing. After the upgrade, a lure login from before the upgrade does not give the `credential` mark.

## How a blocker gets the feed

A blocker can get the feed in two ways. Both use STIX 2.1 over TAXII 2.1.

- **Push.** Every minute, La Brea posts new and changed objects to a TAXII 2.1 collection that you name with `-feed-push-url`. The blocker serves that collection. La Brea sends a token from `LABREA_FEED_PUSH_TOKEN` (Bearer), or a user name and password from `LABREA_FEED_PUSH_USER` and `LABREA_FEED_PUSH_PASSWORD` (Basic), never in the URL. The first push sends the whole feed. After that, La Brea sends only what changed, also after a restart. When La Brea has sent nothing for 15 minutes, it reads the collection (a GET, no objects): a blocker can count La Brea's requests, and raise an alarm when they stop. La Brea tries a failed push again, with a backoff of up to 30 minutes, and the status page shows how the push is doing. The URL must use HTTPS: plain HTTP works only to a loopback address. La Brea's egress firewall must let the connection out.
- **Pull.** When `LABREA_FEED_TOKEN` is set, the status page's listener also serves a read-only TAXII 2.1 server, on the management address. A blocker can ask it for the objects added after its last request (`added_after`). This listener uses plain HTTP: keep the blocker on the management network, or put a TLS proxy in front.

La Brea pushes to one collection URL. If a blocker gets the push and you have more than one place to block, its one receiver must serve all of them. The AWS WAF package uses the push, and its one receiver writes to all of its blocking targets.

[Docs]({{ '/docs/reference/' | relative_url }}#threat-intelligence-feed-stix-21--taxii-21) describes the feed, the TAXII server and the push in full.

## Rules for every blocker

Every implementation follows these rules:

- **Single addresses only.** Use only the indicators whose pattern is one IPv4 or one IPv6 address (`[ipv4-addr:value = '...']`, `[ipv6-addr:value = '...']`). Ignore networks and all other indicators.
- **The newest version.** Keep only the newest version of each indicator: the version with the latest `modified` time for its `id`. A newer version can add the mark, change the confidence or revoke the indicator.
- **Revoked and expired indicators leave.** Take out an address when its indicator has `revoked: true`, or when its `valid_until` time has passed.
- **A confidence floor.** Block only the indicators with a confidence that is equal to or more than a value that you choose.
- **An allow list.** Never block your own networks and those of your partners, also when the feed reports them.
- **Lured only, by default.** Block only the addresses whose indicator has `x_labrea_lure`, unless you choose to block all.
- **Count before block.** Start in a mode that counts the matching requests and lets them through. Change to block when no real user shows up in the counts.

## When an address leaves the list

- **It expires.** An address indicator is valid until 30 days after La Brea last saw the address (`valid_until`). Do not wait for a new version from La Brea: check the time yourself, on a schedule.
- **You whitelist it.** You whitelist it on the status page, or add it to `-feed-ignore`. The feed then sends the indicator again as revoked.
- **La Brea revokes it for another reason.** For example, La Brea drops an old entry from its store. The feed then sends the indicator again as revoked.
- **Your settings change.** The address falls inside your allow list, or its confidence is below your new floor.

## Implementations

<div class="grid">
<div class="card"><h3>AWS WAF</h3><p>Keeps AWS WAF IP sets up to date, for regional resources and for CloudFront. It adds its rule group to a web ACL that you have, or makes a web ACL. The package is in the source, in <code>integrations/aws-waf/</code>, under the Apache License 2.0.</p><p class="more"><a href="{{ '/auto-blocking/aws-waf/' | relative_url }}">Set up AWS WAF</a></p></div>
</div>

## Build your own

To connect another blocker, get the feed by push or pull, and follow the rules above. [Docs]({{ '/docs/reference/' | relative_url }}#threat-intelligence-feed-stix-21--taxii-21) describes the objects in the feed, the TAXII server and the push. Use the AWS WAF package as a reference. Its receiver serves a write-only TAXII 2.1 collection for the push and applies the rules on this page. It is Python code, in `integrations/aws-waf/` in the source, under the Apache License 2.0.
