---
title: "Status page: watch the adversaries"
description: "The operator's page: the adversaries, a map of the company, each one's path, the plug-ins and settings."
permalink: /docs/status-page/
---
# Status page

The status page is where you watch a running La Brea. It shows who is attacking, how far each one got and the path they took through the fake company. You can also change most settings there without editing a file. It runs inside La Brea, on the management address only, so nothing an attacker reaches can get to it.

## Opening it

Give La Brea an address for it with `-admin-listen` and a token of 16 characters or more in `LABREA_ADMIN_TOKEN`:

```
export LABREA_ADMIN_TOKEN=$(openssl rand -hex 16); echo "$LABREA_ADMIN_TOKEN"
./labrea -seed-file deploy_seed -listen 127.0.0.1:8080 -admin-listen 127.0.0.1:8081
```

Open `http://127.0.0.1:8081/` and sign in with the token. The sign-in lasts 12 hours. La Brea refuses to start if the status page's address is also a tarpit address.

The page is plain HTTP. On a server, keep it on loopback or the management interface and reach it through an SSH tunnel, as [Deploy]({{ '/docs/deploy/' | relative_url }}#aws-ec2) sets up. It loads nothing from anywhere else (no fonts, scripts or map tiles), and it follows your system's light or dark theme unless you pick one.

Trying it on your own machine? Requests from loopback count as yours, not an attacker's, and the feed never reports them. To see your own `curl` in the adversary table, untick Hide operator and Hide whitelisted.

The screenshots below are from a test run with sample traffic. The script that took them replaced names, addresses and a few values, so nothing in them matches a real deployment. `tools/status-shots.js` in the site's source shows what it replaces. Select a screenshot to open it at full size.

## Overview

<figure class="shot">
<a href="{{ '/assets/status-overview.webp' | relative_url }}"><img src="{{ '/assets/status-overview.webp' | relative_url }}" width="1600" height="2488" loading="lazy" alt="The Overview: counts of active and tracked adversaries, clusters, events and time slowed; a map of the company with columns for the internet, public services, the company network by subnet, and maze tiers; bars for how far adversaries got by stage; event counts by type; and the adversary table with its filters."></a>
<figcaption>Overview, with two sample adversaries at the web site.</figcaption>
</figure>

The first view has the counts, the map, how far the adversaries got by stage, the adversary table, event counts and the last 200 events.

The adversary table keeps the adversaries seen in the last 6 hours. The tiles marked "last 6 h", the stage bars, the map and Networks count only these. Events logged and the event counts show the time counting began. With a seed file, the event counts continue after a restart.

The map is the company as an attacker meets it, from the internet inward: its public services, its own servers by subnet, the maze's generated hosts by role and tier, and the other companies inside the maze. A coloured service is open to the internet. A plain one is reached only from inside. The number on a place is how many adversaries are there now. Click it to list them.

Each row of the adversary table has the adversary's addresses, its stage, where it is, the last command it ran and how long La Brea slowed it down. With an AS table loaded with `-asn-db`, the first address also shows its AS number, network name and country. The row shows only the first 48 characters of this text, and the adversary's page shows all of it. Without the AS table, or for an address that is not in it, the row does not show this data. One address can be several adversaries, because each client it uses starts as its own until something links them, and related adversaries share a cluster. Group by cluster, Hide whitelisted, Hide scanners and Hide operator are on by default. Only 0-Day shows the [0-Day adversaries](#0-day-adversaries) alone. Click any column header to sort.

## An adversary's page

<figure class="shot">
<a href="{{ '/assets/status-adversary.webp' | relative_url }}"><img src="{{ '/assets/status-adversary.webp' | relative_url }}" width="1600" height="1981" loading="lazy" alt="One adversary's page: its facts (stage, where it is, network, addresses, first contact, time engaged and slowed down, requests held, issued secrets), its last five actions, an empty credentials table, and its path drawn on the map of the company."></a>
<figcaption>A sample adversary's page. It made attack attempts at the web site and got no further.</figcaption>
</figure>

Open an adversary to see its facts, its last five actions, the credentials it tried and its path drawn on the map. Where La Brea answered, an action also shows the start of its reply, such as an HTTP status and page or a command's output. With `-asn-db`, the facts include Network: the AS number, network name and country of the address picked in the Address list. Without the AS table, or for an address that is not in it, there is no Network row. The credentials show in clear on purpose, since a tried password is an IOC. The page keeps the latest 64, each once per service, user and password, with how often it was tried and whether it worked.

Below that, lookup tabs check each address in WHOIS, IPinfo, Shodan InternetDB, SANS ISC, AlienVault OTX and VirusTotal, each only when you pick its tab. Your browser makes those requests, straight to each service, not La Brea. Keys you enter for IPinfo, OTX or VirusTotal stay in your browser.

## 0-Day adversaries

With an AlienVault OTX API key, La Brea itself looks up each new adversary in OTX, once. This is the one lookup La Brea makes, and it is not the OTX tab above. La Brea sends the adversary's first address, and the key tells OTX which account asks. When OTX has the address in no pulse, the adversary is 0-Day: OTX did not know the address when La Brea first saw it. The mark stays, also when OTX has the address later.

A 0-Day adversary has a ◆ 0-Day badge in the adversary table and on its page. Its facts give the OTX result and the time of the check, or say that the check is pending or failed. A failed check never makes an adversary 0-Day. The 0-Day adversaries tile counts them, Only 0-Day shows them alone in the table, and on the map a red number with ◆ marks a place where they are. In the threat intelligence feed, their address indicators get the property `x_labrea_zero_day`.

La Brea does not look up your own traffic, the addresses the feed never reports (private and reserved ranges, its own addresses, `-feed-ignore`, the whitelist and the scanning services' ranges), or a first contact over DNS or Kerberos, whose source can be forged. Adversaries found while the check is off are not looked up later. La Brea makes at most one request a second, tries a failed one again for up to 24 hours, and keeps the results after a restart. The OTX key and the egress it needs are set up in [Settings](#settings).

## Networks and System

Networks counts the adversaries by the network (AS) each address belongs to, with its name and country. It needs an AS table loaded with `-asn-db`.

System has the listeners, every plug-in with whether it is serving, off, or was refused at start, when the state was last saved (with how many cluster and key pins the save left out, if any), and the outbound sinks (the export, the webhook and the feed push) with what they have queued or dropped. Here you also whitelist an address or CIDR, which keeps it out of the threat intelligence feed, and enter the lookup keys.

## Settings

<figure class="shot">
<a href="{{ '/assets/status-settings.webp' | relative_url }}"><img src="{{ '/assets/status-settings.webp' | relative_url }}" width="1600" height="2836" loading="lazy" alt="The Settings view: flag fields grouped under Tarpit, Company, Threat intelligence feed, Webhook, Lures and Seep; the Model fallback card with provider URL, model, API, auth method and key; the Lure kit card; and the 404 seep card with the package download, a sample site, the security group commands and the form to add a site."></a>
<figcaption>Settings: flags for the next start on the left; the model, lure kit and 404 seep cards on the right.</figcaption>
</figure>

Settings changes flags without editing `labrea.conf` or `compose.yaml`: the delay floor, which plug-ins are on, how many companies inside the maze stay loaded, the host the SSH listener poses as, the company's phone number and domain, the internal DNS zone, the feed's TLP marking and ignore list, your own networks, the webhook's events and format, which lure kits are accepted, and the 404 seep's private listener and the address its kits name. They are saved beside the seed file (without `-seed-file` nothing is saved) and apply at the next start. The Restart button stops La Brea so that systemd or Docker starts it again; run another way, there is no Restart button. A restart drops the connections La Brea holds. If La Brea doesn't start with a change, the start after drops it.

Five cards sit beside the flags:

- Model fallback sets the language model that answers commands the emulator doesn't cover: the provider's URL, the model, the API, how the key is sent, and the key. The provider URL is the base URL: a full endpoint pasted there is cut to the base URL. It applies at once. Test makes one call and changes nothing. When La Brea cannot look up the provider's host or cannot connect to it, Test says why first, then gives the error. The key is never shown again. A host set up with `install.sh` makes no DNS queries and blocks outbound traffic, so a provider's public API works there only when you pin its addresses in `/etc/hosts` and allow them in the firewall and the security group. Those addresses can change, so a model endpoint inside your cloud network, or a gateway at a fixed address, is the safer choice.
- 0-Day check sets the OTX API key of the [0-Day check](#0-day-adversaries), in place of `LABREA_OTX_KEY`. It applies at once. The key is never shown again: leave its field empty to keep it. Turn off stops the check, and Forget the saved setting lets `LABREA_OTX_KEY` apply again. The card shows the lookups done and pending, the errors and the last error. A host set up with `install.sh` blocks outbound traffic, so pin `otx.alienvault.com` in `/etc/hosts` and allow its addresses on TCP 443 in the firewall and the security group. OTX's addresses can change.
- Lure kit makes a [lure kit]({{ '/lures/' | relative_url }}) and downloads it as a zip, and can add it to the accepted kits for the next start.
- 404 seep downloads the app package of the [404 seep]({{ '/lures/#the-404-seep' | relative_url }}), `labrea-seep-0.1.0.tgz`, with its install command. It lists each seep site with its profile, its state, its addresses, the app's last health check and the package version the app reported. With seep on, it also adds, changes and removes sites and makes a new generation of a site's key, with no restart. Each site's row downloads its kit. Under the table, the card shows one AWS CLI command for each egress address, to let it reach the seep port; the page cannot change AWS. With seep off, the card says how to turn it on under Flags, Seep.
- Set on the command line lists what only the start command can change, such as the listeners other than the seep listener, and the outbound URLs.

## As JSON

Everything on the page is also available as JSON with the token in an `Authorization: Bearer` header, including changing the settings, the model, the 0-Day check and the whitelist. The endpoints are listed under Telemetry in the README.

## Settings reference

The README in the source describes the Settings view in full. The text below comes from it and is rebuilt with the site, so it matches the code.

{% repo_section README.md "Status page settings" 3 %}
