---
title: "Deploy: local, Docker or AWS EC2"
description: "Run La Brea locally, in Docker, or on AWS EC2, then give it DNS and a threat intelligence feed."
permalink: /docs/deploy/
---
# Deploy

Try it on your own machine first. When it goes on the internet, use Docker on a host of its own, or the AWS script. Then give the company real DNS and connect the feed to your platform.

## Before you deploy anywhere

La Brea invites attackers in, so set it up so that nothing they do can reach anything real.

- Give it a host of its own, and ideally a cloud account of its own, with no peering, VPN or shared credentials into your real networks. The host needs no cloud role.
- Block outbound traffic at the host firewall. Allow only what you need, such as a collector, a webhook, a feed collection or a model gateway, at one fixed address each.
- Keep the management side private. The status page and the feed listen on a private management address, and La Brea refuses to start if that address is also a tarpit address.
- Back up the seed file and the state folder it lives in. Lose the seed and the next start is a different company. To change company on purpose, move the seed file aside and restart; lure kits made for the old company stop working.
- Add your own addresses to `-operator-nets`. Otherwise your own tests from outside count as attacks and end up in the feed.
- Tokens and keys go in `LABREA_*` environment variables, never in flags.

## Local

Build it and run it on loopback, as in the [Quickstart]({{ '/quickstart/' | relative_url }}). It's the place to try the company, plug-ins and replays. Nothing listens beyond your machine.

## Docker

The repository has a `Dockerfile` and a `compose.yaml`. The image is a static binary on a distroless base, running as a non-root user with no shell.

```
docker compose up -d --build
docker compose logs -f labrea
sudo deploy/docker-egress.sh
```

The compose file publishes the web site and a few common services, and leaves the rest off until you turn them on in `compose.yaml`. The status page is off too. Turn it on and it is published on a management address, the host's loopback unless you change it. The 404 seep's private listener is also off: turn it on in the status page's Settings view, then publish its port in `compose.yaml` behind a firewall that lets in only your web apps' addresses ([Lures]({{ '/lures/' | relative_url }}#the-404-seep)).

A volume holds the seed, the tracked adversaries, the feed's store and the telemetry spool, so keep it. The container runs with a read-only root filesystem, all capabilities dropped, no new privileges, and limits on processes and memory. Telemetry goes to the container's stdout.

Docker forwards container traffic past the host firewall, which is why `deploy/docker-egress.sh` exists: it drops new outbound connections from the compose network. Run it after every boot. More in [Docs: Docker]({{ '/docs/reference/' | relative_url }}#docker).

## AWS EC2

`deploy/ec2.sh` builds the whole layout on AWS with the AWS CLI.

- One instance with two network interfaces. The tarpit interface is public. The management interface is in a private subnet that the internet can't route to, and the status page, the feed and your SSH live there.
- Firewall rules for each interface. The tarpit interface takes in only the services this deployment serves, and neither interface has outbound rules.
- A different face for each deployment. The seed picks which public services a deployment serves and on which common ports, so no two deployments look alike. The host drops every other port without an answer.
- A locked-down host: no cloud role, instance metadata for root only, and a firewall that drops new outbound traffic.
- A confined service. The installer adds a service user, writes the configuration and fresh secrets (readable by root only), loads the firewall and starts a systemd unit with the same confinement as the container.

### Size and cost

The script launches a `t4g.small` unless you set `INSTANCE_TYPE`: 2 vCPUs and 2 GiB of memory on arm64 (Graviton). That is enough. The service is capped at 1 GiB of memory, and in a test run La Brea used about 300 MiB after start-up, its sandbox processes included. Each company it loads inside the maze added 5 to 10 MiB more in a test, and at most 16 stay loaded (`-worlds-max`). It spends most of its time holding replies, which costs almost no CPU.

A 1 GiB instance is too small for that cap. A bigger one only helps if you raise the cap too (`MemoryMax` and `GOMEMLIMIT` in the systemd unit). For x86, set `INSTANCE_TYPE` to an x86 type such as `t3.small`; the script builds the package for the type's architecture.

What it costs in `us-east-1`, on demand, for a 730-hour month, at prices checked in December 2026:

| Item | Price | A month |
|---|---|---|
| `t4g.small` instance | $0.0168 an hour | $12.26 |
| Elastic IP (public IPv4) | $0.005 an hour | $3.65 |
| Root disk, 8 GiB gp3 (the Ubuntu image's default) | $0.08 a GB-month | $0.64 |
| EC2 Instance Connect Endpoint | free | $0.00 |
| Total | | about $16.55 |

Data sent to the internet is free for the first 100 GB a month across your account, then about $0.09 a GB. Replies are slow and mostly small, so a tarpit should stay inside that. T4g instances start in unlimited CPU credit mode, so a long burst of CPU would add a little. Other regions cost a bit more, a Savings Plan costs less, and tax is extra. Check the AWS pricing pages before you budget; these prices change.

The optional model fallback on Amazon Bedrock adds a VPC interface endpoint, about $7.30 a month plus $0.01 a GB, whether you use it or not. With the model `deploy/ec2.md` recommends, La Brea's own daily token limit keeps the tokens under $1 a day; a 120B model costs about 2.5 times as much. `deploy/ec2.md` in the source has the setup.

### The commands

From a checkout on your machine:

```
export AWS_REGION=<region> S3_BUCKET=<bucket> KEY_NAME=<key pair>
deploy/ec2.sh up
KEY_FILE=<private key file> deploy/ec2.sh ssh
deploy/ec2.sh down
```

`up` builds the package, then creates a new network with no peering, the security groups, a private connect endpoint, the two interfaces and the instance, and waits until the site answers. At first boot the instance fetches the package through a private endpoint, installs it, and downloads nothing else.

`ssh` opens SSH to the management interface through the endpoint and forwards the status page to your machine. `down` asks you to type the deployment's name, then deletes everything `up` made. The seed goes with the instance's disk.

### After the install

Telemetry goes to the system journal. To upgrade, build a new package and run its `install.sh` on the instance; it keeps the configuration, the seed and the firewall. More in [Docs: Isolation]({{ '/docs/reference/' | relative_url }}#isolation), [Prerequisites]({{ '/docs/reference/' | relative_url }}#prerequisites), [Inputs]({{ '/docs/reference/' | relative_url }}#inputs) and [Delete]({{ '/docs/reference/' | relative_url }}#delete).

## Sensor name

To tell deployments apart, give each one a name with `-sensor <name>`, for example `-sensor eu-west-1a`. Every telemetry event then has a `sensor` field with the name, and the feed's identity is named `La Brea sensor <name>`. Without the flag, events have no `sensor` field and the identity is `La Brea sensor`.

The name has printable characters only, at most 64 bytes, and no space at the start or the end. If the value is not correct, La Brea does not start.

- On a host set up with `install.sh`, give the installer `LABREA_SENSOR=<name>`, at the first install or later as `sudo LABREA_SENSOR=<name> ./install.sh` with the installer of this release or later. It writes `-sensor=<name>` to `/etc/labrea/labrea.conf` in place of any `-sensor` there, and keeps the other flags. The installer accepts only letters, digits, `.`, `_` and `-`, and checks the name before it changes anything.
- With `deploy/ec2.sh`, set `LABREA_SENSOR` with the other variables before `up`. The script checks the name before it creates anything, and gives it to the installer.
- In Docker, add `-sensor=<name>` to the `command` list in `compose.yaml`. La Brea itself does not read `LABREA_SENSOR`.

## DNS for the company

A company whose domain doesn't resolve isn't much of a company. La Brea answers for the Active Directory zone itself, and you publish the rest of the domain at your DNS provider.

1. Find the domain: `labrea -seed-file deploy_seed -identity` prints it. Without `-domain-tld`, each deployment picks a top-level domain from the persona, and that name may already belong to someone else. Register it, or set `-domain-tld` (`LABREA_DOMAIN_TLD` for the installer) to the TLD of a domain you hold.
2. Choose the AD zone's label. The zone is one or more labels under the domain, set with `-dns-zone` (`LABREA_DNS_ZONE` for the installer).
3. Print the records, with the deployment's own seed and listener flags and your public address:

   ```
   labrea -seed-file deploy_seed -listen 192.0.2.10:80 -dns-listen 192.0.2.10:53 -dns-records -public-ip 203.0.113.10
   ```

   That prints a BIND zone file: the site's names, an MX record (fill in your mail host), SPF, DMARC, and the AD zone's NS delegation with its glue record. The delegation is there only if the flags include `-dns-listen`. On an installed host, run it with the installed flags and seed; `deploy/aws.md` in the source has the command.
4. Import the file at your DNS provider, without the comment lines. Don't publish a DS record for the AD zone, because the zone isn't signed.
5. Serve the zone. Run La Brea with `-dns-listen <tarpit address>:53 -dns-dc-addr <public address>`, and allow TCP and UDP 53 in on the tarpit interface. From outside, the domain controllers and the company's public names resolve to the public address, and every other host resolves to its address inside the world.
6. Set the reverse DNS of the public address to the `www` name.

On AWS, `ec2.sh` already gives the installer the Elastic IP as the DC's address (`LABREA_DNS_ADDR`), and the seed decides whether a deployment serves DNS at all.

Back up `dns-hosts`, beside the seed file. It lists the maze hosts that DNS already answers for, which are only the ones the maze has shown to a real adversary. UDP replies are rate limited for each source and in total. Real resolvers fall back to TCP, and the listener is no use for reflection attacks.

## HTTPS for the site

The site can also serve HTTPS on port 443, with a certificate that you issue for the company's domain. Plain HTTP stays on its own port. Lure kits and 404 seep bait then give HTTPS login URLs for each host name that the certificate names. Other host names keep HTTP URLs.

- `-tls-listen <tarpit address>:443`, with `-tls-cert` and `-tls-key`, turns it on. The start fails if another listener takes the same address and port.
- One wildcard certificate, for the domain and `*.<domain>`, covers every name the site serves.
- `deploy/cert.sh` gets the certificate from Let's Encrypt with a DNS challenge, renews it, and copies it to the host. Run it on your own machine. The host has no outbound access, and your DNS credentials stay with you.
- On a host already set up with `install.sh`, copy the certificate to the host, then run the installer of this release or later again as `sudo LABREA_SITE_TLS=1 ./install.sh`. It checks the certificate and the key before it changes anything. Then it adds the flags and lets port 443 through the host firewall.
- La Brea reads a renewed certificate within a minute, with no restart.

Certificate Transparency logs show the domain within minutes of the first certificate. `deploy/aws.md` in the source has the steps, the smallest DNS permission and the risks.

## Threat intelligence feed

The feed is served from the management address, next to the status page, and stays off until you give it a token.

1. Set `LABREA_FEED_TOKEN` to 16 characters or more. It is separate from the status page's token, and neither one opens the other.
2. Run with `-admin-listen <management address>`. That listener now serves a read-only TAXII 2.1 server, and the whole feed as one STIX 2.1 bundle. The feed is never served on a tarpit listener.

| Path | What |
|---|---|
| `/taxii2/` | TAXII discovery |
| `/taxii2/feed/` | The API root, with one collection. Its ID is fixed by the seed and printed at start. |
| `/stix/bundle.json` | The whole feed as one bundle |

Clients send the token as `Authorization: Bearer`, or as the HTTP Basic password with any user name. Object requests take `added_after`, `limit` (1,000 at most, with `next`), `match[type]` and `match[id]`, and the manifest and single objects are served too.

To connect OpenCTI, add a TAXII feed under Data, Ingestion, TAXII feeds: URL `http://<management address>/taxii2/feed/`, version 2.1, the collection ID from the start-up log, and Bearer authentication with the token. MISP has no TAXII 2.1 poller of its own, so post the bundle to its STIX 2 import on a timer. Each post makes a new event:

```
curl -sf -H "Authorization: Bearer $LABREA_FEED_TOKEN" http://<management address>/stix/bundle.json |
  curl -sf -H "Authorization: $MISP_KEY" -H "Content-Type: application/json" --data-binary @- https://<misp>/events/upload_stix/2
```

You can also push instead of being pulled. `-feed-push-url https://<host>/<api-root>/collections/<id>/` sends new and changed objects to a TAXII 2.1 collection you can write to, every minute. The credentials come from `LABREA_FEED_PUSH_TOKEN` (Bearer), or `LABREA_FEED_PUSH_USER` and `LABREA_FEED_PUSH_PASSWORD` (Basic), never from the URL. It checks first that the collection accepts writes, retries with a backoff, and remembers what it sent, so a restart sends only what changed. The status page shows how the push is doing. Allow the collection's host in the egress firewall.

The other feed flags:

- `-feed-tlp` sets the TLP marking on every object: `white` (the default, the same as `clear`), `green`, `amber`, `amber+strict` or `red`.
- `-feed-ignore` takes addresses, CIDRs and domain suffixes that are never reported, such as your own scanners.
- `-asn-db` reads iptoasn.com's IP-to-ASN table, which adds each address's autonomous system and hosting provider to the feed. It also adds the fields `asn` (the AS number), `as_name` and `country`, each when the table has it. These events get them: `adversary_new`, `request`, a new RDP, SMB or LDAP connection, and the result of an SSH connection. The status page shows the AS number, name and country in the adversary table (first address), on the adversary's page and on the Networks view. The cluster rules that link adversaries by a shared payload template (`tpl`) or a shared rare RDP client (`rdp`) then link within the address's AS. For an address that the table does not have, they link within its IPv4 /16 or IPv6 /32, as without the table. An SSH command of 1024 bytes or more links in any network.
- `-feed-export FILE` writes the feed as one bundle from the store and exits.

The feed is plain HTTP, like the status page. Keep it on the management network, and put a TLS proxy in front if your platform is somewhere else. More in [Docs: the feed]({{ '/docs/reference/' | relative_url }}#threat-intelligence-feed-stix-21--taxii-21).

## Lures

Once the deployment is up, you can plant lure kits on your own web site and connect your web apps with the 404 seep: in the status page's Settings view, you turn seep on, add the sites, and download their kits and the app package. [Lures]({{ '/lures/' | relative_url }}) has the steps.
