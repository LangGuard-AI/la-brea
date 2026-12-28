---
title: Deploy
description: "Run La Brea locally, in Docker, or on a cloud host."
permalink: /deploy/
---
# Deploy

Start on your own machine, then move to Docker or a cloud host.

## Before you deploy anywhere

La Brea invites attackers in. Set it up so that nothing they do can reach anything real.

- **Isolate it.** Give it a host of its own, ideally a cloud account of its own. No peering, VPN or shared credentials into your real networks. The host needs no cloud role.
- **Block outbound traffic.** The host firewall drops new outbound connections. Allow only what you need, such as a collector, a webhook or a model gateway, one fixed address each.
- **Keep the management side private.** The status page and the threat intelligence feed listen on a private management address. Never on the tarpit address: La Brea refuses to start if the two share an address.
- **Keep the seed.** The seed file makes the deployment the same company after each restart. Back up the state folder it lives in.
- **Tag your own traffic.** Your own requests from outside count as attacks. Add your addresses to `-operator-nets` so they are logged as the operator's and kept out of the feed.
- **Secrets go in the environment.** Tokens and keys are read from `LABREA_*` variables, never from flags.

## Local

Build and run on loopback, as in the [Quickstart]({{ '/quickstart/' | relative_url }}). Use it to try the company, the plug-ins and the replays. Nothing listens beyond your machine.

## Docker

The repository has a `Dockerfile` and a `compose.yaml`. The image is a static binary on a distroless base. It runs as a non-root user and has no shell.

```
docker compose up -d --build
docker compose logs -f labrea
sudo deploy/docker-egress.sh
```

- **Listeners.** The compose file publishes the web site and a few common services. The others are off until you turn them on in `compose.yaml`. The status page is off too; when you turn it on, it is published on a management address, by default the host's loopback.
- **State.** A volume holds the seed, the tracked adversaries, the feed's store and the telemetry spool. Keep it.
- **Confinement.** Read-only root filesystem, all capabilities dropped, no new privileges, and limits on processes and memory.
- **Egress.** Docker forwards container traffic past the host firewall. `deploy/docker-egress.sh` drops new outbound connections from the compose network. Run it after each boot.
- **Telemetry** goes to the container's stdout.

More in [Documentation: Docker]({{ '/docs/' | relative_url }}#docker).

## A cloud host

The repository has a script, `deploy/ec2.sh`, that builds the whole layout on AWS with the AWS CLI. The same shape works on any cloud.

**The layout:**

- **One instance, two network interfaces.** The tarpit interface is public. The management interface is in a private subnet that the internet cannot route to. The status page, the feed and your SSH are there.
- **Firewall rules per interface.** The tarpit interface takes in only the services this deployment serves. Neither has outbound rules.
- **A different face per deployment.** The seed picks which public services a deployment serves, and on which common port. No two deployments look the same. The host drops the other ports with no answer.
- **A locked host.** No cloud role, instance metadata for root only, and a firewall that drops new outbound traffic.
- **A confined service.** The installer adds a service user, writes the configuration and new secrets (readable by root only), loads the firewall and starts a systemd unit with the same confinement as the container.

**The commands**, from a checkout on your machine:

```
export AWS_REGION=<region> S3_BUCKET=<bucket> KEY_NAME=<key pair>
deploy/ec2.sh up
KEY_FILE=<private key file> deploy/ec2.sh ssh
deploy/ec2.sh down
```

- `up` builds the package, creates a new network with no peering, the security groups, a private connect endpoint, the two interfaces and the instance, then waits until the site answers. The instance gets the package through a private endpoint at first boot, installs it, and downloads nothing else.
- `ssh` opens SSH to the management interface through the endpoint and forwards the status page to your machine.
- `down` asks you to type the deployment's name, then deletes everything `up` made. The seed goes with the instance's disk.

**After the install:**

- Telemetry goes to the system journal.
- Upgrade by building a new package and running its `install.sh` on the instance. It keeps the configuration, the seed and the firewall.
- To make the company believable, register its domain and publish its records. `labrea -dns-records` prints them as a zone file.

More in [Documentation: Isolation]({{ '/docs/' | relative_url }}#isolation), [Prerequisites]({{ '/docs/' | relative_url }}#prerequisites), [Inputs]({{ '/docs/' | relative_url }}#inputs) and [Delete]({{ '/docs/' | relative_url }}#delete).
