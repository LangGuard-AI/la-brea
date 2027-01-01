---
title: "Quickstart: run the honeypot locally"
description: "Build La Brea from source on Linux, see the fake company it makes, run it on loopback, open the status page and replay a recorded attack."
permalink: /quickstart/
---
# Quickstart

From a clone to La Brea running on your own machine. You need Linux and Go 1.26 or later. It's Linux only because the parser sandbox uses seccomp.

## 1. Build

```
git clone https://github.com/LangGuard-AI/la-brea.git la-brea
cd la-brea
go build -o labrea ./cmd/labrea
./labrea -h
```

## 2. See your company

`-seed-file` writes a random seed the first time and reuses it after that. The seed generates the whole fake company. To see what it made:

```
./labrea -seed-file deploy_seed -identity
```

Keep `deploy_seed`. Without it every start is a new company, and a bot that comes back would notice. When you do want a new company, delete it: the next start writes a new random seed.

## 3. Run it on loopback

```
./labrea -seed-file deploy_seed -listen 127.0.0.1:8080
```

Telemetry goes to stdout, one JSON event per line. From a second terminal, fetch the home page:

```
curl -i http://127.0.0.1:8080/
```

The reply takes a moment. That's the tarpit.

Each start runs every enabled plug-in's tests first. One that fails is refused and logged, and the start line lists the ones that passed.

## 4. Open the status page

Stop La Brea and start it again with a status page beside the tarpit:

```
export LABREA_ADMIN_TOKEN=$(openssl rand -hex 16); echo "$LABREA_ADMIN_TOKEN"
./labrea -seed-file deploy_seed -listen 127.0.0.1:8080 -admin-listen 127.0.0.1:8081
```

Open `http://127.0.0.1:8081/` and sign in with the token. Your own requests come from loopback, so they are hidden until you untick Hide operator and Hide whitelisted in the adversary table. [Status page]({{ '/docs/status-page/' | relative_url }}) has the rest.

## 5. Replay a recorded attack

This plays a recorded attack against the company in memory, through every stage, and checks each step:

```
./labrea -replay testdata/replay/full-attack.yaml -telemetry /dev/null
```

## 6. Run the tests

```
go test ./...
```

This takes several minutes.

## Next

- Read [Deploy]({{ '/docs/deploy/' | relative_url }}) before La Brea goes anywhere near the internet. It needs a host of its own and a firewall that drops outbound traffic.
- To add a weakness, a product or a kind of host, start with [Plug-ins]({{ '/plugins/' | relative_url }}).
- Every flag and environment variable is in the [Docs]({{ '/docs/reference/' | relative_url }}#configuration-reference).
