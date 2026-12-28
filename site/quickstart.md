---
title: Quickstart
description: "From a clone to a running La Brea on your own machine."
permalink: /quickstart/
---
# Quickstart

The shortest path from a clone to La Brea running on your own machine.

You need Linux and Go 1.24.7 or later. The parser sandbox uses seccomp, so La Brea runs on Linux only.

## 1. Build

```
git clone <repository URL> la-brea
cd la-brea
go build -o labrea ./cmd/labrea
./labrea -h
```

## 2. See your company

`-seed-file` creates the deployment's seed on first use and reuses it after. The seed decides the whole fake company. Print what it made:

```
./labrea -seed-file deploy_seed -identity
```

Keep `deploy_seed`. Without it, each start is a new company, and a returning attacker would notice.

## 3. Run it on loopback

```
./labrea -seed-file deploy_seed -listen 127.0.0.1:8080
```

Telemetry goes to stdout, one JSON event a line. In a second terminal, fetch the home page:

```
curl -i http://127.0.0.1:8080/
```

Each start first runs every enabled plug-in's own tests. A plug-in that fails is refused and logged. The start line lists the plug-ins that passed.

## 4. Replay a recorded attack

This runs a recorded attack against the company in memory. It walks every stage and checks each step:

```
./labrea -replay testdata/replay/full-attack.yaml -telemetry /dev/null
```

## 5. Run the tests

```
go test ./...
```

This takes several minutes.

## Next

- Do not put La Brea on the internet before you read [Deploy]({{ '/deploy/' | relative_url }}). It needs a host of its own and a firewall that drops outbound traffic.
- All flags and environment variables are in [Documentation]({{ '/docs/' | relative_url }}#configuration-reference).
