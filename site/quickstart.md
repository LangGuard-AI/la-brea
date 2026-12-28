---
title: Quickstart
description: "From a clone to La Brea running on your own machine."
permalink: /quickstart/
---
# Quickstart

From a clone to La Brea running on your own machine. You need Linux and Go 1.24.7 or later. It's Linux only because the parser sandbox uses seccomp.

## 1. Build

```
git clone <repository URL> la-brea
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

## 4. Replay a recorded attack

This plays a recorded attack against the company in memory, through every stage, and checks each step:

```
./labrea -replay testdata/replay/full-attack.yaml -telemetry /dev/null
```

## 5. Run the tests

```
go test ./...
```

This takes several minutes.

## Next

- Read [Deploy]({{ '/deploy/' | relative_url }}) before La Brea goes anywhere near the internet. It needs a host of its own and a firewall that drops outbound traffic.
- To add a weakness, a product or a kind of host, start with [Plug-ins]({{ '/plugins/' | relative_url }}).
- Every flag and environment variable is in the [Docs]({{ '/docs/' | relative_url }}#configuration-reference).
