---
title: "Plug-ins: add weaknesses and hosts"
description: "La Brea plug-ins add weaknesses, products and hosts. A plug-in is data only: YAML, recordings and files. See the plug-ins that ship and how to write one."
permalink: /plugins/
---
# Plug-ins

Most of what a bot meets inside La Brea comes from plug-ins: the weaknesses it can exploit, the products with known CVEs, extra kinds of host in the maze, and the programs it can drop. A plug-in is a folder under `plugins/` with a `plugin.yaml` and the files it names. It is data only (YAML, recordings and page files), so a plug-in can't run code on your host.

The persona turns a plug-in on by listing it under `plugins:`, and `-enable-plugins NAMES` turns on more at start (`all` for every one). Each start runs every enabled plug-in's tests first. A plug-in that fails is refused and logged, and the start line lists the ones that passed.

There are three kinds, set by `category`:

- `attack-type` is a weakness, such as SQL injection, file uploads or Active Directory.
- `web-service` is one real product and its CVE.
- `hosts` only adds kinds of host to the maze.

## The plug-ins that ship

These come with La Brea and are on in the shipped persona. `node-rules-runner`, `vite-dev-server`, `iis-nemesiis` and `vcenter-vmdir` are `web-service` plug-ins, `monitoring` and `worlds` are `hosts`, and the rest are `attack-type`.

| Plug-in | What it adds |
|---|---|
| `exposed-backups` | A database dump left in a folder the web site lists |
| `login-bruteforce` | The site's staff login, where leaked or issued passwords work, and so do a few unusual guesses |
| `node-rules-runner` | A Node.js rules API that crashes on a known `JSON.parse` bug, with Node's own error messages |
| `vite-dev-server` | A Vite development server with a known CVE |
| `iis-nemesiis` | A known flaw in an IIS and ASP.NET site |
| `vcenter-vmdir` | The directory service of a virtualization manager, with a known CVE |
| `sqli-os-command` | SQL injection in a site page that leads to running commands on the database host |
| `upload-webshell` | An upload form whose filter can be got around, and the web shells uploaded through it |
| `kubernetes` | A Kubernetes cluster's API server and kubelet, and `kubectl` from inside the maze |
| `azure` | A cloud tenant: instance metadata, Entra ID sign-in, Resource Manager, Key Vault, storage and Graph |
| `active-directory` | The Windows domain: file shares, remote commands, the usual credential tools, and the domain's own services such as SMB, Kerberos and LDAP |
| `linux-tools` | What common privilege escalation, enumeration and tunnelling tools print when a bot runs them on a Linux host |
| `monitoring` | Prometheus and Grafana servers in the maze |
| `worlds` | Gateways deep in the maze into other companies. It needs `-seed-file` |

Some replies from `iis-nemesiis` and `vcenter-vmdir` are not lab recordings yet, so a careful attacker may be able to tell them from the real product. To turn one off, take it out of the persona's `plugins:` list.

### Built, but off

`drupal-newsroom` is a Drupal newsroom's JSON:API, with a known CVE. It is built and tested but off, because some of its answers are put together by the emulator instead of replayed whole. Turn it on with `-enable-plugins`.

## A small one

This plug-in adds a forgotten debug page. Make `plugins/example-debug/plugin.yaml`:

```yaml
# A forgotten debug page. Data only: one module, one trigger, one test.
name: example-debug
category: attack-type
stage_map:
  debug.read: 1
attack:
  debug.read: [T1082]   # must be in internal/core/attack.go
modules:
  - name: debug-page
    match: {methods: [GET, HEAD], path: /debug/}
    respond: {kind: static, status: 200, body_file: debug.html}
    trigger: debug.read
tests:
  - name: the debug page is served
    steps:
      - request: {path: /debug/}
        expect: {status: 200, contains: ["Build"], stage: 1}
```

Put the page beside it, as `plugins/example-debug/debug.html`:

```html
<!doctype html><title>Debug</title><h1>Build</h1><p>Debug mode is on.</p>
```

Then run it and ask for the page:

```
./labrea -seed-file deploy_seed -enable-plugins example-debug -listen 127.0.0.1:8080
curl -i http://127.0.0.1:8080/debug/
```

`example-debug` shows up in the start line once its test passes. The request logs the `debug.read` trigger, moves the adversary to stage 1, and records ATT&CK technique T1082. The reply is as slow as any other. The core sets the delay, and a plug-in can only tune it within limits.

## What goes in plugin.yaml

- `name` must match the folder name.
- `modules` each have a `match` (`listener`, `methods`, `path` or `path_regex`), a `respond` with a core responder `kind` and its settings, and a `trigger`. The general-purpose kinds include `static`, `page`, `login`, `redirect`, `sql`, `dump`, `upload` and `webshell`. `cost` weights a module's delay (at least 1), and `cost_per_mb` adds weight for each megabyte sent or received.
- `stage_map` maps each trigger to a stage, from 0 (recon) to 5 (the whole domain). An adversary's stage never goes down.
- `attack` maps triggers to MITRE ATT&CK technique IDs. Every ID must be in the core's table, `internal/core/attack.go`. A plug-in that names any other ID is refused, and so is one with a trigger missing from `stage_map`. A request fires only its highest trigger, so list the techniques of the lower triggers it implies there too.
- A module's `cve` lists the CVE IDs of the flaw it emulates, separated by commas or spaces. When a request fires a trigger that `attack` maps to T1190, the event and the threat intelligence feed get those IDs. A plug-in with a value that is not a CVE ID is refused.
- `delay` sets per-stage `base` and `growth`. The core clamps both, so no plug-in can make La Brea fast.
- `tests` are `request` and `expect` steps, run at every start. A plug-in with modules and no tests is refused. One that only adds hosts or tool profiles needs none.
- `maze` adds kinds of generated host, and `tools` adds tool profiles (both below).
- `hosts`, `trees`, `crumbs`, `services`, `public`, `dns_records` and `active_directory` add a named host and what leads to it.
- `paths: own` keeps the persona's path renames off a product's own URL paths.

Values in a plug-in go through the same rewriting as the persona: {% raw %}`{% pick %}`{% endraw %} choices, `${var}` persona variables, and the identity rename. Write names the way the persona has them, and each deployment renames them.

## New kinds of host

A `hosts` plug-in adds a kind of host to the maze. It gives a `role`, a `template` (a copy of one of the persona's servers), a `tier` from 1 (ordinary) to 3 (high-value data), `near` (whose crumbs lead to it), seeded `names`, and the files it holds. Like every maze host, one appears only when an attacker reaches it, and it is the same host every time after that.

## Named hosts and services

A plug-in can put one named host into the world and wire it up. `trees` copy folders of the plug-in onto it. `crumbs` add text to other hosts' files that points at it, such as a line in a config file or a shell history. `dns_records` adds A records in the AD zone, and `active_directory` adds users and groups.

`services` run network services on world hosts. A web service answers any request on the web listener whose `Host` matches one of its vhosts, and `ssh -L` or `-J` through a world host reaches it on its ports. `-plugin-listen NAME=ADDR` also serves it on an address of its own, and `-plugin-tls NAME=CERT:KEY` adds your certificate. Names under `public:` go into `-dns-records`, so you can publish them.

## Tool profiles

`tools` describe the programs attackers drop on a host: how to recognise one (file names, strings in its bytes, a SHA-256, script or ELF), what it prints (a banner, rules per argument, an exit code, emulated steps), and how long it appears to run. Nothing a bot drops ever executes. The profile only decides what the bot sees.

## Emulating a real product

A `web-service` plug-in pretends to be one real product with a known CVE. These take the most work to build:

1. Install the vulnerable version in a lab. Record every exchange you can: probes, scanners, the public exploits, error pages, and how the patched version answers. The recordings ship in the plug-in, under `recordings/`.
2. Port the product's own logic into an engine package under `internal/` that parses and evaluates without running anything. The engines' parsers run in the sandbox.
3. Prove it. A replay test plays every recording through the engine and compares the bytes. Fuzz targets cover each parser. The plug-in's `tests` walk the exploit chain and show that common guesses fail.

## A new persona

A persona is the template for a whole fake company, which each deployment's seed turns into a company of its own. To add one:

1. Copy the shipped persona's folder to `personas/<name>/`.
2. In `persona.yaml`, set `name`, the `identity` block (brand, initials, partners, people, networks, TLDs and site paths), `plugins`, `vars` and the `server` section.
3. Rewrite `world.yaml`: hosts, database, AD, cluster, tenant, DNS and the maze. Keep the `${issued:...}` placeholders for every secret. `-build-world` can turn a captured environment into a world with its secrets already replaced by placeholders.
4. Adjust `choices.yaml`, `layouts/` and `pages/`. The first alternative of each choice is the persona as written.
5. Run it with `-persona personas/<name>/persona.yaml`, check what `-identity` prints, and make sure every plug-in still passes its tests at start.
