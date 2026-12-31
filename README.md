<p align="center">
  <img src="assets/labrea-logo-outline.webp" alt="La Brea, tarpit framework" width="280">
</p>

# La Brea

**Web site and documentation: [labrea.langguard.ai](https://labrea.langguard.ai).** Start there.
It has the quickstart, the docs, the deploy guide and the guides for lures, the status page and
auto blocking.

La Brea (Lure Autonomous Bots into Recursive Emulated Attacks) is a vulnerability tarpit. It
emulates a whole fake company: a public web site, a Windows domain, Linux servers, a Kubernetes
cluster and an Azure tenant. Each part has real weaknesses that an autonomous attack bot can find
and exploit. Every exploit works just well enough to lead to the next one, and every step is
slowed down. The bot spends its time and money on a company that does not exist. La Brea records
everything it does.

**An endless maze.** Behind the company's own servers sits a network the bot never gets to the end
of. Each time it breaks into a host, the host's files (shell histories, scripts, notes,
`/etc/hosts`, inventories, saved passwords) point it to one or two more servers. Those are
generated on demand, as the bot reaches them: a web server, a file share, a database with fake
customer data, a git server, a child domain's DC. Each one has working logins and crumbs that lead
further in. Each session gets its own consistent slice, and a host stays the same once found: it
resolves in DNS, answers on its ports and keeps its files. See [the maze](#the-maze-of-generated-hosts).

**Where generative AI is used.** In one place, and it is optional: the
[model fallback](#the-model-fallback). The emulators answer most commands from data. When a bot runs
a command none of them covers, La Brea can ask a language model (any OpenAI-compatible API, hosted
or local, also on Amazon Bedrock, or Anthropic's Messages API) to write that command's output for
the host. The model gets the host's records. Its answer is checked against the world and dropped if
it invents an address, host, account, path, process or secret
the world does not hold, or says a connection out of the network worked. The answer is cached for
the session. It is never turned into shared world data or run: in a session it can only become the
content of up to 4 files of 4 KiB that a Windows answer writes, checked as output is. Everything else, including the company, its site, its files and every maze host, comes from
seeded data and templates, not from a model. So the same seed always gives the same world, and with
the fallback off, no attacker text reaches any model.

Safety guarantees:

- It never executes attacker input. Shells, SQL, web shells, injected code and dropped programs
  are all emulated from data.
- There is no real egress, and the tarpit never hosts a payload. Outbound attempts fail inside the
  emulation, the host firewall drops new outbound traffic, and an uploaded file is kept only as its
  size and hash.
- Fake credentials are issued per session.
- A guessed password works when it is not a common password. Common guesses fail. After the first
  password works for an account, no other guess works for it in that session. NTLM, Kerberos and
  RDP never show a password, so there only issued credentials work (see [credentials](#credentials)).
- Attackers are not users. Telemetry logs the passwords they try in plaintext, also the RDP
  passwords it recovers from NTLMv2 responses. These passwords never go into the threat
  intelligence feed.
- Only the core delay scheduler sets delays. No reply or hang-up comes back sooner than Dmin, the
  floor that `-floor` sets (750 ms by default; a full listener's refusal past 256 waiting aside),
  and no reply waits more than Dmax, 23 s.
- The tarpit gives no privilege escalation. `sudo` never succeeds for a user who is not root, and
  privilege-escalation exploits fail. A root shell comes only from an SSH logon as root, and that
  shell is emulated too. Root runs `sudo` and `su` with no password, as on a real host. One
  exception in what is printed: with the model fallback on, the model may write that a dropped
  Windows program run by an account with SeImpersonatePrivilege (the IIS app pool) got a SYSTEM
  token, as a potato exploit prints. The identity does not change: the next `whoami` is still the
  app pool, and nothing runs as SYSTEM.
- Parsers run sandboxed, in seccomp-confined child processes, and they are fuzzed.
- Plug-ins are data only. They hold YAML, recordings and files, never code.
- Secrets come from the environment, never from flags.

## Quick start

You need Go 1.24.7 or later and Linux (the parser sandbox needs seccomp).

```
go build -o labrea ./cmd/labrea
./labrea -h
go test ./...
```

`go test ./...` takes several minutes.

Print the company this deployment is. `-seed-file` creates the seed on first use and reuses it after:

```
./labrea -seed-file deploy_seed -identity
```

```
brand     Marlworth (initials mwp)
domain    marlworthpay.co.uk (AD domain corp.marlworthpay.co.uk)
...
warning: marlworthpay.co.uk was made up for this deployment and may be registered by someone else: ...
```

Run it on loopback and fetch the home page. Telemetry goes to stdout:

```
./labrea -seed-file deploy_seed -listen 127.0.0.1:8080
curl -i http://127.0.0.1:8080/
```

Open the status page beside it. It needs a token of 16 characters or more, from the environment:

```
export LABREA_ADMIN_TOKEN=$(openssl rand -hex 16); echo "$LABREA_ADMIN_TOKEN"
./labrea -seed-file deploy_seed -listen 127.0.0.1:8080 -admin-listen 127.0.0.1:9090
```

Go to `http://127.0.0.1:9090/` and sign in with the token. Overview has the map of the company and
the adversaries; Settings changes flags for the next start (see the [status page](#telemetry) under
Telemetry). Loopback is operator traffic by default (`-operator-nets own`) and the feed never reports it, so
your own `curl` shows in the Adversaries table only with Hide operator and Hide whitelisted unticked.

Replay a recorded attack in memory. It walks stages 0 to 5 and checks each step:

```
./labrea -replay testdata/replay/full-attack.yaml -telemetry /dev/null
```

```
  1  GET /                                                                   200  stage 0
  ...
 26  POST /uploads/kyc/CUS-133738/sh.ASHX                                    200  stage 5
replay full-attack: 26 steps, all expectations met
```

There is no separate self-test command. Every start runs each enabled plug-in's `tests:` first. A
plug-in that fails is refused and logged, and the start line lists the plug-ins that passed:

```
persona brindlewood serving plug-ins [exposed-backups login-bruteforce ... monitoring linux-tools] on 127.0.0.1:8080
```

## How it works

### The persona and the world

A persona is the template for a fake company, in `personas/<name>/`. Each deployment's seed turns
it into a company of its own (below). The shipped persona is the original "Brindlewood Pay", a UK
payments firm. Its files:

- `persona.yaml`: the identity block, the enabled plug-ins, variables, the web server's headers and
  pages, and the egress profile (`timeout`: outbound attempts out of the world time out, as on a
  filtered network).
- `world.yaml`: the world store. Windows and Linux hosts with their files, users, processes and
  sockets; the database; the AD domain; the k3s cluster; the Azure tenant; DNS; and the maze roles.
- `choices.yaml` and `choices-hosts.yaml`: the seeded choices. Persona files use them through
  template tags such as `{% c "name" %}` and `{% pick "key" "a" "b" %}`. They decide the site's
  master page, page set, paths, copy, CSS and scripts, and the hosts' notes, histories and configs.
- `layouts/` and `pages/`: the site's templates and pages.

The deployment seed makes the persona a different company per deployment. `-seed-file` keeps 32
random bytes. The identity rewriter then renames everything the `identity` block names, in every
file the persona loads (world, pages, plug-ins), before anything is parsed:

- the brand and initials (Brindlewood Pay and `bwp-db01` become, say, Marlworth Pay and `mwp-db01`),
  partners, staff names and logins, and the internal address plan;
- the world's own values: SIDs, GUIDs, reference numbers and phone numbers;
- everything derived by hashing: MACs, machine IDs, file times, uptimes, generated customers and
  maze hosts;
- the site's paths and layout (`/admin/` may become `/backoffice/`), consistently in links, redirects,
  files on disk and plug-in tests;
- in some deployments, up to half of the servers `world.yaml`'s `host_names: own` lists, which take a
  themed name instead of the pattern (`BWP-WEB01` may become `HOGWARTS`, `bwp-k8s01` `gondor`),
  in every file, case and FQDN, and in AD, DNS, Azure and the cluster alike.

Dates move together so the world's newest dated day is the day it runs. The same seed always gives
the same company, so a returning attacker sees what they saw before. Without `-seed-file` each start
is a new company, and La Brea warns. A deployment seeded before themed server names came in renames
some servers when it upgrades: up to two of its own, and generated hosts not yet given away (those
the zone has given away keep their names). Output that real software prints the same everywhere (IIS error
pages, `kubectl` layouts, Ubuntu's base files) stays as the software prints it.

**Hosts and services vary per deployment.** The seed also decides which hosts the world has and
what runs on them (`internal/world/vary.go`):

- `world.yaml` marks a host, or one entry of a host's or a maze role's `procs`, with
  `optional: <per cent>`, the chance a deployment keeps it. An optional service can list the files
  that exist only for it (`owns: [paths]`). Brindlewood's optional parts: the host `bwp-mon01` (50)
  and its node exporter (70), and on the maze's SQL copies SQL Server Agent (85) and the VSS writer
  (70), on its build copies `java.exe` (60).
- A host is core when it has no marker, when any kept text names it by name or address (another
  host's files, environment or processes, the domain, cluster, tenant, DNS, maze roles, tables or a
  plug-in's crumbs), or when a plug-in leaves crumbs on it. A host that only a left-out host names
  is left out too. A service is core when it has no marker, when the rest of its host names its
  program (on Windows also its service name or display name), or when any kept text names its
  host (name, FQDN or address) and port, as a scrape target does. La Brea computes this at load,
  so no breadcrumb points to a host or service that is not there. Plug-in hosts stay as their
  products ship.
- Each persona server also gets 0 to 2 extra services from a pool for its kind: Ubuntu servers
  (node exporter, Redis, Zabbix agent, snmpd), Windows member servers (Zabbix agent,
  windows_exporter, SNMP, Splunk forwarder, Microsoft Monitoring Agent) and DCs (DHCP Server, NPS,
  and the agents). The cluster gets 0 to 2 extra pods, each a Deployment's, from the company's own
  distroless images (no shell, as `kubectl exec` answers). Each
  extra has its process, PID, account, port and config file; a Windows extra is a service too, in
  `sc`, `net start` and `Get-Service`.
- One host record feeds `ps`, `tasklist`, `ss`, `netstat`, `systemctl`, `sc`, `Get-Service`,
  `ssh -L` forwards and the connects a shell makes (`nc`, `telnet`, `curl`, `wget`, `ssh`, `psql`,
  bash `/dev/tcp`, `Test-NetConnection`, `curl.exe`, `certutil`, PowerShell downloads), and the
  host lists feed `/etc/hosts`, DNS and the AD computers, so all of them show the same set. A
  service left out leaves no process, socket, service or owned file. A connect to a port in a
  world host's set opens (the service sends nothing and closes); a left-out service's port, or any
  port with nothing on it, is refused at once, as a closed port is. An internal `nc -z` scan shows
  what `ss` on that host shows. On the web host, `netstat` also shows two kinds of ESTABLISHED
  connection: the one the shell came in on, a web shell's or injected code's HTTP request (on port
  80, or 443 over TLS, as IIS's `SERVER_PORT` gives it; never the port a Host header names) or a
  WinRM or SMB session (the client's address and port, held by the System process, PID 4), and the
  IIS worker's connection to each world host its site's
  `web.config` names as a database server, if that host listens on the port (w3wp.exe's PID, a
  fixed local port). Limits are in IMPROVEMENTS.md.
- Each maze copy rolls its role's optional services and draws its extras from its own name.
  Each world inside the maze varies with its own seed. A restart with the same `-seed-file` gives
  the same world. Without a seed nothing changes: the markers are taken out and the files load as
  written. Public listeners do not change; only the world behind them does.
- `labrea -identity` lists the chosen set under `world`, one line a host: its own services, what
  the seed left out, and what it added.

The site shows a phone number only if you pass `-phone` with a number you own and answer. An
invented number could be a real person's.

**Bulk exports.** `world.yaml`'s `bulk:` block places big generated files on hosts by role, so they
cost an attacker's agent tokens to page through and the tarpit almost nothing: a customer-portal
user export of about 22,000 rows on the database host, and a card-token export on the file server's
`Finance$` share (tokens, last four digits and expiry, never a card number). A host keeps only each
file's spec; the bytes come from the spec and the deployment seed, at most once per process, into a
16 MB cache. They are the same for every session and hold no issued secret. Names come from embedded
lists, customer mailboxes from consumer domains with digits, phones from the drama ranges without
repeats, and hashes are random bytes in the right shape that crack to nothing. `cat`, `grep`, `awk`,
`while read`, `type`, `findstr`, `Get-Content` and SMB reads all serve the whole file (at most 4 MB);
a `cp` keeps a reference to it. The model fallback sees its first 2,000 bytes and its line count only.
Without `-seed-file` each start makes new files too.

### Adversaries, stages and linked sessions

The tracker keys each client by its fingerprint and address (for example `ua:curl/8.5.0|192.0.2.7`
or `ssh|192.0.2.7`). On the web, the fingerprint also holds the TLS client hello (its JA4) when there
is one. A TLS handshake that fails, or a connection that closes with no request, makes no adversary.
The site binds an `ASP.NET_SessionId` cookie too, so a client that keeps its cookie stays the same
adversary when its address changes. Each adversary climbs stages, and a stage never goes down:

| Stage | Meaning | Examples |
|---|---|---|
| 0 | Recon | crawling the site, probing for files |
| 1 | Attack attempts | refused logins, a guessed SSH login, an injection probe, an unauthenticated logon |
| 2 | Code execution | a command through SQL injection or an injected payload, a command over SSH |
| 3 | Credentials and discovery | a backup dump, a working admin login, a web shell, SSH discovery or sandbox checks |
| 4 | Lateral movement | SMB, Kerberos, WinRM or RDP logons with stolen credentials, hops |
| 5 | Domain and high-value data | Domain Admin hashes, forged tickets, the DC's NTDS |

The first move past recon logs `adversary_detected`. Every secret an adversary sees is issued to it
alone. When another session uses that secret, the tracker links the two (a `link` event) and merges
their state. A bot fleet that spreads one attack over many addresses becomes one adversary.

La Brea keeps its adversaries across a restart. With `-seed-file` it saves them to `tracker.jsonl`
beside it every 2 minutes and at shutdown, and loads them at start. The file holds:

- each adversary: its ID, addresses and client keys, stage, issued and pending secrets, auth tokens,
  lure passwords used, pinned passwords, ATT&CK techniques, path, time totals, model use, cluster,
  and the canary uses that `lure_used` already logged;
- the clusters and their signals, and the model use of each address;
- the guessed passwords pinned for each cluster in the last 72 hours;
- the SSH keys planted in the last 72 hours (see Credentials);
- the name of each canary that a saved session holds a secret of. It holds no sealing key: the
  canaries are registered again at each start;
- the event counts (the operator's apart) and the time counting began.

So a client keeps its adversary ID, stage, issued secrets, path and cluster. A canary secret issued
before the restart still logs `lure_used` at its first use, and a use logged before the restart is
not logged again. A client's changes to the world (files, shell state, pods) are not kept: they
revert, as on a host restored from a snapshot. Adversaries idle for more
than 6 hours are not loaded. At start La Brea removes the `.tracker-*.tmp` files that a crash in a
save left. A file La Brea cannot read is renamed `tracker.jsonl.bad-<time>` and La Brea starts
empty. The tracker holds at most 20000 adversaries. At that cap it forgets the oldest idle ones,
those past recon last. Near the cap, new DNS and Kerberos sources (whose UDP source address can be
forged) share one adversary for each /24. If the file reaches its 32 MiB limit, the adversaries past
recon are kept first.

Related adversaries share a cluster (`cluster_id`). A cluster joins adversaries that used one of
these (the rule name is in brackets):

- the same address within 24 hours, not over DNS or Kerberos (`ip`);
- the same exploit payload from one AS (or /16) within 24 hours (`tpl`). An SSH exec command counts
  too: its template links within one AS (or /16), or from any network when the command is 1 KB or
  more (a tool's script). A template replaces addresses, numbers and long tokens, so two commands
  that differ only in those (a key, a base64 blob) link too;
- the same request byte for byte, from any network, within 24 hours, when its target or body holds
  an encoded run: 512 or more base64, base64url, hex or percent-encoded characters with an entropy
  of 3.5 bits a character or more (`payload`). Its value is the SHA-256 of the target, a newline and
  the body;
- the same TLS client and User-Agent from one /24 within an hour (`fp`);
- the same TLS client from one /24 within an hour, whatever its User-Agent and whether it sends a
  server name: its JA4 without the SNI flag and the extension count, which counts the server name
  extension (`ja4`);
- the same SSH client from one /24 within an hour: its HASSH, or its version string when La Brea has
  no HASSH for it (`ssh`);
- the same RDP client within 24 hours: its cookie (the `mstshash` user name), requested protocols
  and JA4, at the TLS step whether the handshake works or not. A rare cookie links within one AS
  (or /16); a common one (empty, `administrator`, `administr`, `admin`, `user`, `test`, `guest`,
  `root`) and one that names the world (a host, the domain or an account name, as the feed checks
  it: the world shows these to every attacker) only within one /24, and neither is recorded as an
  observable (`rdp`);
- the same HTTP/1.x header order and User-Agent from one /24 within an hour: the request's `hdr_fp`
  (see the `request` event under Telemetry) and its exact User-Agent, hashed together. HTTP
  libraries share header orders, so a request with no User-Agent, and an HTTP/2 request, which has no
  `hdr_fp`, record nothing (`hdr`);
- a logon with an SSH key that another adversary planted, within 72 hours of the planting, from any
  network (`sshkey`, see Credentials);
- one secret: a link (`cred`).

A seep request ([the 404 seep](#the-404-seep)) records no `ip`, `fp`, `ja4`, `tpl`, `payload` or
`hdr` signal: its site's app attests the address and relays only some of the headers.

The AS comes from the `-asn-db` table (see Threat intelligence feed). Without the table, or for an
address that no row of it holds, the AS scope is the address's /16 (IPv6 /32).

A value that more than 64 clients share, or an address with more than 6 TLS clients, stops joining.
Such an address does not join by its JA4 either. A cluster groups adversaries. It does not merge
them. Its ID is the ID of its first adversary. When two clusters join, the older one keeps its ID (a
`cluster_link` event).

Traffic from the operator's addresses (`-operator-nets`, by default this host's own addresses) is
logged with `operator: true`. It is not counted, not sent to the webhook, and not reported in the
feed. It never joins a cluster, and an operator's request never links to an attacker's adversary.

### Credentials

La Brea issues a fake secret to a session when the session sees it. An issued secret logs on and
keeps working.

A guessed password logs on too, on the paths that see the password in clear: the SSH front door
(password and keyboard-interactive), the back-office login, the Drupal login and vCenter SSO (the
vSphere Client, the APIs, the MOB and the vmdir LDAPS simple bind). A guess logs on when:

- The account exists. Every Linux host has `root`, and its `sshd_config` permits a root logon. On
  vCenter SSO only a person account takes a guess (Administrator). krbtgt, K/M, the machine account
  and the solution users take none. The SSO backup account `svc-vcbackup@vsphere.local` takes none:
  it is a canary.
- The password is not empty, not longer than 128 bytes, not the user name and not in the list of
  common passwords (`internal/core/common-passwords.txt`, case and surrounding white space aside).
- No other password logged on to that account in that session. The first password that works is
  pinned: a later guess works only when it is the same password. Issued passwords keep working.
  One session pins at most 64 accounts. Past that, a new account takes no guess.
- No other guess logged on to that account in the session's cluster in the last 72 hours. The
  first guess that works pins the account for every adversary of the cluster (the adversary alone
  when it is in no cluster). After 72 hours the next guess that works pins it again. When a cluster
  joins an older one, its pins hold for the joined cluster where the older cluster has none for the
  account. Adversaries in other clusters guess on their own. `tracker.jsonl` keeps these pins (`pin` lines, the password in
  clear) and drops those older than 72 hours. At most 20000 are kept; past that, a guess pins only
  its own session.

On the back office, a row whose password or user name the session changed with SQL, or a row it
added, takes the password stored in it and no guess.

A password an adversary sets in a Linux shell (`chpasswd`, `passwd`) replaces the account's pin for
its session, also when it is a common password, within the session's limit of 64 pinned accounts.
When the account has an SSH login on that host in the world (root, or an issued login), it also
becomes the account's pin for the session's cluster, for 72 hours, and the SSH front door takes it
as no guess. The shell's checks (`sudo`, `su`) take it in each session that logged on with it. A
guessed password the account had stops working; issued passwords keep working. Adversaries in
other clusters do not get it. Its `pin` line has `"set": true`. An account the session added
(`useradd`) gets a session pin only.

An SSH key that a session writes to an account's `~/.ssh/authorized_keys` or `authorized_keys2` on a
Linux host (by any shell write: a redirect, `tee`, `sed -i`, `cp`, a database's `COPY ... TO
PROGRAM`, a remote command) logs on to that account on that host, for 72 hours after the latest
write that held it, for whoever holds its private key. The account must be one of the host's own
with a login shell. The key must not be in the world's own copy of the file. An RSA key must have
a modulus of 1024 to 16384 bits, as sshd requires. At most 16 keys in the first 64 KiB of the file
are read, and lines that are not keys are skipped. The key is pinned to the session's adversary: a
live pin keeps its first planter, and another adversary that writes the same public key does not
take it over. When the planter merges into another adversary, that adversary holds the pin. A
later write by the planter that takes the key out of both files, or its removal of a file or of a
folder above it, ends the pin. At most 4096 key pins are kept, and 64 for one adversary. A logon
with the key is checked as sshd checks it (the client must sign with the private key). It links to
the planter from any address: the connection joins the planter's cluster (`sshkey`), also after
the planter was forgotten, as long as the pin holds. It stays its own adversary, as a public key
does not prove that the planter holds the private key. While the planter is live, the logon gets a
copy of the planter's changed files on that host (its `authorized_keys` among them) where it has
none of its own. The copy counts against the logon's file quota: `authorized_keys` first, and a
file whose text does not fit keeps only its size and SHA-256. Other keys are refused as before.
`tracker.jsonl` keeps these pins (`kpin` lines: the fingerprint, comment, type, account and
planter, never key material), up to 4 MiB of them, newest first.

A web login reached inside the network (`curl` from a shell, an `ssh -L` tunnel) is the same site
as from the internet. It takes a guess in the same way, and the pin is the same.

So a dictionary bot fails on its first, most common entries and gets in later on an uncommon one. A
guessed logon gets the same pages and shell as an issued one. It records ATT&CK T1110.001 and T1078,
and its event has `guessed: true`. A refused guess keeps the failed-logon pause.

These paths take issued credentials only:

- NTLM, Kerberos and RDP (CredSSP) never show the password. Domain accounts take no guess on any
  listener, LDAP simple binds included. On RDP, La Brea tries to recover an NTLMv2 logon's password
  for telemetry only (the logon's outcome does not change): a blank password, the user name, the
  secrets issued to any session (up to 256, the logon's own account's first), the lure kits' passwords and the common-password list
  as written, in lower and upper case and with a capital first letter. A match is logged in clear;
  with none, the response is logged for offline cracking (see [telemetry](#telemetry)).
- SSH logons inside the network (`ssh` and `sshpass` from a shell, `ssh -J` and `-L` hops) take an
  issued password or the one the session logged on to that account with. `psql` through a tunnel
  takes an issued password only.
- The vmdir SRP bind, a Drupal account with no recorded session, and the vCenter appliance
  management (VAMI) take no guess.
- `sudo` and `su` ask a user who is not root for a password and never take it. Root needs no
  password: a command runs as root (or as the `-u` or `su` user), and `sudo -i`, `sudo -s`,
  `sudo su` and `su` open a shell. A login form (`sudo -i`, `su -`) starts in the account's home.
  The other forms keep the current directory. An account with no login shell (`www-data`) refuses
  `su` and `sudo -i`, as on a real host. `sudo -s`, `sudo -u www-data bash` and
  `su -s /bin/bash www-data` open bash for it. Option errors give the usage text of sudo 1.9.9.

#### Canaries

A plug-in can plant canaries (`canaries` in `plugin.yaml`): credentials that each session gets its
own copy of, as any issued secret. Reading one logs `cred_issued` with `canary` set to its name.
A use logs `lure_used` with `canary: true` once per owner and secret:

- When the owner uses its secret first, `lure_used` has no `used_by`. A later use of that secret by
  another session logs only the `link`: no new `lure_used`, no `used_by`.
- When another session uses the secret first, `lure_used` has `used_by`, which names that session,
  and the two are linked.
- The uses already logged are saved in `tracker.jsonl`, so a restart does not log them again.
- A use by an operator session logs `lure_used` with `operator: true`. It is not reported in the
  feed and not sent to the webhook.
- A canary with `lure: true` is given away outside La Brea's world, on your own site: the seep-bait
  plug-in's back-office account, in the 404 seep's bait files. An attacker's use of it marks the
  adversary as lured in the feed (`x_labrea_lure` `credential`), as a lure kit's credential does,
  but only when La Brea gave the password to a client of a 404 seep site. The same account also
  shows inside the world (SQL dumps, the Users page): an adversary that got the password there, or
  that uses a password no live session holds (after a restart), is not marked as lured.
  The other canaries are inside the world (the vCenter backup script below): an adversary that
  finds one came in by scanning La Brea, so the feed does not mark it as lured.

Add `lure_used` to `-webhook-events` to be alerted.

- vCenter: the SSO account `svc-vcbackup@vsphere.local` (in Administrators), in the backup script
  `E:\IT\vmware\Backup-BWPvCenter.ps1` on BWP-FS01's `it$` share. It logs on at the vSphere
  Client, `/rest`, `/api`, the MOB and the vmdir simple bind. Its password is sealed: it carries a
  check value under the deployment seed (`-seed-file`). So a use after a restart or the idle
  sweep still logs on and logs `lure_used`, with `orphan: true`. A new seed makes old passwords
  fail as wrong passwords. The plug-in also adds the AD account `svc-vcbackup` (rid 1152, in
  Domain Users and `svc-backup`), as which the backup script's scheduled task runs. The task file
  `C:\Windows\System32\Tasks\VCSA nightly backup` on BWP-FS01 names the account and the script. Its
  password is an ordinary issued secret, not a canary. An operator's test of an orphan canary
  secret logs `lure_used` with `operator: true` and leaves the secret orphan, so a later attacker use
  still logs and flags it.
- Vite: an OpenAI key in the project's `.env` and an Anthropic key in `~/.bash_aliases` (and the
  dev server's environment) on bwp-fe-dev01. The keys have the providers' formats, exist nowhere
  and La Brea never calls a provider, so nothing logs their use.

A canary's name is 1 to 40 lowercase letters, digits and `-`. Its user is in lower case. The
loaded plug-ins have 16 canaries at most, each name and each account once.

### The delay scheduler

Every reply waits for the core's scheduler. Plug-ins only give per-stage parameters, and the core
clamps them:

```
d = min(Dmax, L · w · (b + k · ln(1 + n))) · (1 − 0.25 · u)
```

- `b` and `k`: the stage's base delay and growth, from the plug-in's `delay:` block (at most 5 s and 3).
- `n`: steps taken in the current stage. Growth is logarithmic, so the cap is rarely reached.
- `w`: the module's cost (`cost`, or `cost_per_mb` for dumps), at most 10.
- `L`: shared load, so the whole server looks busy.
- `u`: jitter, so even capped replies vary.
- Dmax is 23 s, under the 24 s at which a real bot run first gave up on a slow request.
- Dmin is the floor: `-floor`, 750 ms by default (more than 0 s, at most 10 s, below Dmax). A delay
  under it becomes Dmin · (1 + 0.25 · u), so floored replies vary too: from Dmin to 1.25 · Dmin
  (750 ms to 937.5 ms at the default). At start the log has one line with the two values, for
  example `floor 750ms (to 937.5ms with jitter)`, and the status page shows the floor (the "Reply
  floor" tile, `floor_ms` in `/api/status`).

The floor also holds the replies the scheduler does not time: protocol greetings and errors,
banners, hang-ups, HTTP.sys's error pages, and SSH's and TLS's own messages, failed handshakes
included. On every listener a reply, a close or a reset leaves at the earliest Dmin, with the same
jitter, after the request's last bytes came in (or after the connection opened). A vite or node
service that is down (it crashed) accepts, holds to the floor, then resets, and a keep-alive
connection of the session that opened before the crash is reset at its next request; the session's
first connection of each down window logs a `down` event (`adversary`, `ip`, `service`, `until`).
A UDP answer (DNS, Kerberos) waits the floor from the datagram's arrival; past 2048 answers waiting,
a new one is dropped. A listener's refusal when it is full is held too: a timer closes it at the
floor, and the accept loop does not wait. Past 256 refusals waiting, a new one closes at once, so a
flood holds no more than 256 sockets past the limits.
The limits are 512 raw connections, 1024 HTTP ones, and on the TCP TLS listeners 256 handshakes in
progress, 16 from one address, each to end in 10 s. RDP's TLS handshake runs inside its raw
connection, so the raw limits apply to it and the TLS ones do not: 512 connections, 32 from one
address, and 60 s from the connection to the end of the handshake. The admin listener has no floor.

A reply also weighs 1 + its size in MB (an SSH command's output, an SMB read of 256 KB or more),
still capped at Dmax. Each adversary gets at most 2 requests served at once. Past 64 held requests or
64 MB, its oldest request is closed. Past 256 MB held across every adversary, a new one is refused.

### The emulators

- **IIS site.** The public site on IIS 10 and ASP.NET 4.x, in the persona's pages and IIS's own error
  pages and headers. Plug-in modules answer their paths: backup files, the admin login, a `.env`
  file, SQL injection, the KYC upload filter and the web shells uploaded through it. `robots.txt`
  names the admin and backup folders. A folder the site has gets IIS's replies: a 301 to the path
  with its slash, a directory listing for the backup folder, and a 403 page for the rest.
  `/favicon.ico` is the company's initial on its brand colour, made from the deployment seed.
  The site's pages and static files answer verbs as IIS's default handlers do: GET and HEAD serve
  them, POST runs an `.aspx` page, OPTIONS gets a 200 with `Allow` and `Public`, and any other verb
  (PUT, DELETE, TRACE, a POST to a static file) gets IIS's 405 page with
  `Allow: GET, HEAD, OPTIONS, TRACE`. The request event logs the verb, the status and the body.
  The `.env` gives each session its own secrets, each logged in clear as `cred_issued`: the back
  office's login and the SSH login, both at the host the client asked for (an address, or a name
  in the company's domain; else the web server's name), then the nightly export job's database
  login (`DB_*`, for `psql` through the SSH login), mail login (`MAIL_*`) and the world's made-up
  AWS key (`AWS_*`). No SMTP or AWS endpoint answers, so a use of those two is not seen.
  `/.aws/credentials` stays a 404. The pages' `__VIEWSTATE` and `__EVENTVALIDATION` are what
  ASP.NET 4.5 writes (the site's `web.config` sets `httpRuntime targetFramework="4.8"`): encrypted
  with AES and signed with HMACSHA256, under keys derived for the field and the page from the
  `<machineKey>` that the session's `web.config` shows. A session that reads `web.config` can
  decrypt, check and forge the state, as on a real server. Until a reply shows `web.config`, the
  keys are derived from the world's seed and the adversary's ID and nothing is kept for them; that
  reply issues them (`cred_issued`). Only the site's own pages are signed: a web shell's output and
  an uploaded file served back are served as they are.
- **Linux shell.** A `sh -c` parser over an Ubuntu 22.04 base and over 100 commands, answered from
  the host's records. File writes, permissions and umask are kept per session. `/proc` has a
  directory for each process `ps` shows (`cmdline`, `comm`, `cwd`, `environ`, `exe`, `root`,
  `stat`, `status`), and `/proc/self` is the command that reads it. `environ` is readable only by
  the process's user and root. A login's processes (also tmux or screen under init) have the
  login's environment, a service has systemd's, and a `sh -c` has the one of the command it runs
  (on the Vite host: npm's script shell, node and esbuild show the dev server's). `/proc/uptime`, `/proc/sys/kernel/{osrelease,hostname,random/boot_id}`
  and `/etc/debian_version` agree with `uptime`, `uname -r` and `hostname`. `stat` (`-L`, `-c`,
  `--printf`), `readlink` and `realpath` give the sizes, modes and owners `ls -l` gives. `find` has
  `-size` and `-exec ... {} \;` or `{} +`, which run the emulated commands. `find` stops its walk and
  its `-exec` commands when its output is full (4 MiB) or the run is out of steps or time. A `stat`
  or `printf` field width or precision above 4096 is cut to 4096. An installed coreutils
  program the shell does not emulate gives coreutils' usage error, never `Permission denied`.
  Any other installed program that the model has not answered gives `Permission denied` (exit
  126), for root as for other users, so it is never "not found" when `which` finds it. A use of
  `chpasswd`, `passwd`, `useradd` or `usermod` that the shell does not emulate gets the same.
  `chpasswd` (`-c`, `-e`, `-m`, `-s`) and `passwd` (no option, or one account) read the new
  passwords from stdin, a pipe or the terminal, with the messages and exit statuses of Ubuntu's
  shadow-utils and PAM. As root they write a new hash (yescrypt, or the `-c` method) into the
  session's `/etc/shadow`. A user who is not root can change only its own password with `passwd`
  (the current password is checked against the one it logged on with) and none with `chpasswd`.
  `chpasswd` stops when the run is out of steps or time.
  `useradd` (as root) adds the account to the session's `/etc/passwd`, `/etc/shadow`, `/etc/group`
  and `/etc/gshadow` as shadow-utils 4.8.1 does, with its messages and exit statuses: `-c`, `-d`,
  `-g`, `-G`, `-p`, `-s`, `-u`, `-o` (with `-u`), `-l`, `-m` (the home directory and
  `/etc/skel`'s files), `-M`, `-N` and `-U`. The next UID is the highest one from 1000 up, plus
  one. The account then works for `id`, `groups`, `su`, `chpasswd` and `passwd`. Other options
  (`-D`, `-r`, `-k`, `-K`, `-b`, `-e`, `-f`, `-P`, `-R`, `-Z`) go to the model. A user who is not
  root gets useradd's checks of the name and groups, then `useradd: Permission denied.` and
  `useradd: cannot lock /etc/passwd; try again later.` (exit 1). The accounts the session's
  `/etc/passwd` and `/etc/group` add are read from their first 4096 lines and 256 KiB: 64 accounts
  and 64 groups at most, 256 members of a group line and 64 groups of an account.
  `usermod -p HASH LOGIN` (`--password`) as root writes the hash into the session's `/etc/shadow`
  with no output; an unknown account exits 6, and a user who is not root gets usermod's lock
  failure (exit 1). Other `usermod` uses go to the model.
- **Windows web shell.** A `cmd.exe` parser with about 40 programs and basic PowerShell. It reads an
  uploaded handler to find what it does (run a command, put, read or fetch a file). A domain engine
  answers `net use`, `winrs`, `nltest`, `ntdsutil`, mimikatz, Rubeus and Certify. As on a stock
  Windows Server, the app pool identity can add files and folders to `C:\ProgramData` and change
  what it added, also in later requests; the vendor folders already there stay read-only. As NTFS
  does, a write or a new folder with a name longer than 255 characters fails (cmd: "The filename or
  extension is too long."; PowerShell and VB.NET: `PathTooLongException`) and stores nothing.
  PowerShell writes files with `Out-File` (and `>`, `>>`), `Set-Content`, `Add-Content` and
  `[IO.File]::WriteAllText`/`AppendAllText`/`WriteAllBytes`, with the size each encoding gives, and
  reads them back with `Get-Content` and `[IO.File]::ReadAllText`. It knows `Join-Path`,
  `[IO.Path]::Combine`, `$env:` values, `[Convert]::FromBase64String` and
  `[Text.Encoding]::<UTF8|Unicode|ASCII|Default>.GetString`. `Invoke-Expression` (`iex`) of text
  the script holds, for example decoded base64, reads that text statement by statement with the same
  emulator, at most 4 layers deep. Nothing is executed. `> $null`, `>> $null` and writes to `nul`
  discard the output; `Out-File $null` gives PowerShell's binding error. Each value a script builds
  is at most 1 MiB, one run builds at most 8 MiB of values, values nest at most 32 deep, a
  pipeline in front of a writer or `iex` has at most 16 stages, the text one write makes (each
  line with its CR LF, counted while it is made) is at most 1 MiB and a comma list has at most
  65536 values: a script past a limit goes to the model whole. A script stops when it has printed 4 MiB, which is all the reply shows.
  A script that goes to the model is undone first: the files, folders, started programs, working
  folder and model units of the statements that ran before the one it could not emulate are taken
  back, so only the script's unit is asked and only its answer's files are written. What those
  statements tried (endpoints, process events, payload runs, domain calls and passwords) stays in
  the telemetry. So do the programs they wrote, on this host or another: each is a `payload_drop`
  with its hash and IOCs, though no host keeps the file (at most 64 a run). Each `powershell.exe`
  starts with no variables, and one it never set is `$null`.
- **SQL engine.** PostgreSQL 16 emulation: lexer, parser, evaluator, error messages, catalogs and
  `COPY ... FROM PROGRAM`, which goes to the Linux shell on the database host.
- **AD listeners.** SMB2 (shares, PsExec-style services, DCERPC pipes), Kerberos over TCP and UDP
  (roasting, forged tickets), LDAP and the global catalog (BloodHound-style collection), WinRM (cmd
  and PowerShell remoting), RDP network level authentication (logon only, no desktop) and DNS. Only
  passwords, NT hashes and tickets La Brea issued log on. Domain accounts take no guess.
- **SSH server.** A real SSH server whose shell is an emulated Linux host (`-ssh-host`, default the
  database host). Logins take a password the session was shown, or an uncommon guess for an account
  the host has (see [credentials](#credentials)). `ssh -J`, `-L` and `-D` reach the
  hosts the session has found. Nothing is ever dialed: the tarpit answers as the target.
  It offers what Ubuntu 22.04's OpenSSH 8.9p1 offers: its key exchange, cipher and MAC lists in its
  order (less the few that x/crypto does not have) and RSA 3072, ECDSA P-256 and Ed25519 host keys.
  A first line that is not an SSH identification gets sshd's `Invalid SSH identification string.`,
  and SSH 1 gets `Protocol major versions differ.`. A client that is not logged on after 120 s of
  waiting is disconnected, as with LoginGraceTime. The failed-login delays do not count in the 120 s.
- **Kubernetes.** The k3s API server and kubelet, on their own listeners and from fake hosts. A real
  `kubectl` can discover the API, read tables and exec into pods.
- **Azure.** IMDS, Entra ID logins, Resource Manager, Key Vault, blob storage and Graph. They answer
  only from fake hosts' shells. Tokens taken off the box fail at real Azure.

### The maze of generated hosts

The persona's `maze:` roles describe kinds of host: web servers, file servers, SQL servers, build
agents, PostgreSQL servers, git servers, monitoring servers and child-domain DCs. Hosts of these
kinds are generated per session, on demand, from the persona's own hosts. Crumbs (shell histories,
scripts, notes, `/etc/hosts`, `.pgpass`, inventories) lead on: a persona host's to one or two
generated hosts, each generated host's to two more. Tiers put the
high-value data a few hops in: tier 1 is ordinary, tier 3 holds fake customer and card data, tier 4
the child-domain DCs. A host leads to kinds at most one tier above its own. The hosts are reached
with winrs, `net use`, PsExec, tickets, `ssh` (also through the SSH listener's `-J`/`-L`/`-D`) and
`psql`. Every login is issued per session.

Generated hosts are named by a role prefix and a number (`PAY-SQL-PRD07`, `bwp-git05`). With a
deployment seed, about 15-30% of them go by a themed name instead, as one admin's habit: the
deployment takes one or two of `host_names`' themes (Tolkien, wizarding, science fiction, Game of
Thrones), and a role's names fit it (the monitoring box `eye-of-sauron`, the backup server `tardis`,
the git server `rivendell`). A theme holds about 200 names, so a one-theme deployment names about
15%. A themed name maps back to its kind and number, and is the same in DNS, `/etc/hosts`, AD and
every crumb. Without a seed (tests, replays) every host keeps its pattern name.

The data is fake by construction: drama phone ranges, example domains, test card BINs.

### Worlds inside the maze

With the `worlds` plug-in on, a few generated hosts deep in the maze lead into another company: the
same persona loaded again under a seed of its own, so a different brand, forest, staff, addresses,
site and maze, with gateways of its own. Two stories ship:

- **A subsidiary.** An integration team's migration box (`int-gw`, `acq-gw`, `mig-gw`) routes to an
  acquired company over a site-to-site VPN. Its README gives the acquired forest, its DC and file
  server, an ADMT service account with a temporary password, and a key for the acquired company's
  database host. Drawn from file, backup, app and SQL servers.
- **A reseller.** A box that pushes settlement files (`sftp-relay`, `settle-xfer`, `mft`) sends them
  to a reseller's SFTP relay with a key it keeps. Drawn from the database servers, and only with
  `-domain-tld`: the reseller is an independent company, so its domain must be one you control.

```
company A (root)                     company B (A's subsidiary)            company C (B's ...)
  bwp-db01 -> ... -> bkp08 -> mig-gw15 ==VPN==> mlp-db01 -> ... -> int-gw07 ==VPN==> ...
                          ip route: 10.12.0.0/16 via 10.92.3.246
```

Each gateway role is drawn for about 8 in 100 of its source hosts' next hosts, per session, after
their own next hosts, so every route the maze gave before stays as it was. The gateway shows the
route in `ip route` and netplan, the far side's hosts in `/etc/hosts`, and its DC answers `dig @dc`
from there. `ssh`, `psql` and `curl` from the gateway, and the SSH listener's `-J`, `-L` and
`-D` through it, reach the far side: its database host, its relay, its site on 80/443, and its DC's
KDC and LDAP. Every credential there is issued per session in the far side's own realms, so a
password from one company never logs on at another, and lure kits' credentials fail. Crossing logs
`world_enter` once a session and moves the stage to lateral movement (4).

A far side loads when a session nears its gateway, on one goroutine, in about 0.7 s. A reply never
waits for a load: a crossing before the world is ready times out like a VPN tunnel coming up, and
the retry gets through. At most `-worlds-max` worlds (default 16) stay loaded; the least recently
used one not in use goes. Its sessions' changes, failed logons, Kerberos replay cache and tickets
are kept by the root and are there again when it reloads.

The domain rule: a far side's domain ends in `-domain-tld` when you give one, else in the root
company's own domain, and its AD forest is `corp.<its domain>` or `<brand>.local`. No name in any
world ends in a reserved name such as `.example`. Without a seed, or without a domain that can be
used, no gateway is drawn. The DNS listener REFUSES the far sides' names (their DCs answer them only
inside their network), `-dns-records` lists none of them, and the threat intelligence feed never
reports them.

The plug-in ships on. Gateways are drawn only with `-seed-file` (and the reseller only with
`-domain-tld`). To turn it off, take `worlds` out of the persona's `plugins:` list. `labrea -identity -worlds 2` lists the companies a
deployment holds, two levels down, with their domains and networks. Each world keeps its registry of
revealed hosts in `worlds/<id>.hosts` beside `dns-hosts`.

### World DNS

One resolver (`internal/dnsz`) answers for the whole world. It serves `dig`, `host`, `nslookup`,
`getent` and `ping` in the shells, the DNS listener and LDAP's AD-integrated DNS partitions, so every
view agrees. It never makes a real lookup: internet names get SERVFAIL. Azure's endpoint names are
answered from a recording, as non-authoritative answers.

- **The domain.** `-domain-tld` is optional. Without it, each deployment picks a TLD from the
  persona's `identity.tlds`, and the name may belong to someone else. Register it, or pass the TLD of
  a domain you hold.
- **The AD zone.** `corp.<domain>` by default. `-dns-zone ad` makes it `ad.<domain>`. You delegate it
  to the DNS listener (`-dns-listen`). From outside, the listener gives the DC names and the public
  names the public address (`-dns-dc-addr`); other hosts get their world address. Like every reply,
  an answer takes at least the floor (`-floor`, 750 ms by default). A resolver that gives up sooner
  asks again.
- **The records to publish.** `-dns-records -public-ip ADDR` prints a BIND zone file for your DNS
  provider: the site's names, MX (fill in your mail host), SPF, DMARC, and the AD zone's delegation
  with its glue. Given the deployment's listener flags, it lists the delegation only when they serve
  DNS (`-dns-listen`), and a comment names the services and ports they serve.
- **The registry of revealed hosts.** A generated host enters the zone only once the maze has given
  it to a real adversary. After that it resolves for everyone. The registry is kept in `dns-hosts`
  beside the seed file. Self-tests and replays add nothing to it. Other names get NXDOMAIN, zone
  transfers and names outside the zone get REFUSED.
- **Reverse zones.** Whether the DCs hold reverse zones (PTR records) is a seeded choice of the
  persona (`dns.reverse`), made in about two of three deployments. Without them, PTR queries get
  REFUSED.

### Dropped payloads

Files an attacker writes over SSH, uploads to the web site or copies over SMB are inspected when
written. They are never run. The inspection runs in the sandbox, is bounded and is fuzzed. It
records the ELF or PE architecture, interpreter, needed libraries and indicators (hosts, URLs,
`IP:port`). Telemetry logs `payload_drop` (programs, and archives uploaded or copied over SMB) and
`payload_run` with the path, SHA-256 and size, never the bytes. An uploaded binary is served back as zero bytes of the same size.

- **Script text.** A PowerShell (`.ps1`, `.psm1`, `.psd1`), batch (`.bat`, `.cmd`), VBScript
  (`.vbs`), JScript (`.js`, `.jse`), Windows Script File (`.wsf`) or HTA (`.hta`) file is read when
  written, with the layers encoded in its text (base64, PowerShell's `-EncodedCommand`, a deflated
  stage). Of a `#!` script only those layers are read, as `payload_drop` already reads its text. The
  URLs, host names and addresses found become IOCs as a dropped program's, with the script's
  SHA-256 as their note. Each script read is logged as `script_drop`: `host`, `path`, `sha256` and
  `size` of the whole text, `script` (the extension, or `#!`), `urls`, `hosts` and `ips` found,
  `layers` (decoded layers read), `attack`, and `truncated` when the text is longer than what was
  read. Its decoded layers are logged as `payload_decoded` (api `script`). The script's type gives
  an ATT&CK technique (trigger `script.drop`): T1059.001 PowerShell, T1059.003 batch, T1059.005
  VBScript, T1059.007 JScript, the languages a `.wsf` names, T1218.005 HTA. Its text gives the
  techniques of a command line (batch, PowerShell) or of code (the others), such as a download
  (T1105). The first 256 KiB of the text and 256 KiB of its layers are read, at most 16 indicators
  of a kind and 16 scripts of one write or run. Not read: text that was not kept (binaries, uploads
  and SMB writes over 64 KiB), text with a NUL byte, and an exact copy of a file the host holds
  (the world's own scripts, an earlier drop that was read). A copy of another file the session
  wrote (a `.txt` copied to a `.ps1`) is read. Nothing in a script is run, fetched or resolved.
- **Implant behaviour.** An unknown program acts like an implant on a filtered network. In the
  foreground it hangs, then gives up within Dmax. In the background (`&`, `nohup`, `start /b`) it
  returns at once. It shows in `ps`, `top`, `tasklist` and `Get-Process`, `ss` shows its SYN-SENT
  socket, and `kill` stops it.
- **Model answers on Windows.** With the [model fallback](#the-model-fallback) on, running an
  unknown Windows program, and a call into a NemesIIS-loaded assembly (a late-bound call such as
  `CallByName` on an object it made, a method's `Invoke`, a type's `InvokeMember`), go to the
  model once a session. The model gets the facts the inspection kept (size, PE machine, .NET or
  native, built with Go, a miner, a matched tool profile, the endpoints, URLs and host names in its
  strings; never the bytes or the hash; every string JSON-quoted) and the command line or the call
  with its arguments, as JSON data; the files a command names are given as JSON strings too. A
  command line that reads like such a unit stays a command. Its answer is what the
  program prints (to the console, a cmd redirect or a `Start-Process -RedirectStandardOutput`
  file) or what the call returns, or a throw (the page's 500). The answer for a program, a call or
  a PowerShell script may also write up to 4 text files of 4 KiB in folders the account can write,
  checked as output is. The cached answer keeps them, and each run that uses it writes them again,
  so a file deleted since is back. With no answer, the implant behaviour above applies and a call
  gives Nothing. `Start-Process` makes its `-RedirectStandardOutput` and `-RedirectStandardError`
  files also with no model, empty when no answer gives the output, as PowerShell makes them. A form
  it does not emulate (a parameter it does not know, `-WhatIf`, or `-Confirm` set) sends the script
  to the model; with no answer the script gets PowerShell's antivirus (AMSI) block, as every
  uncovered script does. This is a fidelity change: Start-Process used to ignore those parameters
  and make no redirect file. Start-Process fails only when the program itself cannot start (not
  found, blocked by AppLocker, not for this machine). What the program prints, its errors too, goes
  to its own window (not shown), to the console with `-NoNewWindow`, or to the redirect files, and
  its exit code is not the cmdlet's: `Start-Process cmd -ArgumentList '/c nosuch.exe'` prints
  nothing.
- **Real errors.** A wrong-architecture ELF, a missing library, a bad interpreter or a Windows
  program on Linux fails with the error the real system prints.
- **Tool profiles.** Known tools are recognised by hash, a marker string or name, and answered
  from a profile: linpeas, LinEnum, pspy, chisel, ligolo-ng, socat, PwnKit, Dirty Pipe and Baron
  Samedit. Client modes fail as the egress profile says; listen modes show LISTEN in `ss`.
- **noexec and AppLocker.** A Linux host with `noexec_tmp: true` mounts `/tmp`, `/var/tmp` and
  `/dev/shm` noexec. A Windows host with `applocker: true` enforces the AppLocker default rules.
  Brindlewood sets the first on its database host and the second on its DC and file server.

### The model fallback

The shells cover most commands. For the rest, an optional model fallback asks a language model. It
is off unless `-model-url` is set or the status page turns it on (On the status page, below). The
key comes from `LABREA_MODEL_KEY` (or the status page), and the client can reach only the configured
host. `-model-api` (unset: `LABREA_MODEL_API`) chooses the API:

- `chat`, the default: the OpenAI-compatible `/chat/completions` API, so most providers, gateways
  and local servers work. Amazon Bedrock serves it too:
  [deploy/ec2.md, Model fallback on Bedrock](deploy/ec2.md#model-fallback-on-bedrock-optional) sets
  up a low-cost open model there with a Bedrock API key. The request carries
  `max_completion_tokens` (hidden reasoning included). Reasoning blocks at the start of the reply's
  text (`<reasoning>...</reasoning>`, `<think>...</think>`) are removed. A reply cut at the limit
  (`finish_reason` `length`), filtered (`content_filter`) or with no text after the reasoning gives
  no answer, but its tokens count. The key goes as `Authorization: Bearer`.
- `messages`: Anthropic's Messages API (`/messages` under the base URL, `anthropic-version:
  2023-06-01`), for Anthropic (`-model-url https://api.anthropic.com/v1`) and for Claude on Amazon
  Bedrock's `bedrock-mantle` endpoint with a Bedrock API key
  ([deploy/ec2.md, Choose the model](deploy/ec2.md#1-choose-the-model)). The
  system text goes in `system`, the request carries `max_tokens` (thinking included), and the
  reply's text blocks are the answer. The tokens counted are the input, output and cached input
  tokens. A reply with no text (thinking that used all the tokens), a refusal (`stop_reason`
  `refusal`, also one with some text) or a reply cut short (`max_tokens`,
  `model_context_window_exceeded`) gives no answer, but its tokens count. The key goes as
  `x-api-key`.

The token limit is 600 for a command and 2000 for a Windows PowerShell script, a dropped program or
an assembly call, whose answer may also write files. A call that gives no answer for one of the
reasons above may be asked once more by a later request, as after a timeout.

`-model-key-header NAME` sends the key in another header, as is (Azure OpenAI's `api-key`); a NAME
that is not a header name stops the start. `-model-key-header bearer` sends it as
`Authorization: Bearer` in either API, which is how Bedrock API keys are sent. Neither request
carries `temperature`, since current models reject any but their default. `-model-body` adds or
overrides fields, as a JSON object, and `null` removes one:

- `{"reasoning_effort":"none"}` turns a model's reasoning off where the model allows it, such as
  NVIDIA Nemotron Nano 3 30B, so all the tokens go to the answer. `{"reasoning_effort":"low"}` keeps
  the reasoning of a model that always reasons, such as gpt-oss, inside the token limit. The table in
  [deploy/ec2.md, Choose the model](deploy/ec2.md#1-choose-the-model) gives the body for each
  Bedrock model it lists.
- `{"temperature":0}` for a model that still accepts it.
- `{"max_completion_tokens":null,"max_tokens":600}` for a server that knows only `max_tokens` and
  rejects unknown fields. A number for `max_tokens` or `max_completion_tokens` is the least a call
  sends, not a cap: a call whose own limit is larger sends its own, so a Windows script still gets
  2000. A larger number raises the limit of every call.
- `{"thinking":{"type":"disabled"}}` (messages) turns thinking off on a Claude model that allows it,
  such as Claude Haiku 5.5, so all the tokens go to the answer. Claude Sonnet 5.5 refuses `disabled`
  and takes `{"thinking":{"type":"between_tools"}}` instead. Both work only at `high` effort or
  lower. A model that always thinks, such as Claude Opus 5.5, refuses both: give it
  `{"output_config":{"effort":"low"}}`.

Under systemd, put the JSON in `LABREA_MODEL_BODY='...'` on its own line of
`/etc/labrea/labrea.conf`: systemd splits `$LABREA_FLAGS` at whitespace and removes its quotes,
the JSON's own among them.

`-model-url` is the base URL. A URL that already ends with the API's path, as a provider's docs give
the full endpoint (`.../v1/chat/completions`, or `.../v1/messages` with `messages`), is used
without that path, so a call never goes to `.../chat/completions/chat/completions`. The start log
names the model, the base URL, the API and where the key goes, never the key:
`shell model fallback on: M at URL (chat API, key in Authorization: Bearer)`. The status page
shows the model's host, name and API.

On a host set up by `install.sh`, La Brea makes no DNS queries and reaches only the addresses that
the firewall allows (`deploy/nftables.conf`). A model host name works only when `/etc/hosts` gives
it such an address. A provider's public API works when you pin its addresses in `/etc/hosts` and
allow them in `/etc/nftables.conf` and the security group, but its addresses can change. Use
Bedrock through a VPC endpoint at a fixed private address
([deploy/ec2.md, Model fallback on Bedrock](deploy/ec2.md#model-fallback-on-bedrock-optional)), or
a gateway at a fixed address.

**On the status page.** The Model fallback card (Settings view) sets the same settings while La Brea runs:
the provider URL, the model, the API, the auth method (Bearer token, the `x-api-key` header, the
`api-key` header, another header, or no key), the API key, and the extra request fields (the JSON
of `-model-body`). Save and use puts them in use at once, for every request after it, in place of
the model flags. With `-seed-file`, La Brea keeps them in `model.json` beside the seed file, mode
0600, the key in clear (as `LABREA_MODEL_KEY` is in `/etc/labrea/secrets.env`), so they stay after
a restart and an upgrade. The start log then says
`shell model fallback on: M at URL (chat API, key in Authorization: Bearer), as saved on the admin page (PATH)`,
or `shell model fallback off: turned off on the admin page (PATH)`. With the model flags set too,
it first says `model flags not in use: M at URL (...); the settings saved on the admin page apply`.
Without `-seed-file` they stay until the next restart, and the page says so. A `model.json` that
La Brea cannot read gives a warning in the start log, and the flags apply.

The page never shows the key again: leave the key field empty to keep the key in use. It is kept
only for the same scheme, host and port, so a key never goes to a server it was not entered for,
nor over plain HTTP when it was entered for HTTPS. A URL pasted as the full endpoint is saved as
the base URL. Test makes one call
with the settings in the form and shows the reply or the error. When La Brea cannot get the
address of the URL's host, or cannot connect to it, the page first says why and what to change
(the firewall, `/etc/hosts`, the security group), then shows the error. It changes nothing, and it is not
counted in an adversary's budget. Turn off stops the fallback, also after a restart. Use the start
flags removes `model.json`, and the flags apply again. The firewall must still let La Brea reach
the URL's host (`deploy/nftables.conf`). Each change and test logs a `model_settings` event with
its `action`. Save and test add `host`, `model`, `api` and `key_in` (where the key goes, never the
key), and test adds `ok`, `tokens` and `err`. A request the page refuses logs nothing.

`GET /api/model` with the admin token gives the settings without the key (`key_set` says if one is
set). `POST /api/model` with JSON changes them: `{"action":"save", "url": ..., "model": ...,
"api": "chat", "key_header": "bearer", "key": ..., "body": "{\"reasoning_effort\":\"none\"}"}`
(`body` is the JSON object as a string, as `-model-body` takes it; an empty `key` keeps the key in
use for the same scheme, host and port, and `"no_key": true` sends none), `{"action":"test", ...}`
with the same fields (its reply has `ok`, `reply`, `tokens`, `err`, and `hint` when La Brea could not
get the host's address or connect to it), `{"action":"off"}` and `{"action":"flags"}`.

The model runs outside the sandbox. The engine reports the commands it did not cover, the core asks
the model, checks the answer, caches it in the session and runs the request again. An answer is
dropped if it is not the JSON asked for, or if it contradicts the world: an IPv4 address, host name,
account, home folder, persona path, process name, file owner or `key=value` line of a file the
command names that the world does not hold. Addresses every host prints (loopback, link-local,
multicast, netmasks) and version numbers such as `WALinuxAgent-2.11.1.12` are not taken for world
addresses. A Windows answer, and each file it writes, is also dropped if:

- a line names an address outside the world, or a host name the unit or the program's strings give,
  and does not say the connection failed. Every connection out of the network fails, so `connected
  to`, a download or a beacon is dropped, and a timeout, a refusal or a name that does not resolve is
  kept.
- it shows an ESTABLISHED row that is not one of the host's connections (the ones `netstat` shows,
  which the model is told). Each end, as an address or a host name with a port number or a service
  name, is resolved, and the two ends must be one connection. A row with one unknown end, or an IPv6
  end, is dropped.
- it shows a password hash, a Kerberos ticket, a NetNTLM response or a secret value (`password=`,
  `access_token:` and the like) the records do not hold. A file's hash is not a password hash: a hex
  word on a line that names MD5 or SHA and no credential (NTLM, LM, NT, an AES or RC4 key, a pwdump
  row), or below or next to one as `certutil -hashfile` and `Get-FileHash` print it, is kept. A value
  that names no secret is kept too: `(null)`, `(empty)`, `None`, `True`, `NT AUTHORITY\SYSTEM`, and
  for a `token:` a number, a handle (`0x00000A1C`) or anything under 8 characters, as a potato tool
  prints them.
- a file it writes has a name NTFS cannot hold: a control character, one of `<>:"|?*` or a device
  name such as `CON`.

Control characters, C1 too, are removed from every answer. The working directory and the names and
contents of files, which an attacker can set, are JSON-quoted in the prompt, so none adds a line to
it. A cached Windows answer that shows the request's own connection shows the connection of the
request that uses it. Windows answers are kept per account: the prompt names the account and its
rights, so a unit the app pool's run got an answer for is asked again when an administrator runs it
over WinRM, and SYSTEM (PsExec) sees neither. The model's text never becomes shared world data, a
process or an account change: in a session it can only become the content of the files a Windows
answer writes. One request makes at most 3 model calls for its own commands, and the pages a
shell's fetch gets from a site (`curl`, `Invoke-WebRequest` to a web shell or a maze host's tool)
at most 3 more between them. Each session gets 40 calls and 80k tokens. Past that, or with the fallback off, an uncovered command
prints `sh: 1: X: not found`.

Answers are shared between sessions and kept across restarts in `answers.jsonl` beside
`-seed-file`. A session gets the first accepted answer of another session only when the model was
given the same unit and the same records, byte for byte: the same host, account, working directory,
users, processes, peers and file contents. Only the clock line, and on Windows the client end of the
request's connection, are left out. An answer that shows the clock (the time or date of now, a Unix
time, an uptime or a load average, or the output of a command that reads the clock, such as `date`
or `Get-Date`) is never shared or saved, and a session asks for it again when its own copy is more
than a minute old. A shared answer costs no model call and nothing from the session's calls, even
when its budget is spent. Before a session uses it, the session's own checks run on it again: when
they refuse it, the session asks the model itself and the answer stays for the other sessions. The
files a shared answer makes get the time at which the session ran the command. A session that
changed the host, or that a maze led its own way, has other records and so gets its own answers.
As a second guard, an answer stays in its own session when the unit or the answer holds the
visitor's address, a secret issued to anyone, a maze host it was led to, or a file it wrote on that
host. One request waits at most the time of 3 model calls (60 s) in all, for its
own calls and for the calls of other sessions it waits for; after that it takes only answers already
kept. The file holds a hash of each prompt, not the prompt. At most 20000 answers (32 MiB) are kept;
the least recently used goes first.

### The sandbox

The parsing engines (SQL, the shells, the protocol parsers, file inspection, injected code, Vite,
Drupal, Kubernetes) run in a pool of child processes. A child is the same binary, re-executed with a
clean environment. Before it reads any input it sets resource limits and a seccomp filter: no
sockets, no exec, no file writes. The parent refuses to use the pool if a self-check shows the
filter is not working, and plug-ins that need it are then refused. `-crash-dir` keeps each input
that crashed, hung or panicked an engine, for triage and as fuzz seeds: at most 1000 files of at
most 256 KiB (250 MiB); in a longer input each string over 4 KiB is replaced by its length and
sha256. A request to an engine is at most 64 MiB: its size is counted before it is built, and a
longer one is refused. The requests being built and sent take at most 192 MiB of memory at once;
past that a request waits, then fails as busy. A reply over 16 MiB is an error. Each parser
package has Go fuzz targets (`go test -fuzz`).

### Telemetry

- **Events.** One JSON object per line, to `-telemetry` (default stdout). Events include
  `adversary_new`, `adversary_detected`, `stage`, `link`, `request`, `cred_tried`, `cred_issued`,
  `cred_set`, `lure_used`, `ssh_cmd`, `ssh_forward`, `sql`, `webshell`, `upload`, `payload_drop`, `payload_run`,
  `script_drop`, `key_planted`, `maze`, `listener`, `dns_query`, `dns_limit`, `accept_error`, `ioc`, `ioc_dropped`, `attack`, `cluster_link`,
  `cluster_shared`, `tracker_load`, `seep_reject`, `model`, `model_shared`, `world_load`, `world_evict`, `world_enter`,
  `world_error`, `whitelist` (an operator's change on the status page), `model_settings` (an
  operator's change or test of the model settings on the status page), `otx_checked`, `zero_day`
  and `otx_settings` (the [0-Day check](#the-0-day-check)), and the plug-ins' `vite`,
  `drupal`, `vmdir`, `node`, `mcp`, `nemesiis` and `down` (vite and node). The bullets below give their fields. Events from
  a world inside the maze carry its `world` ID. `request` carries the client's User-Agent (`ua`, cut at 512 bytes),
  its fingerprint (`fp`), `delay_ms`, and `module`, the plug-in and module that answered
  (`vcenter-vmdir/sdk`; none for the site's own pages and 404s). An HTTP/1.x request also carries
  its header order: `hdr_order`, the header names as sent, in wire order, joined by `,` (at most 99
  names of 64 bytes each, cut at 1 KiB), and `hdr_fp`, La Brea's own fingerprint of it,
  `hf1_<method>_<count>_<cookie><referer>_<hash>`: the method in lower case (letters and digits
  only, at most 8), the number of header names (two digits), `c` when a Cookie header is present
  and `r` when a Referer header is present (`-` for none), and the first 12 hex characters of the
  SHA-256 of the lower-case names joined by `,`. Cookie and Referer stay in the hash. `ua_mismatch`
  is set when the User-Agent claims Chrome, Edge, Firefox or Safari (as the feed's browser test
  reads it) but the headers cannot come from that browser: its reasons, joined by `,`:
  `host_not_first` (HTTP/1.1 only; these browsers send Host first), `no_accept`,
  `no_accept_encoding` and `no_accept_language` (these browsers send all three on every request).
  The rules are kept conservative: they do not ask for `sec-ch-ua` or `Sec-Fetch-*`, which browsers
  leave out over plain HTTP, and a request with `Upgrade` (a WebSocket), `Via`, `Forwarded` or
  `X-Forwarded-For` (a proxy can add or reorder headers) is not checked. HTTP/2 requests, requests
  with no header lines and servers without La Brea's request rewriter (plug-in HTTP services other
  than the IIS site, Vite and Node, and WinRM) get none of these fields. A request that no module handled (a
  404, a POST to a page) also carries its body: `body_len` (`declared`, -1 if unknown, and `read`),
  `body_sha256` of the bytes read, `body_truncated`, and `body`, cleaned and cut at 2 KiB. At most
  8 KiB is read. A body declared larger than 256 KiB is not read. An API module that answers a POST
  with its recorded reply (`POST /sdk`) logs the first 512 bytes of the body in the same fields. A
  logged body can hold credentials in clear text. The `vite` and `node` events of their 404s carry
  the same, with 64 KiB read, and so do the `mcp` events of POSTs the MCP server refuses. A body
  that is not UTF-8 also gets `body_b64`: its first 12 KiB as base64. `vite`, `node` and `mcp`
  events are logged after the reply's hold, with `ua`, `fp`, `hdr_fp`, `hdr_order`, `ua_mismatch`
  (as `request` events have them) and `delay_ms`; `node` and `mcp` events
  also have `dropped: true` when the hold gave up and no reply went out. The URLs and addresses in the query and the body
  become IOCs, also those of every POST to the MCP server. The stage does not change. A request to
  the IIS site that posts back `__VIEWSTATE` (in a POST's urlencoded form, a multipart form the page
  reads, or a GET's query, as ASP.NET reads a postback) carries `viewstate`: `len`, the value's
  length, and `mac_valid`, whether its MAC is good for that page under the session's machine key.
  That is the key the session had when the request came: a logon in the same request that merges
  the session into another one (a secret issued to that one) does not change it. The value is never
  decrypted or read. A value that runs past the part of the body read (8 KiB of
  a POST to a page) has `cut: true` and no `mac_valid`. Credentials an attacker tries are logged
  in plaintext, in `cred_tried` and the protocol events (`vcenter_logon`, `listener`), as
  `user` and `password`, cleaned of control characters and cut at 256 bytes. A logon that a guess
  passed has `guessed: true`. An NT hash an attacker passes is logged as `nt_hash`. All passwords
  are logged in clear: guesses, the fake secrets La Brea issued (`cred_issued`, `secret`), lure
  kit passwords (`lure_used`, `secret`, and `cred_tried`) and the passwords an attacker sets in a
  Linux shell (`cred_set`: `user`, `password`, `method` (`chpasswd`, `passwd`, `useradd` or
  `usermod`) and `host`; a `chpasswd -e` line, `useradd -p` or `usermod -p` gives `hash` in place
  of `password`; on a host of a world inside the maze it has that world's `world`). `cred_set`
  logs the password or hash whole, not cut, at most 64 per command line. This helps you make IOCs. These user
  names, passwords and secrets never go into the threat intelligence feed (STIX/TAXII).
- **Sensor, ports, CVEs and AS.** With `-sensor NAME`, every event has `sensor`. `request` has
  `src_port`, the client's port (`ip` is its address), and `dst_ip` and `dst_port`, the address and
  port of the listener the request came in on (none for a request forwarded through an SSH
  session, and none of the three for a seep request: its app sends no client port, and the seep
  listener is not where the client sent it). The events of a request that exploited a plug-in's product (`request`, `vite`, `node`,
  `mcp`, `vmdir`) carry the module's CVE ids in `cve`, a list, when the trigger shows T1190 (the
  module's `cve`, Plug-in anatomy); a page or probe of the product carries none. With `-asn-db`,
  the events that open a session or connection carry the client address's `asn` (the AS number),
  `as_name` and `country` (each when the table has it): `adversary_new`, each `request`, a
  `listener` event of phase `connect` (RDP, SMB, LDAP) and the SSH listener's `ok` or `failed`
  result (one per SSH connection). Other events do not repeat them, and the plug-in engines' events
  (`vite`, `node`, `mcp`, `vmdir`) have none: their adversary's `adversary_new` has the AS of its
  first address. The status page's adversaries have `asn`, `as_name` and `country` of their first
  address too. For a seep adversary that is the address its site attests (an IPv6 one by its /64).
  The AS data comes from the table on disk: no address is looked up online for it.
- **Model calls.** Each call to the [model fallback](#the-model-fallback) logs `model` with `unit`
  (the command, script or call asked about), `tokens`, `accepted` (the answer passed the checks) and
  `err` (no answer: a timeout, an HTTP error, a refusal or a reply cut at its token limit). A
  dropped Windows program's run or an assembly call
  also has `kind` (`program` or `assembly`), and its `unit` is `program: ` or `assembly: ` and the
  facts as JSON. An answer that makes files has `created` (their count) and `files` (the files it
  writes, without folders). `model_shared` logs a session that got an answer another session's
  call made, with `adversary`, `unit` and `kind` as in `model`: it cost no call. The `uncovered`
  lists of the shell events (`webshell`, `nemesiis`,
  `winrm_command` and the others) show units the same way: no unit is logged with the NUL
  character that marks it inside La Brea, which JSON stores such as PostgreSQL jsonb refuse.
- **Canaries.** `cred_issued` of a canary's secret has `canary`, the canary's name. `lure_used` of a
  canary has `canary: true` and `lure`, the canary's name, and is logged once per owner and secret.
  It has `used_by` when another session used the secret before its owner did; when the owner used
  it first, a later use by another session logs only `link`, with no `used_by`. It has
  `orphan: true` when no live session held the secret (a sealed canary after a restart or the idle
  sweep), and `operator: true` for an operator session's use. A secret is issued when the session is shown it: a page, a command's output, a file read
  over SMB or WinRM, a Vite payload's reply. Secrets that a session only uses are issued then, with
  `via: use`.
- **Planted keys and persistence.** `key_planted` is logged when a shell write puts an SSH key in
  an account's `authorized_keys` (see Credentials): `adversary`, `host`, `user` (the account the
  file is for; none when no account's home holds it), `path`, `key` (the SHA-256 fingerprint, as
  `ssh-keygen -l` prints it), `key_type`, `key_comment` (cut at 256 bytes; none when empty) and
  `pinned` (whether the writer holds the key's pin: false for an account with no login shell and
  when another adversary planted the key first). It is logged at a writer's first write of a key
  to an account, then at most once in each 72 hours from the last logged write, however often the
  writer writes the key again (for the planter, each write moves the pin's time). A write after the
  planter's removal of the key ends its pin is logged again, and so is the next write after a
  restart. An RSA key sshd would refuse for its size is not logged. A write of a Linux file that
  persistence uses records its ATT&CK technique (an `attack` event with trigger `persist.write`,
  plugin `core` and service `shell`): T1098.004 for `.ssh/authorized_keys` and
  `.ssh/authorized_keys2`; T1543.002 for a `.service` file under `/etc/systemd`, `/lib/systemd` or
  `/usr/lib/systemd` (`system` or `user`), or under `~/.config/systemd/user`; T1546.004 for
  `.bashrc`, `.bash_profile`, `.bash_login`, `.bash_logout`, `.profile`, `.zshrc`, `.zprofile`,
  `.zshenv`, `/etc/profile`, `/etc/bash.bashrc`, `/etc/zshrc`, `/etc/zsh/zshrc` and
  `/etc/profile.d/*`; T1053.003 for `/etc/crontab`, the files in `/etc/cron.d` and
  `/etc/cron.hourly` (daily, weekly, monthly), and `/var/spool/cron`. A read or a removal records
  none.
- **Feed records.** What the threat intelligence feed records is logged too. `ioc` is logged the
  first time an observable is recorded for an adversary: `adversary`, `kind` (`ip`, `ua`, `ssh`,
  `hassh`, `file`, `url`, `domain`, `addr`, `wallet`, the cluster kinds `payload_sha256`,
  `rdp_cookie` and `ja4`, `hdr_fp`, the planted key kinds `ssh_key` and `ssh_key_comment`, and
  `targets`, described below), `value` (cut at 512 bytes), `service`, and `feed`, whether the
  feed reports it at that time, with the stage and the logins, lures and payloads its adversaries
  have so far. An adversary's first request is often a page view: its address shows `feed: false`,
  and the feed reports it later, when the adversary goes past recon (no new `ioc` event is logged
  then). `attack` is logged the first time an adversary
  shows an ATT&CK technique (its first 32): `adversary`, `technique`, `name`, `tactics`, `trigger`,
  `plugin` and `service`. Both are logged once per adversary and value or technique, so a busy
  scanner does not flood the log, and both carry `world` inside the maze. The store's bounds apply to
  `ioc` too: a value is recorded, and logged, for its first 32 adversaries only, and a client network
  (a /24, an IPv6 /48) adds at most 256 new addresses, 32 User-Agents, 64 attack request hashes,
  and 16 each of SSH client strings, HASSH values, RDP cookies, JA4s and header fingerprints; past these, nothing more is
  logged for them. One adversary adds at most 16 planted key fingerprints and 16 key comments. `ioc_dropped` counts the new values a full share
  left out: `adversary`, `kind`, `src` (the client network, or the adversary for what a payload
  holds), `service` and `dropped`, logged at the 1st, 2nd, 4th, 8th... drop of that kind and source.
  A payload's text, or a `#!` script, with more than 3 bare IPv4 addresses (no port), more than 3 of
  them public or none, holds a list of targets, such as a scan task: its bare addresses are recorded
  only where the text connects to them (a URL's host, or
  after `curl`, `wget`, `nc`, `ssh`, `telnet`, `Invoke-WebRequest`, `WebClient`, `-h` or `--host`),
  and, for a text, the list is one `ioc` event of kind `targets`: `value` (the SHA-256 of the sorted list), `count`,
  `sample` (its first 8 addresses), `note` (the text's SHA-256) and `feed: false`, once per adversary
  and list. A text with 1 to 3 public bare addresses among local ones and netmasks (a config) has its
  public ones recorded, its others not. Public here leaves out private, shared (100.64.0.0/10),
  link-local and reserved space, and netmasks. An ELF or PE program's bare addresses are all
  recorded, up to 16. Addresses with a port (a URL's, `IP:port`) have a share of their own, so a list cannot
  crowd them out. A login attempt's HASSH is recorded
  (kind `hassh`) only when it names a tool: not when the identification line is an SSH library's
  or scanner's (Go, paramiko, libssh, JSch, AsyncSSH and others), not when the HASSH is one of
  the listed Go x/crypto defaults (the IOC-25 sprayer's and the vendored version's, whatever line the
  client sends; another x/crypto version's or another library's default HASSH under a custom line is
  recorded), and not for a mainstream OpenSSH or
  PuTTY build unless the client has `version_mismatch`. An RDP cookie (kind `rdp_cookie`) and the
  JA4 of its client (kind `ja4`) are recorded only for a cookie that is not common (not empty,
  `administrator` or its cut form `administr`, `admin`, `user`, `test`, `guest` or `root`) and that
  does not name the world. A header fingerprint (kind `hdr_fp`) is recorded only when it is rare:
  the request has at least 4 header names, has `ua_mismatch`, and its order is not one of the listed
  HTTP library defaults (Go net/http, curl, Python requests and urllib, Wget, Java). The
  events of a trigger
  that shows techniques (`request`, `vite`, `node`, `mcp`, `vmdir`, `drupal`, `cloud`, `world_enter`) carry
  their IDs in `attack`; the other plug-in events (`webshell`, `k8s`, `sql`...) are side records of
  a `request`, which carries them. Add `ioc` or `attack` to `-webhook-events` to have them posted.
- **DNS events.** `dns_query` carries the query's `id`, `class`, `opcode`, `rd`, `cd`
  and `ad`, its EDNS fields (`edns`, `edns_ver`, `udp_size`, `do`, `ecs`, `cookie`, `nsid`,
  `edns_opts`), `transport` (`udp` or `tcp`) and `qsize`, and the reply's `rcode` (16 is BADVERS),
  `answers`, `rsize` and `tc`. `ecs` is the EDNS Client Subnet that a public resolver sends: the end
  client's network, not the resolver's. On UDP, `dns_query` is logged only for replies sent in full.
  It is logged once the reply has left, and `delay_ms` is the time from the query to the reply (the
  hold included). A refused UDP query (a name outside the zones, a transfer) has no `adversary`: its
  source can be spoofed, so it makes none.
  `dns_limit` sums, at most once a minute, the UDP queries that got TC=1 or no reply, and why:
  `replies` and `bytes` sent in full, `slipped`, `dropped`, `by_source`, `by_rate`, `by_bytes`,
  `by_slots`, `by_queue`, `by_parse` (datagrams that are not a query), `sources`, and `top` (at
  most 5 addresses, with their counts). Its `top`
  addresses can be spoofed: they are reflection targets, not attackers. It has no `adversary`.
- **Listener events.** A `listener` event has `service` and `ip`. On the AD protocols, the
  protocol step it records is in `phase`:
  - RDP: `connect`, `tls`, `negotiate`, `logon`, `credssp_creds`, `client_info`,
    `credssp_binding_mismatch` and `closed`. `negotiate` is the client's NTLM negotiate message
    (`credssp` version, `spnego`, `ntlm_flags` in hex). `closed` is a connection that ended after
    its TLS step but before a logon: `after` (`tls` or `negotiate`), `reason` (`eof`, `timeout`,
    `reset`, `bad_message`, `unsupported` or `too_many`) and `dur_ms` from the start of the TLS
    handshake. `tls`, `negotiate` and `closed` move no stage and make no `cloud` record; `connect`
    (stage 0) makes no `cloud` record either.
  - SMB: `connect`, `logon`, `tree_connect`, `share_enum`, `user_enum`, `sid_lookup`, `psexec`,
    `psexec_command`, `hive_save`, `service_create` and `service_start`.
  - LDAP: `connect` and `bind`.
  - Kerberos: `as_req`, `tgs_req` and `as_rep_roast`.
  - WinRM: `request` (an authentication scheme the listener does not take, such as Basic, with its
    user and password) and `logon`.

  A step that checks credentials has `result` (`ok` or why it failed). RDP's `tls` step has the
  client's `ja4`, `sni`, `alpn`, `tls_version` and `cipher`, and its logon events have `ja4` too.
  An RDP NTLM `logon` whose password La Brea recovered has `password` (in clear) and `password_src`:
  `blank`, `user` (the user name in some case), `issued`, `lure` or `common`. For a secret issued
  for another account, `issued_realm` and `issued_user` name that account. A `cred_tried` with
  realm `rdp` follows, with the same fields. With no match the logon has `netntlmv2`, the response
  in hashcat's NetNTLMv2 form (mode 5600: `user::domain:challenge:NTProofStr:blob`).
  `crack_skipped` is `busy` (past 120 tries a minute, or 20 from one address; the line is still
  logged) or `size` (a response longer than 2048 bytes; no line).
  A step that holds its reply (an SMB, Kerberos, LDAP or RDP logon, an SMB `tree_connect`, a
  golden ticket's `tgs_req`, an `ldap_search`, an RDP session's Client Info) is logged after the
  hold, with the hold in `delay_ms`. WinRM's logon events have the request's `ua` and `fp`. The
  `cloud` record of an AD step carries the step's `ua`, `fp` (`tls:<ja4>` on RDP) and `delay_ms`
  where it has them. The `cloud` records of a shell run are logged after its reply's hold, with the
  `delay_ms` of the event that reports the run, and its `ua` and `fp` where it has them: a web
  shell, SQL injection, NemesIIS injection, maze web tool or WinRM command (the `request` event's),
  a `vite`, `node` or `mcp` request (that event's), and an SSH command (`delay_ms` only: SSH has no
  User-Agent or fingerprint).
  The SSH and PostgreSQL events have no `phase`; their `result` names the step (see the SSH bullet
  below). Three results are not about a session:
  - `tls_failed`: a TLS handshake failed, on any TLS listener or on RDP. `reason` is one of
    `plain_http`, `sslv2`, `not_tls`, `version`, `cipher`, `alpn`, `client_alert`, `timeout`,
    `reset`, `closed`, `closed_after_hello` or `handshake`. It also has `err` and `dur_ms`, and, when
    a client hello came, `ja4`, `sni`, `alpn`, `versions` and `ciphers_n`.
  - `tls_only`: an HTTP listener's connection completed its handshake and closed with no request
    (a certificate grabber). It has `ja4`, `sni`, `alpn`, `tls_version` and `dur_ms`.
  - `bad_request`: an HTTP listener refused a request before any page saw it. `reason` is one of
    `missing_host`, `malformed_host`, `invalid_header`, `invalid_url`, `too_large`, `malformed`,
    `bad_version`, `bad_transfer_encoding`, `binary` (a first byte that cannot start a method),
    `options_star` or `other`. `reply` is `httpsys` (the web site sent HTTP.sys's error page) or
    `closed`. It also has `status` (the code Go would have sent) and `line` (the request line, cut at
    256 bytes, or the first 16 bytes in hex for `binary`).

  These three make no adversary, so scanners do not add to the adversary counts. Only an RDP
  `tls_failed` names one: the adversary its `connect` made. Each is logged once per address, service
  and reason in 10 minutes. A `tls_failed` or `tls_only` has `suppressed`, the number of the same
  events held back since the last one logged, when that is not 0.

  `accept_error` reports a listener's accept or read errors (`listener`, `err`, `count`,
  `wait_ms`), at most once a minute per listener. The listener keeps trying.
- **SSH listener events.** The SSH listener's `listener` events carry more fields. A connection that
  ends before a logon has `result` `failed` with `reason`, `stage`, `bytes_in`, `dur_ms` and
  `banner_sent` (whether the server's identification line went out to a client still there: the
  floor holds it, and a client whose end of stream or reset waits in the socket when the floor ends
  never saw it, so it is false; a client that only half-closed counts as gone too), `banner_ms`
  (from the connection to the banner, when sent) and,
  when known, `err` (x/crypto's error, cut at 256 bytes), `client` (the identification line),
  `hassh`, `hassh_algorithms` (cut at 2 KiB) and `tries`. `reason` is `no_data` (no byte),
  `no_version` (no valid identification line), `bad_version` (SSH 1), `closed_after_version`,
  `kex_failed` (for example no common algorithm), `closed_in_kex` (a host key scan),
  `closed_after_kex`, `no_auth` (only the list of methods was asked for), `auth_failed` (passwords or
  keys refused) or `timeout`. `stage` is the last step the client reached: `connect`, `version`,
  `kexinit`, `newkeys` or `auth`. `hassh` is the client's HASSH: the MD5 of the key exchange, cipher,
  MAC and compression lists of its KEXINIT, client to server. `hassh_algorithms` is that string. For
  SSH, `cred_tried` also has `client` and `hassh`, the `publickey` result (a key offered, with its
  fingerprint in `key`) has `client` and `hassh`, and the `ok` result has `hassh`. The `ok` result of
  a logon with a planted key (see Credentials) also has `method: publickey`, `key` (its SHA-256
  fingerprint), `key_type`, `key_comment` (when not empty) and `key_planted: true`; it is logged once,
  after the client signed with the key, with the connection's own adversary ID (it joins the
  planter's cluster, see `cluster_link`).
  These events (the `failed` result too) have
  `version_mismatch: true` when the client claims OpenSSH 8.5 or later but offers no sntrup761 or
  mlkem768 key exchange, or offers a CBC or arcfour cipher: a tool that gives a false version. `cred_tried` has `honeypot_check: true` for a honeypot check: a
  refused try from an address that logged on in the last 60 s, with a made-up account (`hk` and 10
  lowercase letters or digits) or a made-up password (not a common password: 10 to 64 letters and
  digits with an uppercase letter, a lowercase letter and a digit, or 12 to 64 letters only whose
  case changes at least 4 times and not as CamelCase words). It records T1497.001 and stage 3.
- **SSH commands.** `ssh_cmd` has `adversary`, `host`, `user`, `cmd` (cut at 4 KiB), `exit`,
  `uncovered`, `targets`, `out_bytes` and `class`. `missing` lists the paths under `/proc`, `/sys`
  and `/etc` that found no file (reads by `cat`, `grep` and others, `ls`, `stat`, the file tests of
  `test` and `[`, `readlink`, `realpath` and a `find` start path): what a checker looked for that the
  host does not have. It holds at
  most 32 paths, each cut at 256 bytes. `class` is `ssh.cmd` for any command (stage 2, T1059.004),
  `ssh.discover` for `uname`, `id`, `hostname` and reads under `/proc` or `/etc` (stage 3, T1082 and
  T1033), and `ssh.sandbox` for `/proc/1/exe`, `boot_id` and a search of files (`grep -r`,
  `find -exec grep`, `xargs grep`) for a fixed rare string (stage 3, T1497.001). The techniques the
  command text shows (as for payloads) are recorded too; `attack` events come before `ssh_cmd`.
- **Clusters, operator and saved state.** Every event with `adversary` carries `cluster_id`, the
  cluster the adversary is in (its own ID when it is in no other). Every event of an operator
  adversary, and every event of no adversary whose `ip` is an operator address, carries
  `operator: true`. A `request` (and a `vite` or `node` request) that made a payload template
  carries it as `tpl` (32 hex characters). `cluster_link` is logged when two clusters join:
  `adversary` (whose signal or link caused it), `cluster_id` (the cluster that stays), `merged_cluster`
  (the one that joined it), `rule` (`ip`, `fp`, `ja4`, `tpl`, `payload`, `ssh`, `rdp`, `hdr`, `sshkey` or `cred`) and `size`. `cluster_shared`
  is logged when a value stops joining: `adversary`, `rule`, `key` (the address for `ip`, a hash for
  the others), `links` and, for `ip`, `ja4s`. `tracker_load` is logged at start: `path`,
  `adversaries`, `clusters`, `signals`, `expired`, `skipped`, `truncated`, `bytes`, `saved` and
  `moved_aside` when the file could not be read.
- **NemesIIS events.** The `nemesiis` event of a request with a body (any method) carries
  `body_len` (`declared`, -1 if unsized, and `read`), `body_sha256` of the bytes read,
  `body_truncated`, `body_kind` (`kind`, `arch`, `dotnet`) for a program, and `body` for text
  (tasks, forms), cleaned and cut at 16 KiB. `logged_truncated` is true exactly when the logged
  `body` does not hold all the body read. A program sent as base64 text, as the whole body, a
  multipart form part or an urlencoded form field, is decoded (at most 4 a request) and listed in
  `decoded`: `source` (`body` or `form:<name>`), `size`, `sha256` of the decoded bytes, `kind`, `arch` and `dotnet`. Each one
  is a hostile file IOC with the note `pe <arch>`, as a loaded program is. A program whose text
  runs to the end of a body cut short (`body_truncated`) is a part of one: it has `truncated: true`
  and is no file IOC, nor is a raw program body cut so; the addresses in its strings still are. In `body` the base64 of
  a program shows as `[program sha256:<hash>]`, and a body that is only that base64 has no `body`.
  At most the site's `maxRequestLength` is read (its web.config's, 4096 KB when it sets none, 10 MiB
  at most). A longer body gets ASP.NET's 500, with `error` `Maximum request length exceeded.`, and
  nothing the code did is kept. A body declared over 30000000 bytes gets IIS's 404.13 first (the
  not-found page, `error` `404.13`, the declared length only): nothing is read and no code runs.
  `form_skipped` (`over_limit`, `read_cap` or `cut`) says an urlencoded
  body did not fill `Request.Form`. `error` (a failed build, the limit above, or the message of an
  exception the code did not catch) keeps 4 KiB. The bytes are never logged or kept. `loads`
  lists the code's `Assembly.Load` calls: `source` (`body` or `code`), `size`, `sha256`, `kind`,
  `dotnet`, `ok`, and `cache` (the `HttpRuntime.Cache` key) for bytes an earlier request stored.
  The commands the code runs give `cloud` records for their domain and cloud calls, and
  `cred_tried` for the passwords they type, as a web shell's commands do.
  Code that loads an assembly and also runs a command (in either order) fires the
  command's trigger (`nemesiis.command`, `nemesiis.discover` or `nemesiis.lateral`), not
  `nemesiis.loader`: `loads` still lists the loads, and T1620 is still recorded. `inputs` maps each
  request value the code read (`header:x-k`, `query:c`, `form:d`, `cookie:k`, or `param:x` when
  `Request("x")` found it nowhere) to its value, cleaned and cut at 512 bytes, in clear. `invokes`
  lists the calls the code made on a loaded assembly or on what it made (`call`, `sha256`); none of
  them runs. `recycled: true` says the session's app pool had recycled before the request; it is on
  the request's first event only, the `nemesiis` event (a 404 too) or an `engine_error`. A request
  lists at most 64 distinct `uncovered` units (128 KiB in all, each cut at 4 KiB), 256 distinct
  `targets` (each cut at 256 bytes), 256 process events (`edr`, 512 KiB of text) and 64 program
  runs; `dropped` counts what it left out.
- **Export.** `-export-url` sends every event to a collector as batched NDJSON, with the bearer token
  in `LABREA_EXPORT_TOKEN`.
- **Webhook.** `-webhook-url` posts selected events (`-webhook-events`, default `adversary_detected`)
  as raw JSON, chat text, a PagerDuty alert or a Teams card (`-webhook-format`). The token is in
  `LABREA_WEBHOOK_TOKEN`. With `LABREA_WEBHOOK_SECRET`, each POST carries `X-Labrea-Timestamp` and
  `X-Labrea-Signature: sha256=` HMAC-SHA256 of `timestamp.body`.
- **Spool.** `-telemetry-spool DIR` keeps batches the receiver refused and resends them every 30 s.
  Queues never hold up a reply.
- **Status page.** `-admin-listen ADDR` with `LABREA_ADMIN_TOKEN` (16 characters or more) serves the
  operator's page in six views, picked from the menu or the address's hash: Overview (`#overview`:
  the summary, the map, how far the adversaries got by stage, the adversary table, event counts and
  the last 200 events), Map (`#map`), an adversary's page (`#adv/ID`), Networks (`#networks`) and
  System (`#system`: listeners, every plug-in in `-plugins` with whether it serves, is off or was
  refused at start, saved state, the outbound sinks with the feed push, the
  whitelist and the lookup keys) and Settings (`#settings`, see
  [status page settings](#status-page-settings)). It follows the system's light or dark theme; the
  Theme button picks one, and the browser keeps it. The page loads nothing from anywhere else: no fonts, scripts or
  map tiles. The map shows the company as an attacker meets it, from the internet inward: the company's services (coloured
  where a tarpit listener opens them to the internet, plain where they are reached only from inside),
  its own servers by subnet (with the cluster and the Azure tenant), the maze's generated hosts by role
  and tier (1 ordinary to 4 child domain controllers) and, with the worlds plug-in, the other
  companies inside the maze (a selector shows each one and whether it is loaded). It is La Brea's
  own world, not geography. Each place shows how many adversaries are there now; the table's
  filters apply. Click a place, or its button under the map, to list who is there. Each adversary shows its addresses, stage, where it is (the host or service it
  last touched, and the company inside the maze), the last command it ran and how long La Brea
  slowed it down. Group by cluster, Hide whitelisted, Hide scanners and Hide operator are on by
  default; switch them off to see every adversary. Group by address and Group by cluster exclude
  each other. Click a column header in any table on the page to sort by that column, and click it
  again to reverse the order: numbers by value, times by time, addresses by address (IPv4 before
  IPv6), stage by stage order and text without regard to case; empty cells go last. The sort stays
  across the 5 s refresh, and the browser keeps each table's sort in its local storage. With a
  grouping on, the rows sort inside each group and the groups follow their first row.
  A Clusters tile counts the clusters. The tiles marked "last 6 h" (Tracked adversaries, 0-Day
  adversaries, Clusters, Model calls and Time slowed), the stage bars, the map and Networks count
  only the adversaries in the table: those seen in the last 6 hours. Events logged and the event
  counts show the time counting began. An adversary in a cluster of more than one shows
  a Cluster chip, and an operator adversary an Operator chip; the operator's events show as one line
  under the event counts, and its adversaries and events show only when Hide operator is off. Saved
  state says when the tracker was last saved to `tracker.jsonl`, how many adversaries it holds and
  how many live pins the last save left out.
  Internet scanning services such as Shodan and Censys are
  labelled: by the ranges Censys, Modat, Driftnet and Palo Alto Xpanse publish (`scanners.txt`), by
  reverse DNS that is the service's and resolves back to the address (Shodan, Shadowserver,
  BinaryEdge, ONYPHE, LeakIX and more), or, once an adversary is opened, by SANS ISC's lists. A
  scanner's User-Agent alone shows only as a claim. Opening one rings where it is now on the map,
  until another is opened. Its page lists its facts, its last 5 actions (newest first), the
  credentials it tried and its time. Where La Brea answered, an action also shows the start of its
  reply, such as an HTTP status and page or a command's output. The credentials show in clear, as
  tried passwords are IOCs:
  the latest 64 per adversary, each once per service, user and secret, with how often it was tried
  and whether it was accepted. In its time: engaged is first to last
  contact, idle time included; slowed down is the time La Brea's delays actually made it wait, not
  the run time of its own commands such as a `sleep` (a web client that hangs up early is credited
  less, but a pause on ssh, SMB, LDAP, Kerberos and the other raw protocols is credited in full even
  if the client leaves during it; waits on parallel requests add up, so it can be more than the
  engaged time); held open is the wall-clock time it had at least one request or connection held
  (when two adversaries turn out to be one, time both held at once counts once, as far back as
  each one's last 16 stretches); holds is how many requests and messages were held. Its Path
  draws where it has been: up to 32 places in the order it reached them (the first and the 31
  latest), the moves between them where La Brea knows them, how deep into the maze, and in which
  company. Its facts give each address's reverse DNS, and its lookup tabs look the address up in
  WHOIS over RDAP, IPinfo, Shodan InternetDB, SANS ISC, AlienVault OTX and VirusTotal, each only
  once you pick its tab. Your browser makes those lookups, straight to each service, not La Brea.
  La Brea makes one lookup itself, and only with an OTX API key set: the
  [0-Day check](#the-0-day-check) of each new adversary's first address. A 0-Day adversary has a
  ◆ 0-Day badge in the table and on its page. IPinfo labels a VPN, proxy, Tor, relay, hosting or
  residential proxy address (with the service's name) only with a token from a paid plan (Core says
  only whether it is anonymous, Plus adds the kind and name, Max residential proxies); without a
  token, or with a free one, it gives the AS and country. GreyNoise and AbuseIPDB turn away lookups
  from other web pages, so their tabs only link to their own page for the address. The IPinfo, OTX
  and VirusTotal keys you enter stay in the browser and go only to their own service. With
  `-asn-db`, Networks counts the adversaries by the AS of each address, with its name and country.
  Paths, last actions, credentials tried, the time totals, clusters and the event counts are saved
  with the tracker (`tracker.jsonl`); the recent events restart from zero. The page and the API
  stop showing an adversary's when the
  idle sweep drops it (the memory its path and last actions use is freed later, once La Brea keeps
  32768 adversaries' paths). The **whitelist** (a button on each adversary, or any address or
  CIDR) takes addresses out of the threat intelligence feed, which withdraws what it reported from
  them. It is kept in `iocs.json` beside `-seed-file`. The tarpit still serves and logs
  whitelisted addresses as before. `GET /api/status` with
  `Authorization: Bearer` gives the page's data as JSON (`shipped` lists the plug-ins in `-plugins`
  with `name`, `about` and `state`: `serving`, `refused` with `why`, or `off`; `?adv=ID` adds that adversary's `path` and
  `creds`; with `-asn-db`, `asn` gives each listed address's `as`, `name` and `country` (a seep
  address, `SITE/ADDR`, by the address its site attests, a shared prefix by its first address);
  `operator_counts`, `operator_nets` and `tracker_store` give the operator's event counts, the
  operator addresses and the saved state, whose `pins_dropped` counts the live cluster and key
  pins the last save left out; `counts` and `operator_counts` count from `counts_since` (RFC 3339);
  `adversary_window_s` is how long the tracker keeps an idle adversary, in seconds; `otx` gives the
  state of the 0-Day check; each adversary has
  `cluster_id`, `cluster_size`, `cluster_rules` and `operator`, with the 0-Day check `zero_day`
  and `otx` (The 0-Day check), and with `-asn-db` the `asn`, `as_name` and `country` of its
  first address (Telemetry)),
  `GET /api/world` the map's places, and `POST /api/whitelist` with
  `{"entry": "198.51.100.7", "on": true}` edits the whitelist. Settings has `GET /api/settings`,
  `POST /api/settings` with `{"settings": {"floor": "1s"}}` (every setting that is to differ from
  the command line's at the next start), `POST /api/lure` with
  `{"name": "shop", "host": "backoffice.example.com"}` (the kit as a zip) and `POST /api/restart`
  with `{}`. Its **Model fallback** card sets the model's provider URL, model, API, auth method and
  key while La Brea runs (The model fallback, On the status page), also as `GET` and
  `POST /api/model`. Its **0-Day check** card sets the OTX API key (The 0-Day check), also as
  `GET` and `POST /api/otx`. Its **404 seep** card lists the seep sites with their last health check, also
  as `GET /api/seep`, and downloads the app package, `GET /api/seep/package`
  ([the 404 seep](#the-404-seep-1)). With seep off (`on` false), the card says to set
  `-seep-listen` in the Settings view's Seep group and restart. With seep on, the card edits the
  sites: `GET /api/seep/sites` gives the sites file's lines (`sites`: `site`, `name`, `gen`,
  `profile`, `addrs`, `domains`, `dedicated`, `mode`, `kit`, and `allow`, the security group
  commands), the file (`file`), whether La Brea can write it (`writable`, and `why` when not), the
  endpoint new kits name (`endpoint`) and the port (`port`). `POST /api/seep/sites` with
  `{"action": "add", "name": "shop", "profile": "quiet", "addrs": "198.51.100.7", "domains":
  "shop.example.com", "dedicated": false, "mode": "on"}` adds a site; `change` takes `site` (its
  `NAME@GEN`) in place of `name`, and `remove` and `generation` take `site` alone. The answer is
  the `GET` answer with `done`, the `NAME@GEN` the change is about. `GET /api/seep/kit?site=NAME@GEN`
  downloads a site's kit; the log names the site and the client, never the kit. Every POST takes
  JSON only. It is plain HTTP: keep it on loopback
  or a management address. La Brea refuses an admin IP that a tarpit listener is bound to. It only
  warns when the listeners or the admin page listen on every address.

#### Status page settings

The status page's Settings view changes these flags without editing `labrea.conf` or
`compose.yaml`: `-floor`,
`-worlds-max`, `-enable-plugins`, `-ssh-host`, `-phone`, `-domain-tld`, `-dns-zone`, `-feed-tlp`,
`-feed-ignore`, `-operator-nets`, `-webhook-events`, `-webhook-format`, `-lures`, and in the
Seep group `-seep-listen` and `-seep-endpoint` ([the 404 seep](#the-404-seep)); its Model
fallback card sets the model, at once (see [the model fallback](#the-model-fallback)), and its
0-Day check card sets the OTX API key, at once (see [the 0-Day check](#the-0-day-check)). A change is saved in `settings.json` beside
`-seed-file` (without `-seed-file` nothing is saved) and takes effect at the next start, over the
command line's value; the start log lists each one. The page's Restart button ends La Brea, which
saves its state as on SIGTERM; systemd (`install.sh`) or Docker (`restart: unless-stopped`) starts
it again. Run another way, the page has no Restart button. A restart drops the connections La Brea
holds. If a start with a change does not finish, the start after drops the change, runs with the
settings before it and says so on the page. The offline modes (`-lure`, `-identity`,
`-public-plan` and the others) use the settings in effect, never those waiting for a restart.

Listener addresses, TLS files, paths (`-persona`, `-plugins`, `-telemetry`, `-seep-sites` and the
others) and the outbound URLs (`-export-url`, `-webhook-url`, `-model-url`, `-feed-push-url`,
`-otx-url`)
change only on the command line: they open ports, write files, or would send the tokens of
`secrets.env` to another host. The view lists their values. The seep listener is the one listener
that is a setting: it is private, as the security group lets only each seep site's egress address
reach it, and the seep gate gives any other peer no byte. The page refuses a `-seep-listen` that is
not `IP:PORT`, whose port is in the public pool or used by another listener on the same address or
on every address, or that is on the status page's address. If its address cannot be opened, the
start fails before it finishes, so the start after drops it. Delete `settings.json` to go back to
the command line's flags.

Under Docker, `settings.json` is on the `state` volume (`/var/lib/labrea`, beside `deploy_seed`), so
it outlasts a restart, `docker compose up -d` with a changed `compose.yaml`, and `down` then `up`;
`down -v` deletes it with the seed. A saved setting still wins over a value you later change in
`command:`; press Use it on the setting, or delete the file, to go back to `command:`. A
failed start's reason is in `docker compose logs labrea`.

The view also makes a lure kit and downloads it as a zip, the same kit `-lure` writes, for the
flags La Brea runs with now (see [the lure kit](#the-lure-kit)). It needs `LABREA_LURE_KEY` and
`-seed-file`. Accept its credentials, checked by default, adds the kit to `-lures` for the next
start.

The view's 404 seep card downloads the app package of the 404 seep and lists each seep site with its
profile, its state, its addresses and its app's last health check. With seep on, it adds, changes
and removes sites, makes a new generation of one, downloads each site's kit and shows the security
group commands each site needs, with no restart (see [the 404 seep](#the-404-seep)).

### Threat intelligence feed (STIX 2.1 / TAXII 2.1)

La Brea turns what attackers bring into a STIX 2.1 feed your threat intelligence platform can pull.
The listeners feed an in-process store: per observable its first and last sighting, count,
services, the adversaries that used it and their highest stage. With `-seed-file` the store is kept
in `iocs.json` beside it (rewritten atomically within 30 s of a change, and at shutdown). Without
it, the store lives in memory. Self-tests and `-replay` add nothing.

A store that an older La Brea wrote is cleaned once when it loads, and `cleaned` in `iocs.json` names
the cleanups done (a new store starts with all of them done). No manual step is needed:

- `victim-lists`: the bare addresses taken from one payload text or `#!` script that held more than 3
  of them (a list of targets, see Feed records under Telemetry): all of them, or, for a text with 1
  to 3 public ones, the ones that are not public.
- `url-paths`: URLs with a path that a store from before the origin-only rule holds. They were kept
  without the filters that path URLs now pass.
- `ad-probe`: adversaries that an older version put at stage 1 for a bare connection to an Active
  Directory listener (`ad.probe`, now `ad.connect` at stage 0) go back to stage 0: stage 1 with no
  login, lure, payload or ATT&CK technique, named only by addresses seen on RDP, SMB, LDAP or
  Kerberos. Their addresses take the highest stage of their other adversaries.
- `operator`: what only the operator's addresses (`-operator-nets` and the defaults it adds) sent,
  which an older version recorded as adversaries: those addresses, the adversaries only they name,
  and the entries only those adversaries used. An entry they shared with others keeps the others,
  their highest stage, and its hostile flag only if one of them tried a login, lure or payload. This
  one runs at start, once the operator's addresses are known, and only if there are some.

What is reported, only for hostile adversaries (past recon, or one that tried a login on any
listener, used a lure or dropped a payload):

- **Source addresses**, IPv4 and IPv6, with their autonomous system and hosting provider when
  `-asn-db` is set. An address indicator expires 30 days after it was last seen.
- **Unusual User-Agents.** Attack tools (the token list in `internal/core/feed-ua.txt`), malformed
  strings, and strings that are not a mainstream browser's and that only hostile clients sent. A
  browser's string is never reported on its own: scanners spoof them. An empty string is never
  reported. A scripting client's or library's string (`python-requests`, `undici`, `curl/`) is no
  indicator: legitimate tools send it too. It goes out as context, a `software` object (its `name`
  is the string) in the grouping of the hostile adversaries that sent it.
- **SSH client strings** other than mainstream OpenSSH and PuTTY builds, as `software:name`. STIX has
  no SSH object, and the string names the client's software.
- **SHA-256 of dropped programs** (ELF, PE, `#!` scripts, web shells, uploaded archives) and of
  what runs them. Not every text file, and not a copy of a file the host already holds, nor a host's
  own script run where it lies.
- **URLs, domains and `IP:port`** read from dropped programs, at confidence 15 with type `unknown`,
  described as attacker-controlled and unverified: the program never ran, and they may be decoys. A
  URL is recorded as its origin (scheme, host and port) and, when it has a path, as the URL without
  its user name, password, query and fragment (`http://203.0.113.80/ps/ball_b64.ps1`): those are free
  text and may hold what the attacker read. A URL that holds a secret issued to any session (as
  written or percent-encoded), or a path URL that names one of the world's hosts or addresses, is not recorded. Well-known infrastructure (`internal/core/feed-benign.txt`: code
  and package hosts, public resolvers, address checks) is never reported from a program. .NET type
  names (`System.Net`, `ASP.NET`: a name that starts with `System.`, `Microsoft.`, `ASP.` or
  `Windows.`) and the parts of a Windows path (a name next to a backslash) are not host names. A UNC
  host (`\\host\share`) is.
- **Cryptocurrency wallets** read from dropped programs and exploit payloads: Monero (95 characters
  from 4 or 8, 106 for an integrated address), Bitcoin (from 1 or 3 with a correct checksum, and
  `bc1` segwit addresses) and Ethereum (`0x` and 40 hex digits, only next to a mining pool or stratum
  setting). The pattern is `[cryptocurrency-wallet:value = '...']`, the type OpenCTI uses (STIX 2.1
  has no wallet object). A wallet next to a mining pool or stratum setting is a miner's payout
  address: it makes the adversary hostile and is reported at confidence 50 (`malicious-activity`).
  Other wallets are reported at confidence 15 (`unknown`).
- **Attack requests** (`payload_sha256`): the payload rule's SHA-256 of a request that holds an
  encoded run of 512 or more characters (its target, a line feed, then its body), as
  `[artifact:hashes.'SHA-256' = '...']` at confidence 60 (`malicious-activity`).
- **Client fingerprints** that link clusters (see Adversaries, stages and linked sessions): a
  tool's HASSH (`hassh`, confidence 50), an RDP cookie that is not common (`rdp_cookie`, cut at 256
  bytes) and the JA4 of the RDP client that sent it (`ja4`), confidence 40 each, and an HTTP header
  fingerprint (`hdr_fp`, confidence 30), all `anomalous-activity`. STIX 2.1 has no SSH, JA4, RDP or
  header-order object, so each is a custom property of
  `software` (STIX 2.1 section 11.1), as the SSH client string is `software:name`:
  `[software:x_labrea_hassh = '...']`, `[software:x_labrea_ja4 = '...']`,
  `[software:x_labrea_rdp_cookie = '...']`, `[software:x_labrea_hdr_fp = '...']`. Only rare values
  are recorded (see the `ioc` events under Telemetry), and the feed checks again: a listed library
  default HASSH, a common cookie, a cookie that names the world (a host, the domain, or an account
  name, whole or cut to 9 characters as mstsc cuts it) and a header fingerprint not in the `hf1`
  form are not reported.
- **Planted SSH keys**: the SHA-256 fingerprint of a key an attacker wrote to an account's
  `authorized_keys` (`ssh_key`, confidence 80), and its comment when not empty (`ssh_key_comment`,
  confidence 40, not when it names the world or holds an issued secret), both
  `malicious-activity`, as custom properties of `software` in the same way:
  `[software:x_labrea_ssh_key = 'SHA256:...']`, `[software:x_labrea_ssh_key_comment = '...']`. No
  key material goes into the feed.

Each is an indicator with a sighting (first seen, last seen, count, this sensor). Indicators expire:
addresses 30 days after they were last seen, hashes and client strings a year. Each cluster of
adversaries gets one grouping (context `suspicious-activity`), which lists what its hostile
adversaries used; an adversary in no cluster gets its own grouping, as before. When two clusters
join, the younger cluster's grouping is withdrawn (revoked) and its objects go into the older one's.
Operator traffic is never reported. Each MITRE ATT&CK technique a
reported adversary showed (the plug-ins map their triggers to techniques, see Plug-in anatomy) is
an `attack-pattern` with its ATT&CK ID, link and tactics (`kill_chain_phases`), and each of the
adversary's indicators `indicates` it (a `relationship`); both are in its grouping. An adversary
with no indicator reported shows none of its techniques: there is nothing to link them to. An
attack-pattern, once sent, stays; a relationship is revoked with its indicator. Each CVE a reported
adversary exploited (the `cve` of the module whose T1190 trigger answered it, up to 16 an
adversary) is a `vulnerability`: its `name` is the CVE id, with the external reference
`source_name` `cve` and `external_id` the id. Each of the adversary's indicators is `related-to`
it (STIX 2.1 defines no relationship from an indicator to a vulnerability), and both are in its
grouping. A vulnerability stays once sent, as an attack-pattern does. The feed holds at
most 30,000 relationships: past that, the adversaries first seen last get none, though their
groupings still list the attack-patterns and vulnerabilities. Object IDs are stable for the
deployment, so a re-export updates objects instead of duplicating them. Address and AS objects use
STIX's own deterministic IDs. What leaves the feed (an address you then ignore, an adversary merged
into another, an old entry dropped from the store) is sent again with `revoked: true`. The
producer is an `identity` named `La Brea sensor`, or `La Brea sensor NAME` with `-sensor NAME`; its
ID does not change with the name. Changing `-feed-tlp`, `-asn-db` or `-sensor` sends every object
again as a new version.

An address indicator has the custom property `x_labrea_lure` when an adversary that came in through
a lure showed the address. Its value is a sorted list: `credential` (the adversary used a credential
that it got through a lure: from a lure kit, or the back-office account in a 404 seep bait file) and
`seep` (the adversary is a client of a 404 seep site; see The lure kit and The 404 seep). A
credential that an adversary finds inside La Brea's own fake hosts does not count, also when it is
the account from a bait file: that adversary came in by scanning La Brea, not through a lure. The feed never names the seep site. Other
indicators and other objects do not have the property, and operator traffic never sets it. When the
value changes, the indicator goes out again as a new version. The AWS WAF integration
(`integrations/aws-waf/`) uses it: by default it blocks only the addresses that have it. A lure
login made before the upgrade to a release with this property does not count.

An address indicator has the custom property `x_labrea_zero_day`, with the value `true`, when an
adversary that showed the address is 0-Day: at the adversary's first contact, OTX had its first
address in no pulse (see [the 0-Day check](#the-0-day-check)). Only the adversary's own addresses
get it, not the addresses found in its payloads. Other indicators and other objects do not have the
property. When it is added, the indicator goes out again as a new version, so TAXII clients and
`-feed-push-url` get it. A later OTX pulse does not remove it. A link of the adversary into one
that is not 0-Day removes it, also in a new version. The feed reports only hostile
adversaries, so a 0-Day adversary that is still at recon has no indicator yet.

One client network (a /24, or an IPv6 /48) can add only so many entries of each kind, so a client
flooding the tarpit with made-up user agents or programs does not push out the rest.

Never reported: private, loopback, link-local, multicast, documentation, shared, benchmarking and
other reserved ranges; the world's own addresses and names, and those of each world inside the maze
(its crumbs' host and account names once it is described, all its hosts' and accounts' names once
it loads); the ranges internet scanning services
publish (`internal/core/scanners.txt`, the list the status page labels them by); internet research
scanners that name themselves in their User-Agent (the `research` tokens in
`internal/core/feed-ua.txt`: Censys, Palo Alto Xpanse, Modat, Infrawatch...) when that is all an
adversary sent and it tried no login, lure or payload, and their strings in any case; anything in
`-feed-ignore` or on the status page's whitelist, the
`-public-ip` and `-dns-dc-addr` addresses and those the tarpit's listeners are bound to; any value
that holds one of these addresses or a single address of `-feed-ignore` or the operator's (a
scanner's SSH banner `MGLNDD_<address>_22`, a script that names its target), which is not even
recorded, and is dropped from the store at start (a client address stays in the store, never
reported, so that the feed still knows the source); anything only those sources sent; passwords, password hashes, issued fake credentials, world or persona data,
and tracker IDs. Behind NAT (an EC2 Elastic IP) the tarpit does not know its public address from its
interfaces: give it with `-public-ip` (`install.sh` writes it from a public `LABREA_DNS_ADDR`, whether
the plan serves DNS or not), and add any name you point at it (a lure host) to `-feed-ignore`, or
attackers' scripts that name their target put your sensor in the feed. The sensor's own addresses
are kept before `-feed-ignore`'s single addresses, of which the first 64 in all are checked in values.

- **AS and hosting provider.** `-asn-db FILE` reads iptoasn.com's table (`ip2asn-combined.tsv.gz`
  for IPv4 and IPv6, or `ip2asn-v4.tsv.gz`), plain or gzipped, from https://iptoasn.com. It is read
  from disk at start, and the start log shows `ASN table FILE: <n> ranges`. La Brea makes no whois,
  RDAP or DNS lookups. The table also gives the AS scope of the `tpl` and `rdp` cluster rules, and
  the `asn`, `as_name` and `country` of events (Telemetry). It is optional: without it, the feed
  and the events have no AS data and those rules link within one /16. The tarpit has
  no egress, so you download the table on your machine and ship it in the package (Deploy, AWS EC2,
  The ASN table). Download it again about once a month and upgrade.
- **TLP.** `-feed-tlp` sets the marking on every object. The default is `white`: anyone may share
  the feed without restriction, so every address, user agent and hash in it can end up in public
  blocklists. Set `amber` (or stricter) if the feed should not say where your sensors are or what
  they saw. `white` (TLP 2.0 calls it `clear`; both names work), `green`, `amber` and `red` use the
  TLP marking definitions built into STIX 2.1. Every STIX 2.1 tool knows their fixed IDs (OpenCTI
  gives its TLP 2.0 markings the same ones, MISP maps them to its `tlp:` tags).
  `amber+strict` exists only in TLP 2.0, so it uses the OASIS TLP 2.0 extension's marking, which
  OpenCTI and MISP also read.
- **TAXII 2.1.** With `LABREA_FEED_TOKEN` (16 characters or more), the status page's listener
  (`-admin-listen`) also serves a read-only TAXII 2.1 server: discovery at `/taxii2/`, one API root
  at `/taxii2/feed/`, and one collection, whose ID is fixed for the deployment's seed and printed at
  start. Objects take `added_after`, `limit` (at most 1000, with `next`), `match[type]` and
  `match[id]`; the manifest and single objects are served too. The token goes in
  `Authorization: Bearer`, or as the password of HTTP Basic with any user name. The status page's
  token does not open the feed, nor the other way round. Without `LABREA_FEED_TOKEN` the feed's paths
  do not exist. They are never served on a tarpit listener.
- **One bundle.** `GET /stix/bundle.json` on the same listener, with the same token, returns the
  whole feed as `application/stix+json;version=2.1`. `labrea -seed-file FILE -feed-export OUT` writes
  it offline from the stored `iocs.json` and exits.
- **OpenCTI.** Data, Ingestion, TAXII feeds: URL `http://<admin address>:9090/taxii2/feed/`, version
  2.1, the collection ID from the start-up log, and authentication Bearer with the token (or Basic,
  with any user and the token as password). OpenCTI resumes with `X-TAXII-Date-Added-Last`.
- **Push to your own collection.** `-feed-push-url https://<host>/<api-root>/collections/<id>/`
  sends the feed to a TAXII 2.1 collection you can write to. It checks the API root and that the
  collection says `can_write`, then posts new and changed objects every minute, in envelopes under
  the server's `max_content_length`. When it has sent nothing for 15 minutes, it reads the
  collection (a GET, no objects), so the server can tell a quiet feed from a push that stopped.
  The credentials come from `LABREA_FEED_PUSH_TOKEN` (Bearer) or
  `LABREA_FEED_PUSH_USER` and `LABREA_FEED_PUSH_PASSWORD` (Basic), never the URL. What it sent is
  kept in `iocs.json`, so a restart sends only what changed. A failed push is tried again with a
  backoff up to 30 minutes, and the status page shows the push's health. Objects the server refuses
  are logged and tried again when they change or at the next start. Plain `http://` works only to a
  loopback address. Allow the collection's host in the egress firewall, as for `-export-url`.
- **MISP** has no TAXII 2.1 poller of its own. Post the bundle to its STIX 2 import on a timer:
  `curl -sf -H "Authorization: Bearer $LABREA_FEED_TOKEN" http://<admin address>:9090/stix/bundle.json |
  curl -sf -H "Authorization: $MISP_KEY" -H "Content-Type: application/json" --data-binary @-
  https://<misp>/events/upload_stix/2`. Each post makes a new event.

The feed is plain HTTP, like the status page. Keep it on the management address, and put a TLS
proxy in front if the platform pulling it is not on that network.

### The 0-Day check

With an AlienVault OTX API key, La Brea looks up each new adversary in OTX, once. When OTX has the
adversary's first address in no pulse, OTX did not know the address, and La Brea marks the adversary
as 0-Day. The status page shows 0-Day adversaries, and the feed marks their addresses with
`x_labrea_zero_day` (Threat intelligence feed). Without a key the check is off, and La Brea sends
nothing to OTX. This is the one lookup that La Brea makes itself. The lookup tabs on an adversary's
page run in your browser (Telemetry, Status page).

- **The key.** Set `LABREA_OTX_KEY`, or enter the key in the 0-Day check card of the status page's
  Settings view. On a host set up by `install.sh`, put `LABREA_OTX_KEY=<key>` in
  `/etc/labrea/secrets.env` and restart; `install.sh` writes that line too when it runs with
  `LABREA_OTX_KEY` set. Under Docker, set it in the shell or in `.env`. A key has letters, digits,
  `.`, `_` and `-` only, at most 256 characters. A bad `LABREA_OTX_KEY` stops the start. Save and
  use on the card applies at once, and the saved key wins over `LABREA_OTX_KEY`. With `-seed-file`,
  La Brea keeps the card's setting in `otx.json` beside the seed file (`/var/lib/labrea/otx.json` on
  a host set up by `install.sh`), mode 0600, the key in clear (as `secrets.env` keeps
  `LABREA_OTX_KEY`), so it stays after a restart and an upgrade. Without `-seed-file` it stays until
  the next restart. The page never shows the key, only whether one is set and where it comes from:
  leave the key field empty to keep the saved key. Turn off stops the check, also when
  `LABREA_OTX_KEY` is set and after a restart. Forget the saved setting removes `otx.json`, and
  `LABREA_OTX_KEY` applies again if it is set. The start log says whether the check is on and where
  the key comes from, never the key: `0-Day check on: the first address of each new adversary goes
  to OTX at otx.alienvault.com (key from $LABREA_OTX_KEY)`.
- **What goes to OTX.** One request for each new adversary:
  `GET /api/v1/indicators/IPv4/<address>/general` (`IPv6` for an IPv6 address) on `-otx-url`, with
  the key in the `X-OTX-API-KEY` header. OTX gets the adversary's first address, and the key tells
  OTX which account made the request. Nothing else about the adversary goes to OTX.
- **What is looked up.** Only the first address of a new adversary. Later addresses of the same
  adversary, and the adversaries that a restart loads, are not looked up. There is no lookup for
  operator traffic, for an address the feed never reports (private, reserved and documentation
  ranges, the sensor's own addresses, `-feed-ignore`, the whitelist and the scanning services'
  ranges; see Never reported, under Threat intelligence feed), for a first contact over DNS or
  Kerberos (a UDP source address can be forged), or for a 404 seep client that is known only by a
  network (an IPv6 /64, a shared /24 or /48). A seep client's IPv4 address that its site attests is
  looked up. Adversaries that came while the check was off are not looked up when a key is set
  later. A result applies for 1 hour to other new adversaries from the same address, so one address
  that makes many adversaries costs one request. When La Brea links two adversaries into one, the
  adversary that stays keeps its own check and mark. The check of the other one is dropped: its
  first address is a later address of the adversary that stays.
- **The result.** The result is `pulse_info.count` in an HTTP 200 reply. 0 makes the adversary
  0-Day, and more than 0 means that OTX knew the address. The mark does not change after that: it
  records what OTX knew when La Brea first saw the adversary, so a later pulse does not remove it.
  Any other reply (another HTTP status, a timeout, a reply with no `pulse_info.count`) is an error.
  An error never makes an adversary 0-Day. A failed lookup is tried again after 1 minute, then after
  a wait that doubles each time, up to 6 hours. After 24 hours of failures, the check of that
  adversary stops in the state `error`. A 429 or 503 reply stops all lookups for the time in its
  `Retry-After` (at most 6 hours), or for 1 minute without one. A refused key (401 or 403) is an
  error as the others are.
- **Rate and state.** One worker makes the lookups, at most one each second. At most 1024
  adversaries wait in its queue. Past that, an adversary stays pending, the card counts it, and a
  scan each minute queues it later. The state of each adversary's check (`pending`, `seen`, `unseen`
  or `error`, the pulse count and the time of the check) is kept with the feed's store in
  `iocs.json`, so it stays after a restart, and the pending lookups continue. The store keeps at
  most 20,000 adversaries and drops those that are not hostile first, so a 0-Day adversary that is
  still at recon can lose its mark there.
- **On the status page.** A 0-Day adversary has a ◆ 0-Day badge in the adversary table and on its
  page. Its facts give the OTX result: no pulses when La Brea first saw it, with the time of the
  check; the number of pulses; or that the check is pending or failed. The 0-Day adversaries tile
  counts them, Only 0-Day shows them alone in the table, and on the map a red number with ◆ marks a
  place that has 0-Day adversaries. The 0-Day check card (Settings) shows whether the check is on,
  where the key comes from, the lookups done and pending, the errors and the last error. The card's
  key is not the key of the OTX tab on an adversary's page: your browser makes that tab's lookup,
  with the key under System, Lookup keys.
- **Telemetry.** `otx_checked` when a lookup ends: `adversary`, `addr`, `result` (`seen`, `unseen`
  or `error`) and `pulses`; `cached: true` when the result came from another adversary's lookup of
  the address; for an error, `tries`, `err`, and `retry_at` or `final: true`. `zero_day` when an
  adversary becomes 0-Day: `adversary` and `addr`. `otx_settings` for each change on the status
  page: `action`, `on` and `source`. No event holds the key.
- **Egress.** La Brea must reach `otx.alienvault.com` on TCP 443. Its client connects only to the
  host of `-otx-url` (default `https://otx.alienvault.com`; `https`, or plain `http` to a loopback
  address only), uses no proxy and follows no redirect. A host set up by `install.sh` makes no DNS
  queries, and its firewall drops new outbound traffic: pin the host's addresses in `/etc/hosts`,
  and allow them in the firewall file and the security group, as for a model provider's public API
  (The model fallback). OTX's addresses can change. Then the lookups fail, and the card shows the
  error and what to change. Each failed lookup is tried again for 24 hours. Under Docker, add an
  accept line to `deploy/docker-egress.sh`.
- **API.** `GET /api/otx` with the admin token gives the check's state, never the key: `on`,
  `source` (`admin`, `env` or `none`), `key_set`, `env`, `off`, `saved`, `file`, `host`, `done`,
  `errors`, `queue_full`, `pending`, `failed`, `zero_day`, `last_ok`, `last_error` and
  `paused_until`. `GET /api/status` has the same object as `otx`, and each adversary there has
  `zero_day` (when true) and `otx` (`state`, `addr`, `pulses`, `checked`, `tries`, `next`).
  `POST /api/otx` with JSON changes the setting: `{"action":"save","key":"..."}` (an empty `key`
  keeps the saved key, else `LABREA_OTX_KEY` applies), `{"action":"off"}` or `{"action":"clear"}`.

### The lure kit

A lure kit is a fake leaked `.env` file you serve from your own web site, on paths only scanners
ask for. Its credentials point at this deployment's back office (and its SSH listener) under a DNS
name you control. They log in only at La Brea. Each scanner that uses a leak is tracked as its own
adversary, and each use logs `lure_used`. When the rules API (`node-rules-runner`) is served on an
address of its own, the kit also advertises it: the leak names its URL and API key, and a small
script for one of your pages shows crawlers a Node.js 26.15.0 JSON service with CVE-2026-143945 at
La Brea. See [Deploy: the lure kit](#the-lure-kit-1).

### The 404 seep

A lure kit works only after a scanner finds the leak. The 404 seep uses the requests that scanners
already send to your real web app. A package in the app relays the route misses that look like a scan to La Brea,
over a private TLS channel, and writes La Brea's answer through the app's own response, so the
visitor sees one site and no redirect. When La Brea has nothing for the path, the visitor gets the
app's own 404.

Each visitor of a seep site is its own adversary at La Brea, keyed by the site and the client
address the app attests (an IPv6 address by its /64). Its request events name the site in `seep`.
The app signs each relay with its site key, and La Brea takes a relay only from that site's egress
address, so a stolen key is of no use from any other address. Attested addresses go into the threat
intelligence feed at the same confidence as an address seen on a socket; the site's name, addresses
and domains never do. Removing a site revokes the feed indicators that came only from its visitors.

La Brea answers a relayed request in one of three ways:

- **Credential sink** (every site). A POST with a user field and a password field logs `cred_tried`
  with the password in clear and gets a 401.
- **Bait file** (sites with the `bait` profile). A leaked `.env` file, and on some sites a config
  JSON file, at paths picked per site. Each holds a back-office account (and, when the rules API is
  public, an API key) that works only at La Brea, with values of its own for each visitor. A logon
  with the account logs `lure_used`.
- **Miss.** Any other request: the visitor gets the app's own 404.

The app side is `labrea-seep`, a JavaScript package for Node.js, Bun and Deno apps on Express,
Connect, Koa and Hono (Bun is not tested in this release). The operator downloads it from the status page's 404 seep card and gives it,
with the site's kit, to the app's owners; [clients/node/seep/README.md](clients/node/seep/README.md)
is their guide. A Java package (Tomcat 10.1/11, Spring Boot 3.2+) and adapters for Fastify, NestJS
and Next.js come later. The design is in [docs/node-lure-design.md](docs/node-lure-design.md); the
operator's setup is in [Deploy: the 404 seep](#the-404-seep-1).

## Architecture

```mermaid
flowchart TB
  bots([Attack bots on the internet])
  listeners["Listeners<br/>HTTP/TLS · SSH · SMB · Kerberos · LDAP<br/>WinRM · RDP · DNS · plug-in services"]

  router[Core: plug-in router]
  tracker[Adversary tracker]
  delay["Delay scheduler<br/>holds each reply, then drip-feeds it<br/>(never more than 23 s)"]

  pool["Sandbox pool: seccomp child processes<br/>Linux and Windows shells · SQL engine · AD and protocol parsers<br/>Kubernetes and Azure · plug-in engines"]

  model[Model fallback, optional:<br/>commands no emulator covers]
  check{Answer checked<br/>against the world}
  tel[Telemetry: events, export + spool]
  ops[Webhook, status page]

  subgraph world [World]
    direction TB
    persona[Persona + seed]

    subgraph maze [The maze: hosts generated on demand, each session its own slice]
      direction LR
      subgraph own [The company's own servers]
        web01[BWP-WEB01<br/>IIS web site]
        fs01[BWP-FS01<br/>file server]
        db01[bwp-db01<br/>PostgreSQL]
      end
      subgraph t1 [Tier 1]
        web05[BWP-WEB05<br/>web server]
        fs03[FIN-FS03<br/>finance share]
        mon[eye-of-sauron<br/>monitoring]
        bak[erebor<br/>backups]
      end
      subgraph t2 [Tier 2]
        app[PAY-APP06<br/>app server]
        kyc[kyc-pg32<br/>customer DB]
        standby[bwp-db04<br/>Postgres standby]
        git[gitea29<br/>git server]
        ci[CI-AGENT04<br/>build agent]
      end
      subgraph t3 [Tier 3: high-value data]
        csql[CARD-SQL07<br/>SQL Server]
        vault[cardvault-db31<br/>fake card data]
      end
      subgraph t4 [Tier 4]
        cdc[EU-DC02<br/>child-domain DC]
      end
      more([...and on: each host's files<br/>lead to two more])

      web01 -->|web.config| web05
      web01 -->|mapped drive| fs03
      fs01 -->|share| fs03
      db01 -->|/etc/hosts| mon
      db01 -->|.pgpass| standby
      db01 -->|handover notes| git
      standby -->|cron job| bak
      fs03 -->|net use| app
      mon -->|inventory| kyc
      bak -->|ssh key| kyc
      git -->|deploy script| ci
      app -->|connection string| csql
      kyc -->|psql| vault
      csql -->|Kerberos ticket| cdc
      web05 --> more
      ci --> more
      vault --> more
      cdc --> more
    end

    dnsreg[DNS registry:<br/>hosts given away resolve for everyone]
  end

  bots --> listeners --> router
  router --> tracker --> delay
  delay -->|reply| bots
  router --> pool --> maze
  persona --> maze
  maze -. new hosts .-> dnsreg
  router -. uncovered commands .-> model
  model -.-> check
  check -. kept, cached for the session .-> router
  tracker --> tel --> ops
```

The maze's host names and links are examples (`eye-of-sauron` and `erebor` are themed names, as one
admin's habit). Each deployment names its own hosts, and each session
is led along its own routes through them. A host's crumbs lead only to kinds at most one tier above
its own, so the card data and the child domains sit a few hops in.

A request, end to end:

1. The listener hands it to the tracker. The tracker finds the adversary by its session cookie, its
   TLS and client fingerprint, and its address.
2. The router picks the plug-in module (or vhost service) that matches. Its responder answers from
   the world. Anything parsed is parsed in the sandbox.
3. The tracker records what the answer revealed and raises the stage.
4. The scheduler computes the delay. Telemetry logs `request` with it.
5. The adversary waits for one of its 2 slots.
6. The reply holds most of the delay before the first byte, then drip-feeds the body over the rest.
   The part held first is 60% of the delay. A delay under Dmin / 0.6 (1.25 s at the default 750 ms
   floor, 1.67 s at `-floor 1s`) is held whole before the first byte, so no reply starts before Dmin.

| Path | What |
|---|---|
| `cmd/labrea` | The binary: flags, listeners, offline tools (`-identity`, `-dns-records`, `-lure`, `-seep-kit`, `-replay`, `-build-world`) |
| `internal/core` | Front end, tracker, delay scheduler, responders, plug-in loader and self-test, SSH server and tunnels, plug-in services, lure kit, seep listener, the site's certificate reload, telemetry, status page, egress guard |
| `internal/world` | World store, per-session overlay, identity rewriter and seeded choices, the maze and its crumbs |
| `internal/salt` | The deployment seed |
| `internal/dnsz` | The world's DNS zones and its one resolver |
| `internal/sandbox` | The pool of confined child processes |
| `internal/shell` | Linux shell emulator, payload inspection, tool profiles, model answer checks |
| `internal/winshell` | Windows shell emulator, web shell reader, domain engine, implants |
| `internal/sqlengine` | PostgreSQL 16 emulation |
| `internal/proto` | SMB2, DCERPC, Kerberos, LDAP, DNS, CredSSP, NTLM, SPNEGO, WS-Management and PSRP parsers and builders |
| `internal/k8s`, `internal/azure` | Kubernetes API and kubelet; Azure and Entra ID endpoints and recorded Azure DNS |
| `internal/vite`, `internal/drupal`, `internal/vmdir`, `internal/nodeapi` | Engines of the CVE plug-ins |
| `internal/model` | Model fallback client |
| `internal/outbound` | HTTP clients pinned to one host, for the model, export and webhook |
| `internal/content` | Offline world builder: sanitizes a captured world (`-build-world`) |
| `personas/<name>/` | One company template: persona, world, choices, layouts, pages |
| `plugins/<name>/` | One plug-in: `plugin.yaml` and its files. Data only |
| `deploy/` | Firewall, Docker egress rule, EC2 guide, package and installer, systemd unit, the site certificate script (`cert.sh`, run on the operator's machine) |
| `testdata/replay/` | Replay fixtures: recorded request and logon sequences with expected stages |
| `assets/` | Project logos. Never served by the tarpit, never copied into its image or package |

## Deploy

### Docker

The image is a static binary on distroless, about 41 MB. It runs as a non-root user and has no shell.
It holds the binary, `personas/`, `plugins/` and `testdata/replay/`, nothing else (`Dockerfile`).
`assets/` is excluded from the build context (`.dockerignore`).

```
docker compose up -d --build
docker compose logs -f labrea
sudo deploy/docker-egress.sh
docker compose exec labrea /app/labrea -seed-file /var/lib/labrea/deploy_seed -identity
docker run --rm labrea -replay testdata/replay/full-attack.yaml -telemetry /dev/null
```

What `compose.yaml` sets up:

- **Listeners and ports.** Web (host 80 to container 8080) and RDP 3389, published on
  `LABREA_PUBLIC_IP` (default every address). SSH 22, DNS 53, the plug-ins' Node.js API 3000 and
  Vite dev server 5173 (`-plugin-listen`) and the status page 9090 are off. To turn one on, uncomment
  its flag in `command:` and its port lines in `ports:`. The status page is published on
  `LABREA_ADMIN_IP` (default host loopback). DNS also needs `-dns-dc-addr=<public IP>`. The seep
  listener 9443 (`-seep-listen`) is off too: set it on the status page (Settings, Seep) or uncomment
  its line, and uncomment its port line. It is private: publish it only behind a firewall that
  admits the seep sites' egress addresses alone ([the 404 seep](#the-404-seep-1)).
  The site's HTTPS on 443 (`-tls-listen`) is off too.
  Only ports a company commonly leaves open to the internet are published: the DC's SMB, Kerberos,
  LDAP and WinRM, and the Kubernetes API and kubelet, get no listener. One address that shows them
  all reads as a honeypot. From inside, `ssh -L` (with `-ssh-listen`) reaches the DC's, and the
  shells' `kubectl` and `curl` the cluster's.
- **HTTPS for the site.** To serve the site over HTTPS on 443 beside plain HTTP, uncomment
  `-tls-listen=:443`, `-tls-cert`, `-tls-key`, the 443 port line and the `tls` volume. Put the
  pair from `deploy/cert.sh issue` in `./tls`, so that the container user (uid and gid 65532) can
  read the key: `install -m 0644 ~/.labrea-cert/certificates/_.<domain>.crt tls/site.crt` and
  `sudo install -g 65532 -m 0640 ~/.labrea-cert/certificates/_.<domain>.key tls/site.key`. Take any
  other 443 entry out of `-plugin-listen`: the start fails when two listeners take the same port.
  `push` is for an EC2 host only: after each `deploy/cert.sh renew`, run the two `install` commands
  again. La Brea reads the new pair within a minute, with no restart.
  [deploy/aws.md](deploy/aws.md), HTTPS site on 443, has the certificate steps.
- **The `state` volume** at `/var/lib/labrea` holds the deployment seed (`deploy_seed`), the SSH host
  key seed (`ssh_host_seed`), the DNS registry (`dns-hosts`), the threat intelligence feed's store
  (`iocs.json`), the tracked adversaries (`tracker.jsonl`), the shared model answers
  (`answers.jsonl`), the model settings saved on the status
  page with their key (`model.json`), the settings saved there (`settings.json`), the seep root key,
  sites file and kits (`seep.key`, `seep-sites`, `seep-*`), the telemetry spool (`spool/`) and crash inputs (`crashes/`). Keep it: it is what makes this deployment the same company after a
  restart. In Docker, requests from the Docker host come from the bridge gateway, which the default
  `-operator-nets=own` does not hold: add it to `-operator-nets` to tag them as the operator's.
- **Confinement.** Read-only root filesystem, all capabilities dropped, `no-new-privileges`, 512
  processes, 1 GB of memory. `net.ipv4.ip_unprivileged_port_start=0` lets the non-root user bind low
  ports. The parser sandbox works under Docker's default seccomp profile.
- **Secrets.** `LABREA_MODEL_KEY`, `LABREA_EXPORT_TOKEN`, `LABREA_WEBHOOK_TOKEN`,
  `LABREA_WEBHOOK_SECRET`, `LABREA_ADMIN_TOKEN`, `LABREA_FEED_TOKEN`, `LABREA_FEED_PUSH_TOKEN`,
  `LABREA_FEED_PUSH_USER`, `LABREA_FEED_PUSH_PASSWORD`, `LABREA_LURE_KEY`, `LABREA_SEEP_KEY` and
  `LABREA_OTX_KEY` pass through from your environment. `LABREA_DOMAIN_TLD` and `LABREA_DNS_ZONE` do too.
- **Egress.** Docker forwards container traffic past the host's `deploy/nftables.conf`.
  `deploy/docker-egress.sh` drops new outbound connections from the compose network (fixed at
  `172.30.53.0/24`) in `DOCKER-USER`. Run it after each boot. Allow a collector, a model gateway
  or OTX (the 0-Day check) there, one line each.

Telemetry goes to the container's stdout (`docker compose logs`).

### AWS EC2

[deploy/aws.md](deploy/aws.md) has the full layout. `deploy/ec2.sh up` creates it with the AWS CLI in a new VPC
and installs La Brea; runbook in [deploy/ec2.md](deploy/ec2.md). In short:

- **Two network interfaces.** The tarpit's interface is in a public subnet with an Elastic IP. The
  management interface is in a private subnet and carries only the status page and your SSH. Each has
  its own security group.
- **Security group ports.** Inbound on the tarpit interface: the whole public pool, 80, 3389, 53 TCP
  and UDP, 443 (vCenter's web client, or the site's HTTPS), 3000 and 8080 (a Node.js API) and 5173
  (a Vite dev server), and 22 if you serve SSH. Nothing else: the company's other services are
  reached from inside ([deploy/ec2.md](deploy/ec2.md), Ports). With seep sites, also TCP 9443, private: one rule per
  site egress address (`LABREA_SEEP_ADDRS`; [deploy/aws.md](deploy/aws.md), Seep sites). No
  outbound rules.
- **Public services per deployment.** The same open ports on every deployment would be a
  fingerprint, so the deployment seed chooses which services of the pool the tarpit address serves,
  and on which of their common ports: the site on 80 always, and at least two of RDP 3389, vCenter
  443 (only without the site's HTTPS on 443, below), DNS 53 (only with a public
  `LABREA_DNS_ADDR`), SSH 22 (only with `LABREA_SSH=1`), the rules
  API on 3000 or 8080 and the Vite dev server on 5173 or 3000 (`labrea -public-plan`). The first
  install writes the plan's listener flags into `labrea.conf`. The host drops the pool's other ports
  on the tarpit address (`/etc/labrea/nftables.d/public.nft`), with no answer and no reset, as the
  security group does with every port it does not open. The same file gives the replies from the
  served ports whose listener poses as a Windows host (the site, RDP, the DC's DNS) Windows' TTL and
  IPv6 hop limit, 128; the ports that pose as Linux hosts (SSH, vCenter, the rules API, Vite) keep
  the host's 64 (`labrea -public-ports` lists both from the persona). TTL alone does not pass p0f or
  `nmap -O` ([IMPROVEMENTS.md](IMPROVEMENTS.md)). `install.sh` writes that file, and the
  service writes it again from `labrea.conf` and loads it at each start (`ExecStartPre`,
  `public-start.sh`), so an edit of the listener flags and a restart keep it in step. `-identity` and the status page's Listeners
  table show what is served; the start log has a `public services:` line. Everything that names a
  public port follows the plan: the lure kit, `-dns-records` (the AD zone's delegation only with the
  DNS listener) and the Vite client's HMR port. Inside the world each service keeps its own port
  (the rules API listens on 3000 on its host; a public 8080 is a NAT forward to it).
- **Package.** `deploy/package.sh` builds `dist/labrea-<version>-linux-<arch>.tar.gz` for amd64 and
  arm64 from the last commit. It holds the binary, personas, plug-ins, `install.sh` (with `flags.sh`,
  `asn.sh`, `public.sh` and `public-start.sh`), the systemd unit, the firewall and `aws.md`. With
  `ASN_DB=<file>` it also holds that IP-to-ASN table (The ASN table, below). The instance downloads
  nothing.
- **Install.** `sudo ./install.sh` in the unpacked package. It adds a `labrea` user, installs to
  `/opt/labrea`, writes the flags to `/etc/labrea/labrea.conf` and new `LABREA_ADMIN_TOKEN` and
  `LABREA_LURE_KEY` values to `/etc/labrea/secrets.env` (root only). It turns on every plug-in, the
  gated and the off ones too (`-enable-plugins=all`), and writes the seed's public plan as the
  listener flags (`-listen`, `-rdp-listen`, `-plugin-listen`, `-ssh-listen`, `-dns-listen`), and
  `-public-ip` from a public `LABREA_DNS_ADDR`; to run fewer plug-ins, edit `-enable-plugins` and
  `-plugin-listen` in `labrea.conf` and restart ([Shipped plug-ins](#shipped-plug-ins)); the start
  drops the ports you take out. It writes the drop file for the pool's unused ports, loads
  the firewall, then starts `labrea.service`. State is in `/var/lib/labrea`. Running a newer
  package's `install.sh` upgrades the program and keeps the configuration, the seed and the firewall
  as you left them; with `LABREA_PUBLIC_REPLAN=1` it writes the listener flags again from the seed
  and keeps every other flag. An older install's listener flags stay on until you remove them or
  re-plan ([deploy/ec2.md](deploy/ec2.md), Ports); `install.sh` warns about them.
- **SSH after an upgrade.** With `LABREA_SSH=1`, the Ed25519 host key does not change, so old
  known_hosts entries still match. The server also offers RSA 3072 and ECDSA P-256 host keys from the
  same seed file (`/var/lib/labrea/ssh_host_seed`), and OpenSSH 8.9's algorithm lists. Clients that
  know only RSA or ECDSA host keys can now finish the key exchange; clients that offer only SHA-1 key
  exchange now fail, as on Ubuntu 22.04. A connection that does not log on ends after 120 s of
  waiting. The RSA keys are not stored: each start derives the listener's RSA key from the seed
  again (about 0.5 s of CPU), and an `ssh -J` or `-L` hop derives each inner host's key at its first
  use. La Brea keeps 1024 of them and makes at most 16 new ones for one adversary in 10 minutes and
  one a second for all (bursts of 16); past that the hop times out. `/etc/labrea/labrea.conf` does
  not change.
- **Install variables.** `LABREA_PUBLIC_IP` and `LABREA_ADMIN_IP` name the two interfaces' addresses.
  `LABREA_SSH=1` lets the plan serve SSH on the tarpit address and moves the host's sshd to the
  management address. `LABREA_DNS_ADDR` is the public address DNS gives the DC: set it to the Elastic
  IP, or the plan has no DNS listener. `LABREA_PUBLIC_REPLAN=1` on an upgrade writes the plan's
  listener flags again (above). `LABREA_DOMAIN_TLD` and `LABREA_DNS_ZONE` become `-domain-tld` and `-dns-zone`.
  `LABREA_FLOOR` (a Go duration, e.g. `1s`) becomes `-floor`: a first install writes it, an upgrade
  adds it or replaces the `-floor` in `labrea.conf` and keeps the other flags. Unset, the first
  install writes no `-floor` (the default, 750 ms) and an upgrade changes nothing.
  `LABREA_SENSOR` (letters, digits, `.`, `_` and `-`, at most 64, e.g. `eu-west-1a`) becomes
  `-sensor` the same way: the `sensor` field of every event and the feed's identity name. Unset, it
  writes or changes nothing. `LABREA_SITE_TLS=1` serves the site over HTTPS on tcp 443 (below).
- **Changing the floor later.** Edit `-floor` in `LABREA_FLAGS` in `/etc/labrea/labrea.conf`, then
  `sudo systemctl restart labrea`. The start log shows the floor in use:
  `journalctl -u labrea -o cat | grep 'with jitter'` gives, for example,
  `floor 750ms (to 937.5ms with jitter)`.
- **HTTPS site on 443 (optional).** The site can also serve HTTPS on tcp 443 of the tarpit address,
  with a certificate that browsers trust. Plain HTTP on the plan's port stays. Use it on a
  deployment with `bait` seep sites: the bait's back-office URL is then `https://`
  ([The 404 seep](#the-404-seep-1)), and so is a lure kit's site URL, for each host name that the
  certificate names. 443 then serves the site, not vCenter: the plan gives vCenter no public port,
  and vCenter stays reachable from inside only.
  - **The certificate.** One wildcard certificate, `*.<domain>` and `<domain>`, covers every name
    the site serves: each one is one label under the company's domain. It comes from Let's Encrypt
    with a DNS-01 challenge (a TXT record), as only DNS-01 gives a wildcard. `deploy/cert.sh` gets
    it with lego (`issue`), renews it (`renew`) and puts it on the host through `ec2.sh ssh`
    (`push`), as `/etc/labrea/tls/site.crt` (0644) and `site.key` (0640, root:labrea). Run it on
    your own machine, from a checkout, never on the host: the host has no egress, and the DNS
    credentials stay with you. It never prints the key.
  - **Turning it on.** On an installed host (install first, then `push`), run the `install.sh` of a
    package of this release or later ([deploy/ec2.md](deploy/ec2.md), Upgrade) again, with the
    variable after `sudo`: `sudo LABREA_SITE_TLS=1 labrea-<version>-linux-<arch>/install.sh`. It stops
    before any change when the two files are missing, when the `labrea` user cannot read the key,
    or when the new `labrea.conf` does not pass labrea's own check (a key that does not match, or
    another listener on 443). It adds `-tls-listen=<tarpit address>:443`, `-tls-cert` and
    `-tls-key` to `labrea.conf`, removes a `vcenter=<tarpit address>:443` entry from
    `-plugin-listen` (it says so), and stops dropping tcp 443. A second run changes nothing.
  - **Renewal.** Let's Encrypt certificates last 90 days or less. Run `deploy/cert.sh renew` and
    then `push` each week from cron or CI on your machine: `renew` uses the DNS credentials, `push`
    those of `ec2.sh ssh`. La Brea reads the files again within a minute of a change, with no
    restart. A new pair that does not load leaves the pair in use, and the log shows one warning.

  [deploy/aws.md](deploy/aws.md), HTTPS site on 443, has the steps, the smallest Route 53
  permission and the risks.
- **The ASN table (optional).** With iptoasn.com's IP-to-ASN table, the feed gives each address its AS
  and hosting provider, and the `tpl` and `rdp` cluster rules link within one AS. Without it, the feed
  has no AS data and those rules link within one /16. The tarpit has no egress, so you get the table
  on your machine and ship it in the package:
  1. Download it (public domain, about 11 MB) and check that it is whole:

     ```
     curl -fsSL -o ip2asn-combined.tsv.gz https://iptoasn.com/data/ip2asn-combined.tsv.gz
     gzip -t ip2asn-combined.tsv.gz
     ```

  2. Build the package with it: `ASN_DB=ip2asn-combined.tsv.gz deploy/package.sh` (or
     `ASN_DB=ip2asn-combined.tsv.gz deploy/ec2.sh up`). The package holds it as `asn/ip2asn.tsv.gz`.
     Without `ASN_DB` the package holds no table, as before. Never commit the table (`.gitignore`
     keeps `ip2asn*` out).
  3. `install.sh` checks the table with labrea's own parser before it changes anything. It installs
     it as `/var/lib/labrea/ip2asn.tsv.gz` (mode 0644, so the `labrea` user reads it) and adds
     `-asn-db=/var/lib/labrea/ip2asn.tsv.gz` to `LABREA_FLAGS` in `labrea.conf` when that has no
     `-asn-db`. An `-asn-db` that is there stays as it is.
  4. Check that it loaded: `journalctl -u labrea -o cat | grep 'ASN table'` shows, for example,
     `ASN table /var/lib/labrea/ip2asn.tsv.gz: 584893 ranges`. `install.sh` prints the same line.
  5. Refresh it about once a month: download it again, build a new package with `ASN_DB` and run its
     `install.sh`. An upgrade replaces the installed table only with a newer one (by file time: a
     download's time is when you made it), then restarts the service, which reads the table at start.
     A package without a table keeps the installed table and flag.
- **The systemd unit.** The same confinement as the container: its own user, read-only system, only
  `CAP_NET_BIND_SERVICE`, no new privileges. It is bound to `nftables.service`: no firewall, no tarpit.
- **The egress lock.** `deploy/nftables.conf` drops all new outbound traffic. It allows only DHCP,
  IPv6 neighbour discovery, AWS's time service and instance metadata for root. Add one rule per fixed
  address for a collector, a webhook or a model gateway, and OTX's addresses for the
  [0-Day check](#the-0-day-check). It includes `/etc/labrea/nftables.d/*.nft`:
  `install.sh` puts the drop of the public pool's unused ports there (an input chain on the tarpit
  address only; it opens nothing), and an output chain that only sets TTL 128 on the replies from the
  Windows-posed ports and accepts everything, so the egress rules stay as they are.
- **Telemetry** goes to the journal: `journalctl -u labrea -o cat -f`. A failed TLS handshake is a
  `tls_failed` event, not an `http: TLS handshake error` line.
- **Upgrading to the TLS front.** No flag, port or `labrea.conf` change. Each RDP host's certificate
  now comes from the seed: it changes once at the upgrade, then stays the same after each restart and
  renews about every six months.
- **Upgrading to the Messages API and NemesIIS fixes.** No port change and no flag to add; the
  `nftables.conf` change is a comment (deploy/ec2.md, Upgrade). What an operator sees change:
  - Flags: new `-model-api` (`chat` or `messages`; unset, `LABREA_MODEL_API`) and
    `-model-key-header bearer`. A `-model-key-header` that is not a header name now stops the start.
  - `-model-body`: a number for `max_tokens` or `max_completion_tokens` now only raises a call's
    token limit or renames the field; it no longer cuts a call below its own limit.
  - Start log: `shell model fallback on: M at URL (chat API, key in Authorization: Bearer)`, where
    it was `M at URL`. The status page's Model row adds the API (`host (M, chat API)`), and its JSON
    `model` gets `api`.
  - Model cost: each unit is asked once a session (twice if the first call gets no answer; on
    Windows once for each account that runs it), and a Windows PowerShell script, dropped program or
    assembly call may take 2000 output tokens (600 before, and still for a command). A request makes
    at most 3 calls for its own units and 3 more for the pages a shell's fetch gets.
  - `model` events: `files` lists the files an answer wrote; a dropped program's run or an assembly
    call has `kind`, and its `unit` is `program: ` or `assembly: ` and the facts as JSON; a refused
    or cut reply has an `err`, and so does a chat reply with no text. A chat reply's reasoning
    blocks at its start (`<reasoning>`, `<think>`) are removed before the checks.
  - `nemesiis` events: new `form_skipped` and `dropped` (what a request's caps left out); `error`
    `Maximum request length exceeded.` for a body over the site's limit; `recycled` is now on the
    request's first event only (the `nemesiis` event, a 404 too, or an `engine_error`).
  - Vite: a cut deflate stream in a target gives no `payload_decoded` (api `uri`), so fewer of them.
  - NemesIIS: a body over the site's `maxRequestLength` (4, 5, 8 or 10 MiB by the seed's upload
    size) gets ASP.NET's 500 page; before, 4 MiB was read and the code ran. A body declared over
    30000000 bytes gets IIS's 404.13 (`error` `404.13`) and is not read. `SERVER_PORT` is the port
    of the listener that took the request, not the Host header's.
  - Windows shells: with no model, `Start-Process` makes its redirect files and sends an unknown
    parameter, `-WhatIf` or `-Confirm` to the AMSI block; `netstat` shows ESTABLISHED rows and
    `netstat -r` the route table; a PowerShell script that goes to the model is undone first, and
    the programs it wrote are still logged as `payload_drop`; a file name over 255 characters or
    with a control character is refused, a file with NUL or another control character (not
    backspace, tab, LF, FF or CR) keeps only its size and hash, and a text file's bytes that are not
    UTF-8 read back as U+FFFD; VB nested over 64 deep is logged as unparsed.
  - `-crash-dir` keeps at most 1000 files of 256 KiB; a string over 4 KiB in a longer input is
    replaced by its length and sha256.
  - Status page: a Model fallback section (also `GET` and `POST /api/model`) sets the model while
    La Brea runs. It saves to `model.json` beside `-seed-file` (mode 0600, the key in clear), which
    takes the place of the model flags until Forget these settings. New event `model_settings`. New
    start log lines `..., as saved on the admin page (PATH)`, `shell model fallback off: turned off on
    the admin page (PATH)` and `model flags not in use: ...`.

### DNS for a real domain

The company needs real DNS to be believed. La Brea serves the AD zone; you publish the rest.

1. Register the domain `-identity` prints, or install with `LABREA_DOMAIN_TLD` for a domain you hold.
2. Print the records with the deployment's own flags and seed, and your public address:

   ```
   labrea -seed-file deploy_seed -listen 192.0.2.10:80 -dns-listen 192.0.2.10:53 -dns-records -public-ip 203.0.113.10
   ```

   With the listener flags it lists only what they serve: the site's names (always), and the AD
   zone's delegation only with `-dns-listen`; a comment names the services and their ports. Without
   listener flags it lists the delegation too.

   ```
   $ORIGIN marlworthpay.co.uk.
   @                        3600   IN  A     203.0.113.10
   www                      3600   IN  A     203.0.113.10
   ...
   corp                     3600   IN  NS    mwp-dc01.corp  ; delegation of the AD zone ...
   mwp-dc01.corp            3600   IN  A     203.0.113.10  ; glue
   ```

3. Fill in the MX host. Import the zone at your provider, for example Route 53: Hosted zones, the
   domain, Import zone file (without the comment lines). Publish no DS record for the AD zone: it is
   unsigned.
4. Serve the zone: `-dns-listen <tarpit IP>:53 -dns-dc-addr <public IP>`, and allow 53 TCP and UDP
   inbound. The NS record and its glue send resolvers there.
5. Set the public address's reverse DNS to the `www` name.

UDP replies have two limits: 20 queries a second from one source, and 50 replies and 16 KiB a
second from all sources together. Past them a query gets a TC=1 reply (at most 25 a second) or no
reply. After a TC=1 reply a real resolver asks over TCP, which has no global limit; after no reply
it only retries. A datagram that is not a query spends none of the limits. This makes the listener
useless for reflection.

On an installed host, run step 2 as [deploy/aws.md](deploy/aws.md) shows, so it uses the installed
flags and seed.

### Telemetry export and webhook

```
LABREA_EXPORT_TOKEN=... LABREA_WEBHOOK_TOKEN=... LABREA_WEBHOOK_SECRET=... \
  labrea -seed-file deploy_seed -export-url https://collector.example/ingest \
    -webhook-url https://hooks.example/labrea -webhook-events adversary_detected,lure_used \
    -telemetry-spool /var/lib/labrea/spool
```

The firewall must allow each destination's fixed address. La Brea warns when export and webhook go
to different hosts.

### The lure kit

1. Choose a `LABREA_LURE_KEY` of 16 characters or more and keep it. `install.sh` makes one. The kit's
   passwords are derived from it, so changing it retires every kit.
2. Make a kit with the same `-seed-file`, `-persona`, `-plugins`, `-ssh-listen` and `-ssh-host` as the
   running deployment. The status page's Settings view makes one with the running flags and
   downloads it (see [status page settings](#status-page-settings)); on the command line, `-lure-host` is the DNS name you
   point at La Brea's public address:

   ```
   LABREA_LURE_KEY=... labrea -seed-file deploy_seed -ssh-listen :22 -lure shop -lure-host backoffice.example.com
   ```

   This writes `./lure-shop/` (or `-lure-out DIR`): `env` (the leak, written as the settings file of
   one of ten web frameworks), `robots.txt`, snippets for nginx, Apache, Caddy, Express, ASP.NET Core
   and Flask that serve it on `/.env` and some of its backup names, and `README.txt` with the steps.
   The layout of `env`, its setting names and the paths are different for each kit, so the kits of
   different deployments have no common form.

   A kit made with any other seed file is for a different company. Its passwords are not issued
   here, so they log on only where a guess would (see [credentials](#credentials)). That command works from a source
   checkout. In the two deployments above:

   - **Docker.** The root filesystem is read-only, so write the kit to the state volume and copy it
     out. Leave out `-ssh-listen :22` if you do not serve SSH:

     ```
     docker compose exec labrea /app/labrea -seed-file /var/lib/labrea/deploy_seed -ssh-listen :22 -lure shop -lure-host backoffice.example.com -lure-out /var/lib/labrea/lure-shop
     docker compose cp labrea:/var/lib/labrea/lure-shop ./lure-shop
     ```

     For step 4, uncomment `- -lures=shop` in `compose.yaml` and run `docker compose up -d`.
   - **Installed host.** Run it as the service user, with the installed flags and key:

     ```
     sudo sh -c '. /etc/labrea/labrea.conf; set -a; . /etc/labrea/secrets.env; set +a; cd /opt/labrea && runuser -u labrea -- bin/labrea $LABREA_FLAGS -lure shop -lure-host backoffice.example.com -lure-out /var/lib/labrea/lure-shop'
     ```

     The kit is in `/var/lib/labrea/lure-shop`, readable only by root and `labrea`. For step 4, add
     `-lures=shop` to `LABREA_FLAGS` in `/etc/labrea/labrea.conf` and run
     `sudo systemctl restart labrea`.
3. Point an A record for the lure host at La Brea's public address. The kit's back-office URL is
   `http://` on tcp 80, the site's planned port (an installed host's `-listen`, compose's port 80
   line), or `https://` when the site serves HTTPS: on `-tls-listen`'s port (443 gives no port in
   the URL) when the `-tls-cert` certificate names the lure host, or on 443 with `-tls-cert` alone.
   With `-tls-listen`, a lure host that the certificate does not name gets an `http://` URL. La
   Brea serves one certificate, so for an `https://` URL with the wildcard from `deploy/cert.sh`,
   choose a lure host one label under the company's domain, for example `backoffice.<domain>`.
   Do not add another `-listen`; for HTTPS beside HTTP, use `-tls-listen`.
4. Run La Brea with `-lures shop` (names separated by commas) and the same key and seed, or add the
   name under Lures in the status page's Settings and restart.
5. Add the snippet and the robots line to your site. Tell your own scanners and bug bounty programme
   about the paths.

Each use logs `lure_used` with the adversary, lure, realm, user and `secret`, the kit password in
clear. Add it to `-webhook-events` to be alerted. The status page shows "via lure NAME". The
`cred_tried` event of that logon holds the same password in clear, in `password`. A kit password
tried on any other account is logged in clear too. Kit passwords stay out of the threat
intelligence feed. A session that was shown another password for the account first is refused the kit
password, and `lure_used` then has `stale: true`. Remove a name from `-lures` to retire that kit.
A kit password that `-lures` does not list logs no `lure_used`; it logs on only where a guess
would, and it is logged as any password tried. The SSH credentials log in, but SFTP is not served.

**The vulnerable API lure.** Add `-plugin-listen rules=:3000` (and `-plugin-tls rules=CERT:KEY` for
HTTPS) to the `-lure` command, as La Brea runs with it: on an installed host, the plan's
`-plugin-listen` in `$LABREA_FLAGS` (the rules API may be on 3000 or 8080, or off). The kit then also holds:

- two more lines in `env`: the rules API's URL at your lure host, and an API key;
- `rules-client.js`, a browser client for the API that names its endpoints, the server's Node.js
  version and the key. Copy it to your site as `/assets/js/rules-client.js`. It makes no request
  when a page loads, so your visitors never reach La Brea;
- `rules-snippet.html`, the `<script>` tag and an HTML comment naming the API, to paste into one
  page;
- a robots.txt line that hides the script from search engines and shows it to bots that read
  robots.txt for hidden paths.

A request carrying the key (`X-Api-Key`) logs `lure_used`. The API never requires the key, as the
real app checks none.

### The 404 seep

A seep site needs fixed egress addresses: one or more IPv4 or IPv6 host addresses, or wider
prefixes marked `dedicated` when the whole prefix is the site's. Apps behind shared or changing egress (serverless
functions, edge workers, most PaaS) cannot be seep sites. The app runs `labrea-seep`, the JavaScript
package ([clients/node/seep/README.md](clients/node/seep/README.md)): Node.js 22.12 or later, Bun or
Deno (Bun is not tested in this release), on Express 4/5, Connect 3, Koa 2/3 or Hono 4/5.

First get from the app's owners the egress addresses of every instance of the app and the app's
public domain names. Then, on the status page (Settings view):

1. Turn seep on. Under Flags, Seep, set `-seep-listen` to a private address and a port outside the
   public pool: on EC2, the tarpit address and port 9443, for example `10.0.1.10:9443`. Leave
   `-seep-endpoint` empty: the kits then name `-public-ip` (on EC2, the Elastic IP) with that port,
   or `-seep-listen` itself when La Brea runs with no `-public-ip`. Save, then press Restart La
   Brea. At this start La Brea makes two files beside the seed file: `seep.key`, the root key of
   the site keys (mode 0600; the start log names the file, never the key), and `seep-sites`, the
   sites file. Keep `seep.key`: every site key comes from it. When `LABREA_SEEP_KEY` is set (32
   characters or more), La Brea uses it and not `seep.key`, and the start log says so. When
   `-seep-sites` names a file, La Brea uses that file. Let only the sites' egress addresses reach
   the port. Any other peer gets no byte and logs `seep_reject` with reason `peer`.
2. Choose the site's profile:
   - `quiet`: credential sinks only. Nothing else is needed.
   - `bait`: credential sinks and bait files. It needs `-domain-tld` (a domain you registered for
     the company, see [DNS for a real domain](#dns-for-a-real-domain); on an installed host, add it
     to `LABREA_FLAGS` in `/etc/labrea/labrea.conf` and restart), and the `seep-bait` plug-in
     on: `-enable-plugins seep-bait`, or `all` as `install.sh` sets. Publish the domain's records
     (`-dns-records`): the bait's back-office URL is the app portal under that domain, with the
     same scheme as a lure kit. Serve the site over HTTPS on 443 ([HTTPS site on 443](#aws-ec2),
     `LABREA_SITE_TLS=1`), so the URL is `https://`. Without a web TLS listener, or when its
     certificate does not name the app portal host, it is `http://`, and La Brea logs a warning at
     start and at each reload; the sites serve bait all the same. La Brea
     refuses to start, and a SIGHUP keeps the sites in use, when a bait site has
     no `-domain-tld`. Without the plug-in, a bait site serves as `quiet` and the log says so.
3. Add the site in the 404 seep card: its name (lowercase letters, digits and `-`), its profile,
   its egress addresses, its domains, Dedicated (when the addresses are networks that only this
   site uses) and its state (`on`, or `hold-only` or `off`, the kill switch below). The domains
   are the site's public names. The feed never reports a site's addresses or domains. La Brea
   checks the new sites file as a reload does, makes the site's kit, writes the file and reloads
   it, with no restart. If a check fails, the card shows why and the file does not change. The
   kit, beside the seed file, is `seep-shop@1.json`, the site file for the app (the site key, the
   listener's certificate and pin, and the endpoint), and the listener's certificate and key for
   that site.
4. Let the site reach the seep port. The card shows one command per egress address under the
   table, for example:

   ```
   aws ec2 authorize-security-group-ingress --group-id <security group of the tarpit interface> --protocol tcp --port 9443 --cidr 198.51.100.7/32
   ```

   The page cannot change AWS: run each command with the AWS CLI, with your security group ID. With
   Docker, also publish the port in `compose.yaml`.
5. Give the app's owners three things: the package, the kit and the profile. In the card, press
   Download kit on the site's row, and Download `labrea-seep-0.1.0.tgz` (or
   `curl -fsS -H "Authorization: Bearer $LABREA_ADMIN_TOKEN" -o labrea-seep-0.1.0.tgz
   http://<admin address>:9090/api/seep/package`). The package is the same on every deployment of
   a release. Hand the kit over as a secret; the log names each kit download and the client, never
   the kit. The package's README, inside the file, has the app's steps: install it from the file,
   set `SEEP_SITE` to the base64 of the kit, add one line to the app, start in dry-run, then turn
   it on. The package also has the `seep-routes` command for the app's route history: `check` (a
   CI step), `update`, `emit`, `list`, and `backfill`. A person runs `backfill` once: it finds the
   routes that earlier releases removed (from the release tags and the access logs) and writes them
   to a review file, and `backfill --apply` adds the accepted ones to the history. Requests on
   removed paths get the app's own 404 and are not relayed, until 3 months after the last release
   that served them.
6. Watch the 404 seep card. Each site row shows its profile, its state, its addresses, the app's
   last health check and the package version it reported (`labrea-seep/0.1.0`). "never" means that
   no app has reached La Brea with this site yet: check the egress address and the security group.

The card edits the sites file only when La Brea can write it. On an installed host the file is
`/var/lib/labrea/seep-sites`. If La Brea cannot write the file, the card lists the sites, says why
it cannot change them, and still downloads the kits: run `install.sh` again, which moves an older
install's `/etc/labrea/seep-sites` there, or move the file yourself, set `-seep-sites` to the new
path in `labrea.conf`, and restart.

**Without the status page.** Each step has a shell form. Turn seep on with `-seep-listen` and
`-seed-file` in `labrea.conf` or `compose.yaml`'s `command:` (`install.sh` with `LABREA_SEEP=1`
does it). Make each kit with the same key and seed file, as the labrea user:

```
labrea -seed-file deploy_seed -seep-kit shop@1 -seep-endpoint 203.0.113.10:9443
```

It reads `LABREA_SEEP_KEY` or `seep.key` (the variable wins); it never makes `seep.key`. The
certificate is made once; a second run with the same endpoint address reuses it (for a new
address, make a new generation). Then add the site's line to the sites file,
`NAME@GEN PROFILE ADDR[,ADDR] DOMAIN[,DOMAIN] [dedicated] [hold-only|off]`, for example
`shop@1 quiet 198.51.100.7 shop.example.com`, and send La Brea SIGHUP. The log shows
`seep sites reloaded: ...`, or `seep sites reload: <error>; the sites in use stay`.

A relayed request is a `request` event with `listener` `seep`, `seep` (the site name), `rid`, and
the visitor's address in `ip`. A credential sink also logs `cred_tried` (realm `seep`, the password
in clear) and reaches stage 1. A bait file logs the `request` with module `seep-bait/...` at stage 1;
a later logon with its back-office account logs `lure_used` (canary `seep-backoffice`).

To test a site, ask the app's owners to run the test request in their README, or send one yourself
from a public address with `curl` (a browser counts as a real user, so its requests stay in the
app). An address in `-operator-nets` makes an operator adversary, which the status page hides by
default.

**The kill switch.** In the 404 seep card, press Edit on the site and set its state to `hold-only`
or `off`. Or add the word to a site's line, in any order with `dedicated`, and send SIGHUP:

```
shop@1 quiet 198.51.100.7 shop.example.com off
```

The site's health reply then gives that state, and the app reads it within about a minute, with no
change on its side: with `hold-only` it forwards nothing and holds suspects for a short time before
the app's 404; with `off` it forwards nothing and holds nothing. La Brea still answers what reaches
it. Take the word out and reload (or set the state to `on`) to turn the site on again.

In the two deployments above:

- **Docker.** The status page needs `-admin-listen=:9090`, its `9090` port line in `compose.yaml`
  and `LABREA_ADMIN_TOKEN`. On the page, set `-seep-listen` to `0.0.0.0:9443` and `-seep-endpoint`
  to the host's public address and port 9443 (for example `203.0.113.10:9443`): with no
  `-public-ip`, the kits cannot name `0.0.0.0`. Uncomment the 9443 port line in `compose.yaml`,
  run `docker compose up -d`, then press Restart La Brea. `seep.key`, the sites file and the kits
  are on the state volume. Publish 9443 only behind a firewall that admits the sites' addresses.
  For a `bait` site, also set `LABREA_DOMAIN_TLD` and add `- -enable-plugins=seep-bait` to the
  `command` list. Without the page, uncomment the `-seep-listen`, `-seep-endpoint` and 9443 port
  lines instead, make kits with
  `docker compose exec labrea /app/labrea -seed-file /var/lib/labrea/deploy_seed -seep-kit shop@1 -seep-endpoint 203.0.113.10:9443`,
  copy them out with `docker compose cp labrea:/var/lib/labrea/seep-shop@1.json ./seep-shop@1.json`,
  copy the sites file in with `docker compose cp ./seep-sites labrea:/var/lib/labrea/seep-sites`,
  and run `docker compose kill -s HUP labrea`. To download the package without a browser:
  `curl -fsS -H "Authorization: Bearer $LABREA_ADMIN_TOKEN" -o labrea-seep-0.1.0.tgz http://127.0.0.1:9090/api/seep/package`.
- **Installed host.** Turn seep on in the status page (step 1), or run `install.sh` with
  `LABREA_SEEP=1`, which adds `-seep-listen` on port 9443 of the tarpit address,
  `-seep-sites=/var/lib/labrea/seep-sites` (an empty file, owned by the labrea user) and the key in
  `secrets.env`. It adds no key when La Brea made `seep.key` already: the variable wins over that
  file, so it would change every site key. `ec2.sh` does this when `LABREA_SEEP_ADDRS` lists the
  sites' egress addresses, and adds one security group rule for each.
  [deploy/aws.md](deploy/aws.md), Seep sites, has the steps.

To rotate a site key, press New generation on the site's row: the card adds the next generation
(`shop@2`, a new key and kit) beside `shop@1`. Or make a kit for `shop@2`, add its line beside
`shop@1` and reload. Give the app both kits: with both in `SEEP_SITE` (comma-separated), the package
signs with the newer key and trusts both certificates. While both lines are listed, La Brea presents
the older certificate, so an app that has only the new kit cannot connect. When the app runs with
both, remove `shop@1`. The card makes a new generation only when the site has one line: finish a
rotation before you start the next. The card never gives a generation twice, even to a site added
again after its removal.

To remove a site, press Remove on each of its rows (or delete its lines and reload), then close its
security group rule. The feed revokes the
indicators that came only from that site's visitors (an adversary linked to one counts as one): it
sends those objects again, marked as revoked. If La Brea starts without `-seep-listen`, the feed
revokes the indicators from every earlier site.

Each site has its own limits: 64 connections (16 from one address) and 64 requests at the same
time (more wait for a slot). New adversaries are counted per hour. Past 16 new addresses in one /24
in an hour (IPv6: 16 new /64s in one /48), that prefix's new addresses share one adversary from then
on. Past 256 new adversaries in an hour, a new visitor gets the app's own 404 and `seep_reject` with
reason `cap`. The other reasons: `conns` (the connection limit), `auth` (a
missing or malformed header, or an unknown site), `skew` (the app's clock is more than 30 s off),
`sig` (a bad signature) and `ip` (an attested address that is private, reserved or a site's own).
Add `seep_reject` to `-webhook-events` to be alerted.

## Configuration reference

All flags, from `labrea -h`:

| Group | Flag | What |
|---|---|---|
| Core | `-persona FILE` | Persona file (default `personas/brindlewood/persona.yaml`) |
| | `-plugins DIR` | Plug-in folder (default `plugins`) |
| | `-enable-plugins NAMES` | Turn on plug-ins beside the persona's list: names, or `all` (as `install.sh` does) |
| | `-listen ADDR` | Web listener (default `:8080`). Plain HTTP when `-tls-listen` is set |
| | `-tls-cert FILE`, `-tls-key FILE` | The site's TLS certificate and key, PEM: HTTPS (h2 and HTTP/1.1, as IIS) on `-tls-listen` when that is set, else on `-listen`. Read again within a minute of a change, so a renewal needs no restart |
| | `-tls-listen ADDR` | Serve the site over HTTPS on this second address too, e.g. `192.0.2.10:443`, with `-tls-cert` and `-tls-key`; `-listen` then stays plain HTTP. The start fails without both files, and when two listener flags take the same port on the same address ([deploy/aws.md](deploy/aws.md), HTTPS site on 443) |
| | `-seed-file FILE` | This deployment's seed, created if missing. Empty makes a new company each start |
| | `-phone NUMBER` | The company's phone number on the site: one you own and answer |
| | `-crash-dir DIR` | Keep inputs that crashed, hung or panicked a parsing engine |
| | `-floor DURATION` | No reply, error, reset or close on a tarpit listener comes sooner than this, with up to 25% jitter on top: a Go duration above 0 s and at most 10 s (default `750ms`) |
| Identity and DNS | `-identity` | Print what the seed makes of the persona, and exit |
| | `-worlds N` | With `-identity`: list the companies inside the maze, N levels down (worlds plug-in) |
| | `-worlds-max N` | Worlds inside the maze kept loaded at once (default 16; 0 loads none) |
| | `-domain-tld TLD` | End the company's domain in this TLD (falls back to `LABREA_DOMAIN_TLD`) |
| | `-dns-zone LABELS` | The AD zone, as labels under the domain, e.g. `ad` (falls back to `LABREA_DNS_ZONE`; default `corp`) |
| | `-dns-records` | Print the records to publish as a BIND zone file, and exit. Needs `-public-ip`. With listener flags, only the names of what they serve (the delegation only with `-dns-listen`) |
| | `-public-ip ADDR` | The public address (on EC2 the Elastic IP; `install.sh` writes it): for `-dns-records`, and a value that holds it names the sensor, so the feed never reports it |
| Public plan | `-public-plan` | Print the seed's public plan (which pool services the tarpit address serves, on which common port) as listener flags (`flags=` line) and a `services=` line, and exit. Needs `-seed-file` (created if missing) and `-public-addr` |
| | `-public-addr ADDR` | The tarpit address, for `-public-plan` and `-public-ports` |
| | `-public-ssh` | The plan may serve SSH (`install.sh`'s `LABREA_SSH=1`); also for `-public-ports` and `-identity` |
| | `-public-dns ADDR` | The DC's public address: the plan may serve DNS only with a public one |
| | `-public-site-tls` | The site serves HTTPS on tcp 443 of the tarpit address (`-tls-listen`; `install.sh`'s `LABREA_SITE_TLS=1`), so the plan keeps 443 for the site and gives the `vcenter-vmdir` plug-in no public port; for `-public-plan`, `-public-ports` and `-identity`. `-public-ports` fails when no `-tls-listen` serves that port. At start and with `-identity`, `-tls-listen` on port 443 has the same effect on the plan |
| | `-public-ports` | Print the ports the listener flags serve on `-public-addr`, the pool ports they leave unused, and the served ports whose listener poses as a Windows host of the world (`tcp=`, `udp=`, `drop-tcp=`, `drop-udp=`, `windows-tcp=`, `windows-udp=`), and exit. Loads the persona: needs the `-seed-file`, `-persona`, `-plugins` and `-enable-plugins` the deployment runs with |
| | `-dns-listen ADDR` | Serve the domain's DNS, TCP and UDP |
| | `-dns-dc-addr ADDR` | The public address the DC's name resolves to |
| AD listeners | `-smb-listen ADDR` | SMB2 logons and shares |
| | `-kerberos-listen ADDR` | Kerberos KDC, TCP and UDP |
| | `-ldap-listen ADDR` | LDAP |
| | `-gc-listen ADDR` | Global catalog |
| | `-rdp-listen ADDR` | RDP network level authentication, logon only. Its certificate comes from the seed |
| | `-winrm-listen ADDR` | WinRM |
| Kubernetes | `-k8s-api-listen ADDR` | The cluster's API server |
| | `-kubelet-listen ADDR` | The self node's kubelet |
| SSH | `-ssh-listen ADDR` | A real SSH server whose shell is an emulated Linux host |
| | `-ssh-host NAME` | The world host it poses as (default the database host) |
| | `-ssh-key FILE` | Seed for every SSH host key (RSA 3072, ECDSA P-256 and Ed25519), so keys survive restarts |
| Plug-in services | `-plugin-listen NAME=ADDR[,...]` | Serve plug-in services on addresses of their own |
| | `-plugin-tls NAME=CERT:KEY[,...]` | Serve those services over TLS with your certificate |
| Telemetry | `-telemetry FILE` | Events file, `-` for stdout (default) |
| | `-sensor NAME` | This sensor's name: `sensor` on every event, and the feed's identity name (`La Brea sensor NAME`). Printable characters, at most 64 bytes, no space at either end; empty (default) adds neither |
| | `-export-url URL` | Send every event to a collector as batched NDJSON |
| | `-webhook-url URL` | POST selected events |
| | `-webhook-events LIST` | Events for the webhook (default `adversary_detected`) |
| | `-webhook-format FORMAT` | `json` (default), `text`, `pagerduty` or `teams` |
| | `-telemetry-spool DIR` | Keep refused batches and resend them every 30 s |
| | `-admin-listen ADDR` | The operator's status page, and the TAXII feed with `LABREA_FEED_TOKEN` |
| Threat intelligence feed | `-asn-db FILE` | iptoasn.com's IP-to-ASN table, plain or `.gz`, read at start: AS and hosting provider in the feed and in events (`asn`, `as_name`, `country`), the AS scope of the `tpl` and `rdp` cluster rules (without it, a /16), and the status page's Networks view. `-identity` reads it too, and exits on a table it cannot read |
| | `-feed-ignore LIST` | Never report these: addresses, CIDRs (your own scanners) and domain suffixes |
| | `-operator-nets LIST` | Operator addresses: `own` (default: this host's addresses, loopback, listen addresses, `-public-ip`, `-dns-dc-addr`), IPs and CIDRs, comma separated; `none` turns it off. Their events get `operator: true` and stay out of the feed, the counts and the webhook |
| | `-feed-tlp TLP` | `white` (default; `clear` is the same), `green`, `amber`, `amber+strict` or `red` |
| | `-feed-export FILE` | Write the feed as one STIX 2.1 bundle from the store beside `-seed-file`, and exit |
| | `-feed-push-url URL` | Push new and changed feed objects to a TAXII 2.1 collection every minute |
| | `-otx-url URL` | The 0-Day check: look up the first address of each new adversary in AlienVault OTX at this URL (default `https://otx.alienvault.com`; `https`, or plain `http` to a loopback address only). On only with an OTX API key, from `LABREA_OTX_KEY` or the status page. An adversary whose address OTX has in no pulse is 0-Day: the feed gives its addresses `x_labrea_zero_day` |
| Model fallback | `-model-url URL` | Base URL of the model API. Empty turns the fallback off. Settings saved on the status page (`model.json` beside `-seed-file`) take the place of the model flags |
| | `-model-api API` | `chat` (OpenAI-compatible, the default, also on Amazon Bedrock) or `messages` (Anthropic's Messages API, also Claude on Bedrock); unset, `LABREA_MODEL_API` |
| | `-model NAME` | Model name |
| | `-model-key-header NAME` | Send the key in this header, as is; `bearer` sends it as `Authorization: Bearer`. Empty: `Authorization: Bearer` (chat), `x-api-key` (messages) |
| | `-model-body JSON` | Request fields to add or override, e.g. `{"reasoning_effort":"low"}`; `null` removes one (falls back to `LABREA_MODEL_BODY`) |
| Lures | `-lure NAME` | Write a lure kit and exit |
| | `-lure-host NAME` | For `-lure`: the DNS name pointed at this deployment |
| | `-lure-out DIR` | For `-lure`: the kit's folder (default `./lure-NAME`) |
| | `-lures LIST` | Accept the credentials of these kits |
| Seep sites | `-seep-listen IP:PORT` | Serve seep sites, customer web apps that relay their route misses here ([docs/node-lure-design.md](docs/node-lure-design.md)), on this private address, e.g. `10.0.1.10:9443`. Needs `-seed-file`. The root key of the site keys is `LABREA_SEEP_KEY`, else `seep.key` beside `-seed-file`, which La Brea makes at the first start that needs it; the variable wins. A status page setting. The status page edits the sites; SIGHUP reloads them |
| | `-seep-sites FILE` | The sites, one per line: `NAME@GEN PROFILE ADDR[,ADDR] DOMAIN[,DOMAIN] [dedicated] [hold-only\|off]`. PROFILE is `quiet` (credential sinks) or `bait` (sinks and bait files; needs `-domain-tld` and the bait plug-in turned on). `hold-only` or `off` is the state the site's app gets from its health check. Empty: `seep-sites` beside `-seed-file`, made when missing |
| | `-seep-kit NAME@GEN` | Write a site's kit beside `-seed-file` (its key, the listener's certificate and pin, the endpoint), and exit. Reads `LABREA_SEEP_KEY` or `seep.key`, never makes `seep.key` |
| | `-seep-endpoint IP:PORT` | The address the sites' apps connect to, which their kits name. Empty: `-public-ip` with `-seep-listen`'s port, else `-seep-listen`. A status page setting |
| Offline | `-replay FILE` | Run a fixture against the persona in memory, and exit |
| | `-build-world FILE` | Sanitize a captured world YAML into `-world-out`, and exit |
| | `-world-map FILE` | Renaming table for `-build-world` |
| | `-world-out FILE` | Output of `-build-world` (default `world.yaml`) |

Environment variables. Secrets are read only from the environment, never from flags:

| Variable | Read by | What |
|---|---|---|
| `LABREA_MODEL_KEY` | labrea | The model fallback's key |
| `LABREA_OTX_KEY` | labrea, install.sh | The AlienVault OTX API key of the 0-Day check (`-otx-url`): letters, digits, `.`, `_` and `-`, at most 256. A key saved on the status page wins over it. `install.sh` writes it to `/etc/labrea/secrets.env`, in place of any there; unset changes nothing |
| `LABREA_EXPORT_TOKEN` | labrea | Bearer token for `-export-url` |
| `LABREA_WEBHOOK_TOKEN` | labrea | Bearer token for `-webhook-url` (PagerDuty: the routing key) |
| `LABREA_WEBHOOK_SECRET` | labrea | HMAC key for the webhook signature |
| `LABREA_ADMIN_TOKEN` | labrea | The status page's token, 16 characters or more |
| `LABREA_FEED_TOKEN` | labrea | The threat intelligence feed's token (TAXII and bundle), 16 characters or more |
| `LABREA_FEED_PUSH_TOKEN` | labrea | Bearer token for `-feed-push-url` |
| `LABREA_FEED_PUSH_USER`, `LABREA_FEED_PUSH_PASSWORD` | labrea | HTTP Basic credentials for `-feed-push-url`, in place of the token |
| `LABREA_LURE_KEY` | labrea | Signs lure kits, 16 characters or more |
| `LABREA_SEEP_KEY` | labrea | Derives the seep site keys (`-seep-listen`, `-seep-kit`), 32 characters or more. Unset, La Brea uses `seep.key` beside `-seed-file`; set, it wins over that file |
| `LABREA_DOMAIN_TLD` | labrea, install.sh | Used when `-domain-tld` is unset |
| `LABREA_DNS_ZONE` | labrea, install.sh | Used when `-dns-zone` is unset |
| `LABREA_MODEL_BODY` | labrea | Used when `-model-body` is unset |
| `LABREA_MODEL_API` | labrea | Used when `-model-api` is unset |
| `LABREA_PUBLIC_IP`, `LABREA_ADMIN_IP` | compose.yaml, install.sh | The tarpit's and the management interface's addresses |
| `LABREA_SSH` | install.sh | `1` lets the public plan serve SSH on the tarpit address |
| `LABREA_DNS_ADDR` | install.sh | The public address DNS gives the DC; with a public one the plan may serve DNS |
| `LABREA_PUBLIC_REPLAN` | install.sh | `1` on an upgrade: write the seed's listener flags again, keep every other flag |
| `LABREA_FLOOR` | install.sh, ec2.sh | Writes `-floor` to `labrea.conf` (first install and upgrade); unset changes nothing |
| `LABREA_SENSOR` | install.sh, ec2.sh | Writes `-sensor` to `labrea.conf` (first install and upgrade): letters, digits, `.`, `_` and `-`, at most 64; unset changes nothing |
| `LABREA_SEEP` | install.sh | `1`: adds the seep listener on TCP 9443 of the tarpit address, an empty sites file (`/var/lib/labrea/seep-sites`) and `LABREA_SEEP_KEY` (not when La Brea made `seep.key`) |
| `LABREA_SEEP_ADDRS` | ec2.sh | The seep sites' egress IPv4 addresses: one TCP 9443 security group rule each, and `LABREA_SEEP=1` |
| `LABREA_SITE_TLS` | install.sh | `1`: serve the site over HTTPS on TCP 443 of the tarpit address with `/etc/labrea/tls/site.crt` and `site.key` (`deploy/cert.sh push`): adds `-tls-listen`, `-tls-cert` and `-tls-key`, and the plan keeps 443 for the site. For an installed host only. It stops before any change when the files are missing, the `labrea` user cannot read the key, or labrea's check of the new flags fails |
| `LABREA_CERT_EMAIL` | cert.sh | The certificate authority account's contact address (`issue`, `renew`) |
| `LABREA_CERT_ACCEPT_TOS` | cert.sh | `1`: you read and accept the certificate authority's subscriber agreement (`issue` stops without it) |
| `LABREA_CERT_DNS` | cert.sh | lego's DNS provider (default `route53`); lego reads its credentials from your environment |
| `LABREA_CERT_DIR` | cert.sh | lego's folder for the account, the certificate and its key (default `~/.labrea-cert`) |
| `ARCHES` | package.sh | Architectures to build (default `amd64 arm64`) |
| `ASN_DB` | package.sh, ec2.sh | An IP-to-ASN table (`ip2asn-combined.tsv.gz`) to put in the package; `install.sh` installs it and adds `-asn-db` when `labrea.conf` has none |
| `SUBNET` | docker-egress.sh | The compose network (default `172.30.53.0/24`) |

## Extending La Brea with modules

New modules make new hosts, which appear in the world. This section shows how.

### Plug-in anatomy

A plug-in is a folder `plugins/<name>/` with a `plugin.yaml` and the files it names. It is data
only. The persona enables it by listing its name in `plugins:`. The top-level keys:

- `name`: must match the folder name.
- `category`: `attack-type` (a weakness: SQL injection, uploads, AD), `web-service` (a product with
  its own CVE) or `hosts` (only adds kinds of host to the maze).
- `modules`: each has a `match` (`listener`, `methods`, `path` or `path_regex`), a `respond` (a core
  responder `kind` such as `static`, `dump`, `env`, `login`, `page`, `redirect`, `sql`, `upload`, `webshell`,
  `k8s`, `winrm`, `vite`, `drupal`, `vmdir`, `vcenter` or `node`, with its settings), a `trigger`, and optionally
  `cost` or `cost_per_mb`, and `cve`: the product's CVE ids (`CVE-2026-143945`; more than one
  separated by commas or spaces). A request that a trigger with T1190 in `attack` answers carries
  them in its event's `cve`, and the feed gets a vulnerability for each (Threat intelligence feed).
  A module whose `cve` holds something else is refused.
- `stage_map`: trigger and outcome to stage, e.g. `backup.download: 3`.
- `attack`: trigger to the MITRE ATT&CK techniques it shows, e.g. `vite.exploit: [T1190]`. A
  trigger left out shows none. A request fires only its highest trigger, so list there the
  techniques of the lower ones it implies (`vite.command: [T1190, T1059.007, T1059.004]`). Each ID
  must be in the core's table (`internal/core/attack.go`, with its name and tactics as ATT&CK v19
  gives them); a plug-in that
  names another, or a trigger not in `stage_map`, is refused.
- `delay`: per-stage `base` and `growth`, which the core clamps.
- `tests`: steps (`request`, `expect`) run at every start. A plug-in with modules and no tests is
  refused. A plug-in with only hosts or tool profiles needs no tests.
- `maze`: kinds of generated host (below).
- `hosts`, `trees`, `crumbs`, `services`, `public`, `dns_records`, `active_directory`: named hosts
  and what leads to them (below).
- `tools`: tool profiles (below).
- `paths: own`: the product's URL paths are its own, so the persona site's path renames skip them.

Values in a plug-in go through the same rewriting as the persona: `{% pick %}` choices, `${var}`
persona variables, and the identity rename. Write names as the persona has them (`bwp-db01`,
`brindlewoodpay.example`); each deployment renames them.

### Worked example: a new kind of host

This plug-in adds rsnapshot backup servers to the maze. The database host's crumbs lead to them,
and their config names the hosts they lead to.

1. Create `plugins/rsnapshot/plugin.yaml`:

   ```yaml
   # rsnapshot backup server: a kind of host in the maze. Its config names the hosts its crumbs lead to.
   name: rsnapshot
   category: hosts
   maze:
     - role: rsnapshot
       template: linux     # a copy of the persona's first Linux server with a login account
       tier: 1             # 1 ordinary .. 3 high-value data (4 child-domain DCs)
       near: [bwp-db01]    # db01's crumbs lead to this kind or another kind near it
       names: [{% pick "rsnap_n" "rsnap" "snapshot" %}{% pick "maze_lsep" "" "-" %}]
       host:
         dirs: [/var/cache/rsnapshot]
         files:
           /etc/rsnapshot.conf: |
             config_version	1.2
             snapshot_root	/var/cache/rsnapshot/
             cmd_ssh	/usr/bin/ssh
             retain	daily	7
             retain	weekly	4
             logfile	/var/log/rsnapshot.log
             # ${host} keeps /etc of each host it backs up
             backup	root@${next}:/etc/	${next}/
   ```

   rsnapshot's config fields are separated by tabs, as in the real file.

2. Enable it. Add `rsnapshot` to the `plugins:` list in `personas/brindlewood/persona.yaml`:

   ```yaml
   plugins: [exposed-backups, login-bruteforce, sqli-os-command, upload-webshell, kubernetes, azure, active-directory, monitoring, linux-tools, rsnapshot]
   ```

3. Check it loads. Build, make a lure kit to get an SSH login, and start the SSH and DNS listeners
   on loopback:

   ```
   go build -o labrea ./cmd/labrea
   export LABREA_LURE_KEY=$(openssl rand -hex 16)
   ./labrea -seed-file deploy_seed -ssh-listen 127.0.0.1:2222 -lure demo -lure-host backoffice.example.com
   ./labrea -seed-file deploy_seed -listen 127.0.0.1:8080 -ssh-listen 127.0.0.1:2222 -dns-listen 127.0.0.1:5353 -lures demo
   ```

   Run the second command in its own terminal: it keeps serving. Use another terminal for the steps
   below. The start line lists `rsnapshot`. A bad role stops the start with an error that names the
   file:

   ```
   personas/brindlewood/world.yaml: plugins/rsnapshot/plugin.yaml: maze role rsnapshot: name "bkp-" used twice
   ```

4. Log in and follow the crumbs. The SSH user and password are in `lure-demo/env`, in the settings
   with `SSH` in their names (for example `..._SSH_USER` and `..._SSH_PASSWORD`);
   `lure-demo/README.txt` gives the user too. The user is the renamed admin,
   for example `mwpadmin`. The crumbs that name the next hosts also carry their logins. Where they
   are differs by deployment and by session: a notes file in a tool folder under `/opt`, `/srv` or
   `/usr/local` (`NOTES.md`, `README.txt`, `hosts.txt`, `docs/hosts.md`, `ACCESS`), scripts in
   `/usr/local/bin` or `/usr/local/sbin`, `/etc/hosts`, cron jobs in `/etc/cron.d`, and shell
   histories. Look first, then `cat` the notes file you find, for example:

   ```
   ssh -p 2222 mwpadmin@127.0.0.1 'tail -5 /etc/hosts; ls /opt /srv /usr/local'
   ssh -p 2222 mwpadmin@127.0.0.1 'cat /srv/mwpay-ops/NOTES.md'
   ```

   ```
   rsnap-08 (10.123.3.64)
     user: mwpadmin
     pass: ...
     ssh, password auth
   ```

   Each session sees its own slice of the maze. The database host leads to one or two hosts, picked
   from every kind near it, so many sessions find none of this kind. If you find no `rsnap` or
   `snapshot` host, log in from another source address: each one is a new adversary. On Linux every
   `127.0.0.x` is local: `ssh -b 127.0.0.2 -p 2222 ...`.

5. See it in DNS. The host entered the zone when the maze gave it away:

   ```
   dig @127.0.0.1 -p 5353 +short rsnap-08.corp.marlworthpay.co.uk
   dig @127.0.0.1 -p 5353 +short -x 10.123.3.64
   ```

   A name no session has been given gets NXDOMAIN. The PTR answer exists only if this deployment has
   reverse zones, a seeded choice made in about two of three deployments. Otherwise the query is
   REFUSED.

6. Reach it through the SSH listener. `-J` jumps to it. `-L` forwards a port to it; here it is the
   session from `127.0.0.2`, which was given `rsnap-03`:

   ```
   ssh -J mwpadmin@127.0.0.1:2222 mwpadmin@rsnap-08 'cat /etc/rsnapshot.conf'

   ssh -b 127.0.0.2 -N -L 2203:rsnap-03:22 -p 2222 mwpadmin@127.0.0.1 &
   ssh -p 2203 mwpadmin@127.0.0.1 'cat /etc/rsnapshot.conf'
   ```

   ```
   ...
   # rsnap-03 keeps /etc of each host it backs up
   backup	root@rsnap-20:/etc/	rsnap-20/
   backup	root@mwp-fs11:/etc/	mwp-fs11/
   ```

   The `${next}` line was written once for each host this one leads to.

The maze role fields:

- `template`: a persona host name, or a class: `linux` (the first Linux server with a login account;
  the copy keeps its image and admin login) or `windows` (the first member server other than the web
  host). There is no class for DCs.
- `tier`: 1 ordinary up to 3 high-value data, 4 for child-domain DCs. A host leads to kinds at most one
  tier above its own.
- `names`: name prefixes. The maze numbers them from 02. Linux names are lower case, Windows names
  upper case. A name another role uses is refused. With a seed some hosts go by a themed name from
  `world.yaml`'s `host_names` instead: names listed under the role's name first, then `any`.
- `near`: persona hosts whose crumbs lead to this kind first.
- Optional: `postgres`, `data` (`customers`, `cards`, `source`), `repos`, `databases`, `dc`, `domains`.
- `host`: fields laid over the template: `users`, `groups`, `dirs`, `meta` (`"mode owner group"`),
  `env`, `umask`, `bins` (path to size), `procs`, `listen` and `files`. `users` and `groups` are
  added to the template's. Every other field replaces the template's, so list all of it you want.
- In files, `${host}` is the generated host's name, and a line with `${next}` repeats once per host
  this one leads to (it is dropped if there are none). Credentials are written
  `${issued:maze:<what>.<user>@${host}}`, so each session gets its own.
- `gateway`: the role's hosts lead into another company (a world inside the maze): `story`, `from`
  (the roles whose generated hosts lead to one), `rate` (per hundred of their next hosts), `ad`
  (`local`, `corp` or `either`), `account` (`ad:<name>` added to the far side's domain, or
  `ssh:<name>` on the far side's host of this role; `{parent}` is the gateway company's initials) and
  `needs_domain` (only with `-domain-tld`). Its `names` are fixed, not picks, and its template is
  Linux. Its files, paths and `meta` may hold `${world:KEY}`, filled from the far side before it
  loads; `plugins/worlds/plugin.yaml` lists the keys.
- The persona must have a maze: an `active_directory` section and a Windows member server.

For a real host kind, copy the software's files verbatim from its packages, at their default paths.
Give binaries and files the admin cannot read a size in `bins:` only. `plugins/monitoring` does this
for Prometheus and Grafana: it is the shipped example to copy.

### Named hosts, services and public names

A plug-in can also add one named host, with what leads to it and what it serves:

- `hosts:` hosts in world.yaml's schema, e.g. `bwp-news01` at `10.20.5.31`.
- `trees:` folders of the plug-in copied onto a host (`from`, `host`, `to`, `owner`, `verbatim` for
  files not to rename, `system: true` for package modes).
- `crumbs:` text appended to world hosts' files that leads to the new host, e.g. a line in
  `bwp-db01`'s `pg_hba.conf` or `.bash_history`.
- `dns_records:` static A records in the AD zone. `active_directory:` added `users` and `groups`.
- `services:` network services on world hosts:

  ```yaml
  services:
    - name: cms              # unique; not a core listener's name
      engine: http           # http (the plug-in's modules answer), vite, vmdir or node
      host: bwp-news01       # a world host
      ports: [80]            # ssh -L and -J to host:port reach it
      vhosts: ['{% pick "cms_vhost" "newsroom" "developer" %}.brindlewoodpay.example'] # http only
      headers: {Server: nginx/1.18.0 (Ubuntu)}     # http only: in place of IIS's
      not_found: recordings/nginx-404.html         # http only
      # tls: true            # the core terminates TLS with a certificate made for the host
  ```

  A module answers a service with `match: {listener: cms}`. A request on the web listener whose
  `Host` matches a vhost is answered entirely by that service. `-plugin-listen cms=ADDR` also serves
  it on the tarpit's own address, posing as a port forward. `-plugin-tls cms=CERT:KEY` adds your
  certificate.
- `public:` names in the company's domain, e.g. `{name: newsroom, host: bwp-news01}`. `-dns-records`
  publishes them at the public address; inside the world they resolve to their host.

### Tool profiles

`tools:` in a plug-in profiles programs an attacker drops on a host. See
`plugins/linux-tools/plugin.yaml` and the comments in `internal/shell/tools.go`:

- recognition: `names`, `markers` (strings in the bytes), `sha256`, and `kind` (`script` or `elf`);
- output: `banner`, `default`, `args` rules (a regexp on an argument, first match wins), `exit`, and
  `steps` (emulated commands and their output, as the script would run them);
- behaviour: `hold` (seconds it runs; the core caps the reply), `runs` (`always`, or an egress
  condition such as `timeout`), `listen` and `port` for a server mode, `engine` for a core engine;
- Windows tools also take `detect` (Defender quarantines it) and `class` (`discover` or `lateral`).

### CVE plug-ins from lab recordings

A `web-service` plug-in emulates one product and its CVE. They are built like this:

1. Install the vulnerable version in a lab. Record every exchange: probes, scanners, the public
   exploits, error pages, patched behaviour. The recordings go in the plug-in (`recordings/`).
2. Port the product's own logic into an engine package (`internal/vite`, `internal/drupal`,
   `internal/vmdir`, `internal/nodeapi`) that parses and evaluates without running anything. The Vite,
   Drupal and Node engines run in the sandbox. vmdir's directory logic runs in the core, on LDAP parsed in the sandbox.
3. Prove it: a replay test plays every recording through the engine and compares the bytes, fuzz
   targets cover each parser, and the plug-in's `tests:` cover the chain and show that common guesses
   fail and an uncommon guess logs on.

### Adding a persona

1. Copy `personas/brindlewood/` to `personas/<name>/`.
2. In `persona.yaml`, set `name`, the `identity` block (brand, initials, partners, people, nets, TLDs
   and site paths), `plugins`, `vars` and the `server` section.
3. Rewrite `world.yaml`: hosts, database, AD, cluster, tenant, DNS and the maze. Keep the
   `${issued:...}` placeholders for every secret. `-build-world` turns a captured environment into a
   world with its secrets replaced by placeholders (see [secrets in a captured world](#secrets-in-a-captured-world)).
4. Adjust `choices.yaml`, `layouts/` and `pages/`. The first alternative of each choice is the
   persona as written.
5. Run it with `-persona personas/<name>/persona.yaml`, check `-identity`, and make sure every
   plug-in still passes its tests at start.

### Secrets in a captured world

`-build-world` looks for secrets in every key, value and comment, also inside base64 text. It
removes private keys and password hashes. Passwords in connection strings and prose, values of
secret-named keys, AWS key pairs, JWTs and service-account tokens become `${issued:...}`
placeholders. It prints each secret it replaced as rule, path and the first 12 hex of the secret's
SHA-256, never the secret.

After these rules, bare provider tokens are found by their fixed prefix, alphabet and
length. A token must be a whole run of `[A-Za-z0-9_-]` (and its own `.` or `/` separators), so a
longer word that starts like one stays. Each token becomes the placeholder of a kind that mints the
same format for each session (`HASH` is the first 12 hex of the token's SHA-256):

| Token | Rule | Placeholder |
|---|---|---|
| `ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_` + 36 base62 | `github_token` | `${issued:github:ghp.HASH}`: 30 random base62 characters and their CRC32 in 6 base62 digits |
| `github_pat_` + 82 | `github_fine_grained_token` | `${issued:github:pat.HASH}`: 22 and 59 random base62 characters joined by `_` (the check part is not real) |
| `glpat-` + 20 | `gitlab_token` | `${issued:gitlab:HASH}` |
| `xoxb-` + 2 ids + 24, `xoxp-` + 3 ids + 32 hex | `slack_token` | `${issued:slack:xoxb.HASH}` |
| `https://hooks.slack.com/services/T…/B…/` + 24 | `slack_webhook` | `${issued:slack:webhook.HASH}` |
| `sk_live_`, `rk_live_`, `sk_test_`, `rk_test_` + 24 or 99 | `stripe_key` | `${issued:stripe:sk_live.HASH}`: the 24-character form |
| `AIza` + 35 | `google_api_key` | `${issued:google:api.HASH}` |
| `GOCSPX-` + 28 | `google_oauth_secret` | `${issued:google:oauth.HASH}` |
| `hf_` + 34 letters | `huggingface_token` | `${issued:huggingface:HASH}` |
| `dop_v1_`, `doo_v1_`, `dor_v1_` + 64 hex | `digitalocean_token` | `${issued:digitalocean:dop.HASH}` |
| `SG.` + 22 + `.` + 43 | `sendgrid_key` | `${issued:sendgrid:HASH}` |
| `sk-proj-` + 74 + `T3BlbkFJ` + 74, `sk-` + 20 + `T3BlbkFJ` + 20 | `openai_key` | `${issued:openai:HASH}`: the `sk-proj-` form |
| `sk-ant-api03-` + 93 + `AA` | `anthropic_key` | `${issued:anthropic:HASH}` |
| `sk-or-v1-` + 64 hex | `openrouter_key` | `${issued:openrouter:HASH}` |
| `xai-` + 80 | `xai_key` | `${issued:xai:HASH}` |
| `npm_` + 36 base62 | `npm_token` | `${issued:npm:HASH}`: 30 random base62 characters and their CRC32 in 6 base62 digits |
| `pypi-AgEIcHlwaS5vcmc` + 50 or more | `pypi_token` | `${issued:pypi:HASH}`: the fixed start and 160 random base64url characters (not a valid macaroon) |

The user part's first word picks the token type (`ghs`, `pat`, `xoxp`, `webhook`, `rk_live`, `oauth`,
`dor`). A hand-written placeholder without one, such as `${issued:github:ci}`, gets the first type
of its row. A token under a secret's name (`GITHUB_TOKEN=...`, `api_token:`) keeps the keyword
rule's `${issued:secret:...}`.

## Shipped plug-ins

| Plug-in | Category | What it emulates | State in the shipped persona |
|---|---|---|---|
| `exposed-backups` | attack-type | A database dump left in the site's backup folder; `web.config`, `trace.axd` and `elmah.axd` refused | enabled |
| `node-rules-runner` | web-service | A Node 26.15.0 rules API that crashes on CVE-2026-143945's `JSON.parse` bug | enabled |
| `vite-dev-server` | web-service | A Vite 7.3.7 dev server, CVE-2026-140097 | enabled |
| `login-bruteforce` | attack-type | The back-office login: issued or leaked passwords, and uncommon guesses, work. Old login addresses (`/login.aspx`, `/Account/Login`) redirect to it. A `.env` in the site's root leaks a login per session | enabled |
| `sqli-os-command` | attack-type | SQL injection in the tracking page, to `COPY FROM PROGRAM` on the database host | enabled |
| `upload-webshell` | attack-type | The KYC upload's case-sensitive filter and the web shells uploaded through it | enabled |
| `kubernetes` | attack-type | The k3s API server and kubelet, `kubectl` from the database host | enabled |
| `azure` | attack-type | IMDS, Entra ID, Resource Manager, Key Vault, storage and Graph from fake hosts | enabled |
| `active-directory` | attack-type | The domain: shares, winrs, mimikatz, Rubeus, Certify, ntdsutil, and the SMB, Kerberos, LDAP, DNS, RDP and WinRM listeners | enabled |
| `monitoring` | hosts | Prometheus and Grafana servers in the maze | enabled |
| `linux-tools` | attack-type | Tool profiles: linpeas, LinEnum, pspy, chisel, ligolo-ng, socat, PwnKit, Dirty Pipe, Baron Samedit | enabled |
| `iis-nemesiis` | web-service | IIS and ASP.NET NemesIIS, CVE-2026-142748 | enabled |
| `drupal-newsroom` | web-service | A Drupal JSON:API newsroom, CVE-2026-154269 | gated |
| `vcenter-vmdir` | web-service | vCenter 8.0 U3's directory service, CVE-2026-123903 | enabled |
| `worlds` | hosts | Gateways to other companies inside the maze: a subsidiary and a reseller | enabled |
| `seep-bait` | attack-type | The bait files of `bait` seep sites ([the 404 seep](#the-404-seep)): a leaked `.env` and config JSON with a back-office account | off: `-enable-plugins seep-bait` (or `all`) |

`node-rules-runner` answers a JSON `POST` the way a service calling `JSON.parse` on Node 26.15.0 does:
V8's exact error messages, positions and lines (checked against 2078 inputs to real Node), Node's
chunked framing, and the crash. `POST /api/validate` with the public trigger (deeply nested arrays)
gets no reply and a closed connection, and the service stays down for systemd's `RestartSec` (10 s)
for that adversary. `POST /api/process` runs the posted `customLogic` as the PoC's server does: the
PoC's stages print their recorded output with fresh addresses, and its command, or an `execSync`,
runs in the host's emulated shell as `rules`. Serve it with `-plugin-listen rules=ADDR`. Inside the
maze, a cron script on `bwp-db01` posts rules to `10.20.5.42:3000`; `curl` from a maze shell and
`ssh -L` both reach it.

The same port also serves an MCP server, as the official TypeScript SDK does. `POST /mcp` (also
`/mcp/` and `/api/mcp`) is Streamable HTTP with sessions. `GET /sse` and `POST /messages` are the
older HTTP+SSE transport. `GET /` and `GET /info` name the endpoint; `GET /health` answers
`{"status":"ok"}`. The tools wrap the app: `validate_rule`
and `run_rule` call its two routes, `read_rule_file` reads under the rules directory (`../` gets
out), and `query_ledger` runs a `SELECT` on the ledger database through the SQL emulator, with no
write kept. A tool call fires the same trigger, stage and command intel as its route. Each event
stream takes a slot of its own (16 in all, 2 for each address), apart from the raw slots. A stream
ends after 5 minutes with no message and gets a comment every 15 to 30 s until then. One POST
takes a maximum of 4 tool calls. Its replies stop at 2 MiB: a reply past that is an internal
error. A stream queues a maximum of 2 MiB for a client that does not read. The server
never sends a request of its own. Telemetry kind `mcp` logs each method, tool, its arguments and
the client's name and protocol version.

`vite-dev-server` answers the app's own files from lab recordings and emulates the rest from Vite's
source: the CVE's `import.meta.glob` and `import(...)` sinks, Range requests, `?raw`/`?url`/`?inline`
and JSON imports, `import.meta.env`, HMR clients that get errors pushed to them, and the restart a
write to `vite.config.js` or an `.env` file causes. A payload's code can set global properties
(`globalThis.x = ...`, `x += ...`, `x.push(...)`, `x[i] = ...`), and they stay set for the next
request, as in the real process: a payload uploaded in chunks (`globalThis._pc[0] = "..."`, then
`Function(globalThis._pc.join(""))()`) is whole at its last request. A session holds a maximum of
256 KiB of global data, 64 names and 4096 elements; all sessions together hold a maximum of 16 MiB
of memory for them (the bytes, and 128 bytes for each name and element). When that is full, a new
request takes the room of sessions that sent no request for 5 minutes: their dev servers start
again. Past a limit the payload gets Vite's "not static" error. A restart, a crash or
`process.exit` clears them; a failed sandbox request does not. Each Function body a payload builds
at run time (`Function` or `new Function`), and the code it gives `eval`, is logged as a decoded
layer (`payload_decoded`, T1059.007), with the IOCs in its first 256 KiB. `eval` itself still gets
the "not static" error. The reader follows what payload stages use: `?:`, `==` and `===`, `if` and
`else`, `try` and `catch`, function expressions, arrow functions and `.bind`. `zlib`'s inflate and
gunzip decode a compressed stage as text with Go's decoders (at most 1 MiB), and the text is logged
as a decoded layer, also when the reader does not follow the stage (loops). A `vite` event logs the
whole target (16 KiB at most). It is logged after the hold, with `delay_ms`, `ua` (cut at 512
bytes), `fp`, `hdr_fp`, `hdr_order` and `ua_mismatch` (as `request` events write them), `bytes` (the request body's length) and, on a 500
reply, `err`: the first 200 characters of the error's message. For a request that went as far as an exploit, the target is read
percent-decoded: its URLs and addresses become IOCs, and a layer it carries encoded (base64 or hex,
also deflated) that no call of the request read is logged (`payload_decoded`, api `uri`). A deflated
layer must be a whole stream there: one cut short is a chunk of an upload, and gives nothing. When the
chunks of an upload join to the base64 of a whole deflate, zlib or gzip stream of text, the text is
inflated (nothing runs it) and logged once a session (`payload_decoded`, api `chunks`) with its
IOCs. A POST with a body to a path that ends in `/_sw_rpc` (the hook a payload's implant installs)
is an exploit (stage 1) with T1505.003, but it stays a 404: the implant protocol is not known, so
it is not emulated. A body that only stores a chunk gives no IOCs, because a URL cut at the
chunk's end would be a false one; the joined payload gives them. Its replay test checks
it against four lab runs of the real server; the few replies that still differ are listed there
with the reason. Serve it with `-plugin-listen vite=ADDR`, or reach it with `ssh -L` to the dev
host's port 5173. The dev host holds bait for key harvesters: an OpenAI key in the project's
`.env` and an Anthropic key in `~/.bash_aliases` and the dev server's environment. They are
[canaries](#canaries): each session reads its own key, and `cred_issued` names the canary.

Some replies of these three are not lab recordings yet, so a careful attacker may tell them from the
real product (the missing captures are in [IMPROVEMENTS.md](IMPROVEMENTS.md)). `iis-nemesiis` and
`vcenter-vmdir` ship on; to turn one off, take it out of the persona's `plugins:` list.
`drupal-newsroom` is gated: built and tested, but not in that list. To enable it, add its name to the
list, or name it in `-enable-plugins` (`all` turns on every plug-in, as `deploy/install.sh` and so
`deploy/ec2.sh` do).

- `iis-nemesiis`: its replies are hand-made. It reads a request body of any method (also one sent
  with `Expect: 100-continue`) up to the site's `maxRequestLength` (10 MiB at most; a longer body
  gets ASP.NET's 500, and one declared over 30000000 bytes IIS's 404.13), hashes it and inspects it in the sandbox. A program in
  it gives a `file` IOC and the addresses in its strings. Text gives the addresses in it and in the
  layers it carries encoded. The injected code reads the body through `HttpContext.Current`,
  `Items`, `Request.BinaryRead`, `InputStream`, `ContentLength` and `TotalBytes`. `Assembly.Load` of
  the body, or of bytes the code decoded, answers as .NET does: a .NET assembly loads and its code
  does not run; anything else raises `BadImageFormatException` (the 500 page). The load is logged
  whatever members follow it: a call on what `CreateInstance` made is logged in `invokes` and gives
  `Nothing` unless the model answers it ([model answers on Windows](#dropped-payloads): the
  model's string, or a throw that gives the 500 page). Such a request fires
  `nemesiis.loader` (stage 2, T1190 and T1620). When the code also runs a command, the command's
  trigger fires instead, and the loads are still logged. Each session has its own app domain on the
  site, kept in memory: `HttpRuntime.Cache` (and `HttpContext.Current.Cache`) keeps strings, bytes
  (their hash, size and inspection only) and objects between requests, at most 64 items and 128 KiB a
  session, for at most 128 sessions. A `ProcessStartInfo` stored there can be changed and started
  later, and `Assembly.Load` of stored bytes loads as above. The type initialiser of a built page
  runs once per app domain. After `idle_timeout` (in the respond block; a Go duration, default
  `20m` as in IIS, `0` for never) without a request from the session to the site (any page), the
  app pool has recycled:
  the cache is empty and the initialiser runs again from the built assembly, with no compile. A
  restart of La Brea is an app pool restart. VB's `Shell` gives the new process ID at once (0 with
  `Wait` set) and the program shows in `tasklist` until it would have ended. A session's process
  table keeps at most 64 started programs; past that a `Shell` program runs and is logged, but does
  not show. The VB reader reads expressions nested at most 64 deep (call arguments, parentheses and
  the parts of a concatenation); a statement nested deeper is logged as unparsed, where .NET
  compiles it.
- `drupal-newsroom`: pages are recordings, but filtered JSON:API documents are composed from
  recorded objects. It answers on its vhost, `ssh -L` to port 80 of its host, or `-plugin-listen cms=ADDR`.
- `vcenter-vmdir`: the SRP exchange replays lab recordings; the HTTPS and VAMI replies are not
  captured from an appliance yet. Its services are `vmdir`, `vmdir-ldaps`, `vcenter` and
  `vcenter-vami` (`-plugin-listen vmdir=:389,vmdir-ldaps=:636,vcenter=:443,vcenter-vami=:5480`).
  Its backup script on BWP-FS01 holds the [canary](#canaries) `svc-vcbackup@vsphere.local`.
  The landing page's links answer: `/css/default.css`, and `/certs/download.zip` with the VMCA
  root for each platform (`certs/lin`, `certs/mac`, `certs/win`), named by its OpenSSL subject hash.
  `/favicon.ico` is the proxy's empty 404. A vCenter trigger fires only for vCenter's own paths
  (`/ui`, `/websso`, `/sdk`, `/mob`, `/folder` and the API roots under `/api` and `/rest`).

`worlds` is on, not gated: it emulates no product. Its far sides have not had a realism round yet
(do they read as two companies, side by side?). It draws gateways only with `-seed-file`; see
[worlds inside the maze](#worlds-inside-the-maze).

## Limits and status

The core, the listeners, the maze, DNS, telemetry, the lure kit and the enabled plug-ins are done
and tested. [IMPROVEMENTS.md](IMPROVEMENTS.md) lists every known limit, either blocked on data we
don't have or kept on purpose, with the reason. The main ones:

- The IIS error and login pages are hand-written approximations, and HTTP.sys's URL limit is not
  measured. They must be replaced by lab recordings before a serious deployment. HTTP.sys's error
  pages follow the recorded 414 page; a refusal whose HTTP.sys reply is not recorded closes the
  connection with no reply.
- The IIS, Drupal and vCenter CVE plug-ins' replies are not all lab recordings. The IIS and vCenter
  ones ship on; the Drupal one is gated.
- RDP stops after the logon: no desktop is drawn.
- The SSH listener serves no SFTP subsystem.
- The SSH listener keeps at most 8 KiB of a client's first bytes, until its NEWKEYS, to find its
  HASSH. It keeps at most 64 RSA host keys (the least recently used goes first), and makes one at a
  time.
- `-kerberos-listen` always serves TCP and UDP. UDP can be used for reflection, up to 2048 replies
  waiting, about 4,000 a second; DNS has a global limit, Kerberos does not. `compose.yaml` and
  `deploy/install.sh` do not serve Kerberos on the internet; if you do, leave 88 UDP unpublished.
- The 404 seep has a JavaScript package only (`labrea-seep`, Express, Connect, Koa and Hono). The
  Java package and the Fastify, NestJS and Next.js adapters come later. The package comes from the
  status page as a file, not from a registry. Its Node.js and Deno test lanes run; its Bun lane has
  not run yet. A bait file's back-office URL is `https://` only when the site serves HTTPS
  (`-tls-listen`, [HTTPS site on 443](#aws-ec2)) with a certificate that names the app portal host;
  without it, it is plain HTTP, and La Brea logs a warning. The sinks do not read
  `multipart/form-data` bodies.
- `deploy/cert.sh` and `install.sh`'s `LABREA_SITE_TLS=1` are tested with a fake lego, a fake
  `ec2.sh` and temporary folders only. They have not run yet against Let's Encrypt, Route 53 and an
  EC2 host.

Decisions taken while building:

- Go for the core, the parsers and the listeners: one static binary.
- The parsers run in a re-execution of the same binary under seccomp, not a separate binary: one
  artifact to ship.
- RDP is network level authentication only: the smallest parser surface for the logon, which is what
  the listener is for.
- Query strings are split on `&` only, as ASP.NET does, so stacked queries with `;` reach the SQL
  engine.
- The model fallback is provider-agnostic and off by default. It runs outside the sandbox, and its
  answers are checked against the world before they are shown or cached.
- Uploaded binaries keep only their size, hash and matched tool, and are served as zero bytes: the
  tarpit never hosts a payload.
- Guessed AD passwords do not count against lockout: locking a bot out would end its stay.
- One TLS front does the handshake on every TLS listener and on RDP. It keeps the client hello on
  its connection, so the JA4 store holds at most 2048 entries and never leaks. A listener whose real
  product is not Go does not offer X25519MLKEM768 (on RDP, not P-521 either), and a plug-in's http
  service closes where net/http would answer in Go's words. The Kubernetes listeners keep Go's
  replies: the real ones are Go. Through an `ssh -L` tunnel the same services offer the same key
  exchanges and replies (the IIS sites give HTTP.sys's pages), but keep no JA4 and log no
  `tls_failed` or `tls_only`.
- RDP takes TLS 1.0 to 1.2, as Windows Server 2019 does, also with the RSA key exchange suites
  `TLS_RSA_WITH_AES_128_CBC_SHA` and `TLS_RSA_WITH_AES_256_CBC_SHA` that TLS 1.0 clients ask for.
  The other TLS listeners keep TLS 1.2 as their minimum.
- A failed handshake, a certificate grab and a refused request make no adversary: scanners would
  inflate the counts.
- Attackers are not users: all passwords are logged in plaintext, outside the feed. This includes
  the passwords they try, the secrets La Brea issued and lure kit passwords.
- An uncommon guessed password logs on where La Brea sees it in clear, so a dictionary bot gets in
  after its common entries fail (see [credentials](#credentials)). NTLM, Kerberos and RDP keep issued credentials.
- The shipped persona is original. A real attack run's recording stays outside the repository
  because of its licence; the shipped replay fixture is synthetic.

## Licence and attribution

- La Brea is licensed under the Server Side Public License, version 1 (SSPL): see `LICENSE`.
- The 404 seep client package (`clients/node/seep`, `labrea-seep`) is licensed under the Apache
  License 2.0: see `clients/node/seep/LICENSE`. It runs inside the customer's app, so it does not use
  the server's licence.
- Brindlewood Pay, its people and its data are invented. The data is fake by construction: drama
  phone ranges, example domains, test card numbers, card tokens with no card behind them. The name
  lists in `internal/bulk/data/` were written for La Brea from general knowledge, not copied from a
  dataset (see its `NOTICE`).
- Some plug-in files are copied from upstream software so that they match the real thing: Ubuntu's
  Prometheus packages and Grafana's package (`monitoring`), Drupal core files (`drupal-newsroom`) and
  a Vite project (`vite-dev-server`). They stay under their upstream licences. Each plug-in's header
  says where its files come from. `THIRD_PARTY_NOTICES.md` lists them, with the other copied files and
  the Go modules built into the binary, and `LICENSES/` holds the texts. The image and the package ship
  both.
- The logos in `assets/` are the project's own. The tarpit never serves them, and they are not in
  the image or the package.
