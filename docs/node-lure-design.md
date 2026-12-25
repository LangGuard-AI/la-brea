# 404 seep: a Node route-miss relay to La Brea

Status: draft for owner review (phase 1, design only). Date: 2026-12-25. Branch: `feat/node-lure`, from origin/main 2fd54cd. All path:line anchors refer to that commit. "seep" is a working code name; the package name is decision 8.

## 1. Verdict

Yes, the idea makes sense, and it can work. Every major Node framework has an exact route-miss hook. In that hook, Node gets the answer from La Brea and writes it through the app's own response, so no redirect occurs. Five parts of the idea change:

| User idea | Change | Reason |
|---|---|---|
| A plain proxy | Node signs the attacker IP. La Brea accepts it only from the site's own egress addresses. It keys the adversary on `seep|<site>/<addr>`, apart from direct sockets. | La Brea reads only the TCP peer (server.go:183-192). Without the signed IP, all clients become the Node IP: 16 adversaries at most per IP (tracker.go:94, 240-265), shared budgets, and the Node IP in the feed. A shared key space would let a forged IP take over a real IP's state (tracker.go:206-208, 221). |
| Use La Brea's web port | Use a private TLS listener on its own port, with a pinned certificate. | Port 80 is cleartext. An on-path party could read attacker data and change replies. |
| Every 404 goes to La Brea | Only serve paths (bait files, enabled login sinks) get La Brea's reply. Probe paths are logged in the background. Other suspect misses get a local hold, then the native 404. Real users get the native 404 at once. | Real users pay no delay and send no data. La Brea load follows attacks, not 404 volume. No 404 waits on La Brea, so 404 timing does not show the manifest. |
| Serve any path that La Brea has | Serve only a Node-style profile. | The web listener is an IIS 10/ASP.NET site (server.go:403-420). Behind Node, that is a tell. |
| The customer DNS maps lure hostnames | Recommended: no customer DNS change. The bait names La Brea's own registered persona domain. Your model also works (decision 15). | Customer names never touch La Brea's IP, PTR or certificates, and rating scanners never see emulated products in the customer's zone. |

The relayed hit gives each attacker its own bait. The tarpit value comes later, when the attacker uses that bait on La Brea directly. La Brea then sees the real socket and the full escalation, and it links the visit through the issued secret.

## 2. Terms

| Term | Meaning |
|---|---|
| Customer app | The customer's Node.js application. |
| Seep package | The npm package in the customer app (scoped neutral name, decision 8). |
| Seep listener | The new private TLS listener in La Brea (`-seep-listen`). |
| Site | One registration `NAME@GEN`: egress addresses, key, profile. |
| Root key | `$LABREA_SEEP_KEY`. It stays on the La Brea host. |
| Site key | `K_site`, derived from the root key. It goes to the customer app. |
| Manifest | The site's exact (method, path, class) entries, from the health endpoint. Classes: `probe`, `sink`, `bait`. |
| Serve path | A `bait` entry, or a `sink` entry that the customer enabled. La Brea's reply goes to the client. |
| Suspect request | A route miss that is not on a serve path and has no real-user signal (section 4). |
| Hit | La Brea sends `Seep-Result: hit` and an allowed status. |
| Local hold | Node waits one floor, then sends the native 404. |
| Seep key | The tracker key `f:seep|<site>/<addr>`. |
| Bait host | A persona host named in the bait, for example `app.<brand>pay.<tld>`. |
| Direct visit | The attacker connects to La Brea's public ports. |

Code names: `seep` for flags, headers, events, files and the one listener `seep`. These avoid `lure` (the kit, `lure_used`, `-lure`), `edge` (the admin map zone, admin/map.js:37) and `node` (the engine and its event). "seep" has no matches in the tree.

## 3. How it works

```
Attacker             Customer app (Node + seep)                    La Brea :9443
   | GET /.env (no route) |                                              |
   |--------------------->| miss -> bait entry in manifest               |
   |                      |== TLS 1.3, ca = site cert, SPKI pin ========>| gate: peer in a site /32?
   |                      |   GET /.env                                  | (before any TLS byte)
   |                      |   Seep-Auth: v1;site;gen;ts;rid;ip;bs;raw;sig| HMAC ok? peer = named site?
   |                      |                                              | key seep|acme-www/203.0.113.9
   |                      |                                              | seep-env: Issue() secret
   |                      |<== 200, Seep-Result: hit (held >= floor) ====|
   |<-- 200 .env ---------| send-style headers                           |
   |                                                                     |
   | GET /.git/HEAD (probe): local hold, native 404; log forward in background
   | GET /nope: local hold, native 404; no forward                       |
   |                                                                     |
   | later: https://app.<brand>pay.<tld>/<login> (DNS -> EIP, port 443)  |
   |-------------------------------------------------------------------->| IIS site, own adversary
   |               issued secret: CheckIssued merge; canary: lure_used   |
```

1. The framework hook sees a route miss.
2. The package applies the scope rules (section 4).
3. A forward carries a signed `Seep-Auth` header.
4. La Brea checks the peer before TLS, then the header. It calls `handle()` with the seep key.
5. Node serves La Brea's body only on a hit. In all other cases, it serves the native 404.

## 4. Scope: which requests go to La Brea, and why

The package decides in this order:

1. **Route miss.** Only the framework's no-route hook runs the package.
2. **State.** Mode is `on`, the config is valid, health `state` is `on`, and `SEEP_DISABLED` is not set. If not, send the native 404. Health `hold-only` skips step 4 and step 6's forward.
3. **Exclusions.** Send the native 404 at once when the client IP cannot be derived or is not global, is in `excludeIps` (ASV vendor, pentesters, monitors), or is a verified search crawler (Googlebot or Bingbot UA and published range both match).
4. **Serve path.** If the canonical (method, path) matches a `bait` entry (GET, HEAD) or an enabled `sink` entry (POST), forward it. Cookies, Authorization, Sec-Fetch-* and Referer never change this outcome. Serve the reply on a hit. Otherwise send the native 404.
5. **Real-user signal** (other paths only). Send the native 404 at once when one of these is true:
   - `isRealUser(req)` (default: the adapter's authenticated-session check, for example `req.isAuthenticated?.()`)
   - an `Authorization` or `Proxy-Authorization` header
   - any `Sec-Fetch-Site` header
   - a Referer host equal to the request host
6. **Suspect.** Apply a local hold, then send the native 404. If (method, path) matches a `probe` entry and the probe caps allow, also forward it in the background. Discard the reply.

**Forward shape.** Target bytes 0x21-0x7E only, at most 2048 bytes, origin-form, and canonicalization succeeds. If the shape fails, the request goes to step 5. The shape never changes the hold: every suspect miss gets the same hold, whatever its method.

**Canonicalization.** Start from `req.originalUrl` (Express, Connect) or the raw incoming URL. Decode escapes of unreserved characters, merge repeated slashes, and remove `.` segments. Refuse `..` and any `%` that remains. The canonical path then equals Go's decoded `r.URL.Path` (server.go:386). Node sends the canonical target and signs the raw one in `raw`.

**Sinks.** Sinks are opt-in per path. The shipped candidates are admin-console login paths of other products. They never include login-shaped paths of the app itself (`/login`, `/api/login`, `/auth/login`, `/signin`). The customer enables each sink after dry-run shows its traffic. `excludePaths` removes any manifest path. For a sink, Node sends a JSON or urlencoded body up to 64 KiB (`bs=raw` or `rebuilt`). Any other body is not sent, but the request is still forwarded with `bs=none`. Node reads the whole body (idle 2 s, total 5 s) before it takes a slot. The reply depends only on (method, path).

Reasons:
- Real users with a signal pay no delay on other paths. Their data leaves the app only on serve paths.
- A client cannot make a bait file appear or go away with a header or cookie.
- Every 404 comes from a local hold or the native path, so 404 timing does not show the manifest.
- First-party clients that are not browsers (mobile apps, CLIs) send no signal and get held 404s on route misses. The customer covers them with `isRealUser`.

SPA-fallback and catch-all apps never 404. Phase 5 adds a pre-route mode for them that checks only serve paths.

## 5. Identity and trust

**Node side.** The package never uses `req.ip`: with Express `trust proxy: true`, it is the leftmost X-Forwarded-For entry, which the attacker sets. The package reads the socket address. When the peer is in `trustedProxies`, it walks X-Forwarded-For from right to left and stops at the first address that is not a trusted proxy.
- Presets set the walk for known layouts: `aws-alb`, `cloudfront+alb`, `gcp-alb` (skip the trailing forwarding-rule address), `cloudflare` (`CF-Connecting-IP` only when the peer is in Cloudflare's ranges).
- The package ships the Cloudflare, CloudFront and Fastly edge ranges, updated each release. A peer that is private, or in those ranges, and not covered by `trustedProxies`, gets one warning and no forwards.
- Concentration guard: if one /24 (IPv6 /48) gives more than 20% of the last 1000 suspects, the package stops forwarding, keeps holds, and logs once.
- Canonical IPv6 text comes from `new URL('http://[' + ip + ']').hostname`. IPv4-mapped addresses are unmapped.

**Header.**
```
Seep-Auth: v1;site=acme-www;gen=3;ts=1798200000;rid=<22 base64url>;ip=203.0.113.9;bs=none;raw=-;sig=<base64url>
```
- `ts`: Unix seconds. `rid`: 128 random bits; both sides log it.
- `bs`: `raw`, `rebuilt` or `none`.
- `raw`: base64url of the raw target, or `-` when it equals the sent target.
- The health request uses `ip=-` and `raw=-`.

**Canonical string.** ASCII bytes, joined by LF, no trailing LF:
```
seep-v1, site, gen, ts, rid, ip, bs, raw, METHOD, target
```
`target` is the canonical target that Node sends. Go compares it with `r.RequestURI`. Go refuses a non-ASCII `RequestURI` (reason `auth`) before the HMAC.

**HMAC.** `sig = base64url(HMAC-SHA256(K_site, canonical))`, compared with `hmac.Equal`.

**Time window.** ±30 s.

**Nonce.** `rid` is signed, but La Brea keeps no replay cache and does not sign the body. TLS 1.3 with a pinned key (section 6) stops capture and change on the path. A cache adds state with no gain.

**Key derivation.** `K_site = HMAC-SHA256(root, "labrea-seep" || 0x00 || site || 0x00 || decimal(gen))`, the lureRand pattern (lure.go:32-40) with its own label. Site names use LureName (lure.go:26). The root key is not `$LABREA_LURE_KEY`, which must never be near a customer site (lure.go:438). It is not the seed: a new seed makes a new persona.

**Rotation.**
1. Run `labrea -seep-kit acme-www@4`. It writes the site file: `K_site`, certificate PEM, SPKI pin, endpoint.
2. Add `acme-www@4` to `-seep-sites`, next to `@3`. Send SIGHUP. La Brea builds a new registry, runs the checks again, and swaps it atomically. No restart.
3. Deploy the new config to the customer app.
4. Remove `@3`. Send SIGHUP.

To revoke a site, remove its lines and send SIGHUP. A leaked `K_site` works only from that site's own addresses.

**Seep key.** The adversary key is `f:seep|<site>/<addr>`. `addr` is the attested IPv4 address or the IPv6 /64 base address. It has no UA and no cookies. The last `|` field is not a socket address, so the adversary never enters `perIP[X]` and never shares a key with a direct socket, also after a restore (trackerstore.go:719-732).

**Checks and behaviour.** No reject calls `Resolve` or logs a `request` event.

| Check | Reply | `seep_reject` reason |
|---|---|---|
| Peer not in any site's addresses | no TLS bytes; close after the floor | `peer` |
| Header missing or malformed, unknown site or gen, non-ASCII target | 401 | `auth` |
| Peer not in the named site's addresses | 401 | `peer` |
| Skew more than 30 s | 401 | `skew` |
| HMAC mismatch | 401 | `sig` |
| `ip` not canonical, not global (specialNets, stix.go:189-196), or inside any site's addresses | 401 | `ip` |
| Site's new-adversary budget spent, new source | 404, no marker | `cap` |

floorConn holds every HTTP reply. It does not hold a reset or a full-listener refusal (delay.go:65-73).

An attested IP in `-operator-nets` makes an operator adversary, so the operator can test through a customer site. IPv6 operator nets must be /64 or wider, because the key holds the /64.

## 6. Channel Node -> La Brea

- **Port.** `-seep-listen 10.0.1.10:9443` on the tarpit ENI. It is outside the pool (22, 53, 80, 443, 3000, 3389, 5173, 8080), so per-seed port changes do not touch it. The SG makes it filtered for everyone else. Where no SG exists (compose, hpg6), the gate sends no TLS bytes.
- **Site addresses.** /32 and /128 only. A wider prefix needs `dedicated` on the site line. Shared PaaS egress and FaaS (Lambda, Cloud Functions, Vercel, Netlify) are not supported, even with a NAT EIP.
- **Server TLS.** TLS 1.3 only. Self-signed ECDSA P-256 certificate, `IsCA` true, KeyUsage CertSign|DigitalSignature, 10-year validity, so OpenSSL accepts it as its own trust anchor. `-seep-kit` makes it once, stores it beside `-seed-file` (mode 0600), and writes the PEM into the site file. Node connects by IP and sends no SNI.
- **Client TLS (exact).** `ca: [sitePem]` (old and new during rotation), `rejectUnauthorized: true`, `minVersion: 'TLSv1.3'`, and a `checkServerIdentity` that compares the SPKI SHA-256 with the pin list and makes no hostname check. Config load refuses `rejectUnauthorized: false`. Reason: Node runs `checkServerIdentity` only after chain verification passes. Without `ca`, every connection fails. With `rejectUnauthorized: false`, the pin check never runs.
- **Layering.** `s.Floor(tls.NewListener(gate(s.Steady("seep", ln)), cfg))`.
  - `gate` maps peer to site, allows 64 connections per site and 16 per peer IP, and closes a reject after the floor in a goroutine, with no TLS bytes.
  - Floor sits above TLS on purpose, unlike main.go:487. The handshake to the customer app is not held, so a cold connection does not pay two floors (delay.go:121-144). Every HTTP reply is still held.
  - net/http then does not see a `*tls.Conn`, so it serves HTTP/1.1 only. Do not use `TLSListener` (it stores Node's JA4 and applies handshake caps) or `iisConn`.
- **HTTP.** HTTP/1.1 keep-alive, IdleTimeout 300 s. Health every 60 s ± jitter keeps one socket warm.
- **Why not port 80 with a header.** Cleartext, no reply integrity, and a check on every public request.
- **Why not 443 with mTLS.** La Brea has no client-certificate code, a CertificateRequest is visible to scanners, and 443 belongs to vCenter on EC2 (install.sh:63-64).

## 7. La Brea changes

1. **cmd/labrea/main.go:35-90.** Add flags:
   - `-seep-listen ADDR`
   - `-seep-sites FILE`, lines `NAME@GEN PROFILE ADDR[,ADDR] [dedicated]`, for example `acme-www@3 quiet 198.51.100.7`
   - `-seep-tls CERT:KEY` (default: beside `-seed-file`)
   - offline `-seep-kit NAME@GEN` with `-seep-endpoint IP:PORT`

   Read `$LABREA_SEEP_KEY` (at least 32 bytes). Require `-seed-file`, as main.go:181 does for `-lures`.
2. **main.go:262.** Add the `-seep-listen` host to the `own` loop.
3. **main.go:267-281.** Refuse to start if a site address overlaps `opNets` or another site. After `SetIgnore(own)` (main.go:279), call `iocs.SetIgnore(siteAddrs)` separately. SetIgnore appends (stix.go:109). Do not add site addresses to `own`, so they stay out of the ioc25-p3-ioc `SetSelf(own...)`.
4. **main.go, after the winrm block (581-590).** Build the seep server with the section 6 layering. Handler `BodyDeadline(s.Seep())`, ReadHeaderTimeout 30 s, MaxHeaderBytes 64 KiB, IdleTimeout 300 s. Listener cap = sites × 64, apart from MaxHTTPConns (server.go:526). Reload `-seep-sites` on SIGHUP. Append `seep` to `up` before `CheckAdminAddr` (main.go:614).
5. **internal/core/seep.go (new).**
   - Registry behind `atomic.Pointer`, key derivation, header parse and verify, peer-to-site binding, gate.
   - Attested-IP check through `specialNets`, so `docReportable` (track_helpers_test.go:154-159) covers it in tests.
   - Header allowlist: keep only `User-Agent`, `Accept`, `Accept-Language`, `Content-Type`, `Content-Length`. Delete all others, `Cookie` and trace headers included, so `Resolve` gets no tokens.
   - Per-site in-flight semaphore of 64. A request waits on its context. Take the slot, then defer the release before `s.handle`, because `handle()` aborts with a panic (server.go:294, 325).
   - Per-site new-adversary budget (section 11).
   - Set `RemoteAddr = JoinHostPort(ip, "0")`. Put site, rid, raw target and profile in the context. Set `listenerKey` to `seep`. Call `s.handle`.
   - `GET /.seep/health` with `ip=-`: protocol version, `state`, floor ms (`s.Lim.DMin`), jitter, the La Brea time and the site's manifest. It never calls `handle`.
   - `seep_reject` events, limited with `eventLimit` (tlsfront.go:375).
   - The `-seep-kit` writer.
6. **trackercap.go:22-24, 69-81; tracker.go:189-190; trackerstore.go:701.**
   - `spoofable()` also matches `seep|`. Then seep adversaries add no `ip` or `fp` cluster signals (tracker.go:230-236).
   - Eviction rank: a forgeable source at stage > 0 ranks below a direct one at the same stage. This also changes DNS and Kerberos adversaries, in the direction that trackercap.go:52-54 states (decision 13).
   - `Resolve` and the restore take the operator flag from the attested address of a `seep|` key.
7. **cluster.go:249-265, trackercap.go:36-40.** Keep `ann.seep[id] = site` beside `ann.ops`. `annotate` adds `seep` and `attested: true` to every event of that adversary.
8. **server.go `handle()` (182-306).** For a seep request:
   - `Resolve(nil, "seep|"+site+"/"+addr)` (192)
   - `svc = "http"` (243-246), so "seep" never reaches a feed description (stix.go:301)
   - skip `tplSignal` (254) and the two `T.See` calls (287-288)
   - `ev["seep"]`, `ev["rid"]`, and `ev["raw_uri"]` when it differs (270-276)
   - set `Seep-Result: hit` when `resp.mod != nil` (203-205). `resp.own=true` already removes the persona headers (346-350) and the ASP.NET cookie (257)
9. **config.go:222.** Add `seep` to `listeners`. **config.go:605-607.** Do not lowercase paths on `seep`. Today a mixed-case path such as `/.git/HEAD` would never match, because `route()` lowercases only when `lis == ""` (server.go:387). **config.go:608-615.** Refuse `path_regex` and empty `methods` on `seep`, because empty methods match every method (config.go:771-779).
10. **plugins/seep-quiet/plugin.yaml (new, P2).** `paths: own` (config.go:71-80). About 60 probe paths as `static` modules (respond.go:37-40), `status: 404`, each with a `body_file`, methods GET and HEAD. Small delay params, so every hold stays at the floor while load·cost·(b+k·ln(1+n)) < DMin (delay.go:45-55).
11. **respond.go:36-65, config.go:180-217 (P3).** New kind `json-login`, outcome `fail`. It parses JSON or a form (64 KiB at most), logs `cred_tried` through `credEvent` (guess.go:45) with the password in clear, and always replies 401.
12. **internal/core/seepenv.go (new, P4).** New kind `seep-env` (section 8). One predicate `siteServes(site, module)` drives the responder and the manifest.
13. **Deploy.** install.sh writes the flags and secret to secrets.env. ec2.sh adds one SG rule per site address on tcp/9443. Update compose, README and the aws.md port tables.

Unchanged: delay.go, iissite.go, node.go, lure.go, stix.go.

Rebase overlap:
- Task P3 (ports, `-floor`): the main.go flag and listener blocks, server.go `handle()`.
- feat/ioc25-p3-web: config.go outcomes and `prepare`, respond.go, server.go.
- feat/ioc25-p3-ioc: the main.go operator and feed block, tracker.go.

Rebase after these merge.

## 8. Content profile and DNS

| Profile | Content | Phase |
|---|---|---|
| quiet (default) | probes (static 404, class `probe`, trigger `seep.probe`, stage 0); sinks (`json-login`, POST, class `sink`, stage 1) | 2-3 |
| bait (opt-in per site) | quiet, plus `seep-env` on the site's subset: one dotenv name from lurePaths (lure.go:309) and at most one of `/config.json`, `/config/default.json`, `/config/production.json`, picked from the seed per site | 4 |

All modules use the one listener `seep`. The profile is in the request context. For a path that the site does not serve, `seep-env` returns the core miss (server.go:400-401), and the manifest leaves it out. One file per site avoids a set of byte-identical dotenv files.

**Bait contents.**
- The provider block from `envLeak` (lure.go:221-239). The back-office URL is `https://<app portal name><login path>` (decision 4).
- The back-office account is an existing service row of the table that the back-office login module names, not lure_user. `checkLogin` accepts only table rows (respond.go:119-140), and no plug-in field adds rows. `plugins/seep-bait/plugin.yaml` puts a sealed canary on that row (`sealed: true`, plug-in enabled). Three of 16 canary slots are in use (canary.go:22).
- Side effect: SQL dumps and page views also mint that canary for direct attackers (tracker.go:358, canary.go:102-107). So `lure_used` does not prove seep origin. The owner's request events (listener `seep` or web) do.
- When the rules service is public, an issued API key for realm `rules`. node.go:159-160 checks it with `CheckIssued`.
- Filler comes from `s.salt().Key("seep env " + site)`: the same inside one site, different between sites.

**What each attacker gets.**
- One (site, address) always sees the same values, whatever its UA.
- Different sites or addresses see different secrets.
- After the 6 h sweep (tracker.go:97), `canaryOrphan` (canary.go:132-149) still accepts the canary. It proves La Brea origin, not the site.

Never served through Node: the IIS site, Drupal, vCenter, and the rules runner, whose `/api/process` runs customLogic (an emulated RCE).

**DNS.**
- Customer zone: no change. Node never sends the customer Host.
- Operator zone: register the persona domain with `-domain-tld`. Publish `-dns-records` once (it needs `-public-ip`). It lists A records for @, www, api, the app portal name and plug-in public names, plus SPF, DMARC, the AD delegation, and an MX placeholder to fill in.
- The bait profile refuses to start without `-domain-tld`. Without it, the domain is a persona pick that can belong to someone else.
- Do not set `-domain-tld` to a customer domain. Child worlds inherit it (worlds.go:98-108).

**Alternative: lure hostnames under the customer domain (decision 15).** This is the model in the request, and the existing lure kit already uses it: its README tells the operator to point `-lure-host` at La Brea with an A record (lure.go:424).
- The customer adds A records, for example `backoffice.<customer domain>`, to the Elastic IP.
- The bait names those hosts, from a per-site host list on the `-seep-sites` line (or the P3-18 publicHost), not from the persona.
- Costs: the direct visit lands on the IIS site of another brand under the customer's name; a TLS certificate for the customer name goes into CT logs; the EIP PTR names `www.<brand>pay.<tld>`; ASM and security-rating scanners attribute the emulated vulnerable products to the customer.
- Benefit: the bait names only the customer's own hosts, so an attacker sees no third party.

## 9. Response handling in the Node package

**Request to La Brea.**
- Send only `User-Agent`, `Accept`, `Accept-Language` and `Content-Type`, plus a fixed `Host`, `Accept-Encoding: identity` and `Seep-Auth`.
- Never copy the client's `Content-Length` or `Transfer-Encoding`. Set `Content-Length` from the bytes sent, with `strictContentLength = true`. Send neither on GET or HEAD.
- After `https.request()` returns and before the first write, remove every header that is not on the list, so APM injection (traceparent, baggage, sentry-trace, x-datadog-*) does not leave. Wrap the call in `suppressTracing` when `@opentelemetry/api` is loaded.
- Raw bytes come from a body-parser `verify` hook (`express.json({ verify: seep.keepRaw })`, the same for urlencoded, koa-bodyparser `rawBody`). The rebuild is a fallback with qs bracket syntax (`bs=rebuilt`).
- Use one keep-alive `https.Agent` bound to the endpoint. Destroy the socket after any error or abort, and do not return it to the pool.

**Hit test.** All of these are true: `Seep-Result: hit`; status 200 or 401; `Content-Type` is `text/plain`, `application/json` or `application/octet-stream`. Any other reply gets the native 404: a probe 404, the core miss, a reject, a reset, a timeout or an error.

**Buffering.** Buffer up to 256 KiB before any write, so a failure still gives the native 404. At the floor, `write()` sends the whole body after the hold while d < DMin/0.6 (server.go:357-360).

**Writing a bait hit.** Headers that earlier middleware set stay.
- JSON bait goes through the framework's own send (Express `res.send`), which adds its content-based weak ETag and answers 304.
- Dotfile bait copies send/serve-static: `application/octet-stream`, `Accept-Ranges: bytes`, `Cache-Control: public, max-age=0`, a Last-Modified fixed per site (from the manifest), `ETag W/"size-mtime"`, 304 on a matching If-None-Match, and 206 on Range over the buffer. No `nosniff`, no `no-store`.
- A stat-style ETag can be the same for two adversaries. A shared cache could then give one attacker's secret to another, and `CheckIssued` would merge them (tracker.go:600-603). So a CDN bypass rule for manifest paths is a required setup step. Use `Cache-Control: private` only where the customer cannot add that rule.
- La Brea's `Set-Cookie`, `Location` and other headers never reach the client.

**Sinks.** Node discards La Brea's body and writes `sinkReply` (default 401 `{"message":"Unauthorized"}`). The Express adapter answers OPTIONS on a sink path with 200 and `Allow: POST`. With `allowedMethods: true`, the Koa adapter answers other methods with 405 and `Allow`.

**HEAD.** Forward as HEAD. La Brea sets `Content-Length` (server.go:354-356).

**Tag.** `res.locals.seep = "hit" | "held"` (Koa `ctx.state.seep`), so the customer's SOC can tell relayed replies from real exposures.

**Native 404 handover.** Express and Connect: `next()`. Koa: leave ctx. Fastify and Hono: call the app handler that the adapter wraps. NestJS: `super.catch()`. Next.js: `NextResponse.next()`.

**Robustness.**
- Every background promise has a `.catch`.
- A no-op `error` listener stays on each ClientRequest and socket for its whole life.
- Bodies go through `stream.pipeline`.
- Check `res.headersSent`, `writableEnded` and `destroyed` before a write. Abort upstream on `res` `close`.
- Unref all timers. Export `seep.close()`.
- Accept an injected logger. Log once per state change, not per request.

## 10. Timing

| Path | Cost to the attacker | Cost to La Brea |
|---|---|---|
| Excluded or real-user 404 | native, plus a scope check of a few µs | none |
| Suspect 404, probe paths included | local hold `floor·(1+J·u)`, then native 404 | probe only: one background request |
| Serve path hit | La Brea hold (scheduler and floorConn: about max of two floors) + RTT | one goroutine and one pooled socket for about the floor |
| Serve path, fast failure (breaker, connect) | local hold, then native 404 | none |
| Serve path, timeout | native 404 at `deadlineMs` (default 8 s) | released at abort (Admit has no wait limit, tracker.go:882-887) |
| Over a hard cap (section 11) | native 404 at once | none |

**Local hold.** Floor and jitter come from health. No ring of forwarded durations is kept. No 404 is compared with a La Brea-timed reply, except a serve-path failure.

**Floor value.** La Brea holds through its scheduler (server.go:265-269) and floorConn (delay.go:121-152), from `s.Lim.DMin` (0.5 s, delay.go:24). The planned 750 ms `-floor` flag is not committed on any branch. When it lands, health sends the new value to Node.

**Floor credit.** floorConn credits `SlowedIP(<Node IP>)` (delay.go:193-199). No adversary has that IP, so the credit is lost. `Slowed(a)` credits the attacker (server.go:304).

**Owner question (open).** Does "no reply sooner than the floor" apply to replies that an attacker gets through the customer's app?
- **Recommendation: yes** for every reply to a suspect request, fallbacks included. Real users are never held. Two exceptions remain: over a hard cap, Node sends the native 404 at once, and Next.js has no local holds.
- Residual (ADV-3): a bait 200 waits about the floor, but the site's real files answer in milliseconds. Option (a2) removes this: hold every suspect request, real routes included. Its cost: API clients and monitors without `Sec-Fetch-*` wait on every real page.
- If the answer is no: drop the local holds. La Brea's own holds on serve paths stay.

## 11. Limits, breaker and failure modes

Node limits:
- Per client (IPv4 address or IPv6 /64): 2 active (hold or forward), plus a FIFO of up to 16. The queue wait counts toward the deadline. A cap never turns a hit into a 404 before the deadline.
- Per process: 16 forwards active; more wait in the FIFO. Background probes: 4 active, 1 per client. Extra probes are dropped, with no client effect.
- Per process: 128 suspects (active plus queued). Over it, or over a client FIFO, send the native 404 at once and count it. Behind nginx, `worker_connections` must cover 2 × 128 above normal load.
- Connect 2 s, deadline 8 s, body idle 2 s and total 5 s, response 256 KiB, no retries.
- Breaker: counts connect errors, TLS or pin errors, and health failures. A per-request 401 starts a health check, and the breaker counts only if health fails. Timeouts, `cap` replies and resets after a reply starts do not count. It opens after 5 failures in a row for 60 s, then probes with health. After 24 h of health failures, it stops holds and logs once.

La Brea limits:
- Per site: 64 connections, 16 per peer IP.
- Per site: 64 requests in flight. More requests wait, until Node aborts.
- Per site per hour: 16 new adversaries per /24 (IPv4) or /48 (IPv6). After that, new addresses in that prefix share `seep|<site>/<prefix>`. At most 256 new adversaries per site. After that, new sources get `cap`. Known adversaries keep working.
- Admit budgets per adversary, as today (tracker.go:93-94).

| Failure | Behaviour |
|---|---|
| La Brea down or unreachable | The breaker counts it. Suspects get a local hold. Serve paths get a local hold and the native 404. |
| Pin mismatch (TLS-inspecting proxy) | No request bytes are sent. The relay stays off until restart. Node logs an error. |
| 401 reject | Health runs. If health fails, the breaker counts it. Health shows La Brea's time, so Node logs the skew. |
| Site budget spent | A new source gets 404 with no marker, so the native 404. `seep_reject cap`. |
| Node hard cap | Native 404 at once, counted. |
| Admit kill, reset | Nothing was written, so the native 404. |
| Exception in the package | `next()`. The package never throws into the app. |
| Bad config at start | One log line. The package turns off (native 404, no holds). |
| Multi-replica fleet | Node caps multiply. La Brea's per-site caps are the real bound. The site line lists every NAT egress /32. |
| Customer egress IP changes | The SG drops traffic, health fails, the breaker opens. The admin view shows it (P5). |
| Operator kill switch | Health `state: off` or `hold-only`. No customer redeploy. |
| CDN caches a hit | The bypass rule is a required setup step. |
| `HTTPS_PROXY` egress proxy | Not supported. The package connects directly. |
| Seed rotation | The persona domain and canary seal keys change. Do not rotate the seed of a deployment that has live sites. |

## 12. Frameworks

| Framework | Hook | Difficulty | Why |
|---|---|---|---|
| Express 4/5 | last middleware before the error handler | Easy | exact miss; `next()` gives finalhandler's 404; use `req.originalUrl` (mounts rewrite `req.url`) |
| Connect | last `app.use` | Easy | same model as Express |
| Hono | `app.notFound(seep.honoNotFound(appHandler))` | Easy | `@hono/node-server` only: the target from `c.env.incoming.url`, the peer from its socket. Other runtimes are refused. |
| Koa 2/3 | first middleware: after `await next()`, `status===404 && body==null` | Easy-medium | a route that sets 404 with no body looks like a miss; the manifest limits this |
| Fastify 4/5 | `fastify.setNotFoundHandler(seep.fastifyNotFound(appHandler))` per prefix | Medium | the package never calls `setNotFoundHandler` itself (a second call throws); urlencoded sinks need `@fastify/formbody` |
| NestJS | global filter that extends `BaseExceptionFilter` | Medium | find route misses by Nest's not-found path; call `super.catch()`; never rethrow (Nest does not await filters) |
| Next.js (self-hosted) | Node-runtime middleware or `proxy.ts` (15.5+ or 16): rewrite only serve paths to an internal handler | Medium | a fallback rewrite catches real users and cannot render `not-found.tsx`; start is refused for manifest paths that the build serves; needs `trustedProxies`; no local holds |
| raw node:http | opt-in `writeHead` patch | Hard | cannot tell a route miss from an entity 404 |

Express, Connect, Hono and Koa ship first, in P2. The others come in P5.

## 13. Telemetry and feed

**Events.**
- `request`: `ip` is the attested IP. `fp` is `ua:<UA>`, with no `tls:` part and no IP suffix. `listener` is `seep`. New fields: `seep` (site), `rid`, `raw_uri` (when it differs). No Host.
- `adversary_new`: `fp_ip` is `seep|<site>/<addr>`.
- Every event of a seep adversary (`stage`, `cred_tried`, `lure_used`, `link`) gets `seep` and `attested: true` through `annotate`. The setup steps tell operators never to auto-block on attested IPs.
- New: `seep_reject {peer, site, reason}`, limited.
- La Brea keeps each site's last health time and package version in memory, for the admin view.

**Linking.** A seep adversary is per (site, address). A direct visit makes its own adversary. They link only when the direct client uses an issued secret (`CheckIssued`, tracker.go:577-605) or the canary (`lure_used`).

**Feed.**
- Seep requests make no `ip` or `ua` observables (change 8), and no `ip`, `fp` or `tpl` cluster signals (changes 6, 8).
- IP observables are keyed by address. An attested IP reaches STIX/TAXII only when a direct-socket adversary from that IP is hostile on its own.
- A leaked key therefore cannot make La Brea publish a chosen IP as a source. It can still publish `url`, `domain` and `addr` observables from payload text (cmdintel.go:191-207), labelled "Seen on http", as any direct client can.
- Site addresses are in `IOCs.Ignore` (stix.go:203-206).

**Never reaches the feed:** the site name, the peer IP, the customer host, the rid, and the label `seep`.

## 14. Package layout and configuration

**Repo location options.**
- (a) Inside the La Brea repo under `clients/node/seep/`. One commit changes the protocol on both sides, and the contract tests run in a Go test. Recommended.
- (b) A separate repo.

```
clients/node/seep/
  package.json        scoped name; type module; exports ".", "./express", "./connect",
                      "./koa", "./hono", "./fastify", "./nest", "./next", "./node";
                      engines >=22.12; no dependencies; frameworks as optional peers
  src/core.ts         createSeep(): config check, decide(), forward(), hold(), caps, breaker
  src/scope.ts        exclusions, real-user signals, shape, canonicalization, manifest match
  src/clientip.ts     socket + right-to-left XFF, presets, edge ranges, concentration guard
  src/tls.ts          ca + SPKI pin agent
  src/sign.ts         canonical string, HMAC
  src/health.ts       manifest, floor, state; every 60 s ± jitter
  src/adapters/*.ts   one file per framework
  test/vectors.json   shared with Go (internal/core/testdata/seep-v1-vectors.json)
```

Packaging: ESM only, no top-level await (CJS loads it through `require(esm)`). State lives in each instance. npm provenance, no install scripts, no network calls at import. The customer `.npmrc` holds `@<scope>:registry=<private URL>`. Install with `npm ci`.

```js
import express from "express";
import { createSeep } from "@example-scope/notfound";        // placeholder scoped name
import { expressSeep } from "@example-scope/notfound/express";

const seep = createSeep({
  site: "acme-www", gen: 3,
  key: process.env.SEEP_KEY,                    // K_site, base64url; never the root key
  endpoint: { host: "203.0.113.10", port: 9443,
              ca: [process.env.SEEP_CA_PEM], pins: [process.env.SEEP_PIN] },
  proxyPreset: "aws-alb", trustedProxies: ["10.0.0.0/8"],
  isRealUser: (req) => Boolean(req.user),
  excludeIps: ["198.51.100.20"],                // ASV scanner, uptime monitor
  excludePaths: ["/admin/login"],               // a retired route of this app
  sinks: [],                                    // enable each sink after dry-run
  mode: "dry-run",                              // "off" | "dry-run" | "on"
  limits: { perClient: 2, queue: 16, forwards: 16, suspects: 128, connectMs: 2000, deadlineMs: 8000 },
  sinkReply: { status: 401, json: { message: "Unauthorized" } },
});
const app = express();
app.use(express.json({ verify: seep.keepRaw }));
// ... all routes ...
app.use(expressSeep(seep));                     // after the routes, before the error handler
app.use((err, req, res, next) => res.status(500).end());
app.listen(3000);
```

Dry-run runs health, counts scope decisions, and forwards and holds nothing. Every 10 minutes it logs a summary:
- hits per manifest path, by UA family, Content-Type and body shape
- the top attested IPs and /24s
- suspects on manifest paths whose (IP, UA) showed a real-user signal or `isRealUser` in the last 30 minutes

## 15. Test plan

Test data: peer 198.51.100.7, attested 203.0.113.9, forger 192.0.2.5, IPv6 in 2001:db8::/32, hosts under example.com. Go tests call `docReportable` (track_helpers_test.go:154-159), because these ranges are in specialNets.

**Go (internal/core/seep_test.go).**
1. A peer outside all sites gets no TLS bytes and a close after the floor. No adversary, no `request` event, one `seep_reject peer`.
2. Site A's key from site B's peer gets `peer`.
3. A valid request makes `f:seep|acme-www/203.0.113.9`. 198.51.100.7 and 203.0.113.9 are absent from `perIP`.
4. Bad sig, skew of 31 s, unknown gen, `ip` `::ffff:203.0.113.9`, `ip` inside a site, and a non-ASCII target each get 401. `Resolve` is never called.
5. Modules never see `Seep-Auth`, `Cookie`, `X-Forwarded-For`, `traceparent` or `baggage`.
6. Core miss: 404, no marker. Static 404 module: marker and 404. Static 200: marker and 200. No `Set-Cookie`, no persona headers.
7. Every HTTP reply waits at least the floor, with DMin small.
8. 16 hostile seep adversaries for 203.0.113.9, then direct requests from 203.0.113.9 with a new UA, plain and over TLS. Each makes a new adversary. 203.0.113.9 is not in the bundle until a direct adversary from it is hostile. No feed object contains "seep".
9. The 65th request in flight waits and runs when a slot frees. A killed held request returns its slot. The 17th new address in one /24 joins the prefix adversary. The 257th new adversary in one hour gets `cap`. At advCap, no direct adversary is evicted before seep ones of the same stage.
10. The manifest lists exactly the site's modules and classes. `/.git/HEAD` matches and appears as written. Config refuses `path_regex` and empty methods on `seep`.
11. Start is refused for overlap with operator nets or another site, and for a non-/32 entry without `dedicated`.
12. Key derivation matches the shared vectors. `K_site` differs between gens and from every `LurePassword`.
13. SIGHUP adds and removes a site with no restart. Requests in flight finish.
14. P3: `json-login` logs `cred_tried` with the password and replies 401.
15. P4: one (site, address) gets the same secret across UA changes. Two sites, or two addresses, get different secrets. A back-office logon with the secret logs `lure_used`. After a restart, `canaryOrphan` accepts it. A path outside the site's subset is the core miss.

**Node (node:test, `--unhandled-rejections=strict`).**
- Canonical vectors shared with Go, non-ASCII refusal included.
- Client IP: a spoofed leftmost XFF is ignored. Each preset. An edge-range peer with no `trustedProxies` forwards nothing. The concentration guard trips.
- On other paths, each real-user signal gives the native 404 at once. On a serve path, status and body class are the same with and without each signal.
- With OTel auto-instrumentation and Sentry loaded, a mock server sees only the allowlist.
- TLS: a certificate from another key, and one signed by a CA in `NODE_EXTRA_CA_CERTS`, fail with zero request bytes. `rejectUnauthorized: false` is refused.
- Padded JSON, an expanding urlencoded body, and a GET with `Content-Length` on one pooled socket. No desync.
- `/%2eenv`, `//.env` and `/./.env` match `/.env`. `%2F` is refused.
- A burst of 40 concurrent requests gives the same hits as a serial run. Over a hard cap: a fast native 404, counted.
- Breaker classes, deadline, kill switch, dry-run report.
- Fault injection: reset in the middle of a body, a TLS alert, a client abort during a hold, a late socket error.
- Adapters against real Express 4/5 (a mounted router), Connect, Koa and Hono on `@hono/node-server`. With the package off, or on a miss, the native 404 bytes do not change.

**Contract.** A Go test starts the seep listener in-process on 127.0.0.1 with `docReportable`, then runs `node --test` against it. The shipped binary gets no flag that accepts documentation ranges.

**Live check.** Use only La Brea's own AWS account, 838203694082. Never 540045618328.

## 16. Build phases

- **P0.** Owner decisions. Rebase after P3 and the ioc25-p3 branches merge.
- **P1: channel and identity.** Changes 1-9 and 13, `-seep-kit`, health, SIGHUP, Go tests 1-13. No plug-in, so every request is a miss.
- **P2: Node core and probes.** Core, Express, Connect, Hono and Koa adapters, dry-run, the `seep-quiet` probes. Run on the operator's own Node site for 4 weeks. Exit criteria:
  - zero suspects on manifest paths from an (IP, UA) that showed a real-user signal in the last 30 minutes
  - zero added latency outside the scope
  - the Node IP never in tracker.jsonl, iocs.json or the feed
  - hard-cap counters in budget; the concentration guard silent
- **P3: sinks and one design partner.** `json-login`, per-path opt-in. One design partner with a DPA, static /32 egress, an SG rule, scanner exclusions, a CDN bypass rule and a kill-switch drill.
- **P4: bait, opt-in.** `seep-env`, `seep-bait`, the canary. It needs the persona site on 443 with a public certificate (decision 4) and written customer acceptance of scanner and bug-bounty findings.
- **P5.** Fastify, NestJS, Next.js and raw adapters, the SPA pre-route mode, the per-site admin view.

## 17. Risks that remain

- **Persona burn.** Every site's bait names one provider domain. Once one attacker or indexer links it to La Brea, every site on that deployment is burned.
- **Customer findings.** ASV, rating and bug-bounty scanners can report bait as real exposures. Bait is therefore opt-in (P4). WAF and CDN rules upstream block many probes, so volume can be low.
- **Compromised customer host.** The attacker reads endpoint, certificate and key, and learns where La Brea is. Revoke the site and move the EIP.
- **Customer tooling.** APM can still record the outbound call as a span. The setup steps add the endpoint to the APM ignore list and the egress firewall.
- **Timing.** A bait 200 is slower than a real static 200 (decision 1, a2). An escalated attacker waits longer on serve paths.
- **Shared caches.** A stat-style ETag can repeat between adversaries. A shared cache on the attacker side can still cause a false merge.
- **Indexing.** Unverified crawlers and archive bots can fetch and publish bait. Every reader then uses one secret and merges into the crawler's adversary.
- **Budget exhaustion.** An attacker with many /24s or /48s can spend a site's 256 new adversaries per hour. New sources then get the native 404.
- **Canary origin.** Dumps and page views mint the same canary. After the 6 h sweep, a canary use proves La Brea origin, not the site.
- **Feed.** A leaked key can publish payload `url`, `domain` and `addr` observables.
- **Rebase.** P3 and the ioc25-p3 branches change main.go, server.go, config.go, respond.go and tracker.go.
- **Privacy.** Attested IP, UA, path, query and sink bodies (passwords in clear, by design) leave the customer app. The customer is the controller, and the operator is a processor under a DPA.

## 18. Open decisions

1. **Floor through Node (owner).** (a) Yes, for every reply to a suspect request, with two exceptions: hard-cap overflow and Next.js. (a2) Also hold real routes for suspect clients. (b) No. Recommendation: (a). It needs no change to delay.go or server.go timing, and real users never pay.
2. **Seep port outside the pool (owner).** (a) tcp/9443, SG-limited to site /32s, filtered to all others, and no TLS bytes to an unknown peer. (b) No extra port, which forces cleartext on 80. Recommendation: (a).
3. **Bait profile.** (a) Do not offer it. (b) Opt-in per site with written acceptance and scanner exclusions. (c) On by default. Recommendation: (b), in P4.
4. **Back-office URL scheme.** (a) `http` on 80. (b) The IIS site on 443 with a public certificate for the persona names (DNS-01 off-host, because La Brea has no egress), with vCenter moved off 443 on bait deployments. (c) Wait for P3 per-seed ports. Recommendation: (b). The bait ships only with it, because cleartext and a vCenter certificate on the bait host are tells.
5. **Feed policy.** (a) An attested IP is never a source observable. Payload observables stay. (b) Also hold payload observables of seep-only adversaries until a direct sighting. (c) Publish attested IPs at lower confidence. Recommendation: (a).
6. **Scope breadth.** (a) Serve paths forwarded, probes logged in the background, the rest held locally. (b) Forward every suspect miss. Recommendation: (a). It has the lowest cost and sends the least data.
7. **Browser rule (other paths only).** (a) Any `Sec-Fetch-Site` means a real user. (b) Only `same-origin` and `same-site`. Recommendation: (a).
8. **Package name.** (a) A scoped neutral name on a private registry, with the scope registered on public npm. (b) Public npm. Recommendation: (a). An unscoped private name is open to dependency confusion.
9. **Repo location.** (a) `clients/node/seep` in the La Brea repo. (b) A separate repo. Recommendation: (a).
10. **Dynamic egress, shared PaaS egress, FaaS.** (a) Not supported. (b) A relay host, which the ec2.md isolation rules may forbid. Recommendation: (a).
11. **Persona burn policy.** (a) One deployment per customer group, with a domain and seed plan. (b) One shared deployment. Recommendation: (a).
12. **Data region, retention, DPA.** (a) One standard before P3. (b) Per customer. Recommendation: (a).
13. **Eviction rank.** (a) A forgeable source (DNS, Kerberos, seep) at stage > 0 is evicted before a direct one at the same stage. (b) Keep today's rank and cap seep adversaries only. Recommendation: (a). It is two lines and keeps the current intent.
14. **Sink policy.** (a) Per-path opt-in after dry-run. The candidates exclude the app's own login-shaped paths. (b) A fixed default set on. Recommendation: (a).
15. **Bait hostnames (DNS).** (a) La Brea's own registered persona domain; the customer zone does not change. (b) Lure hostnames under the customer domain with A records to the EIP, as the lure kit does today (lure.go:424). Recommendation: (a). Reason: under (b), rating scanners see emulated vulnerable products in the customer's zone, and the direct visit shows another company's brand under the customer's name.
16. **When bait ships.** (a) P4, after the quiet profile has run (as in section 16). (b) P2, on the operator's own Node site only; customers opt in later. Recommendation: (b), after decision 4 is settled. Without bait, the relay only logs probes and sprayed passwords, and that is not the stated goal.
