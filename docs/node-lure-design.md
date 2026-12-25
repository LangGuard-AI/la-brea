# 404 seep: a Node route-miss relay to La Brea

Status: draft for owner review (phase 1, design only). Decisions applied 2026-12-25. Date: 2026-12-25. Branch: `feat/node-lure`, from origin/main 2fd54cd. All path:line anchors refer to that commit. "seep" is a working code name; the package scope and name are still open (section 18).

## 1. Verdict

Yes, the idea makes sense, and it can work. Every major Node framework has an exact route-miss hook. In that hook, Node gets the answer from La Brea and writes it through the app's own response, so no redirect occurs. Five parts of the idea change:

| User idea | Change | Reason |
|---|---|---|
| A plain proxy | Node signs the attacker IP. La Brea accepts it only from the site's own egress addresses. It keys the adversary on `seep|<site>/<addr>`, apart from direct sockets. | La Brea reads only the TCP peer (server.go:183-192). Without the signed IP, all clients become the Node IP: 16 adversaries at most per IP (tracker.go:94, 240-265), shared budgets, and the Node IP in the feed. A shared key space would let a forged IP take over a real IP's state (tracker.go:206-208, 221). |
| Use La Brea's web port | Use a private TLS listener on tcp/9443 with a pinned certificate (D2). | Port 80 is cleartext. An on-path party could read attacker data and change replies. |
| Every 404 goes to La Brea | Every suspect miss goes to La Brea (D6). Real users get the native 404 at once, except on bait paths. | Real users pay no delay and send no data on non-bait paths (section 4). |
| Serve any path that La Brea has | Serve only bait files and credential sinks. Other paths get the core miss, then the native 404. | The web listener is an IIS 10/ASP.NET site (server.go:403-420). Behind Node, that is a tell. |
| The customer DNS maps lure hostnames | No customer DNS change: the bait names La Brea's own persona domain (D15). | Customer names never touch La Brea's IP, PTR or certificates, and rating scanners never see emulated products in the customer's zone. |

The relayed hit gives each attacker its own bait. The tarpit value comes later, when the attacker uses that bait on La Brea directly. La Brea then sees the real socket and the full escalation, and it links the visit through the issued secret. Sinks log sprayed passwords.

## 2. Terms

| Term | Meaning |
|---|---|
| Seep package | The package in the customer's Node.js app (private npm, D8). |
| Seep listener | The new private TLS listener in La Brea (`-seep-listen`). |
| Site | One registration `NAME@GEN`: egress addresses, domains, key, profile. |
| Root key | `$LABREA_SEEP_KEY`. It stays on the La Brea host. |
| Site key | `K_site`, derived from the root key. It goes to the customer app. |
| Manifest | The site's bait entries (method, path, Last-Modified) from health. Empty without the bait profile. |
| Bait path | A manifest path. Node forwards it whatever the real-user signals are. |
| Suspect request | A route miss that is not excluded, not on a bait path, and has no real-user signal (section 4). |
| Hit | La Brea sends `Seep-Result: hit` and status 200 (bait) or 401 (sink). |
| Credential sink | A forwarded suspect POST with credential fields. La Brea logs them and replies 401 (D14). |
| Local hold | Node waits one floor from its decision, then sends the native 404. Used when no La Brea reply is usable (breaker open, connect failure, error before the deadline), or when Node does not forward a suspect (shape failure, `hold-only`, concentration guard). |
| Seep key | The tracker key `f:seep|<site>/<addr>`. |
| Bait host | A persona host named in the bait, for example `app.<brand>pay.<tld>`. |
| Direct visit | The attacker connects to La Brea's public ports. |

Code names: `seep` for flags, headers, events, files and the one listener `seep`. It avoids `lure` (the kit, `lure_used`, `-lure`), `edge` (admin/map.js:37) and `node` (the engine and its event), and has no matches in the tree.

## 3. How it works

```
Attacker             Customer app (Node + seep)                    La Brea :9443
   | GET /.env (no route) |                                              |
   |--------------------->| miss -> bait path in manifest                |
   |                      |== TLS 1.3, ca = site cert, SPKI pin ========>| gate: peer in a site /32?
   |                      |   GET /.env                                  | (before any TLS byte)
   |                      |   Seep-Auth: v1;site;gen;ts;rid;ip;bs;raw;sig| HMAC ok? peer = named site?
   |                      |                                              | key seep|acme-www/203.0.113.9
   |                      |                                              | seep-env: Issue() secret
   |                      |<== 200, Seep-Result: hit (held >= floor) ====|
   |<-- 200 .env ---------| send-style headers                           |
   |                                                                     |
   | POST /x/login {user,pass}: forward; cred_tried; 401 hit; sinkReply  |
   | GET /nope: forward; core miss 404, no marker; native 404            |
   | GET /nope + Sec-Fetch-Site: native 404 at once, no forward          |
   |                                                                     |
   | later: https://app.<brand>pay.<tld>/<login> (DNS -> EIP, port 443)  |
   |-------------------------------------------------------------------->| IIS site, own adversary
   |               issued secret: CheckIssued merge; canary: lure_used   |
```

1. The framework hook sees a route miss and applies the scope rules (section 4).
2. A forward carries a signed `Seep-Auth` header and, for POST, PUT or PATCH, a JSON or urlencoded body.
3. La Brea checks the peer before TLS, then the header, and calls `handle()` with the seep key. It holds every reply for at least the floor.
4. Node serves a bait hit, writes `sinkReply` on a sink hit, and sends the native 404 in all other cases.

## 4. Scope: which requests go to La Brea, and why

The package decides in this order:

1. **Route miss.** Only the framework's no-route hook runs the package.
2. **State.** Mode is `on`, the config is valid, health `state` is `on`, and `SEEP_DISABLED` is not set. If not, send the native 404. With health `hold-only`, Node forwards nothing and uses the local hold.
3. **Exclusions.** Send the native 404 at once when the client IP cannot be derived or is not global, the IP is in `excludeIps` (optional: ASV vendor, pentesters, monitors), the canonical path is in `excludePaths`, or the client is a verified search crawler (Googlebot or Bingbot UA and published range both match).
4. **Bait path.** If the canonical (method, path) matches a manifest entry (GET, HEAD), forward it. Cookies, Authorization, Sec-Fetch-* and Referer never change this outcome (ADV-1). Serve the reply on a hit. Otherwise send the native 404.
5. **Real-user signal** (other paths only). Send the native 404 at once, with no forward, when one of these is true:
   - `isRealUser(req)` (default: the adapter's authenticated-session check, for example `req.isAuthenticated?.()`)
   - an `Authorization` or `Proxy-Authorization` header
   - any `Sec-Fetch-Site` header (D7)
   - a Referer host equal to the request host
6. **Shape.** Target bytes 0x21-0x7E only, at most 2048 bytes, origin-form, and canonicalization succeeds. If the shape fails, apply the local hold and send the native 404, with no forward.
7. **Suspect.** Forward it (D6). Serve a bait hit. Write `sinkReply` on a sink hit. Send the native 404 at once on any other reply, because La Brea already held it. Apply the local hold when no reply is usable in time (breaker open, connect failure, error before the deadline).

**Bodies.** For a POST, PUT or PATCH, Node sends a JSON or urlencoded body up to 64 KiB (`bs=raw` or `rebuilt`), and no other body (`bs=none`). It reads the whole body (idle 2 s, total 5 s) before it takes a slot.

**Canonicalization.** Start from `req.originalUrl` (Express, Connect) or the raw incoming URL. Decode escapes of unreserved characters, merge repeated slashes, and remove `.` segments. Refuse `..` and any `%` that remains. The canonical path then equals Go's decoded `r.URL.Path` (server.go:386). Node sends the canonical target and signs the raw one in `raw`.

**Credential sinks (D14).** La Brea decides from the body (change 10). There is no path list, no per-path opt-in and no learning threshold. A browser user's typo POST never leaves the app, because a real-user signal stops it at step 5.

Reasons:
- Real users with a signal pay no delay on non-bait paths and send no data there.
- Every suspect reply waits at least the floor (D1), so timing does not show which paths La Brea serves.
- First-party clients that are not browsers (mobile apps, CLIs) send no signal. The customer covers them with `isRealUser` or `excludePaths` (section 17).

SPA-fallback and catch-all apps never 404. P4 adds a pre-route mode for them that checks only bait paths.

Next.js (P4) forwards bait paths only: no other suspect miss, no sinks and no local holds (section 12). This limits D6 and D14 (section 18).

## 5. Identity and trust

**Node side.** The package never uses `req.ip`: with Express `trust proxy: true`, it is the leftmost X-Forwarded-For entry, which the attacker sets. The package reads the socket address. When the peer is in `trustedProxies`, it walks X-Forwarded-For from right to left and stops at the first address that is not a trusted proxy.
- Presets set the walk for known layouts: `aws-alb`, `cloudfront+alb`, `gcp-alb` (skip the trailing forwarding-rule address), `cloudflare` (`CF-Connecting-IP` only when the peer is in Cloudflare's ranges).
- The package ships the Cloudflare, CloudFront and Fastly edge ranges, updated each release. A peer that is private, or in those ranges, and not covered by `trustedProxies`, gets one warning and no forwards.
- Concentration guard: if one /24 (IPv6 /48) gives more than 20% of the last 1000 suspects, the package stops forwarding, applies local holds, and logs once.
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

To revoke a site, remove its lines and send SIGHUP. La Brea then withdraws the site's feed objects (change 5). A leaked `K_site` works only from that site's own addresses (section 17).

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

- **Port (D2).** `-seep-listen 10.0.1.10:9443` on the tarpit ENI. It is outside the pool (22, 53, 80, 443, 3000, 3389, 5173, 8080), so per-seed port changes do not touch it. The SG admits only site egress addresses; all others see the port filtered. Where no SG exists (compose, hpg6), the gate sends no TLS bytes.
- **Site addresses (D10).** /32 and /128 only. A wider prefix needs `dedicated` on the site line. Dynamic egress, shared PaaS egress and FaaS (Lambda, Cloud Functions, Vercel, Netlify) are not supported, even with a NAT EIP.
- **Server TLS.** TLS 1.3 only. Self-signed ECDSA P-256 certificate, `IsCA` true, KeyUsage CertSign|DigitalSignature, 10-year validity, so OpenSSL accepts it as its own trust anchor. `-seep-kit` makes it once, stores it beside `-seed-file` (mode 0600), and writes the PEM into the site file. Node connects by IP and sends no SNI.
- **Client TLS (exact).** `ca: [sitePem]` (old and new during rotation), `rejectUnauthorized: true`, `minVersion: 'TLSv1.3'`, and a `checkServerIdentity` that compares the SPKI SHA-256 with the pin list and makes no hostname check. Config load refuses `rejectUnauthorized: false`. Reason: Node runs `checkServerIdentity` only after chain verification passes. Without `ca`, every connection fails. With `rejectUnauthorized: false`, the pin check never runs.
- **Layering.** `s.Floor(tls.NewListener(gate(s.Steady("seep", ln)), cfg))`.
  - `gate` maps peer to site, allows 64 connections per site and 16 per peer IP, and closes a reject after the floor in a goroutine, with no TLS bytes.
  - Floor sits above TLS on purpose, unlike main.go:487. The handshake to the customer app is not held, so a cold connection does not pay two floors (delay.go:121-144). Every HTTP reply is still held.
  - net/http then does not see a `*tls.Conn`, so it serves HTTP/1.1 only. Do not use `TLSListener` (it stores Node's JA4 and applies handshake caps) or `iisConn`.
- **HTTP.** HTTP/1.1 keep-alive, IdleTimeout 300 s. Health every 60 s ± jitter keeps one socket warm.
- **Why not port 80 with a header.** Cleartext, no reply integrity, and a check on every public request.
- **Why not 443 with mTLS.** La Brea has no client-certificate code, and a CertificateRequest is visible to scanners. 443 belongs to vCenter on EC2 today (install.sh:63-64) and to the IIS site on bait deployments (D4).

## 7. La Brea changes

1. **cmd/labrea/main.go:35-90.** Add flags:
   - `-seep-listen ADDR`
   - `-seep-sites FILE`, lines `NAME@GEN PROFILE ADDR[,ADDR] DOMAIN[,DOMAIN] [dedicated]`, for example `acme-www@3 quiet 198.51.100.7 acme.example.com`. `DOMAIN` lists the site's public domain suffixes.
   - `-seep-tls CERT:KEY` (default: beside `-seed-file`)
   - offline `-seep-kit NAME@GEN` with `-seep-endpoint IP:PORT`

   Read `$LABREA_SEEP_KEY` (at least 32 bytes). Require `-seed-file`, as main.go:181 does for `-lures`.
2. **main.go:262.** Add the `-seep-listen` host to the `own` loop.
3. **main.go:267-281.** Refuse to start if a site address overlaps `opNets` or another site. After `SetIgnore(own)` (main.go:279), call `iocs.SetIgnore` again with the site addresses and domains, and again for sites that a SIGHUP adds. It appends to `Ignore` and `IgnoreDN` (stix.go:109). `reportableHost` checks both for every `url`, `domain` and `addr` value (stix.go:228, 412). Do not add site addresses to `own`, so they stay out of the ioc25-p3-ioc `SetSelf(own...)`.
4. **main.go, after the winrm block (581-590).** Build the seep server with the section 6 layering. Handler `BodyDeadline(s.Seep())`, ReadHeaderTimeout 30 s, MaxHeaderBytes 64 KiB, IdleTimeout 300 s. Listener cap = sites × 64, apart from MaxHTTPConns (server.go:526). Reload `-seep-sites` on SIGHUP. Append `seep` to `up` before `CheckAdminAddr` (main.go:614).
5. **internal/core/seep.go (new).**
   - Registry behind `atomic.Pointer`, key derivation, header parse and verify, peer-to-site binding, gate.
   - Attested-IP check through `specialNets`, so `docReportable` (track_helpers_test.go:154-159) covers it in tests.
   - Header allowlist: keep only `User-Agent`, `Accept`, `Accept-Language`, `Content-Type`, `Content-Length`. Delete all others, `Cookie` and trace headers included, so `Resolve` gets no tokens.
   - Per-site in-flight semaphore of 64. A request waits on its context. Take the slot, then defer the release before `s.handle`, because `handle()` aborts with a panic (server.go:294, 325).
   - Per-site new-adversary budget (section 11).
   - Set `RemoteAddr = JoinHostPort(ip, "0")`. Put site, rid, raw target and profile in the context. Set `listenerKey` to `seep`. Call `s.handle`.
   - `GET /.seep/health` with `ip=-`: protocol version, `state`, floor ms (`s.Lim.DMin`), jitter, the La Brea time, the site's bait manifest and the credential field-name lists. It never calls `handle`.
   - On a SIGHUP that removes a site name, drop the observables that only its seep adversaries made, so the feed sends them revoked (stix.go:804-831).
   - `seep_reject` events, limited with `eventLimit` (tlsfront.go:375).
   - The `-seep-kit` writer.
6. **trackercap.go:22-24, 69-81; tracker.go:189-190; trackerstore.go:701.**
   - `spoofable()` also matches `seep|`. Then seep adversaries add no `ip` or `fp` cluster signals (tracker.go:230-236).
   - Eviction rank (D13): a forgeable source at stage > 0 ranks below a direct one at the same stage. This also changes DNS and Kerberos adversaries, in the direction that trackercap.go:52-54 states.
   - `Resolve` and the restore take the operator flag from the attested address of a `seep|` key.
7. **cluster.go:249-265, trackercap.go:36-40.** Keep `ann.seep[id] = site` beside `ann.ops`. `annotate` adds `seep` and `attested: true` to every event of that adversary.
8. **server.go `handle()` (182-306).** For a seep request:
   - `Resolve(nil, "seep|"+site+"/"+addr)` (192)
   - `svc = "http"` (243-246), so "seep" never reaches a feed description (stix.go:301)
   - skip `tplSignal` (254)
   - keep the two `T.See` calls (287-288): they record the attested IP and the UA (D5)
   - `ev["seep"]`, `ev["rid"]`, and `ev["raw_uri"]` when it differs (270-276)
   - set `Seep-Result: hit` when `resp.mod != nil` (203-205). `resp.own=true` already removes the persona headers (346-350) and the ASP.NET cookie (257)
9. **config.go:222.** Add `seep` to `listeners`. **config.go:605-607.** Do not lowercase paths on `seep`, because `route()` lowercases the request path only when `lis == ""` (server.go:387). **config.go:608-615.** Refuse `path_regex` and empty `methods` on `seep`, because empty methods match every method (config.go:771-779).
10. **server.go `route()` (400-401), respond.go:36-65 (P2).** Sink fallback (D14). For a `seep` POST that no module matched, read the body (64 KiB at most) as JSON or a form. With a user-like and a password-like field, answer through one built-in `json-login` module (trigger `seep.sink`, outcome `fail`). `Module.trigger` gives `seep.sink.fail` (config.go:763-768), and `s.trigger` looks that key up exactly (attack.go:112-116). So the built-in plug-in record maps `seep.sink.fail` to stage 1, with its ATT&CK entry under the same key (attack.go:92-95). It logs `cred_tried` through `credEvent` (guess.go:45) with the password in clear and replies 401 JSON. `resp.mod` is set, so change 8 adds the marker. Otherwise, restore the body and return the core miss; `readUnmatched` still logs it.
11. **internal/core/seepenv.go (new, P2).** New kind `seep-env` (section 8). One predicate `siteServes(site, module)` drives the responder and the manifest.
12. **Deploy.** install.sh writes the flags and secret to secrets.env. ec2.sh adds one SG rule per site address on tcp/9443. On bait deployments (D4), vCenter moves off 443 (install.sh:63-64), and the IIS site serves 443 with a public persona certificate issued off-host with DNS-01. `-listen` takes one address (main.go:38-40), so this needs a second web listener. Update compose, README and the aws.md port tables.

Unchanged: delay.go, iissite.go, node.go, lure.go, stix.go.

Rebase overlap:
- Task P3 (ports, `-floor`): the main.go flag and listener blocks, server.go `handle()`.
- feat/ioc25-p3-web: config.go outcomes and `prepare`, respond.go, server.go.
- feat/ioc25-p3-ioc: the main.go operator and feed block, tracker.go.

Rebase after these merge.

## 8. Content profile and DNS

| Profile | Content | Phase |
|---|---|---|
| quiet (default) | the core miss (404, no marker) for every path; the credential sink fallback (change 10, trigger `seep.sink.fail`, stage 1) | P1 core miss, P2 sinks |
| bait (opt-in per site, D3) | quiet, plus `seep-env` on the site's subset: one dotenv name from lurePaths (lure.go:309) and at most one of `/config.json`, `/config/default.json`, `/config/production.json`, picked from the seed per site | P2 own site (D16), P3 customers |

All modules use the one listener `seep`. The profile is in the request context. For a path that the site does not serve, `seep-env` returns the core miss (server.go:400-401), and the manifest leaves it out. One file per site avoids a set of byte-identical dotenv files.

**Bait contents.**
- The provider block from `envLeak` (lure.go:221-239). The back-office URL is `https://<app portal name><login path>` on the IIS site's 443 listener (D4).
- The back-office account is an existing service row of the table that the back-office login module names, not lure_user. `checkLogin` accepts only table rows (respond.go:119-140), and no plug-in field adds rows. `plugins/seep-bait/plugin.yaml` puts a sealed canary on that row (`sealed: true`, plug-in enabled). Three of 16 canary slots are in use (canary.go:22).
- Side effect: SQL dumps and page views also mint that canary for direct attackers (tracker.go:358, canary.go:102-107). So `lure_used` does not prove seep origin. The owner's request events (listener `seep` or web) do.
- When the rules service is public, an issued API key for realm `rules`. node.go:159-160 checks it with `CheckIssued`.
- Filler comes from `s.salt().Key("seep env " + site)`: the same inside one site, different between sites.

**What each attacker gets.**
- One (site, address) always sees the same values, whatever its UA.
- Different sites or addresses see different secrets.
- After the 6 h sweep (tracker.go:97), `canaryOrphan` (canary.go:132-149) still accepts the canary. It proves La Brea origin, not the site.

Never served through Node: the IIS site, Drupal, vCenter, and the rules runner, whose `/api/process` runs customLogic (an emulated RCE).

**DNS (D15).**
- Customer zone: no change. Node never sends the customer Host.
- Operator zone: register the persona domain with `-domain-tld`. Publish `-dns-records` once (it needs `-public-ip`). It lists A records for @, www, api, the app portal name and plug-in public names, plus SPF, DMARC, the AD delegation, and an MX placeholder to fill in.
- The bait profile refuses to start without `-domain-tld`. Without it, the domain is a persona pick that can belong to someone else.
- Do not set `-domain-tld` to a customer domain. Child worlds inherit it (worlds.go:98-108).
- One deployment per customer or customer group (D11).

**Rejected alternative: lure hostnames under the customer domain (D15).** The lure kit uses this model (lure.go:424): the customer adds A records, for example `backoffice.<customer domain>`, to the Elastic IP. Rejected: the direct visit shows another brand's IIS site under the customer's name, a certificate for the customer name goes into CT logs, the EIP PTR names `www.<brand>pay.<tld>`, and rating scanners attribute the emulated products to the customer.

## 9. Response handling in the Node package

**Request to La Brea.**
- Send only `User-Agent`, `Accept`, `Accept-Language` and `Content-Type`, plus a fixed `Host`, `Accept-Encoding: identity` and `Seep-Auth`.
- Never copy the client's `Content-Length` or `Transfer-Encoding`. Set `Content-Length` from the bytes sent, with `strictContentLength = true`. Send neither on GET or HEAD.
- After `https.request()` returns and before the first write, remove every header that is not on the list, so APM injection (traceparent, baggage, sentry-trace, x-datadog-*) does not leave. Wrap the call in `suppressTracing` when `@opentelemetry/api` is loaded.
- Raw body bytes come from a body-parser `verify` hook (`express.json({ verify: seep.keepRaw })`, the same for urlencoded, koa-bodyparser `rawBody`). The rebuild is a fallback with qs bracket syntax (`bs=rebuilt`).
- Use one keep-alive `https.Agent` bound to the endpoint. Destroy the socket after any error or abort, and do not return it to the pool.

**Hit test.** All of these are true: `Seep-Result: hit`; status 200 (bait) or 401 (sink); `Content-Type` is `text/plain`, `application/json` or `application/octet-stream`. Any other reply gets the native 404: the core miss, a reject, a reset, a timeout or an error.

**Buffering.** Buffer up to 256 KiB before any write, so a failure still gives the native 404. At the floor, `write()` sends the whole body after the hold while d < DMin/0.6 (server.go:357-360).

**Writing a bait hit.** Headers that earlier middleware set stay.
- JSON bait goes through the framework's own send (Express `res.send`), which adds its content-based weak ETag and answers 304.
- Dotfile bait copies send/serve-static: `application/octet-stream`, `Accept-Ranges: bytes`, `Cache-Control: public, max-age=0`, a Last-Modified fixed per site (from the manifest), `ETag W/"size-mtime"`, 304 on a matching If-None-Match, and 206 on Range over the buffer. No `nosniff`, no `no-store`.
- A stat-style ETag can be the same for two adversaries. A shared cache could then give one attacker's secret to another, and `CheckIssued` would merge them (tracker.go:600-603). So a CDN bypass rule for bait paths is a required setup step on a bait site. Use `Cache-Control: private` only where the customer cannot add that rule.
- La Brea's `Set-Cookie`, `Location` and other headers never reach the client.

**Sink hit.** Node discards La Brea's body and writes `sinkReply` (default 401 `{"message":"Unauthorized"}`).

**HEAD.** Forward as HEAD. La Brea sets `Content-Length` (server.go:354-356).

**Tag.** `res.locals.seep = "bait" | "sink" | "miss"` (Koa `ctx.state.seep`), so the customer's SOC can tell relayed replies from real exposures.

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
| Excluded or real-user 404 (non-bait path) | native, plus a scope check of a few µs | none |
| Suspect miss, bait hit or sink hit | La Brea hold (scheduler and floorConn: about max of two floors) + RTT | one goroutine and one pooled socket for about the floor |
| Fast failure or no forward (breaker, connect, TLS, early error; shape, `hold-only`, guard) | local hold to `floor·(1+J·u)` from the decision, then native 404 | none |
| Timeout | native 404 at `deadlineMs` (default 8 s) | released at abort (Admit has no wait limit, tracker.go:882-887) |
| Over a hard cap (section 11) | native 404 at once | none |

**Local hold.** Floor and jitter come from health. The hold runs from the decision time, so a fast failure still waits one full floor.

**Floor value.** La Brea holds through its scheduler (server.go:265-269) and floorConn (delay.go:121-152), from `s.Lim.DMin` (0.5 s, delay.go:24). The planned 750 ms `-floor` flag is not committed on any branch. When it lands, health sends the new value to Node.

**Floor credit.** floorConn credits `SlowedIP(<Node IP>)` (delay.go:193-199). No adversary has that IP, so the credit is lost. `Slowed(a)` credits the attacker (server.go:304).

**Floor through Node (D1).** Every reply to a suspect request waits at least the floor, fallbacks included. Real users are never held on non-bait paths. Two exceptions remain: over a hard cap, Node sends the native 404 at once, and Next.js has no local holds.
- Residual (ADV-3): a bait 200 waits about the floor, but the site's real files answer in milliseconds. Holding real routes for suspect clients would fix this but slow API clients and monitors; not adopted.

## 11. Limits, breaker and failure modes

Node limits:
- Per client (IPv4 address or IPv6 /64): 2 active (hold or forward), plus a FIFO of up to 16. The queue wait counts toward the deadline. A cap never turns a hit into a 404 before the deadline.
- Per process: 16 forwards active; more wait in the FIFO.
- Per process: 128 suspects (active plus queued). Over it, or over a client FIFO, send the native 404 at once and count it. Behind nginx, `worker_connections` must cover 2 × 128 above normal load.
- Connect 2 s, deadline 8 s, body idle 2 s and total 5 s, response 256 KiB, no retries.
- Breaker: counts connect errors, TLS or pin errors, and health failures. A per-request 401 starts a health check, and the breaker counts only if health fails. Timeouts, `cap` replies and resets after a reply starts do not count. It opens after 5 failures in a row for 60 s, then probes with health. After 24 h of health failures, it logs once; the local hold continues while the breaker is open.

La Brea limits:
- Per site: 64 connections, 16 per peer IP.
- Per site: 64 requests in flight. More requests wait, until Node aborts.
- Per site per hour: 16 new adversaries per /24 (IPv4) or /48 (IPv6). After that, new addresses in that prefix share `seep|<site>/<prefix>`. At most 256 new adversaries per site. After that, new sources get `cap`. Known adversaries keep working.
- Admit budgets per adversary, as today (tracker.go:93-94).

| Failure | Behaviour |
|---|---|
| La Brea down or unreachable | The breaker counts it. Suspects and bait paths get the local hold and the native 404. |
| Pin mismatch (TLS-inspecting proxy) | No request bytes are sent. Forwards stop until restart; suspects get the local hold. Node logs an error. |
| 401 reject | Health runs. If health fails, the breaker counts it. Health shows La Brea's time, so Node logs the skew. |
| Site budget spent | A new source gets 404 with no marker, so the native 404. `seep_reject cap`. |
| Admit kill, reset | Nothing was written, so the local hold, then the native 404. |
| Exception in the package | `next()`. The package never throws into the app. |
| Bad config at start | One log line. The package turns off (native 404, no holds). |
| Multi-replica fleet | Node caps multiply. La Brea's per-site caps are the real bound. The site line lists every NAT egress /32. |
| Customer egress IP changes | The SG drops traffic, health fails, the breaker opens. The admin view shows it (P4). |
| Operator kill switch | Health `state: off` or `hold-only`. No customer redeploy. |
| CDN caches a hit | The bypass rule is a required setup step on a bait site. |
| `HTTPS_PROXY` egress proxy | Not supported. The package connects directly. |
| Seed rotation | The persona domain and canary seal keys change. Do not rotate the seed of a deployment that has live sites. |

## 12. Frameworks

| Framework | Hook | Difficulty | Why |
|---|---|---|---|
| Express 4/5 | last middleware before the error handler | Easy | exact miss; `next()` gives finalhandler's 404; use `req.originalUrl` (mounts rewrite `req.url`) |
| Connect | last `app.use` | Easy | same model as Express |
| Hono | `app.notFound(seep.honoNotFound(appHandler))` | Easy | `@hono/node-server` only: the target from `c.env.incoming.url`, the peer from its socket. Other runtimes are refused. |
| Koa 2/3 | first middleware: after `await next()`, `status===404 && body==null` | Easy-medium | a route that sets 404 with no body looks like a miss and is forwarded; such routes need a body or `excludePaths` |
| Fastify 4/5 | `fastify.setNotFoundHandler(seep.fastifyNotFound(appHandler))` per prefix | Medium | the package never calls `setNotFoundHandler` itself (a second call throws); urlencoded bodies need `@fastify/formbody` |
| NestJS | global filter that extends `BaseExceptionFilter` | Medium | find route misses by Nest's not-found path; call `super.catch()`; never rethrow (Nest does not await filters) |
| Next.js (self-hosted) | Node-runtime middleware or `proxy.ts` (15.5+ or 16): rewrite only bait paths to an internal handler | Medium | bait paths only: no suspect forwarding, no sinks, no local holds. Middleware runs before routing, so it cannot see a miss; a fallback rewrite catches real users and cannot render `not-found.tsx`. Start is refused for bait paths that the build serves; needs `trustedProxies` |
| raw node:http | opt-in `writeHead` patch | Hard | cannot tell a route miss from an entity 404 |

Express, Connect, Hono and Koa ship first, in P2. The others come in P4.

## 13. Telemetry and feed

**Events.**
- `request`: `ip` is the attested IP. `fp` is `ua:<UA>`, with no `tls:` part and no IP suffix. `listener` is `seep`. New fields: `seep` (site), `rid`, `raw_uri` (when it differs). No Host.
- `adversary_new`: `fp_ip` is `seep|<site>/<addr>`.
- Every event of a seep adversary (`stage`, `cred_tried`, `lure_used`, `link`) gets `seep` and `attested: true` through `annotate`.
- New: `seep_reject {peer, site, reason}`, limited.
- La Brea keeps each site's last health time and package version for the admin view.

**Linking.** A seep adversary is per (site, address). A direct visit makes its own adversary. They link only when the direct client uses an issued secret (`CheckIssued`, tracker.go:577-605) or the canary (`lure_used`).

**Feed (D5).**
- A seep request makes `ip` and `ua` observables, as a direct request does (change 8). The `ip` value is the attested IP, the service `http`.
- The confidence is the same as for a socket-seen IP at the same stage (stix.go:323-329).
- Seep adversaries add no `ip`, `fp` or `tpl` cluster signals, and the seep key stays outside `perIP` (changes 6, 8).
- These protections stay: the peer bound to the named site's /32, the HMAC, the global-IP check, Node's right-to-left XFF walk, the concentration guard, and site addresses and domains in `IOCs.Ignore` and `IgnoreDN` (stix.go:203-228).
- Payload text makes `url`, `domain` and `addr` observables (cmdintel.go:191-207), labelled "Seen on http", as for any direct client.

**Never reaches the feed:** the site name, the peer IP, the customer host, the rid, and the label `seep`. Node never sends the customer Host. A core miss still reads its query and body for IOCs (server.go:283-284, unmatched.go:83-87), so the site's domains in `IgnoreDN` drop a customer name found there (change 3).

## 14. Package layout and configuration

The package lives in `clients/node/seep/` in the La Brea repo (D9), so one commit changes both sides of the protocol.

```
clients/node/seep/
  package.json        scoped name; type module; exports ".", "./express", "./connect",
                      "./koa", "./hono", "./fastify", "./nest", "./next", "./node";
                      engines >=22.12; no dependencies; frameworks as optional peers
  src/core.ts         createSeep(): config check, decide(), forward(), hold(), caps, breaker
  src/scope.ts        exclusions, real-user signals, shape, canonicalization, bait match
  src/clientip.ts     socket + right-to-left XFF, presets, edge ranges, concentration guard
  src/tls.ts          ca + SPKI pin agent
  src/sign.ts         canonical string, HMAC
  src/health.ts       bait manifest, floor, state, credential field lists; every 60 s ± jitter
  src/adapters/*.ts   one file per framework
  test/vectors.json   shared with Go (internal/core/testdata/seep-v1-vectors.json)
```

Packaging: ESM only, no top-level await (CJS loads it through `require(esm)`). State lives in each instance. No install scripts, no network calls at import. Publish to a private npm registry, and register the scope on public npm against dependency confusion (D8). The customer `.npmrc` holds `@<scope>:registry=<private URL>`. Install with `npm ci`.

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
  excludeIps: ["198.51.100.20"],                // optional: ASV scanner, uptime monitor
  excludePaths: ["/v1/session"],                // a retired route that an old CLI still POSTs to
  mode: "dry-run",                              // "off" | "dry-run" | "on"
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
- would-be bait hits and suspect misses per path, with the forward rate and bytes
- credential-shaped POSTs per path, by UA family and Content-Type
- the top attested IPs and /24s
- suspects whose (IP, UA) showed a real-user signal or `isRealUser` in the last 30 minutes

## 15. Test plan

Test data: peer 198.51.100.7, attested 203.0.113.9, forger 192.0.2.5, IPv6 in 2001:db8::/32, hosts under example.com. These ranges are in specialNets, so Go tests call `docReportable` (track_helpers_test.go:154-159). It swaps `specialNets` for one test, for the seep `ip` check and `reportableIP` alike.

**Go (internal/core/seep_test.go).**
1. A peer outside all sites gets no TLS bytes and a close after the floor. No adversary, no `request` event, one `seep_reject peer`.
2. Site A's key from site B's peer gets `peer`.
3. A valid request makes `f:seep|acme-www/203.0.113.9`. 198.51.100.7 and 203.0.113.9 are absent from `perIP`.
4. Bad sig, skew of 31 s, unknown gen, `ip` `::ffff:203.0.113.9`, `ip` inside a site, and a non-ASCII target each get 401. `Resolve` is never called.
5. Modules never see `Seep-Auth`, `Cookie`, `X-Forwarded-For`, `traceparent` or `baggage`.
6. Core miss: 404, no marker. Static 200 module: marker and 200. No `Set-Cookie`, no persona headers.
7. Every HTTP reply waits at least the floor, with DMin small.
8. A hostile seep adversary for 203.0.113.9 puts an `ipv4-addr` indicator for 203.0.113.9 in the bundle, at the confidence a direct adversary at that stage gets. 198.51.100.7 never appears. Direct requests from 203.0.113.9 (new UA, plain and TLS) make new adversaries. No feed object contains "seep", "acme-www" or the rid. A core-miss query `?next=https://www.<site domain>/x` makes no `url` or `domain` object; the test site domain must pass `reportableHost` without the site. After the site is removed (SIGHUP), the indicator goes out revoked.
9. The 65th request in flight waits and runs when a slot frees. A killed held request returns its slot. The 17th new address in one /24 joins the prefix adversary. The 257th new adversary in one hour gets `cap`. At advCap, no direct adversary is evicted before seep ones of the same stage.
10. The manifest lists exactly the site's bait paths. Config refuses `path_regex` and empty methods on `seep`.
11. Start is refused for overlap with operator nets or another site, and for a non-/32 entry without `dedicated`.
12. Key derivation matches the shared vectors. `K_site` differs between gens and from every `LurePassword`.
13. SIGHUP adds and removes a site with no restart. Requests in flight finish.
14. P2 sinks: a JSON and a urlencoded POST with user-like and password-like fields, to an unserved path, each log `cred_tried` with the password, reach stage 1 through `seep.sink.fail`, and get 401 with the marker. A POST with one such field, a PUT, and an unparsable body get the core miss; the body is still logged as unmatched.
15. P2 bait: one (site, address) gets the same secret across UA changes. Two sites, or two addresses, get different secrets. A back-office logon with the secret logs `lure_used`. After a restart, `canaryOrphan` accepts it. A path outside the site's subset is the core miss.

**Node (node:test, `--unhandled-rejections=strict`).**
- Canonical vectors shared with Go, non-ASCII refusal included.
- Client IP: a spoofed leftmost XFF is ignored. Each preset. An edge-range peer with no `trustedProxies` forwards nothing. The concentration guard trips.
- On non-bait paths, each real-user signal gives the native 404 at once, with no forward. On a bait path, status and body class are the same with and without each signal.
- A core miss reply gives the native 404 with no added hold. A fast failure waits at least one floor from the decision.
- A 401 hit writes `sinkReply`; a multipart POST forwards with `bs=none`.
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

- **P0.** Owner decisions (applied 2026-12-25). Rebase after P3 and the ioc25-p3 branches merge.
- **P1: channel and identity.** Changes 1-9 and the tcp/9443 part of 12, `-seep-kit`, health, SIGHUP, Go tests 1-13. Every request gets the core miss.
- **P2: Node core, sinks, bait on our own site.** Core; Express, Connect, Hono and Koa adapters; dry-run; change 10. Then D4, then change 11, `seep-bait` and the canary, on the operator's own Node site only (D16). Run for 4 weeks. Exit criteria:
  - zero forwards on non-bait paths from an (IP, UA) that showed a real-user signal in the last 30 minutes
  - zero added latency outside the scope
  - the Node IP never in tracker.jsonl, iocs.json or the feed
  - hard-cap counters in budget; the concentration guard silent
  - forward rate and La Brea load measured
- **P3: first customer.** Standard data terms (D12), its own deployment (D11), static /32 egress, an SG rule, a kill-switch drill, the private-registry package. Bait opt-in per site (D3) needs the CDN bypass rule.
- **P4.** Fastify, NestJS, Next.js and raw adapters, the SPA pre-route mode, the per-site admin view.

## 17. Risks that remain

- **Persona burn.** All sites on one deployment name one persona domain. If one attacker or indexer links it to La Brea, all those sites are burned. D11 limits the loss to one customer or group.
- **Customer findings.** ASV, rating and bug-bounty scanners can report bait as real exposures. Bait is opt-in per site, with no written acceptance; the scanner exclusion list is optional (D3).
- **Feed.** A leaked site key used from the site's own address, or a wrong `trustedProxies` setting, can publish chosen IPs at high confidence. The response is to revoke the site and withdraw its objects (change 5). A leaked key can also publish payload `url`, `domain` and `addr` observables.
- **Credential sinks.** A first-party non-browser client (mobile app, CLI) that POSTs real credentials to a stale path sends them to La Brea, unless `isRealUser` or `excludePaths` covers it. Dry-run reports credential-shaped POSTs, so the customer sees this before `on`.
- **Cost.** La Brea load and customer egress follow suspect-404 volume (D6). Over the caps, suspects get the native 404 at once.
- **Compromised customer host.** The attacker reads endpoint, certificate and key, and learns where La Brea is. Revoke the site and move the EIP.
- **Customer tooling.** APM can record the outbound call as a span. Setup adds the endpoint to the APM ignore list and the egress firewall.
- **Shared caches.** A shared cache on the attacker side can merge adversaries through a repeated stat-style ETag.
- **Indexing.** Unverified crawlers and archive bots can fetch and publish bait. All readers then share one secret and merge into the crawler's adversary.
- **Budget exhaustion.** An attacker with many /24s or /48s can spend a site's 256 new adversaries per hour; new sources then get the native 404.
- **Canary origin.** After the 6 h sweep, a canary use proves La Brea origin, not the site.
- **Privacy.** Attested IP, UA, path, query and suspect JSON or urlencoded bodies (passwords in clear, by design) leave the customer app. The customer is the controller; the operator is a processor under one standard DPA (D12).

## 18. Decisions

| # | Topic | Decision |
|---|---|---|
| D1 | Floor through Node | Yes, for every reply to a suspect request. Real users are never held on non-bait paths. Exceptions: hard-cap overflow and Next.js. |
| D2 | Channel | tcp/9443 outside the port pool; the SG admits only site egress /32s; no TLS bytes to an unknown peer; pinned TLS. |
| D3 | Bait for customers | Opt-in per site. No written acceptance. Scanner IP exclusion list optional. |
| D4 | Back-office URL | IIS site on 443 with a public certificate for the persona names (DNS-01, off-host). vCenter off 443 on bait deployments. |
| D5 | Feed | Attested IPs published as source indicators at the direct confidence. No site name, peer IP, customer host, rid or "seep". |
| D6 | Scope | Forward every suspect miss (Next.js: bait paths only). Local hold when no reply is usable or a suspect is not forwarded. Bait paths ignore real-user signals. |
| D7 | Browser rule | Any `Sec-Fetch-Site` means a real user (non-bait paths). |
| D8 | Package | Scoped neutral name on a private npm registry; scope also registered on public npm. |
| D9 | Repo | `clients/node/seep/` in the La Brea repo. |
| D10 | Dynamic egress, shared PaaS, FaaS | Not supported. |
| D11 | Persona burn | One deployment (own seed and domain) per customer or customer group. |
| D12 | Data | One standard region, retention period and DPA, fixed before the first customer. |
| D13 | Eviction rank | At the same stage, forgeable sources (DNS, Kerberos, seep) go before direct ones. |
| D14 | Sinks | Any forwarded suspect POST with credential fields: `cred_tried` in clear, 401 hit. No list, opt-in or threshold. None on Next.js. |
| D15 | Bait hostnames | La Brea's own persona domain. No customer DNS change. |
| D16 | When bait ships | P2, the operator's own Node site only, after D4. Customers later (D3). |

**Still open.**
- Package scope and name (D8).
- Sink field-name lists and the `cred_tried` realm label (D14).
- Next.js forwards bait paths only, so D6 and D14 do not apply there (section 12). The owner accepts this limit or asks for a miss-hook design.
- vCenter's new port, the IIS 443 listener beside 80, and off-host DNS-01 renewal (D4).
- The standard region, retention period and DPA text (D12), and the domain and seed plan per customer group (D11).
- The `-floor` value (750 ms planned, not committed).
