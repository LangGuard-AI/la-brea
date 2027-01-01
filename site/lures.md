---
title: Lure kits and the 404 seep
description: "Lure kits plant fake leaked credentials on your web site. The 404 seep relays scans of your web app to La Brea."
permalink: /lures/
---
# Lures

La Brea has two kinds of lure. A lure kit plants fake leaked credentials on your own web site. The [404 seep](#the-404-seep) relays the scans that hit your web app to La Brea, through a package in the app. To block the adversaries that come in through either kind, for example in your own AWS WAF, see [Auto Blocking]({{ '/auto-blocking/' | relative_url }}).

A lure kit is a fake leaked config file that you serve from your own web site, on paths that only scanners ask for. The credentials in it point at La Brea under a DNS name you control, and they work nowhere else.

Nobody has a reason to use those credentials except someone who harvested the leak, so a lure is a tripwire that tells you where the attacker found you. When a scanner logs in with a kit's credentials, La Brea tracks it as its own adversary, logs a `lure_used` event, and the status page shows which lure it came through. After that it gets the same slow company as every other bot.

{% include lure-diagram.html %}

## What a kit holds

`labrea -lure <name>` writes a folder, `./lure-<name>/` by default (`-lure-out DIR` to change it):

- the leak file, written the way a common web framework writes its settings
- a `robots.txt` line that keeps search engines off the paths, while bots that read `robots.txt` looking for hidden paths still find them
- snippets for common web servers and frameworks that serve the leak on its paths
- `README.txt`, with these steps

If a plug-in's API is served on an address of its own (`-plugin-listen`), the kit can advertise that too: the leak names the API's URL and a key, and the kit adds a small script for one of your pages. The script makes no request when the page loads, so your visitors never reach La Brea.

## Set one up

1. Choose a `LABREA_LURE_KEY` of 16 characters or more, and keep it. Every kit's passwords come from this key, so changing it retires all of them at once. `install.sh` makes one for you.
2. Make the kit with the same `-seed-file`, `-persona`, `-plugins`, `-ssh-listen` and `-ssh-host` as the running deployment. `-lure-host` is the DNS name you will point at La Brea:

   ```
   LABREA_LURE_KEY=... labrea -seed-file deploy_seed -lure <name> -lure-host <lure host>
   ```

   A kit made with any other seed file is for a different company. Its passwords were never issued by this deployment, so they log in only where a guess would.
3. Point an A record for the lure host at La Brea's public address. The kit's login URL is plain HTTP on the site's port, or HTTPS when the site serves HTTPS with a certificate that names the lure host ([Deploy: HTTPS for the site]({{ '/docs/deploy/' | relative_url }}#https-for-the-site)). A lure host outside the certificate keeps an HTTP URL.
4. Run La Brea with `-lures <name>` (several names, separated by commas), with the same key and seed.
5. Put the snippet and the `robots.txt` line on your site. Then tell your own scanners and your bug bounty programme about the paths, or someone will report your lure as a real leak.

In Docker the root filesystem is read-only, so write the kit to the state volume and copy it out:

```
docker compose exec labrea /app/labrea -seed-file /var/lib/labrea/deploy_seed -lure <name> -lure-host <lure host> -lure-out /var/lib/labrea/lure-<name>
docker compose cp labrea:/var/lib/labrea/lure-<name> ./lure-<name>
```

For step 4, uncomment the `-lures` line in `compose.yaml` and run `docker compose up -d`.

On a host set up with `install.sh`, run it as the service user, with the installed flags and key:

```
sudo sh -c '. /etc/labrea/labrea.conf; set -a; . /etc/labrea/secrets.env; set +a; cd /opt/labrea && runuser -u labrea -- bin/labrea $LABREA_FLAGS -lure <name> -lure-host <lure host> -lure-out /var/lib/labrea/lure-<name>'
```

The kit is then in `/var/lib/labrea/lure-<name>`, readable only by root and the service user. For step 4, add `-lures=<name>` to `LABREA_FLAGS` in `/etc/labrea/labrea.conf` and restart the service.

## What gets logged

Each use logs `lure_used` with the adversary, the lure, the realm, the user, and the kit password in clear, in `secret`. Add `lure_used` to `-webhook-events` if you want an alert. Kit passwords never go into the threat intelligence feed.

If a session was shown a different password for the same account first, La Brea refuses the kit password and logs `lure_used` with `stale: true`.

## Retire a kit

Take its name out of `-lures`. Its password then logs in only where a guess would, and it is logged like any other password a bot tries.

## The 404 seep

A lure kit works only after a scanner finds the leak. The 404 seep uses the requests that scanners already send to your own web app. A package in the app relays the route misses that look like a scan to La Brea and writes La Brea's answer through the app's own response. The visitor sees your site and nothing else: no redirect and no new host name. When La Brea has nothing for the path, the visitor gets your app's own 404.

Each visitor that probes a seep site becomes an adversary at La Brea, tied to that site, with the address your app saw. Those addresses go into the threat intelligence feed like any other source address. Your site's name, addresses and domains never do.

The relay is private. The app reaches La Brea over TLS on a port that only the app's own address can reach, signs each relay with a key of its own, and checks La Brea's certificate against a pin. A stolen key is no use from any other address.

La Brea answers a relayed request in one of three ways:

- **Credential sink** (every site). When the app relays a login attempt, La Brea logs the user name and the password.
- **Bait file** (sites with the `bait` profile). The scanner gets a leaked configuration file. The back-office login in it works only at La Brea, with values of its own for each visitor, so the scanner's next steps happen there.
- **Miss.** Anything else: the visitor gets your app's own 404.

{% include seep-diagram.html %}

Real users of your app send nothing to La Brea in normal use. The app side is `labrea-seep`, a JavaScript package for Node.js, Bun and Deno apps on Express, Connect, Koa and Hono (Bun is not tested in this release). The least setup is one package file, one environment variable (`SEEP_SITE`) and one line of code. A Java package, for Tomcat 10.1/11 and Spring Boot 3.2+, and adapters for Fastify, NestJS and Next.js come later.

### What it needs

- Fixed egress addresses for the app: the addresses its relays come from. Serverless functions, edge workers and platforms with shared or changing egress addresses are not supported.
- A private port on La Brea that only those addresses can reach, through a security group or a firewall.
- An app on Node.js 22.12 or later, Bun or Deno (Bun is not tested in this release), with Express 4 or 5, Connect 3, Koa 2 or 3, or Hono 4 or 5.
- For the `bait` profile: `-domain-tld`, set to the TLD of a domain you registered for the company, its DNS records published, and the bait plug-in turned on (`install.sh` turns on every plug-in). The bait's login URL names a host in that domain. Serve the site over HTTPS with a certificate for that domain ([Deploy: HTTPS for the site]({{ '/docs/deploy/' | relative_url }}#https-for-the-site)), so the login URL is HTTPS. Without it, the URL is plain HTTP and La Brea logs a warning.

### Set up La Brea's side

First get from the app's owners the egress addresses of every instance of the app and the app's public domain names. Then open the status page's [Settings view]({{ '/docs/status-page/' | relative_url }}#settings):

1. Turn seep on. Under Flags, Seep, set `-seep-listen` to an address of this host and a port that no public service uses, for example the tarpit address and a free port. Leave `-seep-endpoint` empty when La Brea runs with `-public-ip`: the kits then name the public address with that port. Otherwise set it to the address and port that the apps connect to. Save, then press Restart La Brea. At this start La Brea makes two files beside the seed file: `seep.key`, the key that every site key comes from, and `seep-sites`, the sites file. Back up `seep.key` with the seed file.
2. Add the site on the 404 seep card: its name, its profile (`quiet` for credential sinks only, `bait` for credential sinks and bait files), its egress addresses, its domains, Dedicated (when the addresses are networks that only this site uses) and its state (`on`, or `hold-only` or `off`, see [Stop a site](#stop-a-site)). La Brea checks the site, makes its kit, writes the sites file and reads it again, with no restart. If a check fails, the card shows why and the file does not change.
3. Download the site's kit (Download kit, on the site's row) and the package, `labrea-seep-0.1.0.tgz`. Give the app's owners the package file, the kit (as a secret) and the site's profile. The log names each kit download, never the kit.
4. Open the private port to the site's egress addresses, in the security group or the firewall. Under the sites table, the card shows one AWS CLI command for each address. The page cannot change AWS: run each command yourself, with the ID of the tarpit interface's security group.

The card changes the sites file only when La Brea can write it. An older install kept the file in `/etc/labrea/seep-sites`, which La Brea cannot write. There the card lists the sites, says why it cannot change them, and still downloads the kits. Run `install.sh` again: it moves the file to `/var/lib/labrea/seep-sites` and keeps its lines.

**From the shell.** Each step also has a shell form:

1. The key. La Brea uses `LABREA_SEEP_KEY` (32 characters or more) when it is set, and `seep.key` beside the seed file when it is not. Without either, La Brea makes `seep.key` at its first start with `-seep-listen`.
2. Run La Brea with `-seep-listen` on a private address and the deployment's `-seed-file`. `-seep-sites` names the sites file, by default `seep-sites` beside the seed file, which La Brea makes when it is missing.
3. Make the site's kit with the same key and seed file, as La Brea's user. `-seep-endpoint` is the address and port your app connects to:

   ```
   labrea -seed-file deploy_seed -seep-kit shop@1 -seep-endpoint <address>:<port>
   ```

   `-seep-kit` reads the key as La Brea does, and never makes `seep.key`. The kit is three files beside the seed file: `seep-shop@1.json` for the app (the site key, La Brea's certificate and pin, and the endpoint), and the listener's certificate and key, which must stay there.
4. Add one line for the site to the sites file, `NAME@GEN PROFILE ADDR[,ADDR] DOMAIN[,DOMAIN] [dedicated] [hold-only|off]`, for example `shop@1 quiet 198.51.100.7 shop.example.com`: the site's name and key generation, the profile, its egress addresses, its public domains, and the optional words.
5. Open the private port to the site's addresses, and send La Brea `SIGHUP` to read the sites file again. The log says `seep sites reloaded`, or why it kept the sites in use.
6. The package comes from the status page only: download it on the 404 seep card.

On a host set up with `install.sh`, turn seep on in the status page as above, or run `install.sh` with `LABREA_SEEP=1`. It adds the listener, an empty `/var/lib/labrea/seep-sites` and `LABREA_SEEP_KEY` in the secrets file. It adds no key when `seep.key` exists already: the variable wins over the file, so a new key would change every site key.

In Docker, turn on the status page first: uncomment the `-admin-listen` and admin port lines in `compose.yaml` and set `LABREA_ADMIN_TOKEN`. In Settings, Flags, Seep, set `-seep-listen` to `0.0.0.0` and a port, and `-seep-endpoint` to the host's public address and the same port: the kits cannot name `0.0.0.0`. Uncomment the seep port line in `compose.yaml`, with the same port, run `docker compose up -d`, then press Restart La Brea. `seep.key`, the sites file and the kits are on the state volume. Publish the port only behind a firewall that lets in the sites' egress addresses alone. For a `bait` site, also set `LABREA_DOMAIN_TLD` and turn on the bait plug-in in the Settings view, or with an `-enable-plugins` line (the README's list of shipped plug-ins gives its name).

From the shell in Docker, uncomment the `-seep-listen` and seep port lines in `compose.yaml` and run `docker compose up -d`. La Brea makes `seep.key` on the state volume, unless `LABREA_SEEP_KEY` is set in the shell or `.env`. The root filesystem is read-only, so make the kit on the state volume, copy it out, copy the sites file in, and reload:

```
docker compose exec labrea /app/labrea -seed-file /var/lib/labrea/deploy_seed -seep-kit shop@1 -seep-endpoint <address>:<port>
docker compose cp labrea:/var/lib/labrea/seep-shop@1.json ./seep-shop@1.json
docker compose cp ./seep-sites labrea:/var/lib/labrea/seep-sites
docker compose kill -s HUP labrea
```

### Set up the app

The app's owners do these steps. The full guide is `README.md` inside the package file.

1. Put the package file in the app's repository, for example in `vendor/`, commit it, and install from the file. Always give the path: the bare name can install somebody else's package from the public registry.

   | Package manager | Install |
   |---|---|
   | npm | `npm install ./vendor/labrea-seep-0.1.0.tgz` |
   | pnpm | `pnpm add ./vendor/labrea-seep-0.1.0.tgz` |
   | Yarn | `"labrea-seep": "file:vendor/labrea-seep-0.1.0.tgz"` in `package.json`, then `yarn install` |
   | Bun | `"labrea-seep": "file:vendor/labrea-seep-0.1.0.tgz"` in `package.json`, then `bun install` |
   | Deno | unpack the file into `vendor/labrea-seep`, put `"labrea-seep": "file:./vendor/labrea-seep"` in `package.json`, then `deno install` |

2. Set `SEEP_SITE` to the site file as one line of base64 (`base64 -w0 seep-shop@1.json`), from the platform's secret store. Without `SEEP_SITE` the package is off, so development machines need no change.
3. Add one line:

   | Framework | Import | Line |
   |---|---|---|
   | Express | `import { seep } from 'labrea-seep/express';` | `app.use(seep());` after the routes, before the error handler |
   | Connect | `import { seep } from 'labrea-seep/connect';` | `app.use(seep());` last |
   | Koa | `import { seep } from 'labrea-seep/koa';` | `app.use(seep());` first |
   | Hono | `import { seep } from 'labrea-seep/hono';` | `app.notFound(seep());` |

   An app that answers every unknown path with a single-page-app shell wraps the handler that sends the shell instead: `fallback(handler)`, from the same import. Behind a load balancer or CDN, set `SEEP_PROXY` (`aws-alb`, `cloudfront+alb`, `gcp-alb` or `cloudflare`) or `SEEP_TRUSTED_PROXIES`, so the package finds the client's real address.
4. Deploy with `SEEP_MODE=dry-run`. The package checks the link to La Brea and logs a regular report of what it would send, but it sends nothing. Fix what the report shows; the package's guide says how to read it.
5. Remove `SEEP_MODE` and deploy again.

The package also has the `seep-routes` command, which keeps a history of the app's routes. A request on a path that an earlier release served gets the app's own 404 and is not relayed, until 3 months after the last release that served it. Run `seep-routes backfill` once, to find the routes that earlier releases removed, from the release tags and the access logs. It writes a review file, and `seep-routes backfill --apply` adds the accepted rows to the history. The package's guide has the steps.

### Check that it works

- The app logs one line at start that names the site, and no line that says the health check fails.
- The 404 seep card on the status page shows the site's last health check and the package version that the app reported. "never" means that no app has reached La Brea with this site: check the egress address and the firewall.
- After the test request in the package's guide, La Brea logs a `request` event whose `seep` field names the site.

### Stop a site

On the 404 seep card, press Edit on the site's row and set its state to `hold-only` or `off`. From the shell, add the word to the site's line and reload. The app reads the new state at its next check, about a minute later, with no change on the app's side. With `hold-only`, it sends nothing to La Brea and holds suspects for a short time before its own 404. With `off`, it sends nothing and holds nothing. Set the state to `on` again, or take the word out and reload, to turn the site on again. The app's owners can also set `SEEP_MODE=off`.

### What gets logged

Every relayed request is a `request` event whose `seep` field names the site. A credential sink also logs `cred_tried`, with the password in clear. A logon with a bait file's back-office login logs `lure_used`. A refused relay logs `seep_reject` with a reason: `peer` (not an address of the site the relay names), `conns` (too many connections), `auth` (a missing or malformed header, or an unknown site), `skew` (the app's clock is off), `sig` (a bad signature), `ip` (an attested address that is private or a site's own) or `cap` (the site's hourly limit of new adversaries). A run of `peer` or `sig` usually means a wrong address or key. Add `seep_reject` to `-webhook-events` if you want an alert.

### Rotate or remove a site

To rotate a site key, press New generation on the site's row. The card adds the next generation (`shop@2`, with a new key and kit) beside `shop@1`. From the shell, make a kit for `shop@2`, add its line beside `shop@1`, and reload. Give the app both kits: with both in `SEEP_SITE`, separated by a comma, the package signs with the newer key and trusts both certificates. While both lines are listed, La Brea presents the older certificate, so an app that has only the new kit cannot connect. When the app runs with both, remove `shop@1`: press Remove on its row, or delete its line and reload. The card makes a new generation only when the site has one line, so finish one rotation before you start the next.

To remove a site, press Remove on each of its rows (or delete its lines and reload), then close its port. The feed revokes the indicators that came only from that site's visitors: it sends those objects again, marked as revoked.
