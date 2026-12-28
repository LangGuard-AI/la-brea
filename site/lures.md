---
title: Lures
description: "Lure kits: fake leaked credentials on your own web site that only work at La Brea."
permalink: /lures/
---
# Lures

A lure kit is a fake leaked config file that you serve from your own web site, on paths that only scanners ask for. The credentials in it point at La Brea under a DNS name you control, and they work nowhere else.

Nobody has a reason to use those credentials except someone who harvested the leak, so a lure is a tripwire that tells you where the attacker found you. When a scanner logs in with a kit's credentials, La Brea tracks it as its own adversary, logs a `lure_used` event, and the status page shows which lure it came through. After that it gets the same slow company as every other bot.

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
3. Point an A record for the lure host at La Brea's public address. The kit's login URL is plain HTTP on the site's port, or HTTPS if La Brea runs with `-tls-cert`, in which case keep a certificate for that name.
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
