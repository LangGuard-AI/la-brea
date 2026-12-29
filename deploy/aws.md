# La Brea on AWS: the admin page on its own IP

One EC2 instance with two network interfaces (ENIs) in the same Availability Zone. Attackers reach
only the first one. The admin page listens only on the second one, which has no public address. Three
layers keep the two apart, and each works without the others:

1. **Routing.** The management ENI is in a private subnet, so nothing on the internet can route to it.
2. **Security groups.** They apply per ENI, so each interface gets its own rules.
3. **La Brea.** It refuses to start if `-admin-listen` uses an IP a tarpit listener uses, or a host name
   instead of an IP.

| | Tarpit ENI (device index 0) | Management ENI (device index 1) |
|---|---|---|
| Subnet | public, route to an internet gateway | private, no internet gateway route |
| Address | Elastic IP, mapped to private IP `10.0.1.10` | private IP `10.0.2.10` only |
| Security group | `labrea-tarpit` | `labrea-admin` |
| Inbound | the whole public pool (80, 3389, 53 tcp+udp, 443, 3000, 5173, 8080, and 22 if SSH may be served) from `0.0.0.0/0` and `::/0`; nothing else. Each deployment serves a subset chosen by its seed; the host drops the rest (ec2.md, Ports). With seep sites, tcp 9443 from each site's egress address only (Seep sites, below) | tcp 9090 (and 22 for the operator's SSH) from the VPN or bastion only, ideally as a reference to its security group |
| Outbound | none: delete the default allow-all rule (security groups are stateful, so replies still leave) | none, as for the tarpit ENI |

Example addresses: `10.0.1.10` and `10.0.2.10`. Use your own.

## Setup

- Attach both ENIs when you launch the instance, so the image sets up routing for both at first boot.
  - Replies from `10.0.2.10` have to leave through the management ENI. AWS drops them if they leave
    through the other ENI.
  - Amazon Linux 2023 sets this up with `amazon-ec2-net-utils`; recent Ubuntu images do it with cloud-init.
  - To check, run `ip rule`: there should be a rule `from 10.0.2.10` pointing to its own routing table.
- Turn off "auto-assign public IP" on the management subnet.
  - Associate the Elastic IP with the tarpit ENI's private IP.
  - The instance never sees the public address: AWS translates it to `10.0.1.10`.
- Require IMDSv2 with hop limit 1, so a container can't reach the instance metadata service.
  Installed from the package, the firewall lets only root's boot tools reach it, never the tarpit's user.
  - Give the instance no IAM role. The tarpit doesn't need one.
- Reach the admin page over the VPN (or AWS Client VPN), or through a bastion:
  `ssh -L 9090:10.0.2.10:9090 bastion`, then open `http://127.0.0.1:9090`.
  - SSM port forwarding would need outbound access to the SSM endpoints, which the no-egress rules
    block. Leave it out unless you add VPC endpoints for it and allow them in the egress rules.

## Installing it from a package (no Docker)

The tarpit is one static binary, so the instance needs nothing installed and nothing downloaded.
`deploy/package.sh` builds one archive per architecture in `dist/` (amd64, and arm64 for Graviton
such as t4g.small; 2 GiB of memory is plenty). Each holds the binary, the personas and plug-ins,
the licence files, `install.sh` (with `flags.sh`, `asn.sh`, `public.sh` and `public-start.sh`), the
systemd unit and the firewall, and the IP-to-ASN table when you build it with `ASN_DB` (The ASN
table, below). `install.sh` then:

- adds a `labrea` system user and copies the program to `/opt/labrea`;
- makes the deployment's seed and its public plan (`labrea -public-plan`): which of the services a
  company commonly leaves open the tarpit address serves, and on which common port (ec2.md, Ports);
- writes `/etc/labrea/labrea.conf` (the flags: the plan's tarpit listeners on the tarpit ENI's IP,
  the status page on the management ENI's IP) and `/etc/labrea/secrets.env` (root only, with a new
  `LABREA_ADMIN_TOKEN` and `LABREA_LURE_KEY`; add the other keys there, such as `LABREA_FEED_TOKEN`
  for the threat intelligence feed). With a public `LABREA_DNS_ADDR` it writes `-public-ip=<Elastic
  IP>` too, whether the plan serves DNS or not, so the feed never names your own sensor; installed
  without one, add `-public-ip=<Elastic IP>` to the flags yourself;
- writes `/etc/labrea/nftables.d/public.nft`, which drops the pool's ports the flags do not serve on
  the tarpit address (labrea -public-ports) and gives the replies from the ports that pose as
  Windows hosts Windows' TTL, 128 (ec2.md, Ports), then loads the no-egress firewall (`nftables.conf`,
  which includes that file) and enables it at boot. The service writes the file again and loads it
  at each start (`/opt/labrea/public-start.sh`), so it follows an edit of `labrea.conf`;
- starts `labrea.service`: the same confinement as the container (its own user, read-only system,
  no capabilities but binding low ports, no new privileges), state in `/var/lib/labrea`.

It finds the two addresses itself: the default route's source address is the tarpit ENI's, and the
other network card's is the management ENI's. Give them as `LABREA_PUBLIC_IP` and `LABREA_ADMIN_IP`
to be sure. With `LABREA_SSH=1` the plan may also serve SSH on the tarpit address, and the host's own
sshd moves to the management address. Ubuntu 22.04 and 24.04 have nftables; on Amazon Linux 2023
install it first if it is missing (`dnf install nftables`).

Copy it in over the management ENI, from the VPN or through a bastion:

```
deploy/package.sh
scp -J bastion dist/labrea-*-linux-amd64.tar.gz ubuntu@10.0.2.10:
ssh -J bastion ubuntu@10.0.2.10 'tar -xzf labrea-*-linux-amd64.tar.gz &&
  sudo LABREA_PUBLIC_IP=10.0.1.10 LABREA_ADMIN_IP=10.0.2.10 LABREA_DNS_ADDR=<Elastic IP> labrea-*-linux-amd64/install.sh'
```

Or let the instance fetch it at first boot, with this as its user data. The bucket must be in the
instance's region and reached through an S3 gateway endpoint on the tarpit subnet's route table;
allow outbound 443 to the S3 prefix list in `labrea-tarpit` for the first boot, then delete that rule.

```
#!/bin/sh
set -eu
cd /root
curl -fsS -o labrea.tar.gz '<aws s3 presign s3://BUCKET/labrea-...-linux-amd64.tar.gz --expires-in 3600>'
tar -xzf labrea.tar.gz
LABREA_PUBLIC_IP=10.0.1.10 LABREA_ADMIN_IP=10.0.2.10 LABREA_DNS_ADDR=<Elastic IP> labrea-*/install.sh
```

`LABREA_DNS_ADDR` is the address DNS gives the DC's name; without it, the plan has no DNS listener,
since the ENI's own address is private (see DNS, below).

The ASN table (optional): with iptoasn.com's IP-to-ASN table, the threat intelligence feed gives each
address its AS and hosting provider, and the `tpl` and `rdp` cluster rules link within one AS.
Without it, the feed has no AS data and those rules link within one /16. The instance has no egress,
so download the table on your machine, check that it is whole, and build the package with it:

```
curl -fsSL -o ip2asn-combined.tsv.gz https://iptoasn.com/data/ip2asn-combined.tsv.gz
gzip -t ip2asn-combined.tsv.gz
ASN_DB=ip2asn-combined.tsv.gz deploy/package.sh
```

The package holds it as `asn/ip2asn.tsv.gz`; without `ASN_DB` it holds no table. Never commit the
table (`.gitignore` keeps `ip2asn*` out). `install.sh` checks it with labrea's own parser before it
changes anything, installs it as `/var/lib/labrea/ip2asn.tsv.gz` (mode 0644, so the `labrea` user
reads it) and adds `-asn-db=/var/lib/labrea/ip2asn.tsv.gz` to `LABREA_FLAGS` in
`/etc/labrea/labrea.conf` when that has no `-asn-db`; an `-asn-db` that is there stays as it is.
Check that it loaded: `journalctl -u labrea -o cat | grep 'ASN table'` shows, for example,
`ASN table /var/lib/labrea/ip2asn.tsv.gz: 584893 ranges`. Refresh it about once a month: download it
again, build a new package with `ASN_DB` and upgrade (below). An upgrade replaces the installed table
only with a newer one (by file time: a download's time is when you made it), and the restart reads
it. A package without a table keeps the installed table and flag.

The floor: no reply, error, reset or close on a tarpit listener comes sooner than `-floor`, 750 ms by
default, with up to 25% jitter on top (750 ms to 937.5 ms). To set another value, add
`LABREA_FLOOR=<Go duration>` (more than 0 s, at most 10 s, e.g. `LABREA_FLOOR=1s`) to the
`install.sh` line. A first install writes `-floor=<value>` to `labrea.conf`; an upgrade adds it or
replaces the `-floor` there and keeps the other flags. Without `LABREA_FLOOR`, a first install writes
no `-floor` (the default) and an upgrade changes nothing. `install.sh` refuses a bad value before it
changes anything. To change the floor later, edit `-floor` in `LABREA_FLAGS` in
`/etc/labrea/labrea.conf`, then run `sudo systemctl restart labrea`. Check the start log for the
floor in use: `journalctl -u labrea -o cat | grep 'with jitter'` shows, for example,
`floor 750ms (to 937.5ms with jitter)`. The status page shows it as "Reply floor". Builds before
`-floor` held every reply to 500 ms: an upgraded install with no `-floor` in `labrea.conf` gets the
new 750 ms default (install with `LABREA_FLOOR=500ms` to keep the old value).

The sensor's name: add `LABREA_SENSOR=<name>` (letters, digits, `.`, `_` and `-`, at most 64, e.g.
`LABREA_SENSOR=eu-west-1a`) to the `install.sh` line to name this sensor. Every telemetry event
then has `sensor`, and the feed's identity is `La Brea sensor <name>`. A first install writes
`-sensor=<name>` to `labrea.conf`; an upgrade adds it or replaces the `-sensor` there and keeps the
other flags. Without it, nothing is written or changed. `install.sh` refuses a bad name before it
changes anything.

To upgrade, run a newer package's `install.sh` (built with `ASN_DB` to refresh the ASN table): it
replaces the program and keeps `/etc/labrea` and `/var/lib/labrea`, so the deployment stays the same
company with the same host keys. It keeps the listener flags in `labrea.conf` too: a listener a
newer `install.sh` no longer writes stays on until you remove it there and its rule in
`labrea-tarpit` (ec2.md, Ports). Add `LABREA_PUBLIC_REPLAN=1` to the `install.sh` line to replace
the listener flags with the seed's public plan; every other flag stays. Before an upgrade, copy
`/var/lib/labrea/iocs.json` (the feed store). To go back to an older build, stop the service and
restore that copy first: an older build misreads the feed records a newer one wrote and sends
invalid withdrawals. `/var/lib/labrea/tracker.jsonl` keeps the tracked adversaries across a restart
(0600; it holds issued fake secrets and attacker passwords in clear). An older build ignores it.
`iocs.json` gains `cluster` and `cluster_joins`; an older build ignores them, but restore the
pre-upgrade copy as described above. Telemetry goes to the journal: `journalctl -u labrea -o cat -f`.

## Running it with Docker instead

With Docker:

```
export LABREA_PUBLIC_IP=10.0.1.10 LABREA_ADMIN_IP=10.0.2.10
export LABREA_ADMIN_TOKEN=$(openssl rand -hex 24)   # keep it in your secret store, not shell history
export LABREA_FEED_TOKEN=$(openssl rand -hex 24)    # optional: the threat intelligence feed's token
# in compose.yaml, uncomment -admin-listen=:9090 and the ${LABREA_ADMIN_IP}:9090:9090 port line
docker compose up -d --build
sudo deploy/docker-egress.sh
```

- Docker publishes each port on the IP you give it.
  - The tarpit ports are published only on `10.0.1.10`.
  - Port 9090 is published only on `10.0.2.10`.
- `compose.yaml` serves only 80 and 3389 until you uncomment more, and has no public plan or drop
  file. Add a `labrea-tarpit` rule for 22, 53, 443, 3000, 5173 or 8080 only when you turn on its
  listener: an open rule with nothing behind it answers as closed, not filtered, and shows the rule
  to a scan.
- Inside the container the admin page listens on every address, so La Brea logs a warning about it. In
  this setup, the published IP is what keeps the page off the tarpit address.

Without Docker, give every listener the tarpit IP and the admin page the management IP:

```
LABREA_ADMIN_TOKEN=... labrea -listen 10.0.1.10:80 -rdp-listen 10.0.1.10:3389 ... -admin-listen 10.0.2.10:9090
```

- Listeners given as bare ports (`:3389`) also answer on the management IP. La Brea warns when that
  happens.
- Load `deploy/nftables.conf` as on any other host.

## Seep sites

A seep site is a customer web app whose route misses the `labrea-seep` package relays to La Brea
([docs/node-lure-design.md](../docs/node-lure-design.md); the app's guide is
[clients/node/seep/README.md](../clients/node/seep/README.md)). The relays come in on the seep
listener, tcp 9443 of the tarpit address. The port is private: it is not in the public pool, and the
security group opens it only to each site's egress address (/32). Any other peer gets no byte.

Do it on the status page: open it through the tunnel and go to Settings. The shell steps after each
page step are the other way.

- Turn it on. Under Flags, Seep, set `-seep-listen` to the tarpit address and port 9443, for example
  `10.0.1.10:9443`. Leave `-seep-endpoint` empty when `labrea.conf` has `-public-ip` (`ec2.sh`
  writes it): the kits then name the Elastic IP and port 9443. Otherwise set it to
  `<Elastic IP>:9443`. The 404 seep card shows the address new kits name. Save, then press Restart
  La Brea. At this start La Brea makes
  `/var/lib/labrea/seep.key`, the root key of the site keys (keep it: every site key comes from
  it), and `/var/lib/labrea/seep-sites`, the sites file. When `secrets.env` has `LABREA_SEEP_KEY`,
  La Brea uses it and not `seep.key`, and the start log says so. The page refuses a port of the
  public pool, a port another listener uses, and the status page's address.
  Other way: run `install.sh` with `LABREA_SEEP=1` (`ec2.sh` passes it when `LABREA_SEEP_ADDRS` is
  set). It adds `-seep-listen=<tarpit address>:9443 -seep-sites=/var/lib/labrea/seep-sites`, an
  empty sites file and a new `LABREA_SEEP_KEY` in `secrets.env`. It adds no key when La Brea made
  `seep.key` already: the variable wins over that file, so it would change every site key and
  every kit would stop working. An older install has the sites file at
  `/etc/labrea/seep-sites`, which La Brea cannot write: each `install.sh` run moves it to
  `/var/lib/labrea/seep-sites`, keeps its content and changes `-seep-sites`. Until then, the 404
  seep card lists the sites but cannot change them, and says why.
- Choose the profile. `quiet` gives credential sinks only. `bait` also gives bait files: a leaked
  `.env` (and on some sites a config JSON file) with a back-office account that works only at La
  Brea. A `bait` site needs:
  - `-domain-tld`: on a new host, install with `LABREA_DOMAIN_TLD` set to the TLD of a domain you
    registered (DNS, below). On a host that is already installed, add `-domain-tld=<TLD>` to
    `LABREA_FLAGS` in `/etc/labrea/labrea.conf` (or set the domain in the status page's Settings),
    then `sudo systemctl restart labrea`. `install.sh` reads `LABREA_DOMAIN_TLD` only when it writes
    a new `labrea.conf`. Without `-domain-tld`, La Brea does not start with a `bait` line, and a
    reload keeps the sites in use.
  - the `seep-bait` plug-in on: `install.sh` sets `-enable-plugins=all`, which includes it. Without
    it the site serves as `quiet`, and the log says so.
  - the company's DNS records published (DNS, below): the bait's back-office URL is the app portal
    under the company's domain, `http://` (`https://` only with `-tls-cert`), as in a lure kit.
- Add a site, for example `acme-www` (profile `quiet`, egress address `198.51.100.7`, domain
  `acme.example.com`):
  1. On the 404 seep card, fill in the form (name, profile, egress addresses, domains, Dedicated
     for networks that only this site uses, state) and press Add site. La Brea checks the sites
     file as a reload does, makes the kit `/var/lib/labrea/seep-acme-www@1.json` for the site's
     app (the site key, the certificate, its pin and the endpoint) and the listener's certificate
     and key beside it, writes the line `acme-www@1 quiet 198.51.100.7 acme.example.com` and
     reloads, with no restart. If a check fails, the card shows why and the file does not change.
     Other way: make the kit with
     `sudo sh -c 'set -a; . /etc/labrea/secrets.env; . /etc/labrea/labrea.conf; cd /opt/labrea && runuser -u labrea -- bin/labrea $LABREA_FLAGS -seep-kit acme-www@1'`
     (add `-seep-endpoint <Elastic IP>:9443` when `labrea.conf` has no `-public-ip`), add the line
     to `/var/lib/labrea/seep-sites` (`sudo -u labrea`), and reload with
     `sudo kill -HUP "$(systemctl show -p MainPID --value labrea)"`. The log shows
     `seep sites reloaded: ...`, or `seep sites reload: <error>; the sites in use stay`.
     `-seep-kit` reads `LABREA_SEEP_KEY` or `seep.key` and never makes `seep.key`.
  2. Let the site reach the port: a `labrea-tarpit` rule for tcp 9443 from each egress address.
     The card shows the command for each address, for example
     `aws ec2 authorize-security-group-ingress --group-id <security group of the tarpit interface> --protocol tcp --port 9443 --cidr 198.51.100.7/32`.
     The page cannot change AWS: run it with the AWS CLI and the `labrea-tarpit` group's ID.
  3. Give the app's owners the package, the kit and the profile. On the 404 seep card, press
     Download kit on the site's row and Download `labrea-seep-0.1.0.tgz`. Hand the kit over as a
     secret; the log names each kit download and the client, never the kit.
     Other way, through the same tunnel:
     `curl -fsS -H "Authorization: Bearer $LABREA_ADMIN_TOKEN" -o labrea-seep-0.1.0.tgz http://127.0.0.1:9090/api/seep/package`,
     and copy the kit off the host without printing it:
     `sudo install -m 600 -o "$USER" /var/lib/labrea/seep-acme-www@1.json ~/`, then `scp` it to your
     machine and delete the copy on the host. The package's README has the app's steps: install
     from the file, set `SEEP_SITE` to the base64 of the kit, add one line, start in dry-run, turn
     it on.
  4. Check: the 404 seep card shows the site's last health check and the package version
     (`labrea-seep/0.1.0`) once the app runs. "never" means no app has reached the listener: check
     the security group rule and the app's egress address.
- Kill switch: press Edit on the site's row and set its state to `hold-only` or `off` (other way: add
  the word to the site's line and reload). The app reads the state at its next health check (about
  one minute), with no change on its side. `hold-only`: the app forwards nothing and holds suspects
  for a short time, then sends its own 404. `off`: the app forwards nothing and sends its own 404 at
  once. Set the state to `on` again (or remove the word and reload) to turn the site on again.
- Rotate a site key: press New generation on the `acme-www@1` row. The card adds `acme-www@2`, with
  a new key and kit, beside `@1` (other way: make a kit for `acme-www@2`, add its line beside `@1`
  and reload). Then give the app both kits, `@1` and `@2` (comma-separated in `SEEP_SITE`): it signs
  with the newer key and trusts both certificates. While both lines are listed, the listener
  presents the oldest generation's certificate, so an app that has only the `@2` kit cannot connect.
  When the app runs with both, remove `@1`; after that the app can drop the `@1` kit. The card
  makes a new generation only when the site has one line: finish a rotation before the next.
- Remove a site: press Remove on each of its rows (other way: delete its lines and reload). The feed
  withdraws what only that site's clients showed. Then delete its security group rule.

With Docker, set `-seep-listen` to `0.0.0.0:9443` and `-seep-endpoint` to the host's public address
and port 9443 on the status page, uncomment the 9443 port line in `compose.yaml`, run
`docker compose up -d`, and press Restart La Brea: the listener opens at a start, so a reload does
not turn it on. Then add sites on the page as above. The README's 404 seep section has the shell
steps for Docker. For a `bait` site, also set `LABREA_DOMAIN_TLD` and add
`- -enable-plugins=seep-bait` to the `command` list.

## DNS: the company's domain and its AD zone

The company needs real DNS to be believed: a site whose name does not resolve, or a DC whose domain
nobody answers for, is a tell. La Brea serves the AD zone itself; you publish the rest.

1. **The domain.** This prints the company's domain and its AD domain, from the deployment's seed:

   ```
   sudo sh -c '. /etc/labrea/labrea.conf; cd /opt/labrea && runuser -u labrea -- bin/labrea $LABREA_FLAGS -identity'
   ```

   Without `-domain-tld` (`LABREA_DOMAIN_TLD`) the TLD was picked for this deployment and the name may
   belong to someone else: La Brea runs anyway, but before you publish anything, register the name
   (Route 53 > Registered domains), or register one of your own and install with `LABREA_DOMAIN_TLD`
   set. Run the command as written: without the seed file in `$LABREA_FLAGS` it prints a different
   company every time.
2. **The records.** The same with `-dns-records -public-ip <Elastic IP>` in place of `-identity` prints,
   as a zone file, the site's names (apex, www, api, the app portal), MX (fill in your mail provider's
   host where it says FILL IN), SPF and DMARC, and, when the plan serves DNS (`-dns-listen` in the
   flags), the delegation of the AD zone (`corp.<domain>`, or `-dns-zone`) to the DC, with its glue:
   the DC's name at the Elastic IP. A comment lists the services and ports the flags serve. Keep the domain's hosted
   zone at your provider and add those records, e.g. in Route 53: Hosted zones > the domain > Import
   zone file (paste the output without its comment lines), or one record each with `aws route53
   change-resource-record-sets`. Publish no DS record for the AD zone: it is unsigned, and a DS
   would make validating resolvers fail it.
3. **The listener.** With `LABREA_DNS_ADDR` set to the **Elastic IP** at install, the plan may serve
   DNS on the tarpit address (`-dns-listen=<tarpit IP>:53`), giving the DC's name that address
   (`-dns-dc-addr`); the seed decides whether it does. Without it there is no DNS listener, because
   the ENI's own address is private and resolvers following the delegation could not come back to
   it. To turn it on by hand, add `-dns-listen=10.0.1.10:53 -dns-dc-addr=<Elastic IP>` to
   `LABREA_FLAGS` in `/etc/labrea/labrea.conf`, then `sudo systemctl restart labrea`, and run
   `install.sh` again (without `LABREA_PUBLIC_REPLAN`) so the host stops dropping port 53. `LABREA_DNS_ZONE` (`-dns-zone`)
   names the AD zone as labels under the company's domain, e.g. `ad` for `ad.<domain>`, since the
   domain is not known until the install makes the seed. Allow udp and tcp 53 inbound in
   `labrea-tarpit`; `deploy/nftables.conf` already lets the replies out (it filters only new outbound
   traffic). Resolvers then get every persona host, and every generated host once the maze has given
   it away to anyone (kept in `/var/lib/labrea/dns-hosts`); other names are NXDOMAIN, and names
   outside the zone REFUSED. The zone keeps the DC's SRV records (LDAP 389, Kerberos 88, global
   catalog 3268, kpasswd 464) at the Elastic IP, where `labrea-tarpit` drops those ports, as a
   firewall in front of a real DC does. This is intended: an AD zone without them is a tell.
4. **Reverse DNS.** Set the Elastic IP's reverse DNS to the www name (EC2 > Elastic IPs > Update reverse
   DNS); AWS checks that the forward record points at the address first, so publish step 2 before.

Risks to weigh:

- A TLS certificate for the site puts its names in Certificate Transparency logs, which scanners watch:
  they arrive within minutes. That is often the point, but it dates the site to the certificate.
- The address belongs to Amazon (its ASN in whois, and its default PTR until step 4), while the
  persona's servers are Azure VMs. A careful attacker can notice; most never look.

## Checks after deploying

- From outside: `curl -m5 http://<Elastic IP>:9090/` times out, and `curl http://<Elastic IP>/` gets the fake
  site.
- From the VPN or bastion: `curl http://10.0.2.10:9090/api/status` returns 401 without the token, and the
  status with `-H "Authorization: Bearer $LABREA_ADMIN_TOKEN"`. With `LABREA_FEED_TOKEN` set,
  `curl -H "Authorization: Bearer $LABREA_FEED_TOKEN" http://10.0.2.10:9090/stix/bundle.json` returns the
  feed, and `curl -H "Authorization: Bearer $LABREA_FEED_TOKEN" http://<Elastic IP>/stix/bundle.json` gets the
  fake site's 404.
