#!/bin/sh
# Installs La Brea from this unpacked package (deploy/package.sh) as a systemd service, with the
# no-egress firewall. Run as root in the package folder: sudo ./install.sh (Ubuntu or Amazon Linux).
# Running it again upgrades the program and keeps /etc/labrea, /var/lib/labrea (the deployment's
# seed: the same company, the same host keys) and the firewall file as you left it.
# First install only (after that the addresses are read from /etc/labrea/labrea.conf):
#   LABREA_PUBLIC_IP  the tarpit interface's address; LABREA_ADMIN_IP the management interface's, for
#                     the status page. Both are required on a host with two network cards (aws.md).
#                     With one card, the tarpit takes its address and the status page stays on loopback.
#   LABREA_SSH=1      the public plan may serve SSH on the tarpit address; the host's own sshd moves to
#                     LABREA_ADMIN_IP (also on an upgrade)
#   LABREA_DOMAIN_TLD the TLD of a domain you registered for the company (-domain-tld, e.g. co.uk);
#                     unset, the deployment picks one, and the name it makes may be someone else's
#   LABREA_DNS_ADDR   the public address the internet reaches the tarpit on, which DNS gives for the DC:
#                     on EC2 the Elastic IP. Default LABREA_PUBLIC_IP when that is public; with neither
#                     public, the plan has no DNS listener (a private address would break the delegation).
#                     On an upgrade with LABREA_PUBLIC_REPLAN=1 the default is labrea.conf's -dns-dc-addr.
#                     A public one is also written as -public-ip (an upgrade adds it when labrea.conf has
#                     none, from LABREA_DNS_ADDR or -dns-dc-addr), whether the plan serves DNS or not: a
#                     value that holds it names the sensor, so the feed never reports it.
#   LABREA_DNS_ZONE   the AD zone you delegate to it, as labels under the company's domain (-dns-zone,
#                     e.g. ad for ad.<domain>; default corp)
# The public plan: the deployment's seed chooses which of the services a company commonly leaves
#   open the tarpit address serves, and on which common port (labrea -public-plan): the site on tcp 80
#   always; RDP 3389, vCenter's web client 443, DNS tcp and udp 53 (only with a public DNS address),
#   SSH 22 (only with LABREA_SSH=1), the Node rules API 3000 or 8080, the Vite dev server 5173 or 3000;
#   at least two of them. A first install writes the plan's listener flags into labrea.conf; an
#   upgrade keeps the listener flags there, the plan's or yours. labrea -identity prints the plan.
#   Each run, and each start of the service, drops the pool's ports labrea.conf does not serve on the
#   tarpit address, with no answer and no reset (/etc/labrea/nftables.d/public.nft, from labrea
#   -public-ports; the firewall file includes it), so they look like every port the security group
#   does not open. The same file sets TTL 128, Windows' value, on the replies from the served ports
#   whose listener poses as a Windows host (the site, RDP, the DC's DNS); the others keep 64.
#   LABREA_PUBLIC_REPLAN=1  on an upgrade, write the plan again from the deployment's seed: it replaces
#                     the listener flags (-listen, -rdp-listen, -plugin-listen, -ssh-listen, -dns-listen,
#                     -dns-dc-addr) and keeps every other flag, -public-ip too. -plugin-tls stays: when it
#                     names a service the new plan does not serve, labrea -public-ports fails and install.sh
#                     stops before the firewall and the restart; remove that entry, then run it again.
# First install and upgrade:
#   LABREA_FLOOR      the floor (-floor): no reply, error, reset or close on a tarpit listener comes
#                     sooner. A Go duration above 0s and at most 10s, e.g. 1s; the default is 750ms.
#                     A first install writes -floor=$LABREA_FLOOR, an upgrade adds it or replaces the
#                     -floor in labrea.conf and keeps the other flags. Unset, it writes or changes nothing.
#                     To change it later, edit -floor in labrea.conf and systemctl restart labrea; the
#                     start log (journalctl -u labrea) shows it: floor 750ms (to 937.5ms with jitter).
#   LABREA_SENSOR     this sensor's name (-sensor): the sensor field of every telemetry event and the
#                     feed's identity name. Letters, digits, ., _ and -, at most 64. labrea.conf gets
#                     -sensor=$LABREA_SENSOR in place of any -sensor there, and keeps the other flags.
#                     Unset, it writes or changes nothing.
#   LABREA_OTX_KEY    an AlienVault OTX API key for the 0-Day check: La Brea looks up the first public
#                     address of each new adversary in OTX. Letters, digits, ., _ and - only. It goes in
#                     /etc/labrea/secrets.env in place of any LABREA_OTX_KEY there; install.sh never
#                     prints it. Unset, it writes or changes nothing; the status page can set the key
#                     too (Settings). The host must reach otx.alienvault.com on tcp 443.
#   LABREA_SEEP=1     serve seep sites (docs/node-lure-design.md) on tcp 9443 of the tarpit address, a
#                     private port the security group opens only to each site's egress address (aws.md,
#                     Seep sites). Adds -seep-listen=<tarpit address>:9443 -seep-sites=/var/lib/labrea/seep-sites
#                     to labrea.conf when it has no -seep-listen, an empty sites file there when there is
#                     none, and a new LABREA_SEEP_KEY to secrets.env when it has none and La Brea has not
#                     made /var/lib/labrea/seep.key (the variable wins over that file, so it would change
#                     every site key). Unset, it changes nothing; the status page can turn seep on too
#                     (Settings, Seep). Each run moves the /etc/labrea/seep-sites of an older install to
#                     /var/lib/labrea/seep-sites, where the service can write it and the status page
#                     edits it, and changes -seep-sites.
#   LABREA_SITE_TLS=1 serve the site over HTTPS on tcp 443 of the tarpit address too, with the company
#                     domain's wildcard certificate (aws.md, HTTPS site on 443). Upgrade only: install
#                     without it first. It needs /etc/labrea/tls/site.crt and site.key (deploy/cert.sh push,
#                     on your machine, puts them there), readable by the labrea user, and stops before any
#                     change without them, or when labrea.conf with the new flags fails labrea's checks (the
#                     pair does not load, another listener takes 443). It sets -tls-listen=<tarpit address>:443
#                     -tls-cert=/etc/labrea/tls/site.crt -tls-key=/etc/labrea/tls/site.key in labrea.conf.
#                     443 is then the site's: the plan never gives it to vCenter (labrea -public-site-tls),
#                     a vcenter=<tarpit address>:443 entry leaves -plugin-listen, and vCenter stays reachable
#                     from inside only. La Brea reads the pair again within a minute of a change, so a renewal
#                     needs no restart. Unset, it changes nothing (a labrea.conf with -tls-listen on 443
#                     keeps vCenter off 443 in a re-plan).
# The ASN table (optional): a package built with ASN_DB=<ip2asn-combined.tsv.gz> (package.sh) holds
#   the IP-to-ASN table. install.sh checks it with labrea's own parser before it changes anything,
#   installs it as /var/lib/labrea/ip2asn.tsv.gz (an upgrade replaces it only with a newer one) and
#   adds -asn-db=/var/lib/labrea/ip2asn.tsv.gz to labrea.conf when that has no -asn-db. The start log
#   shows it: ASN table /var/lib/labrea/ip2asn.tsv.gz: <n> ranges. A package without one changes nothing.
# Every plug-in is on (-enable-plugins=all, the gated and the off ones too); to run fewer, edit
# -enable-plugins and -plugin-listen in /etc/labrea/labrea.conf and systemctl restart labrea: each
# start writes the drop file again (public-start.sh, ExecStartPre). Only the services a company commonly
# leaves open get a listener on the tarpit address; the rest are reached from inside (below).
set -eu
cd "$(dirname "$0")"
[ "$(id -u)" = 0 ] || { echo "run as root" >&2; exit 1; }
command -v nft >/dev/null || { echo "needs nftables: apt-get install nftables, or dnf install nftables" >&2; exit 1; }
die() { echo "$*" >&2; exit 1; }
conf=/etc/labrea/labrea.conf
. ./flags.sh
. ./asn.sh
. ./public.sh

# every check before anything changes
if [ -n "${LABREA_FLOOR:-}" ]; then # labrea's own flag parser checks it, and exits at -h
	case $LABREA_FLOOR in *[!0-9.a-z]*) die "LABREA_FLOOR=$LABREA_FLOOR: a Go duration such as 750ms or 1s" ;; esac
	err=$(./bin/labrea -floor="$LABREA_FLOOR" -h 2>&1 >/dev/null) ||
		die "LABREA_FLOOR: $(printf '%s\n' "$err" | head -n 1)"
fi
if [ -n "${LABREA_SENSOR:-}" ]; then # labrea.conf's flags are split on spaces: a name without any
	case $LABREA_SENSOR in *[!A-Za-z0-9._-]*) die "LABREA_SENSOR=$LABREA_SENSOR: letters, digits, ., _ and - only" ;; esac
	err=$(./bin/labrea -sensor="$LABREA_SENSOR" -h 2>&1 >/dev/null) ||
		die "LABREA_SENSOR: $(printf '%s\n' "$err" | head -n 1)"
fi
if [ -n "${LABREA_OTX_KEY:-}" ]; then # it goes in secrets.env as it is: never printed
	case $LABREA_OTX_KEY in *[!A-Za-z0-9._-]*) die "LABREA_OTX_KEY: letters, digits, ., _ and - only (an OTX API key is 64 hexadecimal digits)" ;; esac
	[ ${#LABREA_OTX_KEY} -le 256 ] || die "LABREA_OTX_KEY: at most 256 characters"
fi
if [ -e "$asn_pkg" ]; then # the package holds an ASN table (package.sh, ASN_DB)
	asn_check "$asn_pkg" && asn_verify ./bin/labrea "$asn_pkg" ||
		die "the package's ASN table cannot be used (above): build the package again with a new download"
fi
replan=0
if [ -f "$conf" ]; then # an upgrade: the addresses chosen at the first install
	pub=$(public_pub "$conf")
	pub=${pub:-${LABREA_PUBLIC_IP:-}}
	adm=$(sed -n 's/.*-admin-listen=\([^:" ]*\):.*/\1/p' "$conf" | head -n 1)
	ssh=$(grep -c -- '-ssh-listen=' "$conf" || true)
	if [ "$ssh" = 0 ] && { [ -e /etc/ssh/sshd_config.d/10-labrea.conf ] || [ "${LABREA_SSH:-}" = 1 ]; }; then
		ssh=1 # the host's sshd is (or goes) on the management address: the plan may serve SSH
	fi
	pip=${LABREA_DNS_ADDR:-$(public_dns "$conf")} # -public-ip, read before a re-plan drops -dns-dc-addr
	if [ "${LABREA_PUBLIC_REPLAN:-}" = 1 ]; then
		[ -n "$pub" ] || die "LABREA_PUBLIC_REPLAN=1: $conf has no -listen=<tarpit address>:<port>; name the address with LABREA_PUBLIC_IP"
		replan=1
		dns=${pip:-$pub}
	fi
else
	nics=$(ls -d /sys/class/net/*/device 2>/dev/null | wc -l) # network cards: not lo, docker0 or bridges
	if [ "$nics" -gt 1 ] && { [ -z "${LABREA_PUBLIC_IP:-}" ] || [ -z "${LABREA_ADMIN_IP:-}" ]; }; then
		die "this host has $nics network cards: name the tarpit's and the management one's addresses with LABREA_PUBLIC_IP and LABREA_ADMIN_IP"
	fi
	pub=${LABREA_PUBLIC_IP:-$(ip -4 route get 192.0.2.1 | sed -n 's/.* src \([0-9.]*\).*/\1/p')} # route lookup only, nothing is sent
	adm=${LABREA_ADMIN_IP:-127.0.0.1}
	ssh=$([ "${LABREA_SSH:-}" = 1 ] && echo 1 || echo 0)
	[ -n "$pub" ] && [ "$pub" != "$adm" ] || die "need two addresses: the tarpit's ($pub) and the status page's ($adm)"
	for a in "$pub" "$adm"; do
		[ "$a" = 127.0.0.1 ] || ip -4 -o addr show | grep -q " $a/" || die "$a is not an address of this host"
	done
	dns=${LABREA_DNS_ADDR:-$pub}
fi
if [ "$ssh" != 0 ] && { [ -z "$adm" ] || [ "$adm" = 127.0.0.1 ]; }; then
	die "the tarpit's SSH needs a management interface for the host's own sshd (LABREA_ADMIN_IP)"
fi
if [ "${LABREA_SEEP:-}" = 1 ] && [ -z "$pub" ]; then
	die "LABREA_SEEP=1: $conf has no -listen=<tarpit address>:<port>; name the address with LABREA_PUBLIC_IP"
fi
site_crt=/etc/labrea/tls/site.crt site_key=/etc/labrea/tls/site.key
# site_tls FILE: the site's HTTPS on 443 of the tarpit address, with the pair cert.sh pushed, in FILE's
# LABREA_FLAGS: the three TLS flags, and no vCenter on that port. Each change prints one line.
site_tls() {
	site_flag() { # only a flag that differs changes: an upgrade with the same flags changes nothing
		[ "$(flag_get "$1" "$2")" = "$3" ] || { flag_set "$1" "$2" "$3" && echo "$1: -$2=$3"; }
	}
	site_flag "$1" tls-listen "$pub:443"
	site_flag "$1" tls-cert "$site_crt"
	site_flag "$1" tls-key "$site_key"
	if public_vcenter_off "$1" "$pub"; then
		echo "$1: removed vcenter=$pub:443 from -plugin-listen: 443 is the site's now, and vCenter is reached from inside only (LABREA_PUBLIC_REPLAN=1 writes the seed's plan without it)"
	fi
}
if [ "${LABREA_SITE_TLS:-}" = 1 ]; then
	[ -f "$conf" ] || die "LABREA_SITE_TLS=1 is for an installed host: run install.sh without it first, then deploy/cert.sh push <domain> on your machine, then install.sh again with LABREA_SITE_TLS=1 (aws.md, HTTPS site on 443)"
	[ -n "$pub" ] || die "LABREA_SITE_TLS=1: $conf has no -listen=<tarpit address>:<port>; name the address with LABREA_PUBLIC_IP"
	[ -s "$site_crt" ] && [ -s "$site_key" ] ||
		die "LABREA_SITE_TLS=1 needs $site_crt and $site_key: run deploy/cert.sh push <domain> on your machine first (aws.md, HTTPS site on 443)"
	runuser -u labrea -- test -r "$site_key" ||
		die "LABREA_SITE_TLS=1: the labrea user cannot read $site_key: run deploy/cert.sh push <domain> again, or give the file owner root:labrea and mode 0640"
fi
pssh= # the plan may serve SSH (labrea -public-plan, -public-ports and -identity)
[ "$ssh" = 0 ] || pssh=-public-ssh
psite= # the site serves HTTPS on 443, so the plan keeps vCenter off it (the same commands)
if [ "${LABREA_SITE_TLS:-}" = 1 ] || { [ -f "$conf" ] && public_site_tls "$conf"; }; then
	psite=-public-site-tls
fi
if [ "${LABREA_SITE_TLS:-}" = 1 ]; then # labrea.conf with the new flags, on a copy: the pair loads, and no other listener takes 443
	site_new=$(mktemp)
	cp "$conf" "$site_new"
	site_tls "$site_new" >/dev/null
	if ! err=$(./bin/labrea $(public_flags "$site_new") -public-ports -public-addr="$pub" $pssh $psite 2>&1 >/dev/null); then
		rm -f "$site_new"
		die "LABREA_SITE_TLS=1: $conf with the site's HTTPS fails: $(printf '%s\n' "$err" | tail -n 1); nothing is changed: correct the cause, then run install.sh again"
	fi
	rm -f "$site_new"
fi

id labrea >/dev/null 2>&1 || useradd --system --no-create-home --home-dir /var/lib/labrea --shell /usr/sbin/nologin labrea
install -d -m 0755 /opt/labrea /etc/labrea
rm -rf /opt/labrea/bin /opt/labrea/personas /opt/labrea/plugins /opt/labrea/LICENSES
cp -R bin personas plugins LICENSE LICENSES THIRD_PARTY_NOTICES.md public.sh public-start.sh /opt/labrea/
chmod -R a+rX,go-w /opt/labrea

# the company this deployment is, made (with its seed) as the service's user, so the seed stays its own
install -d -o labrea -g labrea -m 0700 /var/lib/labrea
if [ ! -f "$conf" ]; then
	# only what a company commonly leaves open to the internet, as the seed's plan chooses: the site,
	# RDP, vCenter's web client, DNS, SSH, and a node API and a Vite dev server left on their dev ports
	# (labrea -public-plan). The DC's SMB, Kerberos, LDAP, global catalog and WinRM, the Kubernetes API
	# and kubelet, and vCenter's VAMI and directory get no listener: open on one address they read as a
	# honeypot. From inside, ssh -L (with LABREA_SSH=1) reaches the DC's (not the global catalog), VAMI
	# and vmdir; the shells' kubectl and curl the cluster's. The Drupal newsroom answers on port 80 by
	# its name (-dns-records publishes it).
	f="-enable-plugins=all"
	[ -n "${LABREA_DOMAIN_TLD:-}" ] && f="$f -domain-tld=$LABREA_DOMAIN_TLD"
	[ -n "${LABREA_DNS_ZONE:-}" ] && f="$f -dns-zone=$LABREA_DNS_ZONE"
	[ -n "${LABREA_FLOOR:-}" ] && f="$f -floor=$LABREA_FLOOR"
	s=/var/lib/labrea
	f="$f -admin-listen=$adm:9090 -seed-file=$s/deploy_seed -ssh-key=$s/ssh_host_seed -telemetry-spool=$s/spool -crash-dir=$s/crashes"
	out=$(cd /opt/labrea && runuser -u labrea -- /opt/labrea/bin/labrea $f -public-plan -public-addr="$pub" -public-dns="$dns" $pssh $psite) ||
		die "labrea -public-plan failed (above); nothing is written: correct the cause, then run install.sh again"
	plan=$(public_plan "$out") || die "labrea -public-plan gave no listener flags: $out"
	pip=$(public_ipline "$out") # the sensor's public address, whether the plan serves DNS or not
	[ -z "$pip" ] || f="$f -public-ip=$pip"
	cat >"$conf" <<EOF
# La Brea's flags; systemctl restart labrea after a change. Every tarpit listener on the tarpit
# address, the status page on the management address. Keys and tokens go in secrets.env, never here.
# The listener flags are the seed's public plan (labrea -identity prints it); edit them to pin
# others: an upgrade keeps them unless LABREA_PUBLIC_REPLAN=1.
LABREA_FLAGS="$plan $f"
EOF
	printf '%s\n' "$out" | sed -n 's/^services=/public services: /p'
elif [ -n "${LABREA_FLOOR:-}" ]; then # an upgrade keeps labrea.conf, but for the floor asked for
	flag_set "$conf" floor "$LABREA_FLOOR"
	echo "$conf: -floor=$LABREA_FLOOR"
fi
if [ -n "${LABREA_SENSOR:-}" ]; then # first install and upgrade: the name asked for, every other flag kept
	flag_set "$conf" sensor "$LABREA_SENSOR"
	echo "$conf: -sensor=$LABREA_SENSOR"
fi
if [ "$replan" = 1 ]; then # an upgrade with LABREA_PUBLIC_REPLAN=1: the seed's listener flags in place of those there
	out=$(cd /opt/labrea && runuser -u labrea -- /opt/labrea/bin/labrea $(public_flags "$conf") -public-plan -public-addr="$pub" -public-dns="$dns" $pssh $psite) ||
		die "labrea -public-plan failed (above); $conf is unchanged: correct the cause, then run install.sh again"
	plan=$(public_plan "$out") || die "labrea -public-plan gave no listener flags: $out"
	public_conf "$conf" "$plan"
	echo "$conf: the seed's listener flags: $plan"
	printf '%s\n' "$out" | sed -n 's/^services=/public services: /p'
	pip=$(public_ipline "$out")
fi
if [ -n "${pip:-}" ] && ! flag_has "$conf" public-ip; then # an upgrade: the public address stays known when a re-plan drops DNS
	public_ip_keep "$conf" "$pip"
	echo "$conf: -public-ip=$pip (the sensor's public address, kept out of the feed)"
fi
if [ ! -f /etc/labrea/secrets.env ]; then
	(
		umask 077
		cat >/etc/labrea/secrets.env <<EOF
# Read by the service only. Optional: LABREA_MODEL_KEY, LABREA_OTX_KEY, LABREA_EXPORT_TOKEN, LABREA_WEBHOOK_TOKEN, LABREA_WEBHOOK_SECRET,
# LABREA_FEED_TOKEN (16 characters or more: serves the threat intelligence feed on the status page's address),
# LABREA_FEED_PUSH_TOKEN or LABREA_FEED_PUSH_USER and LABREA_FEED_PUSH_PASSWORD (for -feed-push-url)
LABREA_ADMIN_TOKEN=$(od -An -tx1 -N24 /dev/urandom | tr -d ' \n')
# signs the lures you place in your own apps (labrea -lure); keep it to make lures that stay valid
LABREA_LURE_KEY=$(od -An -tx1 -N32 /dev/urandom | tr -d ' \n')
EOF
	)
fi
if [ -n "${LABREA_OTX_KEY:-}" ]; then # the 0-Day check's key, in place of any there; printf is a builtin: the key is in no command line
	(
		umask 077
		{ grep -v '^LABREA_OTX_KEY=' /etc/labrea/secrets.env || [ $? -eq 1 ]; } >/etc/labrea/secrets.env.new
		printf 'LABREA_OTX_KEY=%s\n' "$LABREA_OTX_KEY" >>/etc/labrea/secrets.env.new
		mv /etc/labrea/secrets.env.new /etc/labrea/secrets.env
	)
	echo "/etc/labrea/secrets.env: LABREA_OTX_KEY set (the 0-Day check)"
fi
sf=/var/lib/labrea/seep-sites # beside the seed: the service can write it (/etc is read-only to it), so the status page edits it
seep_sites_move "$conf" /etc/labrea/seep-sites "$sf"
if [ "${LABREA_SEEP:-}" = 1 ]; then # the seep listener, on the tarpit address but outside the public pool
	if ! flag_has "$conf" seep-listen; then
		flag_set "$conf" seep-listen "$pub:9443"
		flag_set "$conf" seep-sites "$sf"
		echo "$conf: -seep-listen=$pub:9443 -seep-sites=$sf"
	fi
	[ -f "$sf" ] || printf '%s\n' '# seep sites, one per line: NAME@GEN PROFILE ADDR[,ADDR] DOMAIN[,DOMAIN] [dedicated] [hold-only|off] (aws.md, Seep sites)' \
		'# the status page edits this file (Settings, 404 seep). After an edit by hand, send La Brea SIGHUP:' \
		'# sudo kill -HUP "$(systemctl show -p MainPID --value labrea)", or docker compose kill -s HUP labrea' >"$sf"
	# the variable wins over the seep.key La Brea made, so adding one then would change every site key
	[ -f /var/lib/labrea/seep.key ] || grep -q '^LABREA_SEEP_KEY=' /etc/labrea/secrets.env ||
		printf '# derives each seep site key (labrea -seep-kit); keep it, or every site needs a new kit\nLABREA_SEEP_KEY=%s\n' \
			"$(od -An -tx1 -N32 /dev/urandom | tr -d ' \n')" >>/etc/labrea/secrets.env
fi
[ ! -f "$sf" ] || { chown labrea:labrea "$sf" && chmod 600 "$sf"; }
if [ "${LABREA_SITE_TLS:-}" = 1 ]; then # the site's HTTPS on 443 of the tarpit address, with the pair cert.sh pushed
	site_tls "$conf"
fi
install -m 0644 labrea.service /etc/systemd/system/labrea.service

# the firewall goes where this system's nftables service reads it (Ubuntu: /etc/nftables.conf,
# Amazon Linux: /etc/sysconfig/nftables.conf). Once it is La Brea's, an upgrade leaves it as the
# operator edited it (their collector, webhook and gateway rules) and puts a changed one beside it.
fw=$(systemctl cat nftables.service 2>/dev/null | sed -n 's/^ExecStart=.* -f *\([^ ]*\).*/\1/p' | head -n 1)
fw=${fw:-/etc/nftables.conf}
if ! grep -qs 'table inet labrea' "$fw"; then
	[ -f "$fw" ] && cp "$fw" "$fw.labrea-orig"
	install -m 0644 nftables.conf "$fw"
else
	if ! grep -qs '/etc/labrea/nftables.d/' "$fw"; then # La Brea's, from before the public plan: add the include
		{ echo; sed -n '/^# The public pool/,$p' nftables.conf; } >>"$fw"
		echo "$fw: added the include of /etc/labrea/nftables.d/ (the public pool's unused ports)"
	fi
	if ! cmp -s nftables.conf "$fw"; then
		install -m 0644 nftables.conf "$fw.labrea-new"
		echo "kept your $fw; this version's rules are in $fw.labrea-new (diff them)"
	fi
fi
# the public pool's ports labrea.conf does not serve, dropped on the tarpit address (labrea
# -public-ports): written again on each run, so the file follows a re-plan and flags written by hand.
# The service writes it again at each start too (public-start.sh), so an edit of labrea.conf and a
# restart keep it in step.
public_write "$conf" "$pub" "$pssh $psite" || die "labrea -public-ports failed (above): correct $conf, then run install.sh again"
nft -f "$fw"

# on EC2 the firewall lets the clock reach only AWS's time service: point the time daemon at it
if grep -qs 'Amazon EC2' /sys/devices/virtual/dmi/id/sys_vendor; then
	if systemctl is-active -q systemd-timesyncd 2>/dev/null; then
		mkdir -p /etc/systemd/timesyncd.conf.d
		printf '[Time]\nNTP=169.254.169.123\n' >/etc/systemd/timesyncd.conf.d/labrea.conf
		systemctl restart systemd-timesyncd
	elif [ -d /etc/chrony/sources.d ] && ! grep -rqs 169.254.169.123 /etc/chrony; then
		echo 'server 169.254.169.123 prefer iburst minpoll 4 maxpoll 4' >/etc/chrony/sources.d/labrea.sources
		chronyc reload sources >/dev/null 2>&1 || true
	fi
fi

# the tarpit's SSH and the host's own can't share port 22 on every address: the host's moves to the
# management one, and at boot waits for that address (or binds it before it is up)
if [ "$ssh" != 0 ]; then
	printf '# La Brea serves port 22 on the tarpit address\nListenAddress %s\n' "$adm" >/etc/ssh/sshd_config.d/10-labrea.conf
	for u in ssh.service sshd.service; do
		mkdir -p "/etc/systemd/system/$u.d"
		printf '[Unit]\nWants=network-online.target\nAfter=network-online.target\n' >"/etc/systemd/system/$u.d/labrea.conf"
	done
	mkdir -p /etc/systemd/system/ssh.socket.d
	printf '[Socket]\nFreeBind=yes\n' >/etc/systemd/system/ssh.socket.d/labrea.conf
	systemctl daemon-reload
	if systemctl is-enabled ssh.socket >/dev/null 2>&1; then # Ubuntu 24.04: socket activated
		systemctl restart ssh.socket
	else
		systemctl restart ssh 2>/dev/null || systemctl restart sshd
	fi
fi

if [ -e "$asn_pkg" ]; then
	asn_install "$asn_pkg" "$asn_dst"
	asn_conf "$conf" "$asn_dst"
fi
. "$conf"
identity=$(cd /opt/labrea && runuser -u labrea -- /opt/labrea/bin/labrea $LABREA_FLAGS $pssh $psite -identity) ||
	die "labrea -identity failed (above): correct $conf, then run install.sh again"

systemctl daemon-reload
systemctl enable nftables labrea >/dev/null 2>&1
systemctl restart labrea
printf '%s\n' "$identity" | grep -E '^(domain|warning|  the listener flags)' || true
# an upgrade keeps labrea.conf, with any listener an older install.sh opened to the internet
old=$(printf '%s\n' "$LABREA_FLAGS" | grep -oE -e '-(smb|kerberos|ldap|gc|winrm|k8s-api|kubelet)-listen|(vcenter-vami|vmdir|vmdir-ldaps)=' | tr '\n' ' ')
[ -z "$old" ] || echo "warning: $conf still opens these to the internet: ${old% }; remove them and their security group rules (ec2.md, Ports)"
cat <<EOF
La Brea installed: tarpit on $pub, status page on http://$adm:9090/
  ports:     tcp $(public_port_list "$ports" tcp), udp $(public_port_list "$ports" udp) on $pub; the pool's other ports
             are dropped there (/etc/labrea/nftables.d/public.nft). The plan: -identity, or the status page
  DNS:       what to publish for the domain (aws.md, DNS):
             sudo sh -c '. $conf; cd /opt/labrea && runuser -u labrea -- bin/labrea \$LABREA_FLAGS -dns-records -public-ip <public IP>'
  token:     sudo grep ADMIN_TOKEN /etc/labrea/secrets.env
  telemetry: journalctl -u labrea -o cat -f
  flags:     $conf (then systemctl restart labrea)
EOF
[ -z "$psite" ] || echo "  https:     the site on tcp 443 with $site_crt; renew on your machine (deploy/cert.sh renew, then push), no restart"
