#!/bin/sh
# Sourced by install.sh: the public plan in labrea.conf, and the nftables file that drops the
# public pool's other ports on the tarpit address (GNU sed, as on Ubuntu and Amazon Linux).

# the listener flags the plan writes (labrea -public-plan): a re-plan replaces these only
public_names='listen|rdp-listen|plugin-listen|ssh-listen|dns-listen|dns-dc-addr'

# public_pub FILE: the tarpit address, from -listen=ADDR:PORT in FILE's LABREA_FLAGS
public_pub() {
	sed -n '/^LABREA_FLAGS=/s/.*["[:space:]]-listen=\([^:" ]*\):.*/\1/p' "$1" | head -n 1
}

# public_dns FILE: the DC's public address, -dns-dc-addr in FILE's LABREA_FLAGS, in any form
public_dns() {
	sed -En 's/^LABREA_FLAGS=.*[" ]--?dns-dc-addr(=|[[:space:]]+)([^"[:space:]]*).*/\2/p' "$1" | head -n 1
}

# public_flags FILE: FILE's LABREA_FLAGS, as the service's shell reads them
public_flags() {
	(. "$1" && printf '%s\n' "$LABREA_FLAGS")
}

# public_plan OUTPUT: the listener flags in labrea -public-plan's OUTPUT (its flags= line). It fails
# when there are none, or when they hold a character no listener flag has.
public_plan() {
	p=$(printf '%s\n' "$1" | sed -n 's/^flags=//p' | head -n 1)
	case $p in
	'' | *[!][[A-Za-z0-9=.:,\ -]*) return 1 ;;
	esac
	printf '%s\n' "$p"
}

# public_ipline OUTPUT: the public address in labrea -public-plan's OUTPUT (its public-ip= line),
# when the DNS address it was given is public; empty otherwise
public_ipline() {
	p=$(printf '%s\n' "$1" | sed -n 's/^public-ip=//p' | head -n 1)
	case $p in *[!0-9A-Fa-f.:]*) p= ;; esac
	printf '%s' "$p"
}

# public_ip_keep FILE ADDR: gives LABREA_FLAGS in FILE -public-ip=ADDR when it has no -public-ip.
# It is the sensor's own public address (on EC2 the Elastic IP, which no interface holds): with it
# the feed never reports a value that names the sensor, whether the plan serves DNS (-dns-dc-addr)
# or not. A re-plan keeps it (it is not in public_names); one written by hand stays.
public_ip_keep() {
	case $2 in '' | *[!0-9A-Fa-f.:]*) return 0 ;; esac
	flag_has "$1" public-ip || flag_set "$1" public-ip "$2"
}

# public_conf FILE FLAGS: LABREA_FLAGS in FILE without the listener flags it has (public_names, in
# each form: -NAME=V, -NAME V, --NAME=V, --NAME V), and FLAGS, the plan's, at its start. The other
# flags stay as they are, in their order. FLAGS is public_plan's: no sed special characters.
public_conf() {
	sed -i -E \
		-e '/^LABREA_FLAGS=/{' \
		-e "s/([\" ])--?($public_names)(=|[[:space:]]+)[^\"[:space:]]*/\\1/g" \
		-e "s|^LABREA_FLAGS=\"|LABREA_FLAGS=\"$2 |" \
		-e 's/[[:space:]]+"[[:space:]]*$/"/' \
		-e 's/  +/ /g' \
		-e '}' "$1"
}

# public_site_tls FILE: FILE's LABREA_FLAGS serve the site over HTTPS on tcp 443 (-tls-listen=ADDR:443),
# so the plan keeps vCenter off that port (labrea -public-site-tls). Needs flags.sh.
public_site_tls() {
	case $(flag_get "$1" tls-listen) in *:443) return 0 ;; esac
	return 1
}

# public_vcenter_off FILE PUB: removes vcenter=PUB:443 (or vcenter=:443) from -plugin-listen in FILE's
# LABREA_FLAGS, and the flag when no entry is left. It fails when there is no such entry. Needs flags.sh.
public_vcenter_off() {
	v=$(flag_get "$1" plugin-listen)
	n=$(printf '%s\n' "$v" | tr ',' '\n' | grep -vxF -e "vcenter=$2:443" -e "vcenter=:443" | paste -s -d , -)
	[ "$n" != "$v" ] || return 1
	if [ -n "$n" ]; then
		flag_set "$1" plugin-listen "$n"
	else
		flag_del "$1" plugin-listen
	fi
}

# public_port_list OUTPUT KEY: the port list after KEY= in labrea -public-ports' OUTPUT
public_port_list() {
	printf '%s\n' "$1" | sed -n "s/^$2=//p" | head -n 1
}

# public_write CONF PUB PSSH: writes $public_file from labrea -public-ports for CONF's flags: the
# public pool's ports they do not serve on PUB, the tarpit address, dropped there, and the TTL of
# Windows on the replies from the ports whose listener poses as a Windows host (the site's HTTPS
# too). PSSH holds -public-ssh when the plan may serve SSH, and -public-site-tls when the site serves
# HTTPS on 443 (install.sh), as words. A -tls-listen in CONF's flags keeps its port open. It sets
# $ports to -public-ports' output. install.sh runs it, and public-start.sh at each start of the
# service, so the file follows labrea.conf.
public_file=/etc/labrea/nftables.d/public.nft
public_write() {
	install -d -m 0755 "${public_file%/*}"
	ports=
	if [ -z "$2" ]; then # a file that drops nothing, so the firewall's include still finds one
		printf '# Written by install.sh: %s names no tarpit address, so nothing is dropped.\ntable inet labrea_public\ndelete table inet labrea_public\n' "$1" >"$public_file"
		echo "warning: $1 names no tarpit address (-listen=<address>:<port>): the pool's unused ports are not dropped"
		return 0
	fi
	ports=$(cd /opt/labrea && runuser -u labrea -- /opt/labrea/bin/labrea $(public_flags "$1") -public-ports -public-addr="$2" $3) || return 1
	public_nft "$2" "$(public_port_list "$ports" drop-tcp)" "$(public_port_list "$ports" drop-udp)" \
		"$(public_port_list "$ports" windows-tcp)" "$(public_port_list "$ports" windows-udp)" >"$public_file.new"
	mv "$public_file.new" "$public_file"
}

# public_nft ADDR TCP UDP [WTCP WUDP]: the nftables table that drops the ports TCP and UDP
# (space-separated lists) to ADDR, the tarpit address, with no answer and no reset, as the security
# group does with every port it does not open. The replies from ADDR's ports WTCP and WUDP, whose
# listeners pose as Windows hosts, leave with Windows' TTL (IPv6 hop limit) of 128, not Linux's 64:
# an output chain that changes only that and accepts everything, so the egress rules stay as they
# are. It touches no other address.
public_nft() {
	fam=ip ttl='ip ttl'
	case $1 in *:*) fam=ip6 ttl='ip6 hoplimit' ;; esac
	echo "# Written by install.sh from labrea -public-ports on each run: the public pool's ports this"
	echo "# deployment does not serve, dropped on the tarpit address $1 only."
	echo "table inet labrea_public"
	echo "delete table inet labrea_public"
	echo "table inet labrea_public {"
	echo "  chain input {"
	echo "    type filter hook input priority 0; policy accept;"
	[ -z "$2" ] || echo "    $fam daddr $1 tcp dport { $(printf '%s' "$2" | sed 's/ /, /g') } drop"
	[ -z "$3" ] || echo "    $fam daddr $1 udp dport { $(printf '%s' "$3" | sed 's/ /, /g') } drop"
	echo "  }"
	if [ -n "${4:-}${5:-}" ]; then
		echo "  chain output {"
		echo "    # the replies from the ports whose listener poses as a Windows host: Windows' TTL, not Linux's 64"
		echo "    type filter hook output priority mangle; policy accept;"
		[ -z "${4:-}" ] || echo "    $fam saddr $1 tcp sport { $(printf '%s' "$4" | sed 's/ /, /g') } $ttl set 128"
		[ -z "${5:-}" ] || echo "    $fam saddr $1 udp sport { $(printf '%s' "$5" | sed 's/ /, /g') } $ttl set 128"
		echo "  }"
	fi
	echo "}"
}
