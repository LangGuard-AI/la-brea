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

# public_port_list OUTPUT KEY: the port list after KEY= in labrea -public-ports' OUTPUT
public_port_list() {
	printf '%s\n' "$1" | sed -n "s/^$2=//p" | head -n 1
}

# public_nft ADDR TCP UDP: the nftables table that drops the ports TCP and UDP (space-separated
# lists) to ADDR, the tarpit address, with no answer and no reset, as the security group does with
# every port it does not open. It touches no other address and no outbound traffic.
public_nft() {
	fam=ip
	case $1 in *:*) fam=ip6 ;; esac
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
	echo "}"
}
