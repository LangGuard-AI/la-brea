#!/bin/sh
# Sourced by install.sh: edits the LABREA_FLAGS line of a labrea.conf in place (GNU sed, as on
# Ubuntu and Amazon Linux).

# flag_set FILE NAME VALUE gives LABREA_FLAGS in FILE the flag -NAME=VALUE at its end, in place of
# any -NAME it has (-NAME=V, -NAME V, --NAME=V or --NAME V). The other flags stay as they are.
# NAME and VALUE must hold no sed or shell special characters (VALUE may be a path: / is allowed):
# install.sh checks VALUE first.
flag_set() {
	sed -i -E \
		-e '/^LABREA_FLAGS=/{' \
		-e "s/([\" ])--?$2(=|[[:space:]]+)[^\"[:space:]]*/\\1/g" \
		-e "s|[[:space:]]*\"[[:space:]]*\$| -$2=$3\"|" \
		-e 's/=" +/="/' \
		-e 's/  +/ /g' \
		-e '}' "$1"
}

# flag_has FILE NAME: LABREA_FLAGS in FILE has -NAME, in any form flag_set replaces.
flag_has() {
	grep -Eq -e "^LABREA_FLAGS=.*[\" ]--?$2(=|[[:space:]]|\$)" "$1"
}

# seep_sites_move FILE OLD NEW: when LABREA_FLAGS in FILE has -seep-sites OLD, moves the sites file
# OLD to NEW, its content kept, and gives LABREA_FLAGS -seep-sites=NEW. install.sh moves an older
# install's /etc/labrea/seep-sites, which the service cannot write (/etc is read-only to it), beside
# the seed, where the status page edits it. Run again, it changes nothing.
seep_sites_move() {
	grep -Eq -e "^LABREA_FLAGS=.*[\" ]--?seep-sites(=|[[:space:]]+)$2([\" ]|\$)" "$1" || return 0
	[ ! -f "$2" ] || mv -f "$2" "$3"
	flag_set "$1" seep-sites "$3"
	echo "$1: -seep-sites=$3 (moved from $2, which La Brea cannot write)"
}

# flag_get FILE NAME: the value of -NAME in LABREA_FLAGS in FILE, in any form flag_set replaces (the
# last one when there are more); empty when it has none.
flag_get() {
	sed -En "/^LABREA_FLAGS=/s/.*[\" ]--?$2(=|[[:space:]]+)([^\"[:space:]]*).*/\\2/p" "$1" | head -n 1
}

# flag_del FILE NAME removes -NAME from LABREA_FLAGS in FILE, in each form flag_set replaces. The
# other flags stay as they are.
flag_del() {
	sed -i -E \
		-e '/^LABREA_FLAGS=/{' \
		-e "s/([\" ])--?$2(=|[[:space:]]+)[^\"[:space:]]*/\\1/g" \
		-e 's/=" +/="/' \
		-e 's/[[:space:]]+"[[:space:]]*$/"/' \
		-e 's/  +/ /g' \
		-e '}' "$1"
}
