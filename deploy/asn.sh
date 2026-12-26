#!/bin/sh
# Sourced by package.sh and install.sh: the optional IP-to-ASN table (-asn-db), iptoasn.com's
# ip2asn-combined.tsv.gz. package.sh puts it in the package (ASN_DB=<file>); install.sh installs it.
# install.sh also reads flags.sh, for asn_conf.

asn_pkg=asn/ip2asn.tsv.gz             # in the package
asn_dst=/var/lib/labrea/ip2asn.tsv.gz # on the instance; -asn-db names it

# asn_check FILE: FILE is a whole gzip file, as iptoasn.com serves the table.
asn_check() {
	case $1 in
	*.gz) ;;
	*)
		echo "$1: give the gzipped table (ip2asn-combined.tsv.gz from https://iptoasn.com)" >&2
		return 1
		;;
	esac
	[ -f "$1" ] && [ -s "$1" ] || {
		echo "$1: no such file, or it is empty" >&2
		return 1
	}
	gzip -t "$1" 2>/dev/null || {
		echo "$1: not a whole gzip file: download it again" >&2
		return 1
	}
}

# asn_verify BIN FILE: labrea BIN reads the table FILE with its own parser (-identity reads -asn-db
# and exits on a table it cannot read). Run it in the package folder: BIN loads the persona there.
asn_verify() {
	asn_err=$("$1" -asn-db="$2" -identity 2>&1 >/dev/null) || {
		echo "$1 -asn-db=$2 -identity: $(printf '%s\n' "$asn_err" | tail -n 1)" >&2
		return 1
	}
}

# asn_pack FILE DIR: puts the table FILE in the package folder DIR. It keeps the file's time:
# asn_install compares it.
asn_pack() {
	mkdir -p "$2/asn"
	cp -p "$1" "$2/$asn_pkg"
}

# asn_install SRC DST: installs the table SRC as DST (mode 0644: the labrea user reads it, root
# owns it), with SRC's time, when DST is missing, or when SRC is newer than DST and differs.
# Otherwise DST stays.
asn_install() {
	if [ -f "$2" ] && cmp -s "$1" "$2"; then
		echo "ASN table $2: unchanged"
	elif [ -f "$2" ] && ! [ "$1" -nt "$2" ]; then
		echo "ASN table $2: kept, the package's table is not newer"
	else
		install -p -m 0644 "$1" "$2.new" && mv -f "$2.new" "$2" && echo "ASN table $2: installed"
	fi
}

# asn_conf CONF DST: gives LABREA_FLAGS in CONF -asn-db=DST when it has no -asn-db. An -asn-db
# that is there stays as it is.
asn_conf() {
	if flag_has "$1" asn-db; then
		echo "$1: keeps its -asn-db"
	else
		flag_set "$1" asn-db "$2"
		echo "$1: -asn-db=$2"
	fi
}
