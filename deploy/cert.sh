#!/bin/sh
# Gets and renews the company domain's wildcard certificate for the site's HTTPS on tcp 443, and puts
# it on the La Brea host (aws.md, HTTPS site on 443). Run it on your own machine, never on the La
# Brea host: the DNS provider's credentials stay with you, and the host has no egress.
#
#   deploy/cert.sh issue DOMAIN   get a certificate for *.DOMAIN and DOMAIN (lego, DNS-01)
#   deploy/cert.sh renew DOMAIN   renew it when 30 days or fewer are left; then push it again
#   deploy/cert.sh push DOMAIN    install it on the host as /etc/labrea/tls/site.crt (0644) and
#                                 site.key (0640, root:labrea), through deploy/ec2.sh ssh (set its
#                                 AWS_REGION, KEY_FILE and NAME). La Brea reads it within a minute.
#
# One wildcard certificate covers the bait's back-office host and each public name of the site: each
# is one label under DOMAIN. DNS-01 allows a wildcard, and Certificate Transparency logs then show
# *.DOMAIN, not each host name.
# Needs lego (https://go-acme.github.io/lego/) on PATH for issue and renew.
# Required for issue and renew: LABREA_CERT_EMAIL, the CA account's contact address.
# Optional: LABREA_CERT_DNS (lego's DNS provider, default route53; lego reads its credentials from
#   your environment, for route53 the usual AWS ones such as AWS_PROFILE), LABREA_CERT_DIR (lego's
#   folder, default ~/.labrea-cert), LABREA_CERT_ACCEPT_TOS=1 (issue only: you read and accept the
#   CA's subscriber agreement; issue stops without it).
set -eu
umask 077
die() { echo "error: $*" >&2; exit 1; }
# LABREA_HOST_CONF is for the tests only
[ ! -e "${LABREA_HOST_CONF:-/etc/labrea/labrea.conf}" ] ||
	die "this is a La Brea host: run deploy/cert.sh on your own machine, then push the certificate from there"
cmd=${1:-} domain=${2:-}
usage="usage: deploy/cert.sh issue|renew|push DOMAIN"
case $cmd in issue | renew | push) ;; *) die "$usage" ;; esac
case $domain in
"" | *[!a-z0-9.-]* | .* | *. | *..* | -* | *.-* | *-.* | *-) die "DOMAIN: a lower-case domain name, such as example.com" ;;
*.*) ;;
*) die "DOMAIN: a lower-case domain name, such as example.com" ;;
esac
[ $# -eq 2 ] || die "$usage"
dir=${LABREA_CERT_DIR:-$HOME/.labrea-cert}
# lego names the files after the first --domains value, with * as _
crt=$dir/certificates/_.$domain.crt key=$dir/certificates/_.$domain.key

lego_() {
	command -v lego >/dev/null || die "lego is not on PATH: https://go-acme.github.io/lego/installation/"
	[ -n "${LABREA_CERT_EMAIL:-}" ] || die "set LABREA_CERT_EMAIL to the CA account's contact address"
	lego --dns "${LABREA_CERT_DNS:-route53}" --domains "*.$domain" --domains "$domain" \
		--email "$LABREA_CERT_EMAIL" --path "$dir" "$@"
}

# pem FILE: FILE, with a line end after its last line
pem() {
	cat "$1"
	[ -z "$(tail -c 1 "$1")" ] || echo
}

# remote: the script the host's root shell runs (sh -s), with the pair in it. It writes temporary
# files in /etc/labrea/tls, sets their modes and owners, then renames each one into place.
eof=LABREA_CERT_PEM_END
remote() {
	cat <<'EOF'
set -eu
umask 077
d=/etc/labrea/tls
getent group labrea >/dev/null || { echo "error: no labrea group on this host: install La Brea first (install.sh without LABREA_SITE_TLS), then push again" >&2; exit 1; }
install -d -m 0755 "$d"
t=$(mktemp -d "$d/.push.XXXXXX")
trap 'rm -rf "$t"' EXIT
EOF
	printf "cat >\"\$t/site.crt\" <<'%s'\n" "$eof"
	pem "$crt"
	printf '%s\n' "$eof"
	printf "cat >\"\$t/site.key\" <<'%s'\n" "$eof"
	pem "$key"
	printf '%s\n' "$eof"
	cat <<'EOF'
chmod 0644 "$t/site.crt"
chown root:labrea "$t/site.key"
chmod 0640 "$t/site.key"
mv -f "$t/site.key" "$d/site.key"
mv -f "$t/site.crt" "$d/site.crt"
echo "installed $d/site.crt and $d/site.key; La Brea reads them within a minute"
EOF
}

case $cmd in
issue)
	[ "${LABREA_CERT_ACCEPT_TOS:-}" = 1 ] ||
		die "read the CA's subscriber agreement (Let's Encrypt: https://letsencrypt.org/repository/), then run again with LABREA_CERT_ACCEPT_TOS=1 to accept it"
	lego_ --accept-tos run
	echo "certificate for *.$domain and $domain in $dir/certificates; next: deploy/cert.sh push $domain"
	;;
renew)
	lego_ renew --days 30
	echo "renewed if 30 days or fewer were left; next: deploy/cert.sh push $domain"
	;;
push)
	[ -s "$crt" ] && [ -s "$key" ] || die "no certificate for $domain in $dir/certificates: run deploy/cert.sh issue $domain first"
	grep -q -e '-----BEGIN CERTIFICATE-----' "$crt" || die "$crt holds no PEM certificate"
	grep -q -e '-----BEGIN .*PRIVATE KEY-----' "$key" || die "$key holds no PEM private key"
	! grep -q "$eof" "$crt" "$key" || die "$crt or $key holds the line $eof"
	ec2=$(dirname "$0")/ec2.sh
	# ec2.sh ssh puts the host after its options, so the command goes in RemoteCommand and the
	# script with the pair on stdin; no port forward, so a tunnel that is up keeps its port
	remote | "$ec2" ssh -T -o ClearAllForwardings=yes -o RemoteCommand="sudo sh -s"
	;;
esac
