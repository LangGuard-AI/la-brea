#!/bin/sh
# labrea.service runs this as root before each start (ExecStartPre=+): it writes the nftables table
# that drops the public pool's ports /etc/labrea/labrea.conf does not serve on the tarpit address
# (public_write, as install.sh does) and loads it. So an edit of labrea.conf and systemctl restart
# labrea keep the dropped ports in step with the served ones, with no install.sh run.
set -eu
cd /opt/labrea
. ./public.sh
conf=/etc/labrea/labrea.conf
pssh= # the plan may serve SSH: install.sh's test
if grep -Eq -- '[" ]--?ssh-listen[= ]' "$conf" || [ -e /etc/ssh/sshd_config.d/10-labrea.conf ]; then
	pssh=-public-ssh
fi
public_write "$conf" "$(public_pub "$conf")" "$pssh"
nft -f "$public_file"
