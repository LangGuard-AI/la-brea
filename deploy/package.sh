#!/bin/sh
# Builds dist/labrea-<version>-linux-<arch>.tar.gz for amd64 and arm64 (Graviton): the static
# binary, the personas and plug-ins it loads, and the host files (systemd unit, firewall, installer).
# Copy one to the instance, unpack it and run sudo ./install.sh (deploy/aws.md). ARCHES=amd64 for one.
# It packages the last commit, never files git does not track (captures, telemetry, notes).
set -eu
cd "$(dirname "$0")/.."
[ -z "$(git status --porcelain)" ] || echo "note: uncommitted changes are not in the package" >&2
ver=$(git describe --always)
src=$(mktemp -d)
git archive HEAD | tar -x -C "$src"
own="--owner=0 --group=0"
tar --version 2>/dev/null | grep -q GNU || own="--uid 0 --gid 0" # bsdtar, as on macOS
export COPYFILE_DISABLE=1                                        # no macOS ._ files
mkdir -p dist
for arch in ${ARCHES:-amd64 arm64}; do
	n=labrea-$ver-linux-$arch
	d=$(mktemp -d)
	mkdir -p "$d/$n/bin"
	(cd "$src" && CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -trimpath -ldflags="-s -w" -o "$d/$n/bin/labrea" ./cmd/labrea)
	cp -R "$src/personas" "$src/plugins" "$src/LICENSE" "$src/LICENSES" "$src/THIRD_PARTY_NOTICES.md" "$d/$n/"
	find "$d/$n" -path '*/testdata/fuzz' -prune -exec rm -rf {} + # fuzz corpora: build-time only
	(cd "$src/deploy" && cp install.sh flags.sh labrea.service nftables.conf aws.md "$d/$n/")
	# shellcheck disable=SC2086
	tar -C "$d" -czf "dist/$n.tar.gz" $own "$n"
	rm -rf "$d"
	echo "dist/$n.tar.gz"
done
rm -rf "$src"
