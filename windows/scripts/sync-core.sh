#!/bin/sh
# Copies the building blocks shared with MPVPN from a mpvpn-full checkout into
# internal/core. Do not edit internal/core by hand (except the lite_*.go files,
# which belong to this repo): change mpvpn-full and run this script again.
#
#   scripts/sync-core.sh ../mpvpn-full
set -eu
src=${1:?usage: scripts/sync-core.sh <mpvpn-full checkout>}
cd "$(dirname "$0")/.."
src=$(cd "$OLDPWD" && cd "$src" && pwd)
dst=internal/core

copy() { # package file...
	p=$1; shift
	mkdir -p "$dst/$p"
	find "$dst/$p" -maxdepth 1 -type f ! -name 'lite_*' -delete
	for f in "$@"; do
		sed 's#github.com/KevinGandalf/mpvpn-Full/internal/#github.com/KevinGandalf/mpvpn-win/internal/core/#' \
			"$src/internal/$p/$f" >"$dst/$p/$f"
	done
}

copy metrics metrics.go
copy wgquick wgquick.go check.go
copy transport config.go packet.go shadowsocks.go
copy geo geo.go
copy proxy splice.go
copy sinkhole config.go engine.go mac.go names.go stats.go
copy presets presets.go
copy update update.go delegation.go release.go
rm -rf "$dst/presets/builtin"
cp -R "$src/internal/presets/builtin" "$dst/presets/builtin"
copy balancer balancer.go failover.go leastconn.go lowestrtt.go sticky.go
# Not copied: uplink types and binds that need Linux or are out of scope
# (OpenVPN, IPsec, Tailscale, provider clients, obfuscation).
copy uplink uplink.go tunnel.go set.go health.go heal.go uapi.go \
	wireguard.go amneziawg.go bind_chain.go ephemeral.go

# uplink.New knows every uplink type of MPVPN; Lite calls NewWGUplink itself.
awk '/^\/\/ New starts an uplink of the type/ {exit} {print}' "$dst/uplink/tunnel.go" >"$dst/uplink/tunnel.tmp"
mv "$dst/uplink/tunnel.tmp" "$dst/uplink/tunnel.go"
sed -i '/^\t"fmt"$/d' "$dst/uplink/tunnel.go"

# From the rules only the domain patterns: the rest needs MPVPN's configuration.
mkdir -p "$dst/rules"
{
	printf '// Package rules matches domain patterns.\npackage rules\n\nimport (\n\t"path"\n\t"strings"\n)\n\n'
	awk '/^\/\/ matchDomain implements/ {on=1} /^\/\/ ValidDomainPattern/ {exit} on {print}' "$src/internal/rules/rules.go" |
		sed 's/matchDomain/MatchDomain/g'
} >"$dst/rules/match.go"

rm -rf third_party/amneziawg-go
mkdir -p third_party
cp -R "$src/third_party/amneziawg-go" third_party/amneziawg-go
git -C "$src" rev-parse HEAD >"$dst/SOURCE"
gofmt -w "$dst"
echo "core synced from mpvpn-full $(cat "$dst/SOURCE")"
