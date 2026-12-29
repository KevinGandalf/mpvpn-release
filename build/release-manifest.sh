#!/bin/bash
# release-manifest.sh – signed release manifest for the update server.
#
#   build/release-manifest.sh DIR VERSION CHANGELOG_FILE
#
# DIR holds the release files: mpvpn-pro-linux-amd64 (binary update),
# mpvpn-x86_64.iso (RAM-disk image update), MPVPN-Lite-Setup.exe (Windows). Writes DIR/manifest.json and, with
# MPVPN_SIGNING_KEY (base64 Ed25519 release key), DIR/manifest.json.sig.
# The box verifies the signature with the key built into mpvpn-pro and every
# file against the SHA-256 in the manifest (internal/update.Release).
set -euo pipefail

DIR=$(cd "$1" && pwd)
VERSION="$2"
CHANGELOG="${3:-}"
[ -n "$CHANGELOG" ] && CHANGELOG=$(cd "$(dirname "$CHANGELOG")" && pwd)/$(basename "$CHANGELOG")
cd "$(dirname "$0")/.."
SRC="$PWD"

[[ "$VERSION" =~ ^[0-9]+(\.[0-9]+)+$ ]] || { echo "version must be numeric (YYYY.MM.DD.N): $VERSION" >&2; exit 1; }

python3 - "$DIR" "$VERSION" "$CHANGELOG" "$(git rev-parse --short HEAD 2>/dev/null || echo unknown)" <<'EOF'
import hashlib, json, os, sys, datetime
d, version, chl, commit = sys.argv[1:5]
files, binary, image = {}, {}, {}
def add(name):
    p = os.path.join(d, name)
    h = hashlib.sha256()
    with open(p, 'rb') as f:
        for b in iter(lambda: f.read(1 << 20), b''):
            h.update(b)
    files[name] = {"sha256": h.hexdigest(), "size": os.path.getsize(p)}
for arch in ("amd64", "arm64"):
    n = "mpvpn-pro-linux-" + arch
    if os.path.exists(os.path.join(d, n)):
        add(n); binary["linux/" + arch] = n
# signed alongside: SBOMs and the standalone knock tool (Paranoid mode)
for n in sorted(os.listdir(d)):
    if n.endswith(".cdx.json") or n.startswith(("mpvpn-knock-", "mpvpn-obfs-")):
        add(n)
if os.path.exists(os.path.join(d, "mpvpn-x86_64.iso")):
    add("mpvpn-x86_64.iso"); image["iso"] = "mpvpn-x86_64.iso"
if os.path.exists(os.path.join(d, "MPVPN-Lite-Setup.exe")):
    add("MPVPN-Lite-Setup.exe"); image["windows"] = "MPVPN-Lite-Setup.exe"
if not files:
    sys.exit("no release files in " + d)
log = open(chl).read().strip() if chl and os.path.exists(chl) else ""
m = {"version": version, "published": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
     "commit": commit, "changelog": log, "files": files}
if binary: m["binary"] = binary
if image: m["image"] = image
with open(os.path.join(d, "manifest.json"), "w") as f:
    json.dump(m, f, indent=2, sort_keys=True)
    f.write("\n")
print("manifest.json:", version, ", ".join(sorted(files)))
EOF

rm -f "$DIR/manifest.json.sig"
if [ -n "${MPVPN_SIGNING_KEY:-}" ]; then
    go run "$SRC/cmd/relsign" sign -in "$DIR/manifest.json" -out "$DIR/manifest.json.sig" >/dev/null
    go run "$SRC/cmd/relsign" verify -in "$DIR/manifest.json" -sig "$DIR/manifest.json.sig" >/dev/null
    # the box checks against the embedded key – make sure it is the same one
    if [ -x "$DIR/mpvpn-pro-linux-amd64" ]; then
        "$DIR/mpvpn-pro-linux-amd64" -verify-update "$DIR/manifest.json" -verify-sig "$DIR/manifest.json.sig" >/dev/null
    fi
    echo "manifest.json.sig: signed with the release key"
else
    echo "warning: MPVPN_SIGNING_KEY not set – manifest unsigned, boxes will refuse it" >&2
fi
