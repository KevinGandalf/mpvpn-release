#!/bin/bash
# sbom.sh – CycloneDX 1.5 SBOM of a built Go binary (the modules really
# linked in, read from the binary's build info).
#
#   build/sbom.sh BINARY [OUT]      (default OUT: BINARY.cdx.json)
set -euo pipefail
BIN="$1"; OUT="${2:-$1.cdx.json}"
go version -m -json "$BIN" | python3 -c '
import json, sys, base64, uuid, hashlib, os
bi = json.load(sys.stdin)
binp, ver = sys.argv[1], sys.argv[2]
def purl(p, v): return "pkg:golang/%s@%s" % (p, v)
def hashes(s):
    if not s or not s.startswith("h1:"): return []
    return [{"alg": "SHA-256", "content": base64.b64decode(s[3:]).hex()}]
comps = []
for d in bi.get("Deps") or []:
    m = d.get("Replace") or d
    c = {"type": "library", "name": m["Path"], "version": m.get("Version", ""), "purl": purl(m["Path"], m.get("Version", ""))}
    h = hashes(m.get("Sum"))
    if h: c["hashes"] = h
    comps.append(c)
comps.append({"type": "library", "name": "golang.org/toolchain", "version": bi["GoVersion"], "purl": purl("golang.org/toolchain", bi["GoVersion"])})
sha = hashlib.sha256(open(binp, "rb").read()).hexdigest()
main = {"type": "application", "name": os.path.basename(binp), "version": ver, "bom-ref": "main",
        "purl": purl(bi["Main"]["Path"], bi["Main"].get("Version", "")), "hashes": [{"alg": "SHA-256", "content": sha}]}
settings = {s["Key"]: s["Value"] for s in bi.get("Settings") or []}
doc = {"bomFormat": "CycloneDX", "specVersion": "1.5", "serialNumber": "urn:uuid:" + str(uuid.uuid5(uuid.NAMESPACE_URL, sha)), "version": 1,
       "metadata": {"component": main, "properties": [{"name": "go:" + k, "value": v} for k, v in sorted(settings.items()) if k.startswith(("-", "CGO", "GO", "vcs"))]},
       "components": sorted(comps, key=lambda c: c["name"]),
       "dependencies": [{"ref": "main", "dependsOn": [c["purl"] for c in comps]}]}
json.dump(doc, sys.stdout, indent=1, sort_keys=True)
print()
' "$BIN" "${VERSION:-$("$BIN" -version 2>/dev/null | tail -1 | awk '{print $2}')}" > "$OUT"
echo "SBOM: $OUT ($(grep -c '"purl"' "$OUT") entries)"
