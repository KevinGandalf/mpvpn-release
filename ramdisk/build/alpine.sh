#!/bin/bash
# alpine.sh – is the image on the newest Alpine release and packages?
#
#   alpine.sh newest             newest stable branch, e.g. v3.25
#   alpine.sh compare FILE [BRANCH]
#                                compare a package list (packages.txt of an
#                                image: "name version") with the repositories
#                                of BRANCH (default: newest). Prints every
#                                package that differs.
#                                Exit 0 = all current, 10 = outdated, else error
#   alpine.sh diff OLD NEW       changed packages between two lists, one line
#
# Used by build-image.sh (an image with an outdated package is never
# finished) and by the daily check of the release workflow.
# Env: MIRROR, ARCH
set -euo pipefail

MIRROR="${MIRROR:-https://dl-cdn.alpinelinux.org/alpine}"
ARCH="${ARCH:-x86_64}"

die() { echo "alpine.sh: $*" >&2; exit 1; }

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

# release_of BRANCH: version of its newest final release; empty when the
# branch does not exist or has release candidates only. A network error is
# an error, not "does not exist".
release_of() {
    local code
    code=$(curl -sSL --retry 3 --max-time 60 -o "$TMP/rel.yaml" -w '%{http_code}' \
        "$MIRROR/$1/releases/$ARCH/latest-releases.yaml") || die "cannot reach $MIRROR"
    case "$code" in
    200) awk '/flavor: alpine-minirootfs/{f=1} f&&/version:/{print $2; exit}' "$TMP/rel.yaml" | grep -E '^[0-9]+\.[0-9]+\.[0-9]+$' || true ;;
    404) ;;
    *) die "$MIRROR/$1: HTTP $code" ;;
    esac
}

# latest-stable is a link on the mirror; should it lag behind a release, the
# next branch is found by its number.
newest() {
    local v next
    v=$(release_of latest-stable)
    [ -n "$v" ] || die "no release in $MIRROR/latest-stable"
    v=${v%.*}
    while next="${v%.*}.$((${v#*.} + 1))" && [ -n "$(release_of "v$next")" ]; do
        v=$next
    done
    echo "v$v"
}

compare() {
    local list="$1" branch="${2:-}" repo rc=0
    [ -s "$list" ] || die "no package list: $list"
    [ -n "$branch" ] || branch=$(newest)
    : >"$TMP/index"
    for repo in main community; do
        curl -fsSL --retry 3 --max-time 120 -o "$TMP/idx.tgz" "$MIRROR/$branch/$repo/$ARCH/APKINDEX.tar.gz" \
            || die "cannot read $MIRROR/$branch/$repo/$ARCH/APKINDEX.tar.gz"
        tar -xzOf "$TMP/idx.tgz" APKINDEX 2>/dev/null >"$TMP/raw" || die "broken index: $branch/$repo"
        awk '/^P:/{p=substr($0,3)} /^V:/{v=substr($0,3)} /^$/{if(p!="")print p, v; p=""} END{if(p!="")print p, v}' "$TMP/raw" >"$TMP/part"
        [ -s "$TMP/part" ] || die "empty index: $branch/$repo"
        cat "$TMP/part" >>"$TMP/index"
    done
    awk 'NR==FNR{have[$1" "$2]=1; ver[$1]=$2; next}
         NF==2 && !(($1" "$2) in have){print $1, $2, "->", ($1 in ver ? ver[$1] : "(gone)"); bad=1}
         END{exit bad ? 10 : 0}' "$TMP/index" "$list" || rc=$?
    return "$rc"
}

changes() {
    awk 'NR==FNR{old[$1]=$2; next}
         ($1 in old) && old[$1]!=$2{n++; if(n<=15) s=s (s==""?"":", ") $1 " " $2}
         END{if(n) print "Alpine packages updated (" n "): " s (n>15 ? ", …" : "")}' "$1" "$2"
}

case "${1:-}" in
newest) newest ;;
compare) [ $# -ge 2 ] || die "usage: alpine.sh compare FILE [BRANCH]"; compare "$2" "${3:-}" ;;
diff) [ $# -eq 3 ] || die "usage: alpine.sh diff OLD NEW"; changes "$2" "$3" ;;
*) sed -n '2,17p' "$0"; exit 2 ;;
esac
