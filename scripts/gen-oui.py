#!/usr/bin/env python3
"""gen-oui.py – builds internal/clients/oui.txt.gz (MAC prefix → vendor) from
the public IEEE registries: MA-L (24-bit), MA-M (28-bit), MA-S (36-bit).

    curl -so /tmp/oui.csv   https://standards-oui.ieee.org/oui/oui.csv
    curl -so /tmp/mam.csv   https://standards-oui.ieee.org/oui28/mam.csv
    curl -so /tmp/oui36.csv https://standards-oui.ieee.org/oui36/oui36.csv
    python3 scripts/gen-oui.py /tmp/oui.csv /tmp/mam.csv /tmp/oui36.csv

One line per prefix: "AABBCC[D[EF]]<TAB>Short vendor name", sorted. Names are
shortened (legal forms dropped) so the UI stays readable. MA-L blocks that
IEEE subdivided ("IEEE Registration Authority") are left out: the MA-M/MA-S
entries name the real owner."""
import csv, gzip, re, sys

srcs = sys.argv[1:] or ["/tmp/oui.csv", "/tmp/mam.csv", "/tmp/oui36.csv"]
legal = re.compile(r"[,.]?\s+(inc|incorporated|corp|corporation|co|company|ltd|limited|llc|l\.l\.c|gmbh|ag|s\.?a|s\.?p\.?a|b\.?v|n\.?v|oy|ab|as|a/s|kg|pte|pty|plc|srl|s\.r\.l|sas|sa de cv|co\.,? ?ltd|technology|technologies|electronics|international|holdings?|group)\.?$", re.I)

def short(name):
    n = " ".join(name.replace(" ", " ").split())
    for _ in range(4):
        m = legal.sub("", n).strip(" ,.")
        if m == n or not m:
            break
        n = m
    return n[:40]

rows = {}
for src in srcs:
    with open(src, newline="", encoding="utf-8", errors="replace") as f:
        for r in csv.DictReader(f):
            a = (r.get("Assignment") or "").strip().upper()
            name = short(r.get("Organization Name") or "")
            if re.fullmatch(r"[0-9A-F]{6}|[0-9A-F]{7}|[0-9A-F]{9}", a) and name and name != "IEEE Registration Authority":
                rows[a] = name
with gzip.GzipFile("internal/clients/oui.txt.gz", "wb", compresslevel=9, mtime=0) as out:
    for k in sorted(rows):
        out.write(f"{k}\t{rows[k]}\n".encode())
print(len(rows), "prefixes")
