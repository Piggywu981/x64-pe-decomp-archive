#!/usr/bin/env python3
"""Build remaining.csv = functions with NO .c artifact yet (filesystem is authority).

Also counts DECOMP_FAILED files separately. Uses directory enumeration only
(no per-file open) so it is fast even with 100k+ artifacts.
Sorted by size descending so the next batch always eats the hardest first.
"""
import csv
import os

ROOT = r"G:\workspace\decomp-workspace"
FUNCS = os.path.join(ROOT, "findings", "functions.csv")
SORTED = os.path.join(ROOT, "findings", "decomp_batch", "functions_sorted.csv")
DECOMP = os.path.join(ROOT, "findings", "decompiled")
OUT = os.path.join(ROOT, "findings", "decomp_batch", "remaining.csv")

# Set of VAs that already have an artifact (filename = hex VA, no 0x)
have = set()
for name in os.listdir(DECOMP):
    if name.endswith(".c"):
        try:
            have.add(int(name[:-2], 16))
        except ValueError:
            pass

with open(FUNCS, encoding="utf-8") as f:
    rows = list(csv.DictReader(f))

remaining = [r for r in rows if int(r["start_va"], 16) not in have]
remaining.sort(key=lambda r: -int(r["size"]))

with open(OUT, "w", newline="", encoding="utf-8") as f:
    w = csv.DictWriter(f, fieldnames=rows[0].keys())
    w.writeheader()
    w.writerows(remaining)

print(f"total_functions={len(rows)} have_artifact={len(have)} remaining={len(remaining)}")
print(f"remaining bytes={sum(int(r['size']) for r in remaining)} -> {OUT}")
for r in remaining[:10]:
    print(f"  {r['start_va']} size={r['size']}")
