#!/usr/bin/env python3
"""Build a CSV of functions whose .c exists but is DECOMP_FAILED (for long-timeout retry)."""
import csv
import glob
import os

FUNCS = r"G:\workspace\decomp-workspace\findings\functions.csv"
DECOMP = r"G:\workspace\decomp-workspace\findings\decompiled"
OUT = r"G:\workspace\decomp-workspace\findings\decomp_batch\retry_failed.csv"

rows = list(csv.DictReader(open(FUNCS, encoding="utf-8")))
by_va = {}
for r in rows:
    va = int(r["start_va"], 16)
    by_va[va] = r

fails = []
for p in glob.glob(os.path.join(DECOMP, "*.c")):
    va = int(os.path.basename(p)[:-2], 16)
    txt = open(p, encoding="utf-8", errors="replace").read()
    if "DECOMP_FAILED" in txt and va in by_va:
        fails.append(by_va[va])

fails.sort(key=lambda r: -int(r["size"]))
with open(OUT, "w", newline="", encoding="utf-8") as f:
    w = csv.DictWriter(f, fieldnames=rows[0].keys())
    w.writeheader()
    w.writerows(fails)
print(f"retry candidates = {len(fails)} -> {OUT}")
for r in fails[:20]:
    print(f"  {r['start_va']} size={r['size']}")
