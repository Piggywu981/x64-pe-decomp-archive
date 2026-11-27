#!/usr/bin/env python3
"""Compute coverage.json: how much of .text has a real artifact (disasm or decompiled C)."""
import glob
import json
import os

ROOT = r"G:\workspace\decomp-workspace"
INV = os.path.join(ROOT, "findings", "function_inventory.json")
CSVP = os.path.join(ROOT, "findings", "functions.csv")
OUT = os.path.join(ROOT, "findings", "coverage.json")
SHA = "e95020b2fa4a721db3df59fdecf75621730ac559d8835252f6c3b658d5a08993"

inv = json.load(open(INV, encoding="utf-8"))
text_size = inv["text_size"]

# map VA -> size from CSV
size_by_va = {}
import csv
with open(CSVP, encoding="utf-8") as f:
    for row in csv.DictReader(f):
        size_by_va[int(row["start_va"], 16)] = int(row["size"])


def cover_dir(pattern, field):
    total = 0
    count = 0
    ok = 0
    failed = 0
    for p in glob.glob(pattern):
        base = os.path.basename(p)
        stem = base.split(".")[0]
        try:
            va = int(stem, 16)
        except ValueError:
            continue
        sz = size_by_va.get(va, 0)
        total += sz
        count += 1
        txt = open(p, encoding="utf-8", errors="replace").read()
        if "DECOMP_FAILED" in txt:
            failed += 1
        else:
            ok += 1
    return count, ok, failed, total


dis_count, dis_ok, dis_failed, dis_bytes = cover_dir(
    os.path.join(ROOT, "findings", "disasm", "*.asm"), "disasm")
dec_count, dec_ok, dec_failed, dec_bytes = cover_dir(
    os.path.join(ROOT, "findings", "decompiled", "*.c"), "decompiled")

# unique bytes covered by either artifact (union, not sum)
# For now track separately; union computed from VA sets below.
dis_vas = set()
for p in glob.glob(os.path.join(ROOT, "findings", "disasm", "*.asm")):
    try: dis_vas.add(int(os.path.basename(p).split(".")[0], 16))
    except ValueError: pass
dec_vas = set()
for p in glob.glob(os.path.join(ROOT, "findings", "decompiled", "**", "*.c"), recursive=True):
    try: dec_vas.add(int(os.path.basename(p).split(".")[0], 16))
    except ValueError: pass
union_vas = dis_vas | dec_vas
union_bytes = sum(size_by_va.get(v, 0) for v in union_vas)

out = {
    "target_sha256": SHA,
    "text_size": text_size,
    "disasm": {"files": dis_count, "ok": dis_ok, "failed": dis_failed, "bytes": dis_bytes},
    "decompiled": {"files": dec_count, "ok": dec_ok, "failed": dec_failed, "bytes": dec_bytes},
    "union_functions": len(union_vas),
    "union_bytes": union_bytes,
    "coverage_pct": round(100.0 * union_bytes / text_size, 3),
    "decompiled_files": dec_count,
    "decompiled_ok": dec_ok,
    "decompiled_failed": dec_failed,
    "note": "disasm is capstone real disassembly; decompiled is Ghidra pseudo-C. union = bytes with any real artifact.",
}
json.dump(out, open(OUT, "w", encoding="utf-8"), indent=2)
print(json.dumps(out, indent=2))
