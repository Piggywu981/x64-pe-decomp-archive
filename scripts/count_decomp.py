#!/usr/bin/env python3
"""Fast single-pass count of decompiled artifacts (avoids slow per-file PowerShell reads)."""
import glob
import os

OUT = r"G:\workspace\decomp-workspace\findings\decompiled"
files = glob.glob(os.path.join(OUT, "*.c"))
ok = fail = 0
for p in files:
    with open(p, encoding="utf-8", errors="replace") as f:
        head = f.read(600)
    if "DECOMPILED_OK" in head:
        ok += 1
    elif "DECOMP_FAILED" in head:
        fail += 1
total_mb = sum(os.path.getsize(p) for p in files) / (1024 * 1024)
print(f"total={len(files)} ok={ok} fail={fail} other={len(files)-ok-fail} sizeMB={total_mb:.1f}")
