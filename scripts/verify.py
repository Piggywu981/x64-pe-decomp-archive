#!/usr/bin/env python3
"""Self-check for the decompilation effort. Called every round; appends logs/verify.log.

Fast by default: structural checks + deterministic SAMPLE of artifacts (no full scan).
Use `python verify.py --full` when idle for exhaustive per-file provenance check.
"""
import datetime
import json
import os
import glob
import sys
import random

ROOT = r"G:\workspace\decomp-workspace"
TARGET_SHA = "e95020b2fa4a721db3df59fdecf75621730ac559d8835252f6c3b658d5a08993"
EXPECTED_FUNCS = 299257
FULL = "--full" in sys.argv
SAMPLE_N = 200

errors = []
warns = []
stats = {}

# 1. function inventory intact
csv_path = os.path.join(ROOT, "findings", "functions.csv")
if not os.path.exists(csv_path):
    errors.append("functions.csv missing")
else:
    with open(csv_path, encoding="utf-8") as f:
        n = sum(1 for _ in f) - 1
    stats["function_rows"] = n
    if n != EXPECTED_FUNCS:
        errors.append(f"functions.csv rows={n}, expected {EXPECTED_FUNCS}")

# 2. artifact count via directory enumeration (fast)
decomp_dir = os.path.join(ROOT, "findings", "decompiled")
cfiles = glob.glob(os.path.join(decomp_dir, "*.c")) if os.path.isdir(decomp_dir) else []
stats["decompiled_files"] = len(cfiles)

# 3. provenance on a deterministic sample (or all with --full)
if FULL:
    sample = cfiles
else:
    rng = random.Random(20261126)
    sample = rng.sample(cfiles, min(SAMPLE_N, len(cfiles))) if cfiles else []
bad = []
for p in sample:
    with open(p, "r", encoding="utf-8", errors="replace") as f:
        head = f.read(1200)
    if TARGET_SHA not in head:
        bad.append("sha256: " + os.path.basename(p))
    if "SOURCE_RVA" not in head:
        bad.append("SOURCE_RVA: " + os.path.basename(p))
    if "FABRICATED" in head:
        bad.append("FABRICATED: " + os.path.basename(p))
stats["provenance_checked"] = len(sample)
if len(bad) > 20:
    errors.append(f"{len(bad)} sampled files failed provenance (first {bad[:3]})")
else:
    errors.extend(bad)

# 4. coverage.json consistency
cov_path = os.path.join(ROOT, "findings", "coverage.json")
if os.path.exists(cov_path):
    cov = json.load(open(cov_path, encoding="utf-8"))
    stats["coverage"] = cov.get("coverage_pct")
    # Batch workers may be actively writing, so a small drift is expected.
    drift = abs(cov.get("decompiled_files", len(cfiles)) - len(cfiles))
    stats["coverage_file_drift"] = drift
    if drift > 1000:
        warns.append(f"coverage.json decompiled_files differs by {drift} (>1000)")

# 5. progress log exists
prog = os.path.join(ROOT, "notes", "progress.md")
if not os.path.exists(prog) or "轮次" not in open(prog, encoding="utf-8").read():
    errors.append("progress.md missing or empty")

status = "PASS" if not errors else "FAIL"
line = {
    "time": datetime.datetime.now().astimezone().isoformat(),
    "status": status, "stats": stats, "errors": errors, "warnings": warns,
}
text = json.dumps(line, ensure_ascii=False)
print(text)
os.makedirs(os.path.join(ROOT, "logs"), exist_ok=True)
with open(os.path.join(ROOT, "logs", "verify.log"), "a", encoding="utf-8") as f:
    f.write(text + "\n")
