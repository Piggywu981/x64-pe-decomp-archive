#!/usr/bin/env python3
"""Recover exact x64 function boundaries from the .pdata exception table.

On AMD64 Windows/Target, .pdata is an array of RUNTIME_FUNCTION records:
    typedef struct _RUNTIME_FUNCTION {
        ULONG BeginAddress;      // RVA of function start
        ULONG EndAddress;        // RVA one past function end
        ULONG UnwindInfoAddress; // RVA of unwind data
    } RUNTIME_FUNCTION;  // 12 bytes, sorted by BeginAddress

This is ground truth from the linker, far more reliable than heuristic
function finding. Output: a CSV function inventory + size histogram, which
is the地基 for every later decompilation step.
"""
import csv
import json
import struct
import collections

import pefile

TARGET = r"G:\workspace\SampleApp.v1.0.2-CBUILD\target_app_master.exe"
OUTDIR = r"G:\workspace\decomp-workspace"


def main():
    pe = pefile.PE(TARGET, fast_load=True)
    data = open(TARGET, "rb").read()

    pdata = None
    text = None
    for s in pe.sections:
        name = s.Name.decode("utf8", "replace").rstrip("\x00")
        if name == ".pdata":
            pdata = (s.VirtualAddress, s.SizeOfRawData, s.PointerToRawData, s.Misc_VirtualSize)
        if name == ".text":
            text = (s.VirtualAddress, s.SizeOfRawData, s.PointerToRawData, s.Misc_VirtualSize)

    assert pdata and text, "missing .pdata/.text"
    p_va, p_rawsize, p_rawptr, p_vsize = pdata
    t_va, t_rawsize, t_rawptr, t_vsize = text

    blob = data[p_rawptr:p_rawptr + p_rawsize]
    n = len(blob) // 12
    funcs = []
    for i in range(n):
        begin, end, unwind = struct.unpack_from("<III", blob, i * 12)
        if begin == 0 or end <= begin:
            continue
        # sanity: function must live inside .text
        if not (t_va <= begin < t_va + t_vsize):
            continue
        funcs.append((begin, end, end - begin, unwind))

    funcs.sort()
    # dedupe identical starts (keep largest end)
    dedup = {}
    for begin, end, size, unwind in funcs:
        if begin not in dedup or end > dedup[begin][1]:
            dedup[begin] = (begin, end, size, unwind)
    funcs = sorted(dedup.values())

    csv_path = OUTDIR + r"\findings\functions.csv"
    with open(csv_path, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["index", "start_rva", "end_rva", "size", "unwind_rva", "start_va", "end_va"])
        for i, (begin, end, size, unwind) in enumerate(funcs):
            w.writerow([i, hex(begin), hex(end), size, hex(unwind),
                        hex(0x140000000 + begin), hex(0x140000000 + end)])

    sizes = [x[2] for x in funcs]
    total_bytes = sum(sizes)
    buckets = collections.Counter()
    for s in sizes:
        if s < 16: buckets["<16"] += 1
        elif s < 64: buckets["16-63"] += 1
        elif s < 256: buckets["64-255"] += 1
        elif s < 1024: buckets["256-1023"] += 1
        elif s < 4096: buckets["1K-4K"] += 1
        elif s < 16384: buckets["4K-16K"] += 1
        elif s < 65536: buckets["16K-64K"] += 1
        else: buckets[">=64K"] += 1

    largest = sorted(funcs, key=lambda x: -x[2])[:25]

    summary = {
        "pdata_records_raw": n,
        "functions_valid": len(funcs),
        "text_size": t_vsize,
        "code_bytes_covered": total_bytes,
        "coverage_pct": round(100.0 * total_bytes / t_vsize, 2),
        "size_histogram": dict(buckets),
        "largest_functions": [
            {"start_rva": hex(b), "end_rva": hex(e), "size": s, "start_va": hex(0x140000000 + b)}
            for b, e, s, u in largest
        ],
    }
    print(json.dumps(summary, indent=2))
    with open(OUTDIR + r"\findings\function_inventory.json", "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2)


if __name__ == "__main__":
    main()
