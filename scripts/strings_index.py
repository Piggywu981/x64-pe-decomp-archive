#!/usr/bin/env python3
"""Extract ASCII + UTF-16LE strings from .rdata with their VA, for function naming."""
import json
import re
import struct

import pefile

TARGET = r"G:\workspace\SampleApp.v1.0.2-CBUILD\target_app_master.exe"
OUT = r"G:\workspace\decomp-workspace\findings\strings_index.json"
BASE = 0x140000000

MIN_LEN = 5


def main():
    pe = pefile.PE(TARGET, fast_load=True)
    data = open(TARGET, "rb").read()
    rdata = None
    for s in pe.sections:
        if s.Name.decode("utf8", "replace").rstrip("\x00") == ".rdata":
            rdata = (s.VirtualAddress, s.PointerToRawData, s.SizeOfRawData, s.Misc_VirtualSize)
    assert rdata
    rva, ptr, rawsize, vsize = rdata
    blob = data[ptr:ptr + rawsize]

    results = []
    # ASCII
    for m in re.finditer(rb"[\x20-\x7e]{%d,}" % MIN_LEN, blob):
        s = m.group().decode("ascii", "replace")
        results.append({"va": hex(BASE + rva + m.start()), "enc": "ascii", "s": s})
    # UTF-16LE
    for m in re.finditer(rb"(?:[\x20-\x7e]\x00){%d,}" % MIN_LEN, blob):
        raw = m.group()
        s = raw.decode("utf-16-le", "replace")
        results.append({"va": hex(BASE + rva + m.start()), "enc": "utf16", "s": s})

    # keyword buckets useful for RAGE engine naming
    keywords = ["rage", "RAGE", "gta", "GTA", "vendor", "vendor", "Vehicle", "Ped",
                "network", "Net", "script", "Script", "hash", "Hash", "assert", "Assert",
                "error", "Error", "fatal", "Fatal", "alloc", "Alloc", "renderer", "Render",
                "physics", "Physics", "audio", "Audio", "stream", "Stream", "entity", "Entity",
                "CNet", "CVehicle", "CPed", "rage::", "::"]
    hits = {}
    for kw in keywords:
        sel = [r for r in results if kw in r["s"]]
        hits[kw] = {"count": len(sel), "sample": sel[:20]}

    out = {"total_strings": len(results), "keyword_hits": hits, "all": results}
    with open(OUT, "w", encoding="utf-8") as f:
        json.dump(out, f, ensure_ascii=False)
    print(f"strings={len(results)} ascii_keyword_samples_saved")
    for kw in keywords:
        print(f"  {kw:12s} {hits[kw]['count']}")


if __name__ == "__main__":
    main()
