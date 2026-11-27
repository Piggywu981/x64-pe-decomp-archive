#!/usr/bin/env python3
"""Extract named functions from the public Console Platform Interface Spec into a symbol table.

Only extracts names the spec explicitly ties to an address. Every entry records
its source line so provenance is auditable. No invented symbols.
"""
import json
import re

SRC = r"G:\workspace\decomp-workspace\evidence\console_platform_interface_spec.md"
OUT = r"G:\workspace\decomp-workspace\findings\symbols_from_spec.json"
BASE = 0x140000000

lines = open(SRC, encoding="utf-8").read().splitlines()

symbols = {}  # va -> {name, evidence_line}
data_symbols = {}
pat_head = re.compile(r"`([^`\n]{2,60})`\s*@\s*`(0x14[0-9A-Fa-f]{6,})`")
pat_table = re.compile(r"^\|\s*`(0x14[0-9A-Fa-f]{6,})`\s*\|\s*`([^`\n]{2,60})`\s*\|")
pat_boot = re.compile(r"\b([A-Za-z_?][\w?~:@]*)\s+(0x14[0-9A-Fa-f]{6,})\b")
IDENT = re.compile(r"[A-Za-z_?][A-Za-z0-9_?@~$]*")
STOP = {"at", "in", "on", "to", "of", "and", "or", "if", "by", "as", "for", "into",
        "from", "with", "the", "a", "an", "is", "call", "calls", "jump", "jumps",
        "store", "stores", "load", "loads", "result", "value", "source", "key",
        "path", "code", "byte", "word", "bits", "low", "high", "next", "then",
        "when", "where", "each", "line", "name", "slot", "entry", "target", "data",
        "byte_", "dword_", "qword_", "unk_", "off_"}


def add(name, addr_s, lineno, kind):
    try:
        va = int(addr_s, 16)
    except ValueError:
        return
    if not (BASE <= va < BASE + 0xB070000):
        return
    name = name.strip().strip("`")
    if not name or len(name) > 60 or not IDENT.fullmatch(name):
        return
    if name.lower() in STOP or name.split("_")[0].lower() in STOP:
        return
    if re.match(r"^(qword_|dword_|word_|byte_|unk_|off_|float_|stru_)", name):
        data_symbols[va] = {"name": name, "line": lineno + 1}
        return
    if va not in symbols or len(name) < len(symbols[va]["name"]):
        symbols[va] = {"name": name, "line": lineno + 1, "kind": kind}


for i, line in enumerate(lines):
    for m in pat_head.finditer(line):
        add(m.group(1), m.group(2), i, "head")
    for m in pat_table.finditer(line):
        add(m.group(2), m.group(1), i, "table")
    if line.strip().startswith(("__scrt", "WinMain", "├", "└")) or "call " in line:
        for m in pat_boot.finditer(line):
            add(m.group(1), m.group(2), i, "boot")

out = {
    "source": SRC,
    "source_note": "public Console Platform Interface Specification; names tied to addresses by DEC/XREF/DATA evidence",
    "symbol_count": len(symbols),
    "data_symbol_count": len(data_symbols),
    "symbols": [
        {"va": hex(va), "rva": hex(va - BASE), "name": v["name"],
         "kind": v["kind"], "spec_line": v["line"]}
        for va, v in sorted(symbols.items())
    ],
    "data_symbols": [
        {"va": hex(va), "name": v["name"], "spec_line": v["line"]}
        for va, v in sorted(data_symbols.items())
    ],
}
json.dump(out, open(OUT, "w", encoding="utf-8"), indent=2, ensure_ascii=False)
print(f"Extracted {len(symbols)} named functions + {len(data_symbols)} data symbols -> {OUT}")
for s in out["symbols"][:30]:
    print(f"  {s['va']:>14s}  {s['name']}")
