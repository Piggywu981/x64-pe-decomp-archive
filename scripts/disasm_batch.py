#!/usr/bin/env python3
"""Disassemble the N largest functions with capstone (real output, provenance tagged).

Usage: disasm_batch.py [N]   (default 50). Skips already-produced files.
"""
import csv
import json
import os
import sys

import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_OP_IMM

TARGET = r"G:\workspace\SampleApp.v1.0.2-CBUILD\target_app_master.exe"
OUTDIR = r"G:\workspace\decomp-workspace\findings\disasm"
CSVP = r"G:\workspace\decomp-workspace\findings\functions.csv"
SHA = "e95020b2fa4a721db3df59fdecf75621730ac559d8835252f6c3b658d5a08993"
BASE = 0x140000000


def rva_to_off(pe, rva):
    for s in pe.sections:
        v = s.VirtualAddress
        if v <= rva < v + max(s.Misc_VirtualSize, s.SizeOfRawData):
            return s.PointerToRawData + (rva - v)
    raise ValueError("rva not mapped")


def main():
    n = int(sys.argv[1]) if len(sys.argv) > 1 else 50
    pe = pefile.PE(TARGET, fast_load=True)
    data = open(TARGET, "rb").read()
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True

    with open(CSVP, encoding="utf-8") as f:
        rows = list(csv.DictReader(f))
    rows.sort(key=lambda r: -int(r["size"]))
    os.makedirs(OUTDIR, exist_ok=True)

    produced = 0
    skipped = 0
    total_insn = 0
    for r in rows[:n]:
        va = int(r["start_va"], 16)
        rva = int(r["start_rva"], 16)
        size = int(r["size"])
        out = os.path.join(OUTDIR, f"0x{va:x}.asm")
        if os.path.exists(out):
            skipped += 1
            continue
        code = data[rva_to_off(pe, rva): rva_to_off(pe, rva) + size]
        lines = [
            f"// SOURCE_EXE: {TARGET}",
            f"// SOURCE_SHA256: {SHA}",
            f"// SOURCE_RVA: {hex(rva)}",
            f"// FUNCTION_VA: {hex(va)}",
            f"// FUNCTION_SIZE: {size}",
            "// TOOL: capstone (real disassembly, NOT decompiled C)",
            "// RANK_BY_SIZE: top-50",
            "",
        ]
        cnt = 0
        for ins in md.disasm(code, va):
            imm = ""
            for op in ins.operands:
                if op.type == CS_OP_IMM:
                    imm = f" ;imm={hex(op.imm)}"
                    break
            lines.append(f"{ins.address:016x}:  {ins.bytes.hex():<24s} {ins.mnemonic:8s} {ins.op_str}{imm}")
            cnt += 1
        with open(out, "w", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n")
        produced += 1
        total_insn += cnt
    print(f"produced={produced} skipped={skipped} instructions={total_insn} targetN={n}")


if __name__ == "__main__":
    main()
