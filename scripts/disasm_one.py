#!/usr/bin/env python3
"""Capstone real disassembly of one function by VA. Usage: disasm_one.py 0x141f45850"""
import os
import sys

import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_OP_IMM

TARGET = r"G:\workspace\SampleApp.v1.0.2-CBUILD\target_app_master.exe"
OUTDIR = r"G:\workspace\decomp-workspace\findings\disasm"
SHA = "e95020b2fa4a721db3df59fdecf75621730ac559d8835252f6c3b658d5a08993"
BASE = 0x140000000


def rva_to_off(pe, rva):
    for s in pe.sections:
        v = s.VirtualAddress
        if v <= rva < v + max(s.Misc_VirtualSize, s.SizeOfRawData):
            return s.PointerToRawData + (rva - v)
    raise ValueError(f"rva {hex(rva)} not in any section")


def main():
    va = int(sys.argv[1], 16) if len(sys.argv) > 1 else 0x141F45850
    rva = va - BASE
    pe = pefile.PE(TARGET, fast_load=True)
    data = open(TARGET, "rb").read()
    off = rva_to_off(pe, rva)

    # determine function end from functions.csv if available
    end_rva = None
    csvp = r"G:\workspace\decomp-workspace\findings\functions.csv"
    if os.path.exists(csvp):
        import csv
        with open(csvp, encoding="utf-8") as f:
            for row in csv.DictReader(f):
                if int(row["start_rva"], 16) == rva:
                    end_rva = int(row["end_rva"], 16)
                    break
    size = (end_rva - rva) if end_rva else 4096
    code = data[off:off + size]

    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    lines = [
        f"// SOURCE_EXE: {TARGET}",
        f"// SOURCE_SHA256: {SHA}",
        f"// SOURCE_RVA: {hex(rva)}",
        f"// FUNCTION_VA: {hex(va)}",
        f"// FUNCTION_SIZE: {size}",
        "// TOOL: capstone (real disassembly, NOT decompiled C)",
        "",
    ]
    n = 0
    for ins in md.disasm(code, va):
        opstr = ""
        for op in ins.operands:
            if op.type == CS_OP_IMM:
                opstr += f" ;imm={hex(op.imm)}"
        lines.append(f"{ins.address:016x}:  {ins.bytes.hex():<24s} {ins.mnemonic:8s} {ins.op_str}{opstr}")
        n += 1
    os.makedirs(OUTDIR, exist_ok=True)
    out = os.path.join(OUTDIR, f"{hex(va)}.asm")
    with open(out, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")
    print(f"VA={hex(va)} size={size} instructions={n} -> {out}")


if __name__ == "__main__":
    main()
