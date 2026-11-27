#!/usr/bin/env python3
"""Recon probe for the Target master executable. Read-only."""
import hashlib
import json
import os
import sys

import pefile

TARGET = r"G:\workspace\SampleApp.v1.0.2-CBUILD\target_app_master.exe"


def main():
    out = {}
    data = open(TARGET, "rb").read()
    out["size"] = len(data)
    out["md5"] = hashlib.md5(data).hexdigest()
    out["sha256"] = hashlib.sha256(data).hexdigest()

    pe = pefile.PE(TARGET, fast_load=False)
    machine = pe.FILE_HEADER.Machine
    out["machine"] = hex(machine)
    out["arch"] = {0x8664: "x64", 0x14C: "x86", 0xAA64: "arm64"}.get(machine, "?")
    out["section_count"] = pe.FILE_HEADER.NumberOfSections
    out["timestamp"] = pe.FILE_HEADER.TimeDateStamp
    out["entrypoint_rva"] = hex(pe.OPTIONAL_HEADER.AddressOfEntryPoint)
    out["imagebase"] = hex(pe.OPTIONAL_HEADER.ImageBase)
    out["subsystem"] = pe.OPTIONAL_HEADER.Subsystem
    out["dllchars"] = hex(pe.OPTIONAL_HEADER.DllCharacteristics)

    out["sections"] = []
    for s in pe.sections:
        out["sections"].append({
            "name": s.Name.decode("utf8", "replace").rstrip("\x00"),
            "vsize": s.Misc_VirtualSize,
            "vaddr": hex(s.VirtualAddress),
            "rawsize": s.SizeOfRawData,
            "rawptr": hex(s.PointerToRawData),
            "chars": hex(s.Characteristics),
        })

    out["directories"] = []
    for i, d in enumerate(pe.OPTIONAL_HEADER.DATA_DIRECTORY):
        if d.VirtualAddress or d.Size:
            out["directories"].append({
                "index": i,
                "name": str(pefile.DIRECTORY_ENTRY.get(i, "?")),
                "va": hex(d.VirtualAddress),
                "size": d.Size,
            })

    out["imports"] = []
    try:
        for e in pe.DIRECTORY_ENTRY_IMPORT:
            names = [imp.name.decode("utf8", "replace") for imp in e.imports if imp.name]
            out["imports"].append({
                "dll": e.dll.decode("utf8", "replace"),
                "count": len(e.imports),
                "sample": names[:15],
            })
    except Exception as ex:
        out["import_error"] = str(ex)

    try:
        out["export_count"] = len(pe.DIRECTORY_ENTRY_EXPORT.symbols)
    except Exception:
        out["export_count"] = 0

    out["debug"] = []
    try:
        for dbg in pe.DIRECTORY_ENTRY_DEBUG:
            out["debug"].append({
                "type": dbg.struct.Type,
                "pdb": getattr(dbg.entry, "PdbFileName", b""),
            })
    except Exception as ex:
        out["debug_error"] = str(ex)

    # Symbol table (COFF) if present
    out["symtab"] = None
    try:
        if pe.FILE_HEADER.PointerToSymbolTable:
            out["symtab"] = {
                "ptr": hex(pe.FILE_HEADER.PointerToSymbolTable),
                "count": pe.FILE_HEADER.NumberOfSymbols,
            }
    except Exception:
        pass

    text = json.dumps(out, indent=2, default=str, ensure_ascii=False)
    print(text)
    with open(r"G:\workspace\decomp-workspace\evidence\pe_probe.json", "w", encoding="utf-8") as f:
        f.write(text)


if __name__ == "__main__":
    main()
