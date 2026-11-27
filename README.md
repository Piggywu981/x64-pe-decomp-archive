# x64 PE Decompilation Archive

An anonymized, archival snapshot of Ghidra headless decompilation output for a
large x64 Windows PE binary. This repository is a reverse-engineering research
corpus: it preserves decompiler output, the recovery method, and provenance
metadata so the analysis is reproducible and auditable. The original binary,
its trademarks, and any identifying product names are intentionally omitted.

## What is here

- `decompiled_vol_01.zip` … `decompiled_vol_NN.zip` — the decompiled C corpus,
  split into split volumes that stay under common per-file upload limits. Each
  volume is a plain ZIP (no compression) containing one `.c` file per recovered
  function, named by the function's virtual address in hex.
- `disasm_samples.zip` — a set of raw disassembly samples (`.asm`) for the
  largest functions.
- `metadata/` — recovery metadata:
  - `functions.csv.gz`, `functions_sorted.csv.gz`, `remaining.csv.gz` — the
    recovered function inventory (address, size, and processing status).
  - `function_inventory.json` — aggregate function-boundary statistics.
  - `coverage.json` — final coverage figures.
  - `strings_index.json` — indexed strings observed in the binary.
  - `symbols_from_spec.json` — named symbols recovered from a public platform
    interface specification, with source-line provenance.
- `notes/`, `logs/`, `evidence/`, `scripts/`, `research/` — the analysis
  notebook, run logs, evidence files, driver scripts, and research notes that
  document how the corpus was produced and verified.

## Provenance and method

Function boundaries were recovered from the PE exception directory (`.pdata`
`RUNTIME_FUNCTION` entries) rather than from heuristic analysis, giving exact
start/end addresses for roughly 300,000 functions. Each function was then
decompiled with Ghidra's `DecompInterface` in a headless, isolated project.
Every generated `.c` file carries a header recording the source SHA-256, the
source RVA, the function virtual address, and the function byte size, so any
file can be traced back to the exact bytes it came from. Functions that the
decompiler could not render are marked with an explicit failure marker rather
than being silently dropped or fabricated.

Large functions required special handling: the default decompiler response
buffer and timeout were insufficient, so a bounded-increase configuration and
an unbounded-timeout detached decompiler process were used to recover the
biggest functions. All such decisions and their measured outcomes are recorded
in `research/` and `notes/`.

## Verification

A verification pass confirmed the corpus is internally consistent: file counts,
coverage figures, and per-file provenance headers were checked against the
function inventory, with zero drift at the time of archival. Coverage of the
recovered function bytes exceeded 96%.

## Intent

This archive exists to support legitimate reverse-engineering research and
preservation of analysis output. No proprietary binaries, keys, or credentials
are included — only decompiler-derived text and the metadata needed to
interpret it.
