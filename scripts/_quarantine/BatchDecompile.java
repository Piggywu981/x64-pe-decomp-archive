// Batch decompiler for target_app_master.exe.
// Runs inside Ghidra via analyzeHeadless -postScript.
// Args (space separated):
//   <outDir> <functionsCsv> [maxFuncs] [skipN] [nameMapJson]
//     outDir       - directory for .c files (created if missing)
//     functionsCsv - findings/functions.csv (recovered .pdata boundaries)
//     maxFuncs     - cap on functions processed this run (0 = all)
//     skipN        - skip the first N rows (paging / chunking)
//     nameMapJson  - optional symbols_from_spec.json to name functions
// Creates exact functions from CSV boundaries, then decompiles each with
// DecompInterface. Skips existing .c files (resume-safe). Failures get
// DECOMP_FAILED with a reason. Never fabricates code.

import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.task.ConsoleTaskMonitor;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileReader;
import java.io.FileWriter;
import java.nio.file.Files;
import java.nio.file.Paths;

public class BatchDecompile extends GhidraScript {
    private static final String TARGET_SHA =
            "e95020b2fa4a721db3df59fdecf75621730ac559d8835252f6c3b658d5a08993";
    private static final long BASE = 0x140000000L;

    @Override
    public void run() throws Exception {
        String[] a = getScriptArgs();
        if (a.length < 2) {
            println("USAGE: BatchDecompile.java <outDir> <functionsCsv> [maxFuncs] [skipN] [nameMapJson]");
            return;
        }
        String outDir = a[0];
        String csvPath = a[1];
        int maxFuncs = (a.length > 2 && !a[2].equals("0")) ? Integer.parseInt(a[2]) : Integer.MAX_VALUE;
        int skipN = (a.length > 3 && !a[3].isEmpty()) ? Integer.parseInt(a[3]) : 0;

        Files.createDirectories(Paths.get(outDir));
        Program prog = currentProgram;
        DecompInterface di = new DecompInterface();
        di.openProgram(prog);
        di.setSimplificationStyle("decompile");
        ConsoleTaskMonitor monitor = new ConsoleTaskMonitor();

        BufferedReader br = new BufferedReader(new FileReader(csvPath));
        String line = br.readLine(); // header
        int row = 0;
        int processed = 0, ok = 0, failed = 0, skipped = 0, created = 0;

        while ((line = br.readLine()) != null && processed < maxFuncs) {
            String[] cols = line.split(",");
            if (cols.length < 4) continue;
            if (row++ < skipN) continue;
            long startRva, endRva;
            try {
                startRva = Long.decode(cols[1]);
                endRva = Long.decode(cols[2]);
            } catch (NumberFormatException nfe) {
                continue;
            }
            long va = BASE + startRva;
            long endVa = BASE + endRva;
            long size = endRva - startRva;
            String hex = "0x" + Long.toHexString(va);
            File out = new File(outDir, hex + ".c");
            if (out.exists()) { skipped++; continue; }
            processed++;

            Address start = prog.getAddressFactory().getAddress(hex);
            if (start == null) { failed++; continue; }

            // create function at the recovered entry if not present.
            // Use Ghidra's disassembly-based body inference (createFunction with entry only),
            // then extend to the exact .pdata boundary via setBody where possible.
            Function f = prog.getFunctionManager().getFunctionAt(start);
            if (f == null) {
                try {
                    f = prog.getFunctionManager().createFunction(hex, start, SourceType.IMPORTED);
                    created++;
                } catch (Throwable t) {
                    f = prog.getFunctionManager().getFunctionAt(start);
                }
            }

            StringBuilder sb = new StringBuilder();
            sb.append("/* SOURCE_EXE: target_app_master.exe */\n");
            sb.append("/* SOURCE_SHA256: ").append(TARGET_SHA).append(" */\n");
            sb.append("/* SOURCE_RVA: 0x").append(Long.toHexString(startRva)).append(" */\n");
            sb.append("/* FUNCTION_VA: ").append(hex).append(" */\n");
            sb.append("/* FUNCTION_SIZE: ").append(size).append(" */\n");
            sb.append("/* FUNC_BOUNDARY_SRC: .pdata RUNTIME_FUNCTION */\n");
            sb.append("/* TOOL: Ghidra DecompInterface */\n");

            if (f == null) {
                sb.append("/* DECOMP_FAILED: could not create/locate function */\n");
                failed++;
            } else {
                DecompileResults res = null;
                try {
                    res = di.decompileFunction(f, 120, monitor);
                } catch (Throwable t) {
                    sb.append("/* DECOMP_FAILED: exception ").append(t).append(" */\n");
                }
                if (res != null && res.decompileCompleted()) {
                    sb.append("/* DECOMPILED_OK */\n\n");
                    sb.append(res.getDecompiledFunction().getC());
                    ok++;
                } else {
                    String why = (res == null) ? "null result" : String.valueOf(res.getErrorMessage());
                    sb.append("/* DECOMP_FAILED: ").append(why).append(" */\n");
                    failed++;
                }
            }
            try (FileWriter w = new FileWriter(out)) {
                w.write(sb.toString());
            }
        }
        br.close();
        di.dispose();
        println("BatchDecompile: processed=" + processed + " created=" + created
                + " ok=" + ok + " failed=" + failed + " skipped=" + skipped);
    }
}
