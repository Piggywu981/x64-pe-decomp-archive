// Self-contained decompiler: does NOT depend on the slow auto-analysis.
// Reads recovered .pdata function boundaries, creates each function with an
// exact AddressSetView body (Ghidra disassembles the body on create), then
// runs DecompInterface. Verified API against Ghidra 12.1.4 jars via javap.
//
// Usage (args at END of command line):
//   -postScript SelfContainedDecompile.java <outDir> <functionsCsv> [maxFuncs] [skipN] [timeoutSec]
// timeoutSec defaults to 30; set higher (e.g. 180) for large functions.
// Args:
//   outDir      - where *.c land
//   functionsCsv- functions.csv or a size-sorted copy
//   maxFuncs    - cap (0 = all)
//   skipN       - skip first N data rows (paging)
//
// All writes go to outDir (must be inside decomp-workspace by operator rule).
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileOptions;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.decompiler.DecompiledFunction;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.listing.Function;
import ghidra.program.model.symbol.SourceType;

import java.io.BufferedReader;
import java.io.FileReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardCopyOption;

public class SelfContainedDecompile extends GhidraScript {
    private static final String SHA =
            "e95020b2fa4a721db3df59fdecf75621730ac559d8835252f6c3b658d5a08993";
    private static final long BASE = 0x140000000L;
    private static final int LOG_EVERY = 100;

    @Override
    public void run() throws Exception {
        String[] a = getScriptArgs();
        if (a.length < 2) {
            println("USAGE: SelfContainedDecompile.java <outDir> <functionsCsv> [maxFuncs] [skipN]");
            return;
        }
        Path outDir = Paths.get(a[0]);
        Files.createDirectories(outDir);
        String csv = a[1];
        int maxFuncs = (a.length > 2 && a[2].length() > 0 && !a[2].equals("0"))
                ? Integer.parseInt(a[2]) : Integer.MAX_VALUE;
        int skipN = (a.length > 3 && a[3].length() > 0) ? Integer.parseInt(a[3]) : 0;
        int timeoutSec = (a.length > 4 && a[4].length() > 0) ? Integer.parseInt(a[4]) : 30;

        DecompInterface di = new DecompInterface();
        // Use decompiler defaults. Custom DecompileOptions were rejected by the
        // native decompiler process ("Did not accept decompiler options").
        di.toggleCCode(true);
        println("DIAG lang=" + currentProgram.getLanguageID()
                + " supportsPcode=" + currentProgram.getLanguage().supportsPcode()
                + " cspec=" + currentProgram.getCompilerSpec().getClass().getName());
        boolean opened = false;
        try { opened = di.openProgram(currentProgram); }
        catch (Throwable t) { printerr("openProgram EXCEPTION: " + t); }
        if (!opened) {
            printerr("openProgram FAILED: lastMessage=" + di.getLastMessage());
            printerr("DIAG functionCount=" + currentProgram.getFunctionManager().getFunctionCount());
            return;
        }
        println("DIAG openProgram OK, functionCount=" + currentProgram.getFunctionManager().getFunctionCount());

        BufferedReader br = new BufferedReader(new FileReader(csv));
        br.readLine(); // header
        int row = 0, processed = 0, ok = 0, failed = 0, skipped = 0, created = 0;
        String line;
        while ((line = br.readLine()) != null && processed < maxFuncs) {
            String[] c = line.split(",");
            if (c.length < 4) continue;
            if (row++ < skipN) continue;
            long startRva, endRva;
            try { startRva = Long.decode(c[1]); endRva = Long.decode(c[2]); }
            catch (NumberFormatException e) { continue; }
            long va = BASE + startRva;
            long endVa = BASE + endRva;
            String hexVa = Long.toHexString(va);
            Path out = outDir.resolve(hexVa + ".c");
            if (Files.exists(out) && Files.size(out) > 0) {
                // Retry previously failed files (allows longer-timeout passes to
                // overwrite DECOMP_FAILED), but skip successful ones.
                String head = new String(Files.readAllBytes(out), 0,
                        (int) Math.min(Files.size(out), 600), StandardCharsets.UTF_8);
                if (head.indexOf("DECOMP_FAILED") < 0) { skipped++; continue; }
            }
            processed++;

            Address start = currentProgram.getAddressFactory().getAddress("0x" + hexVa);
            Address end = currentProgram.getAddressFactory().getAddress("0x" + Long.toHexString(endVa));
            if (start == null || end == null || end.getOffset() <= start.getOffset()) {
                writeFail(out, va, endRva - startRva, "bad address range"); failed++; continue;
            }

            Function f = currentProgram.getFunctionManager().getFunctionAt(start);
            if (f == null) {
                try {
                    AddressSet body = new AddressSet(start, end.subtract(1));
                    f = currentProgram.getFunctionManager().createFunction(
                            "FUN_" + hexVa, start, body, SourceType.IMPORTED);
                    created++;
                } catch (Throwable t) {
                    // overlap or invalid body: try function at entry anyway
                    f = currentProgram.getFunctionManager().getFunctionAt(start);
                }
            }

            long size = endRva - startRva;
            String header = "/*\n"
                    + " * Source       : target_app_master.exe\n"
                    + " * Source SHA256: " + SHA + "\n"
                    + " * SOURCE_RVA   : 0x" + Long.toHexString(startRva) + "\n"
                    + " * FUNCTION_VA  : 0x" + hexVa + "\n"
                    + " * FUNCTION_SIZE: " + size + "\n"
                    + " * BOUNDARY_SRC : .pdata RUNTIME_FUNCTION\n"
                    + " * TOOL         : Ghidra 12.1.4 DecompInterface (self-contained)\n"
                    + " */\n\n";

            if (f == null) { writeFail(out, va, size, "could not create/locate function"); failed++; }
            else {
                DecompileResults res = null;
                String reason = null, ccode = null;
                try {
                    res = di.decompileFunction(f, timeoutSec, monitor);
                    if (res != null && res.decompileCompleted()) {
                        DecompiledFunction df = res.getDecompiledFunction();
                        ccode = (df == null) ? null : df.getC();
                        if (ccode == null) reason = "getC()==null";
                    } else {
                        if (res == null) reason = "DecompileResults==null";
                        else {
                            reason = "decompileCompleted=false";
                            if (res.isTimedOut()) reason += "; TIMEOUT";
                            String em = res.getErrorMessage();
                            if (em != null && !em.isEmpty()) reason += "; " + em.replace('\n', ' ');
                        }
                    }
                } catch (Throwable t) {
                    reason = "EXCEPTION " + t.getClass().getName() + ": " + t.getMessage();
                }
                if (reason == null) { writeAtomic(out, header + "/* DECOMPILED_OK */\n\n" + ccode + "\n"); ok++; }
                else { writeFail(out, va, size, reason); failed++; }
            }
            if (processed % LOG_EVERY == 0) {
                println("progress: processed=" + processed + " created=" + created
                        + " ok=" + ok + " failed=" + failed + " skipped=" + skipped + " lastVA=0x" + hexVa);
            }
            if (monitor.isCancelled()) { println("cancelled"); break; }
        }
        br.close();
        di.dispose();
        println("=== DONE processed=" + processed + " created=" + created
                + " ok=" + ok + " failed=" + failed + " skipped=" + skipped + " ===");
    }

    private static void writeFail(Path out, long va, long size, String reason) throws Exception {
        String h = "/*\n * SOURCE_SHA256: " + SHA + "\n * SOURCE_RVA: 0x"
                + Long.toHexString(va - BASE) + "\n * FUNCTION_VA: 0x" + Long.toHexString(va)
                + "\n * FUNCTION_SIZE: " + size + "\n */\n";
        writeAtomic(out, h + "/* DECOMP_FAILED: " + reason.replace('\r',' ').replace('\n',' ') + " */\n");
    }
    private static void writeAtomic(Path out, String text) throws Exception {
        Path tmp = out.resolveSibling(out.getFileName().toString() + ".tmp");
        Files.write(tmp, text.getBytes(StandardCharsets.UTF_8));
        try { Files.move(tmp, out, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE); }
        catch (AtomicMoveNotSupportedException e) { Files.move(tmp, out, StandardCopyOption.REPLACE_EXISTING); }
    }
}
