// V7: timeout=0 = UNLIMITED wait (Ghidra source proof: getTimeoutMs(0) returns -1,
// GTimer schedules nothing). All prior runs used finite 180/300/600/900/1800s;
// each timeout disposes the native decompiler process (cold restart every time).
// This is the ONLY untried parameter and the strongest route for the 2 remaining
// pathological functions. default style + payload1024 (proven config) + timeout 0.
// Breakpoint resume: skip VA whose full_<va>.c already says DECOMPILED_OK.
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileOptions;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.decompiler.DecompiledFunction;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.symbol.SourceType;

import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardCopyOption;

public class BigFunctionV7 extends GhidraScript {
    private static final String SHA =
            "e95020b2fa4a721db3df59fdecf75621730ac559d8835252f6c3b658d5a08993";
    private static final long BASE = 0x140000000L;
    private static final String[] VAS = { "141f128f0", "141f45850" };
    private static final long[] SIZES = { 88196L, 129632L };

    @Override
    public void run() throws Exception {
        String[] a = getScriptArgs();
        if (a.length < 1) { println("USAGE: BigFunctionV7.java <outDir> [onlyVa]"); return; }
        Path outDir = Paths.get(a[0]);
        Files.createDirectories(outDir);
        String onlyVa = a.length > 1 ? a[1] : null;

        for (int i = 0; i < VAS.length; i++) {
            String hexVa = VAS[i];
            if (onlyVa != null && !onlyVa.equals(hexVa)) continue;
            long va = Long.parseLong(hexVa, 16);
            long size = SIZES[i];
            Path out = outDir.resolve("full_" + hexVa + ".c");
            if (Files.exists(out)) {
                String prior = new String(Files.readAllBytes(out), StandardCharsets.UTF_8);
                if (prior.contains("DECOMPILED_OK")) { println("SKIP already OK " + hexVa); continue; }
            }

            DecompInterface di = new DecompInterface();
            di.toggleCCode(true);
            di.toggleSyntaxTree(true);
            boolean styleOk = di.setSimplificationStyle("decompile"); // BEFORE openProgram
            if (!di.openProgram(currentProgram)) {
                printerr("openProgram FAILED " + di.getLastMessage());
                di.dispose();
                continue;
            }
            DecompileOptions opts = new DecompileOptions();
            opts.setMaxPayloadMBytes(1024);
            opts.setMaxInstructions(Integer.MAX_VALUE);
            opts.setMaxJumpTableEntries(1 << 20);
            opts.setDefaultTimeout(0);   // unlimited
            boolean optOk = di.setOptions(opts);

            Address start = currentProgram.getAddressFactory().getAddress("0x" + hexVa);
            Address end = start.add(size);
            FunctionManager fm = currentProgram.getFunctionManager();
            Function f = fm.getFunctionAt(start);
            if (f == null) {
                try { f = fm.createFunction("FUN_" + hexVa, start, new AddressSet(start, end.subtract(1)), SourceType.IMPORTED); }
                catch (Throwable t) { f = fm.getFunctionAt(start); }
            }
            String header = "/*\n"
                    + " * Source       : target_app_master.exe\n"
                    + " * Source SHA256: " + SHA + "\n"
                    + " * SOURCE_RVA   : 0x" + Long.toHexString(va - BASE) + "\n"
                    + " * FUNCTION_VA  : 0x" + hexVa + "\n"
                    + " * FUNCTION_SIZE: " + size + "\n"
                    + " * BOUNDARY_SRC : .pdata RUNTIME_FUNCTION\n"
                    + " * TOOL         : Ghidra 12.1.4 DecompInterface (default style, syntaxTree ON, payload 1024MB, timeout 0=UNLIMITED)\n"
                    + " */\n\n";
            if (f == null) { writeFail(out, va, size, "no function"); di.dispose(); continue; }

            println("START " + hexVa + " size=" + size + " timeout=0 UNLIMITED");
            long t0 = System.currentTimeMillis();
            String reason = null, ccode = null;
            try {
                DecompileResults res = di.decompileFunction(f, 0, monitor); // 0 = unlimited
                if (res != null && res.decompileCompleted()) {
                    DecompiledFunction df = res.getDecompiledFunction();
                    ccode = (df == null) ? null : df.getC();
                    if (ccode == null) reason = "getC()==null";
                } else {
                    reason = (res == null) ? "results==null" : "incomplete";
                    if (res != null && res.isTimedOut()) reason += "; TIMEOUT";
                    if (res != null && res.getErrorMessage() != null)
                        reason += "; " + res.getErrorMessage().replace('\n', ' ');
                }
            } catch (Throwable t) { reason = "EXCEPTION " + t; }
            long secs = (System.currentTimeMillis() - t0) / 1000;
            if (reason == null) {
                writeAtomic(out, header + "/* DECOMPILED_OK */\n\n" + ccode + "\n");
                println("OK " + hexVa + " size=" + size + " Cbytes=" + ccode.length()
                        + " secs=" + secs + " styleOk=" + styleOk + " optOk=" + optOk);
            } else {
                writeFail(out, va, size, reason + " [timeout0]");
                println("FAIL " + hexVa + " size=" + size + " secs=" + secs + " reason=" + reason);
            }
            di.dispose();
            if (monitor.isCancelled()) { println("cancelled"); break; }
        }
        println("=== BIGFUNC V7 DONE ===");
    }

    private static void writeFail(Path out, long va, long size, String reason) throws Exception {
        String h = "/*\n * SOURCE_SHA256: " + SHA + "\n * SOURCE_RVA: 0x"
                + Long.toHexString(va - BASE) + "\n * FUNCTION_VA: 0x" + Long.toHexString(va)
                + "\n * FUNCTION_SIZE: " + size + "\n */\n";
        writeAtomic(out, h + "/* DECOMP_FAILED: " + reason.replace('\r', ' ').replace('\n', ' ') + " */\n");
    }
    private static void writeAtomic(Path out, String text) throws Exception {
        Path tmp = out.resolveSibling(out.getFileName().toString() + ".tmp");
        Files.write(tmp, text.getBytes(StandardCharsets.UTF_8));
        try { Files.move(tmp, out, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE); }
        catch (AtomicMoveNotSupportedException e) { Files.move(tmp, out, StandardCopyOption.REPLACE_EXISTING); }
    }
}
