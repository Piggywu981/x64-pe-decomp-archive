// V6: final assault on the last 2 pathological functions.
// Empirical complexity law from V5 (default + payload1024):
//   56351B -> 70s, 48990B -> 121s, 46353B -> 91s, 45626B -> 64s, 36117B -> 46s
//   roughly cubic; 88196B needs ~270-500s, 129632B needs ~850-1800s.
// Earlier 600s timeout on these two used payload500 (insufficient). V6 uses
// payload1024 (the proven-good config) with generous per-function timeout.
// Breakpoint resume: skip any VA whose full_<va>.c already says DECOMPILED_OK.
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

public class BigFunctionV6 extends GhidraScript {
    private static final String SHA =
            "e95020b2fa4a721db3df59fdecf75621730ac559d8835252f6c3b658d5a08993";
    private static final long BASE = 0x140000000L;
    private static final String[] VAS = { "141f128f0", "141f45850" };
    private static final long[] SIZES = { 88196L, 129632L };
    private static final int[] TIMEOUTS = { 900, 1800 };

    @Override
    public void run() throws Exception {
        String[] a = getScriptArgs();
        if (a.length < 1) { println("USAGE: BigFunctionV6.java <outDir>"); return; }
        Path outDir = Paths.get(a[0]);
        Files.createDirectories(outDir);

        for (int i = 0; i < VAS.length; i++) {
            String hexVa = VAS[i];
            long va = Long.parseLong(hexVa, 16);
            long size = SIZES[i];
            int timeout = TIMEOUTS[i];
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
            opts.setDefaultTimeout(timeout);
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
                    + " * TOOL         : Ghidra 12.1.4 DecompInterface (default style, syntaxTree ON, payload 1024MB, timeout " + timeout + "s)\n"
                    + " */\n\n";
            if (f == null) { writeFail(out, va, size, "no function"); di.dispose(); continue; }

            println("START " + hexVa + " size=" + size + " timeout=" + timeout);
            long t0 = System.currentTimeMillis();
            String reason = null, ccode = null;
            try {
                DecompileResults res = di.decompileFunction(f, timeout, monitor);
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
                writeFail(out, va, size, reason + " [default+payload1024 timeout" + timeout + "]");
                println("FAIL " + hexVa + " size=" + size + " secs=" + secs + " reason=" + reason);
            }
            di.dispose();
            if (monitor.isCancelled()) { println("cancelled"); break; }
        }
        println("=== BIGFUNC V6 DONE ===");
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
