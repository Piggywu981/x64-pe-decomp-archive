// V2: attack the 8 hard functions with toggleSyntaxTree(false) (drops the
// largest payload component), 1024MB payload cap, unlimited instructions,
// fresh DecompInterface per function, 600s timeout. Verified options via
// TestOptions.java; strategy from findings/bigfunc_decompile_research.md.
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileOptions;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.decompiler.DecompiledFunction;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.listing.Function;
import ghidra.program.model.symbol.SourceType;

import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardCopyOption;

public class BigFunctionDecompileV2 extends GhidraScript {
    private static final String SHA =
            "e95020b2fa4a721db3df59fdecf75621730ac559d8835252f6c3b658d5a08993";
    private static final long BASE = 0x140000000L;
    private static final String[] VAS = {
        "141f45850", "141f128f0", "141f04cd0", "143685f40",
        "142ab3d70", "1432f00f0", "140ff0120", "14298b0e0"
    };
    private static final long[] SIZES = {
        129632L, 88196L, 56351L, 48990L,
        46353L, 45626L, 36117L, 22953L
    };
    private static final int TIMEOUT = 600;

    @Override
    public void run() throws Exception {
        String[] a = getScriptArgs();
        if (a.length < 1) { println("USAGE: BigFunctionDecompileV2.java <outDir>"); return; }
        Path outDir = Paths.get(a[0]);
        Files.createDirectories(outDir);

        for (int i = 0; i < VAS.length; i++) {
            String hexVa = VAS[i];
            long va = Long.parseLong(hexVa, 16);
            long size = SIZES[i];
            Path out = outDir.resolve(hexVa + ".c");   // overwrite DECOMP_FAILED so coverage/gate see it

            DecompInterface di = new DecompInterface();
            di.toggleCCode(true);
            di.toggleSyntaxTree(false);   // KEY: drop largest payload component
            if (!di.openProgram(currentProgram)) {
                printerr("openProgram FAILED " + di.getLastMessage());
                break;
            }
            DecompileOptions opts = new DecompileOptions();
            opts.setMaxPayloadMBytes(1024);
            opts.setMaxInstructions(Integer.MAX_VALUE);
            opts.setMaxJumpTableEntries(1 << 20);
            opts.setDefaultTimeout(TIMEOUT);
            boolean optOk = di.setOptions(opts);

            Address start = currentProgram.getAddressFactory().getAddress("0x" + hexVa);
            Address end = start.add(size);
            Function f = currentProgram.getFunctionManager().getFunctionAt(start);
            if (f == null) {
                try {
                    AddressSet body = new AddressSet(start, end.subtract(1));
                    f = currentProgram.getFunctionManager().createFunction(
                            "FUN_" + hexVa, start, body, SourceType.IMPORTED);
                } catch (Throwable t) {
                    f = currentProgram.getFunctionManager().getFunctionAt(start);
                }
            }
            String header = "/*\n"
                    + " * Source       : target_app_master.exe\n"
                    + " * Source SHA256: " + SHA + "\n"
                    + " * SOURCE_RVA   : 0x" + Long.toHexString(va - BASE) + "\n"
                    + " * FUNCTION_VA  : 0x" + hexVa + "\n"
                    + " * FUNCTION_SIZE: " + size + "\n"
                    + " * BOUNDARY_SRC : .pdata RUNTIME_FUNCTION\n"
                    + " * TOOL         : Ghidra 12.1.4 DecompInterface (V2: syntaxTree OFF, payload 1024MB)\n"
                    + " */\n\n";
            if (f == null) { writeFail(out, va, size, "could not create/locate function"); di.dispose(); continue; }

            long t0 = System.currentTimeMillis();
            DecompileResults res = null;
            String reason = null, ccode = null;
            try {
                res = di.decompileFunction(f, TIMEOUT, monitor);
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
            long secs = (System.currentTimeMillis() - t0) / 1000;
            if (reason == null) {
                writeAtomic(out, header + "/* DECOMPILED_OK */\n\n" + ccode + "\n");
                println("OK " + hexVa + " size=" + size + " Cbytes=" + ccode.length() + " secs=" + secs
                        + " optOk=" + optOk);
            } else {
                writeFail(out, va, size, reason);
                println("FAIL " + hexVa + " size=" + size + " secs=" + secs + " reason=" + reason);
            }
            di.dispose();
            if (monitor.isCancelled()) { println("cancelled"); break; }
        }
        println("=== BIGFUNC V2 DONE ===");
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
