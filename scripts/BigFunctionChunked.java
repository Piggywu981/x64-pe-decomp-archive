// V3: attack the 8 hard functions with (1) normalize simplification style and
// (2) 8KB chunked fallback. Chunks are real Ghidra decompilation of exact byte
// ranges with full provenance headers. Strategy from findings/bigfunc_decompile_research.md C.
// Usage: ... -postScript BigFunctionChunked.java <outDir> [mode: full|chunk]
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileOptions;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.decompiler.DecompiledFunction;
import ghidra.app.script.GhidraScript;
import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.symbol.SourceType;

import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardCopyOption;
import java.security.MessageDigest;

public class BigFunctionChunked extends GhidraScript {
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
    private static final int CHUNK = 8192;

    @Override
    public void run() throws Exception {
        String[] a = getScriptArgs();
        if (a.length < 1) { println("USAGE: BigFunctionChunked.java <outDir>"); return; }
        Path outDir = Paths.get(a[0]);
        Files.createDirectories(outDir);

        for (int i = 0; i < VAS.length; i++) {
            String hexVa = VAS[i];
            long va = Long.parseLong(hexVa, 16);
            long size = SIZES[i];
            Address start = currentProgram.getAddressFactory().getAddress("0x" + hexVa);
            Address end = start.add(size);
            FunctionManager fm = currentProgram.getFunctionManager();
            Function orig = fm.getFunctionAt(start);
            AddressSetView oldBody = (orig != null) ? orig.getBody() : new AddressSet(start, end.subtract(1));
            String oldName = (orig != null) ? orig.getName() : "FUN_" + hexVa;

            // full-body SHA-256 for provenance
            byte[] bodyBytes = new byte[(int) oldBody.getNumAddresses()];
            currentProgram.getMemory().getBytes(oldBody.getMinAddress(), bodyBytes);
            String bodySha = toHex(MessageDigest.getInstance("SHA-256").digest(bodyBytes));

            // remove original to avoid AddressOverlapException during chunking
            if (orig != null) fm.removeFunction(orig);

            DecompInterface di = new DecompInterface();
            di.toggleCCode(true);
            di.toggleSyntaxTree(false);
            if (!di.openProgram(currentProgram)) { printerr("openProgram FAILED " + di.getLastMessage()); break; }
            DecompileOptions opts = new DecompileOptions();
            opts.setMaxPayloadMBytes(1024);
            opts.setMaxInstructions(Integer.MAX_VALUE);
            opts.setMaxJumpTableEntries(1 << 20);
            di.setOptions(opts);
            di.setSimplificationStyle("normalize");   // cheaper than full decompile

            int idx = 0, okChunks = 0, failChunks = 0;
            Address cur = oldBody.getMinAddress();
            Address last = oldBody.getMaxAddress();
            while (cur.compareTo(last) <= 0) {
                Address stop = cur.add(CHUNK - 1);
                if (stop.compareTo(last) > 0) stop = last;
                AddressSet chunkBody = new AddressSet(cur, stop);
                String tmpName = "CHUNK_" + hexVa + "_" + idx;
                boolean made = new CreateFunctionCmd(cur, tmpName, null, false, true, false)
                        .applyTo(currentProgram);
                Function tmp = fm.getFunctionAt(cur);
                if (tmp != null) tmp.setBody(chunkBody);
                String ccode = null, reason = null;
                if (tmp != null) {
                    DecompileResults res = null;
                    try {
                        res = di.decompileFunction(tmp, 120, monitor);
                        if (res != null && res.decompileCompleted()) {
                            DecompiledFunction df = res.getDecompiledFunction();
                            ccode = (df == null) ? null : df.getC();
                            if (ccode == null) reason = "getC()==null";
                        } else {
                            reason = (res == null) ? "results==null" : "incomplete";
                            if (res != null && res.isTimedOut()) reason += "; TIMEOUT";
                            if (res != null && res.getErrorMessage() != null)
                                reason += "; " + res.getErrorMessage().replace('\n',' ');
                        }
                    } catch (Throwable t) { reason = "EXCEPTION " + t; }
                } else { reason = "could not create chunk function made=" + made; }

                long rvaStart = cur.getOffset() - BASE;
                long rvaEnd = stop.getOffset() - BASE;
                String h = "/*\n"
                        + " * PROVENANCE (CHUNKED APPROXIMATION - cross-chunk CFG/dataflow LOST)\n"
                        + " * Source SHA256 : " + SHA + "\n"
                        + " * parent_va     : 0x" + hexVa + "\n"
                        + " * parent_rva    : 0x" + Long.toHexString(va - BASE) + "\n"
                        + " * parent_size   : " + size + "\n"
                        + " * parent_body_sha256: " + bodySha + "\n"
                        + " * chunk_index   : " + idx + "\n"
                        + " * chunk_va      : 0x" + cur + " - 0x" + stop + "\n"
                        + " * chunk_rva     : 0x" + Long.toHexString(rvaStart) + " - 0x" + Long.toHexString(rvaEnd) + "\n"
                        + " * tool          : Ghidra 12.1.4 DecompInterface (normalize, syntaxTree off)\n"
                        + " */\n\n";
                Path chunkOut = outDir.resolve("chunk_" + hexVa + "_" + idx + ".c");
                if (reason == null) {
                    writeAtomic(chunkOut, h + "/* DECOMPILED_OK */\n\n" + ccode + "\n");
                    okChunks++;
                } else {
                    writeAtomic(chunkOut, h + "/* DECOMP_FAILED: " + reason.replace('\r',' ').replace('\n',' ') + " */\n");
                    failChunks++;
                }
                if (tmp != null) fm.removeFunction(tmp);
                idx++;
                cur = stop.add(1);
                if (monitor.isCancelled()) break;
            }
            // restore original function
            try {
                Function restored = new CreateFunctionCmd(start, oldName, null, false, true, false)
                        .applyTo(currentProgram) ? fm.getFunctionAt(start) : null;
                if (restored != null) restored.setBody(oldBody);
            } catch (Throwable t) { println("restore WARN " + t); }
            di.dispose();
            println("CHUNKED " + hexVa + " size=" + size + " bodySha=" + bodySha
                    + " chunks=" + idx + " ok=" + okChunks + " failed=" + failChunks);
            if (monitor.isCancelled()) { println("cancelled"); break; }
        }
        println("=== BIGFUNC CHUNKED DONE ===");
    }

    private static String toHex(byte[] b) {
        StringBuilder sb = new StringBuilder();
        for (byte x : b) sb.append(String.format("%02x", x & 0xff));
        return sb.toString();
    }
    private static void writeAtomic(Path out, String text) throws Exception {
        Path tmp = out.resolveSibling(out.getFileName().toString() + ".tmp");
        Files.write(tmp, text.getBytes(StandardCharsets.UTF_8));
        try { Files.move(tmp, out, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE); }
        catch (AtomicMoveNotSupportedException e) { Files.move(tmp, out, StandardCopyOption.REPLACE_EXISTING); }
    }
}
