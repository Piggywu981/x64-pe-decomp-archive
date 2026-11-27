// BatchDecompAllFunctions.java — Ghidra 12.1.4, Java 21
// Verified API against local Decompiler-src.zip by subagent ghidraplan.
// Usage (script args at END of command line):
//   -postScript BatchDecompAllFunctions.java <outDir> [startVA_hex|ALL] [endVA_hex_exclusive|ALL] [timeoutSec] [exePath|AUTO]
// VA not RVA; image base = 0x140000000.
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileOptions;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.decompiler.DecompiledFunction;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;

import java.io.BufferedInputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardCopyOption;
import java.security.MessageDigest;
import java.util.Locale;

public class BatchDecompAllFunctions extends GhidraScript {
    private static final int LOG_EVERY = 1000;
    private static final boolean RETRY_FAILED = false;

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length < 1) {
            println("Usage: -postScript BatchDecompAllFunctions.java <outDir> [startVA|ALL] [endVA|ALL] [timeoutSec] [exePath|AUTO]");
            return;
        }
        Path outDir = Paths.get(args[0]).toAbsolutePath().normalize();
        Files.createDirectories(outDir);
        long startVA = parseHex(args.length > 1 ? args[1] : "ALL", Long.MIN_VALUE);
        long endVA = parseHex(args.length > 2 ? args[2] : "ALL", Long.MAX_VALUE);
        int timeoutSec = 30;
        if (args.length > 3) { try { timeoutSec = Integer.parseInt(args[3].trim()); } catch (NumberFormatException ignore) {} }
        if (timeoutSec <= 0) timeoutSec = 30;
        String exePath = (args.length > 4 && !"AUTO".equalsIgnoreCase(args[4])) ? args[4] : currentProgram.getExecutablePath();
        String sha = sha256(exePath);

        println("=== BatchDecomp start ===");
        println("program   : " + currentProgram.getName());
        println("outDir    : " + outDir);
        println("VA range  : [" + hex(startVA) + ", " + hex(endVA) + ")");
        println("timeout   : " + timeoutSec + " s / function");
        println("source sha: " + sha);

        DecompInterface decomp = new DecompInterface();
        try {
            // Use decompiler defaults: custom DecompileOptions (setMaxWidth /
            // setDefaultTimeout) were rejected by the native process on this build
            // ("Did not accept decompiler options"). Per-function timeout is passed
            // directly to decompileFunction below instead.
            decomp.toggleCCode(true);
            if (!decomp.openProgram(currentProgram)) {
                printerr("DecompInterface.openProgram returned false");
                return;
            }
            FunctionIterator it = currentProgram.getFunctionManager().getFunctions(true);
            long totalInProgram = currentProgram.getFunctionManager().getFunctionCount();
            long seen = 0, inRange = 0, ok = 0, skipped = 0, failed = 0;

            while (it.hasNext()) {
                Function f = it.next();
                Address entry = f.getEntryPoint();
                long off = entry.getOffset();
                seen++;
                if (off < startVA || off >= endVA) continue;
                inRange++;
                String hexVa = Long.toHexString(off);
                Path out = outDir.resolve(hexVa + ".c");
                if (Files.exists(out) && Files.size(out) > 0) {
                    if (!RETRY_FAILED || !isFailedMarker(out)) { skipped++; continue; }
                }
                long size = 0L;
                try { if (f.getBody() != null) size = f.getBody().getNumAddresses(); } catch (Throwable ignore) {}
                String header = fileHeader(sha, off, size);
                String reason = null, c = null;
                try {
                    DecompileResults res = decomp.decompileFunction(f, timeoutSec, monitor);
                    if (res != null && res.decompileCompleted()) {
                        DecompiledFunction df = res.getDecompiledFunction();
                        c = (df == null) ? null : df.getC();
                        if (c == null) reason = "decompileCompleted=true but getC()==null";
                    } else reason = failureReason(res);
                } catch (Throwable t) {
                    reason = "EXCEPTION " + t.getClass().getName() + ": " + String.valueOf(t.getMessage());
                }
                if (reason == null) {
                    writeAtomic(out, header + c + System.lineSeparator());
                    ok++;
                } else {
                    writeAtomic(out, header + "/*\n * DECOMP_FAILED\n * Reason: " + oneLine(reason) + "\n */\n");
                    failed++;
                }
                if (inRange % LOG_EVERY == 0) {
                    println("progress: inRange=" + inRange + " ok=" + ok + " failed=" + failed
                            + " skipped=" + skipped + " lastVA=0x" + hexVa);
                }
                if (monitor.isCancelled()) { println("monitor cancelled"); break; }
            }
            println("=== BatchDecomp done ===");
            println("functions in program = " + totalInProgram);
            println("seen=" + seen + " inRange=" + inRange + " ok=" + ok + " failed=" + failed + " skipped=" + skipped);
        } finally {
            decomp.dispose();
        }
    }

    private static String fileHeader(String sha, long va, long size) {
        return "/*\n"
             + " * Source       : target_app_master.exe\n"
             + " * Source SHA256: " + sha + "\n"
             + " * Function VA  : 0x" + Long.toHexString(va) + "\n"
             + " * Function size: " + size + " bytes\n"
             + " * Generated by : BatchDecompAllFunctions (Ghidra 12.1.4 DecompInterface)\n"
             + " */\n\n";
    }
    private static String failureReason(DecompileResults r) {
        if (r == null) return "DecompileResults == null";
        StringBuilder sb = new StringBuilder("decompileCompleted=false");
        if (r.isTimedOut())    sb.append("; TIMEOUT");
        if (r.isCancelled())   sb.append("; CANCELLED");
        if (r.failedToStart()) sb.append("; FAILED_TO_START");
        if (!r.isValid())      sb.append("; INVALID");
        String msg = r.getErrorMessage();
        if (msg != null && !msg.isEmpty()) sb.append("; msg=").append(msg);
        return sb.toString();
    }
    private static String oneLine(String s) { return s == null ? "" : s.replace('\r', ' ').replace('\n', ' '); }
    private static long parseHex(String s, long def) {
        if (s == null) return def;
        String t = s.trim();
        if (t.isEmpty() || "ALL".equalsIgnoreCase(t)) return def;
        if (t.startsWith("0x") || t.startsWith("0X")) t = t.substring(2);
        try { return Long.parseUnsignedLong(t, 16); } catch (NumberFormatException e) { return def; }
    }
    private static String hex(long v) { return "0x" + Long.toHexString(v); }
    private String sha256(String exePath) throws Exception {
        Path p = null;
        try { p = Paths.get(exePath); } catch (Exception e) {}
        if (p != null && Files.isRegularFile(p)) {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            try (InputStream in = new BufferedInputStream(Files.newInputStream(p), 1 << 20)) {
                byte[] buf = new byte[1 << 20]; int n;
                while ((n = in.read(buf)) != -1) md.update(buf, 0, n);
            }
            byte[] d = md.digest();
            StringBuilder sb = new StringBuilder(64);
            for (byte b : d) sb.append(String.format(Locale.ROOT, "%02x", b & 0xff));
            return sb.toString();
        }
        String fb = currentProgram.getExecutableSHA256();
        return (fb == null || fb.isEmpty()) ? "UNKNOWN" : fb.toLowerCase(Locale.ROOT);
    }
    private static void writeAtomic(Path out, String text) throws Exception {
        Path tmp = out.resolveSibling(out.getFileName().toString() + ".tmp");
        Files.write(tmp, text.getBytes(StandardCharsets.UTF_8));
        try { Files.move(tmp, out, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE); }
        catch (AtomicMoveNotSupportedException e) { Files.move(tmp, out, StandardCopyOption.REPLACE_EXISTING); }
    }
    private static boolean isFailedMarker(Path p) throws Exception {
        byte[] b = Files.readAllBytes(p);
        int n = Math.min(b.length, 512);
        return new String(b, 0, n, StandardCharsets.UTF_8).contains("DECOMP_FAILED");
    }
}
