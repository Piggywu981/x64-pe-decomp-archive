// Diagnostic: find which DecompileOptions fields the native decompiler accepts.
// Opens the program once per config, calls setOptions, reports accept/reject.
// Usage: ... -postScript TestOptions.java
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileOptions;
import ghidra.app.script.GhidraScript;

public class TestOptions extends GhidraScript {
    @Override
    public void run() throws Exception {
        String[] cfgs = {"default", "payload", "instructions", "jumptable", "all", "minimal"};
        for (String cfg : cfgs) {
            DecompInterface di = new DecompInterface();
            di.toggleCCode(true);
            boolean op;
            try { op = di.openProgram(currentProgram); }
            catch (Throwable t) { println("CFG " + cfg + " openProgram EXCEPTION " + t); continue; }
            if (!op) { println("CFG " + cfg + " openProgram FAILED lastMsg=" + di.getLastMessage()); continue; }
            DecompileOptions opts = new DecompileOptions();
            String applied = "";
            switch (cfg) {
                case "payload":
                    opts.setMaxPayloadMBytes(500); applied = "payload=500"; break;
                case "instructions":
                    opts.setMaxInstructions(1000000); applied = "instructions=1000000"; break;
                case "jumptable":
                    opts.setMaxJumpTableEntries(100000); applied = "jumptable=100000"; break;
                case "all":
                    opts.setMaxPayloadMBytes(500);
                    opts.setMaxInstructions(1000000);
                    opts.setMaxJumpTableEntries(100000);
                    applied = "payload=500,instructions=1000000,jumptable=100000"; break;
                case "minimal":
                    opts.setMaxPayloadMBytes(500); applied = "payload=500 only"; break;
                default:
                    applied = "(defaults)"; break;
            }
            boolean accepted = false;
            String err = "";
            try { accepted = di.setOptions(opts); }
            catch (Throwable t) { err = t.getClass().getSimpleName() + ":" + t.getMessage(); }
            println("CFG " + cfg + " accepted=" + accepted + " applied=[" + applied
                    + "] err=[" + err + "] lastMsg=[" + di.getLastMessage() + "]");
            di.dispose();
        }
        println("=== TESTOPTIONS DONE ===");
    }
}
