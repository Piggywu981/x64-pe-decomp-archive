// preScript: disable slow analyzers for the 120MB image before analysis.
import ghidra.app.script.GhidraScript;

public class PrepAnalyze extends GhidraScript {
    @Override
    public void run() throws Exception {
        setAnalysisOption(currentProgram, "Decompiler Parameter ID", "false");
        setAnalysisOption(currentProgram, "PDB Universal", "false");
        println("PrepAnalyze: disabled Decompiler Parameter ID + PDB Universal");
    }
}
