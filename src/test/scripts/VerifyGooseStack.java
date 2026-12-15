// Check the installed analyzer after a headless auto-analysis run.
//@category Tests

import ghidra.app.plugin.core.analysis.AutoAnalysisManager;
import ghidra.app.script.GhidraScript;
import ghidra.framework.options.Options;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.*;

public class VerifyGooseStack extends GhidraScript {
    @Override
    protected void run() {
        var manager = AutoAnalysisManager.getAnalysisManager(currentProgram);
        Options options = currentProgram.getOptions(Program.ANALYSIS_PROPERTIES);
        if (manager.getAnalyzer("GooseStack") == null || !options.getBoolean("GooseStack", false)
                || options.getBoolean("Stack", true)) {
            throw new AssertionError("GooseStack was not selected");
        }
        int refs = 0;
        int locals = 0;
        for (Function f : currentProgram.getFunctionManager().getFunctions(true)) {
            for (Variable v : f.getLocalVariables()) {
                if (v.isStackVariable()) {
                    locals++;
                }
            }
            for (Instruction ins : currentProgram.getListing().getInstructions(f.getBody(), true)) {
                for (Reference ref : ins.getReferencesFrom()) {
                    if (ref instanceof StackReference && ref.getSource() == SourceType.ANALYSIS) {
                        refs++;
                    }
                }
            }
        }
        if (refs == 0 || locals == 0) {
            throw new AssertionError("No stack results");
        }
        println("PASS auto analysis refs=" + refs + " locals=" + locals);
    }
}
