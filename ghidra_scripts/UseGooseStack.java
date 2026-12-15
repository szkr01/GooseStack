// Use GooseStack in place of Stack for the current program. Run before auto analysis.
//@category Analysis

import ghidra.app.plugin.core.analysis.AutoAnalysisManager;
import ghidra.app.script.GhidraScript;
import ghidra.framework.options.Options;
import ghidra.program.model.listing.Program;

public class UseGooseStack extends GhidraScript {
    @Override
    protected void run() {
        AutoAnalysisManager manager = AutoAnalysisManager.getAnalysisManager(currentProgram);
        var analyzer = manager.getAnalyzer("GooseStack");
        if (analyzer == null || !analyzer.canAnalyze(currentProgram)) {
            throw new IllegalStateException("GooseStack unavailable. Check the program, host platform " +
                "and native engine permissions. Analysis options have not been changed.");
        }
        Options options = currentProgram.getOptions(Program.ANALYSIS_PROPERTIES);
        if (!options.getBoolean("GooseStack", false)) {
            Options stack = options.getOptions("Stack");
            Options goose = options.getOptions("GooseStack");
            goose.setBoolean("Create Local Variables", stack.getBoolean("Create Local Variables", true));
            goose.setBoolean("Create Param Variables", stack.getBoolean("Create Param Variables", false));
            goose.setInt("Max Threads", stack.getInt("Max Threads", 2));
        }
        options.setBoolean("Stack", false);
        options.setBoolean("GooseStack", true);
        manager.initializeOptions();
        println("Enabled GooseStack and disabled Stack for " + currentProgram.getName());
    }
}
