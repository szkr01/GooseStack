package goosestack;

import java.io.File;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.*;

import ghidra.GhidraApplicationLayout;
import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.cmd.function.CallDepthChangeInfo;
import ghidra.app.plugin.core.analysis.AutoAnalysisManager;
import ghidra.app.plugin.core.function.StackVariableAnalyzer;
import ghidra.app.services.Analyzer;
import ghidra.app.script.GhidraScriptUtil;
import ghidra.app.util.importer.MessageLog;
import ghidra.app.util.importer.ProgramLoader;
import ghidra.base.project.GhidraProject;
import ghidra.framework.Application;
import ghidra.framework.HeadlessGhidraApplicationConfiguration;
import ghidra.framework.options.Options;
import ghidra.program.database.ProgramBuilder;
import ghidra.program.database.SpecExtension;
import ghidra.program.model.address.*;
import ghidra.program.model.data.*;
import ghidra.program.model.lang.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.pcode.*;
import ghidra.program.model.symbol.*;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;
import ghidra.util.task.TaskMonitorAdapter;

/** Real Ghidra DB, stock analyzer and exported extension. Every trial rolls back to one checkpoint. */
public final class CompareStack {
    private static final TaskMonitor MONITOR = new TaskMonitorAdapter(true);

    private static long minDepthPacketBytes;

    public static void main(String[] args) throws Exception {
        minDepthPacketBytes = args.length > 10 ? Long.parseLong(args[10]) : 0;
        require(minDepthPacketBytes >= 0 && minDepthPacketBytes <= Packet.MAX_BYTES &&
            (minDepthPacketBytes == 0 || (!args[1].isEmpty() && Boolean.parseBoolean(args[5]))),
            "A packet-size assertion requires a binary and depth comparison");
        Application.initializeApplication(new GhidraApplicationLayout(new File(args[0])),
            new HeadlessGhidraApplicationConfiguration());
        int workers = Integer.parseInt(args[3]);
        require(workers >= 1 && workers <= 64, "Expected 1 to 64 workers");
        require(Integer.parseInt(args[4]) >= 0 && Integer.parseInt(args[4]) < 4,
            "Flags must be 0 (references), 1 (locals), 2 (params), or 3 (both)");
        if (args[1].isEmpty()) {
            fixtures(ProgramBuilder._X64, "windows", workers, new String[] {
                "554889e54883ec2048894df8488b45f8488d55f8488b45204883c4205dc3",
                "4883ec2848894c2410488b4424104883c428c3",
                "4883ec2885c97406894c2410eb04895424108b4424104883c428c3",
                "4883ec38488d4424204889442410488b542410890a4883c438c3",
                "4883ec28894c241066895424128b4424104883c428c3",
                "4883ec2848894c241048837c24100075f34883c428c3",
                "4883ec28e8f7000000894424184883c428c3",
                "488b442408c3",
                "48894424f8488b4424f8c3",
                "48894424e8488b4424e8c3",
                "4883ec284883e4f048894c2410488b442410c3",
                "488b842400080000488b842401080000488b84240000ffff488b8424fffffeffc3",
                "4883ec2848894c2410c644241301488b4424104883c428c3",
                "4883ec28488d44241048894424088b004883c428c3",
                "4883ec2848894c2410488b4424104883c428c3",
                // Stack pointer saved through another register-relative address space.
                "4883ec28488d442410488941084889ca488b520889024883c428c3",
                // A wide access starts in the middle of an earlier vector store.
                "4883ec400f11442410488944242089442428483b44241c483b4424244883c440c3",
                // A wide zero product contributes the index of a stack address.
                "4883ec28b80500000031c948f7e1488d44941089084883c428c3",
                // SymbolicPropogator stops on a long stream of identical instructions.
                "4883ec2889442410" + "90".repeat(112) + "894424184883c428c3",
                // A slot spanning offset 0 is rejected immediately, before the next access.
                "488b4424fc8b4424fcc3",
                "8b4424fc488b4424fcc3",
                // Existing, unreferenced undefined types are not necessarily undefined1.
                "48894424e8c3",
                // 102 identical instructions are allowed; compare the first rejected one too.
                "4883ec28" + "90".repeat(102) + "894424184883c428c3",
                "4883ec28" + "90".repeat(103) + "894424184883c428c3",
                "4883ec28" + "b001b002".repeat(54) + "894424184883c428c3",
                // Concrete addresses: register-addressed writes must alias fixed RAM reads.
                "48c7c100400000488921488b018950f8c3",
                "48c7c100400000488921488b0425004000008950f8c3",
                "48c7c1004000004889242500400000488b018950f8c3",
                // Suspect constants are not readable through narrower subregisters.
                "4883ec2831db4883c3014889de83e6018b4cb4104883c428c3",
                // The same aliasing is required for an unaligned access across a page.
                "48c7c1fc4f000048892425fc4f0000488b018950f8c3",
                // VarnodeContext folds both halves of a 16-byte register into a Java long.
                // Reload both lanes, add them, and use the sum as a stack displacement.
                "b80100000066480f6ec0b80200000066480f6ec8660f6cc10f114424d0" +
                    "488b4c24d0488b5424d84801d14889e24801ca8b42e8c3",
                // A zero byte of a nonzero read-only word is still not a known value.
                "488b042500600000b9016000000fb6014889e24829c28b42f8c3",
                // An incomplete transient write must not be blended into initial RAM.
                "b908600000c601028b0425086000004889e24829c28b42f8c3",
                // A complete write of zero is distinct from zero-initialized memory.
                "b901600000c601000fb6014889e24829c28b42f8c3",
                // Fixed compiler userop injections may change the caller's stack.
                "4883ec200f318b4424104883c430c3",
                // Allocate pages in 0x4000, 0x6000, 0x5000 order, then cross the gap.
                "8b0c25004000008b0c250060000048c7c1fc4f000048892425fc4f0000488b018950f8c3",
                // A byte from a calculated read-only address changes a stack reference.
                "b9f05f00004883c1100fb611488d04948948f8c3",
                // The generated RDPMC input is known only after a calculated read of read-only RAM.
                "4883ec20b9fc5f000083c10c8b0983c1070f338b4424104883c430c3",
                "4883ec200f338b4424104883c430c3",
                // Previously declared outlying slots and stack-reference offsets.
                "48894424e8c3",
                "48894424e8c3",
                // The same fixup through a computed internal and external target.
                "4883ec28b900170000ffd1894424184883c428c3",
                "4883ec28ff1506060000894424184883c428c3",
                // A suspect zero OR mask must not yield a trusted stack index.
                "4883ec4031db83cbff895c24184863442418488d4c84288b014883c440c3",
                // Stock still treats a reconstructed byte as unsigned in a signed comparison.
                "4883ec40c644241080807c2410007807488d4c2418eb05488d4c24288b014883c440c3",
                // A regular recursive call still applies its ABI rather than entering an inline scope.
                "85c974104883ec28ffc9e8f1ffffff4883c428c38b442408c3",
                // These call targets gain different upon-return payloads in injectionComparison.
                "4883ec20b800110000ffd08b5424084883c420c3",
                "4883ec20b8001000000500020000ffd08b5424084883c420c3"
            });
            fixtures(ProgramBuilder._X86, "windows", workers, new String[] {
                "5589e583ec108b45088945fc8b45fcc9c3",
                "83ec10894c24048b44240483c410c3",
                "5589e583ec108b450c8945f88d45f8c9c20800",
                "83ec10e8f80000008944240483c410c3",
                "8b442404c20400",
                "c705004000000014000083ec106a07ff15004000008944240883c410c3",
                "83ec106a07ff15104000008944240883c410c3",
                "83ec10ffd08944240883c410c3",
                "83ec10894c24048b44240483c410c3",
                // The same imported function as sample6, via a register-based table lookup.
                "b91040000083ec106a07ff118944240883c410c3",
                // sample10 -> sample3 -> sample4; mark the last two inline below.
                "83ec10e8f8f8ffff8944240883c410c3",
                // sample11 calls the inlined sample4 through a known register value.
                "b80014000083ec10ffd08944240883c410c3"
            });
            fixtures("x86:LE:16:Real Mode", null, workers, new String[] {
                "5589e583ec088946fc8b46fc89ec5dc3",
                "5589e58946fe8b46fe5dc3"
            });
            fixtures("x86:LE:16:Protected Mode", null, workers, new String[] {
                "5589e583ec088946fc8b46fc89ec5dc3"
            });
            fixtures(ProgramBuilder._AARCH64, null, workers, new String[] {
                "ff8300d1e00b00f9e10b40f9ff830091c0035fd6",
                "fd7bbea9fd030091e00f00f9e10f40f9fd7bc2a8c0035fd6"
            });
            fixtures(ProgramBuilder._ARM, null, workers, new String[] {
                "00482de90db0a0e110d04de204008de504009de510d08de20088bde8"
            });
            fixtures(ProgramBuilder._MIPS, null, workers, new String[] {
                "27bdffe0afa400108fa2001003e0000827bd0020",
                // Unconditional branch owns a store in its delay slot.
                "27bdffe010000003afa40010afa50014afa600188fa2001003e0000827bd0020",
                // Both arms share the store in a conditional branch's delay slot.
                "27bdffe010800003afa50010afa6000c8fa7000c8fa2001003e0000827bd0020",
                // A call runs its delay slot before applying the callee's effects.
                "27bdffe0afbf001c0c000400afa400108fa200108fbf001c03e0000827bd0020",
                // A branch-likely skips its delay slot on the fallthrough path.
                "27bdffe050800003afa50010afa6000c8fa7000c8fa2001003e0000827bd0020",
                // The return's decoded delay slot lies outside the function body.
                "27bdffe0afa400108fa2001003e0000827bd0020"
            });
            symbolicAddressComparison(workers);
            detachedDelayComparison(workers);
            fixtures(ProgramBuilder._PPC_32, null, workers, new String[] {
                "9421ffe09061000880610008382100204e800020"
            });
            fixtures(ProgramBuilder._PPC_64, null, workers, new String[] {
                "4e800020",
                "9421ffe0384100084bfffef9e841002890620000382100204e800020",
                // The same ABI payload after known and unknown computed calls.
                "9421ffe0398010007d8903a64e800421e8410028382100204e800020",
                "9421ffe07d8903a64e800421e8410028382100204e800020",
                // A target with a calling convention that has no return injection.
                "9421ffe0398014007d8903a64e800421e8410028382100204e800020",
                "4e800020"
            });
            overlayComparison(workers);
            crossSpaceInlineComparison(workers);
            mappedRegisterComparison(workers);
        }
        else {
            GhidraScriptUtil.acquireBundleHostReference();
            try {
                benchmark(new File(args[1]), Integer.parseInt(args[2]), workers,
                    Integer.parseInt(args[4]), Boolean.parseBoolean(args[5]),
                    args.length > 6 && !args[6].isBlank() ? Set.of(args[6].split(",")) : Set.of(),
                    args.length > 7 && Boolean.parseBoolean(args[7]),
                    args.length > 8 && !args[8].isBlank() ? new File(args[8]) : null,
                    args.length > 9 && Boolean.parseBoolean(args[9]));
            }
            finally {
                GhidraScriptUtil.releaseBundleHostReference();
            }
        }
        System.out.println("PASS GooseStack");
    }

    private static void require(boolean condition, String message) {
        if (!condition) {
            throw new AssertionError(message);
        }
    }

    private static void fixtures(String language, String compiler, int workers, String[] bytes)
            throws Exception {
        ProgramBuilder b = new ProgramBuilder("StackSamples", language, compiler, null);
        try {
            Program p = b.getProgram();
            b.createMemory("text", "1000", bytes.length * 256);
            b.createMemory("data", "4000", 8192);
            b.createMemory("readonly", "6000", 4096);
            int setup = p.startTransaction("setup");
            Address ro = p.getAddressFactory().getDefaultAddressSpace().getAddress(0x6000);
            p.getMemory().setBytes(ro, new byte[] {1, 0, 2, 3, 0, 0, 0, 0, 1, 0, 0, 0});
            p.getMemory().getBlock(ro).setWrite(false);
            for (int i = 0; i < bytes.length; i++) {
                byte[] data = HexFormat.of().parseHex(bytes[i]);
                Address start = p.getAddressFactory().getDefaultAddressSpace().getAddress(0x1000 + i * 256);
                AddressSet body = new AddressSet(start, start.add(data.length - 1));
                p.getMemory().setBytes(start, data);
                var disassemble = new DisassembleCommand(body, body, true);
                disassemble.enableCodeAnalysis(false);
                require(disassemble.applyTo(p), "disassembly failed at " + start);
                if (language.equals(ProgramBuilder._MIPS) && i == 5) {
                    body.delete(start.add(data.length - 4), start.add(data.length - 1));
                }
                Function f = p.getFunctionManager().createFunction("sample" + i, start, body,
                    SourceType.ANALYSIS);
                if (language.equals(ProgramBuilder._X64) && i == 8) {
                    f.addLocalVariable(new LocalVariableImpl("saved", LongLongDataType.dataType, -8, p),
                        SourceType.USER_DEFINED);
                    f.setSignatureSource(SourceType.USER_DEFINED);
                }
                if (language.equals(ProgramBuilder._X64) && i == 9) {
                    p.getReferenceManager().addStackReference(start, 0, -32, RefType.WRITE,
                        SourceType.USER_DEFINED);
                }
                if (language.equals(ProgramBuilder._PPC_64) && i == 4) {
                    f.setCallingConvention("__thiscall");
                }
                if (language.equals(ProgramBuilder._X86) && i == 4) {
                    f.setStackPurgeSize(4);
                }
                if (language.equals(ProgramBuilder._X86) && i == 6) {
                    var ext = p.getExternalManager().addExtFunction("sample.dll", "takeOne", null,
                        SourceType.IMPORTED);
                    ext.getFunction().setStackPurgeSize(4);
                    p.getReferenceManager().addExternalReference(start.getNewAddress(0x4010), 0, ext,
                        SourceType.IMPORTED, RefType.DATA);
                }
                if (language.equals(ProgramBuilder._X86) && i == 7) {
                    CallDepthChangeInfo.setStackDepthChange(p, start.add(3), 4);
                }
                if (language.equals(ProgramBuilder._X86) && i == 8) {
                    f.addLocalVariable(new LocalVariableImpl("preserved", IntegerDataType.dataType, -12, p),
                        SourceType.USER_DEFINED);
                    p.getReferenceManager().addStackReference(start.add(3), 0, -12, RefType.WRITE,
                        SourceType.USER_DEFINED);
                }
                if (language.equals(ProgramBuilder._X64) && i == 21) {
                    f.addLocalVariable(new LocalVariableImpl(null, DataType.DEFAULT, -8, p),
                        SourceType.DEFAULT);
                    DataType array = new ArrayDataType(Undefined1DataType.dataType, 4, 1);
                    f.addLocalVariable(new LocalVariableImpl(null, array, -16, p), SourceType.DEFAULT);
                }
                if (language.equals(ProgramBuilder._X64) && i == 39) {
                    f.addLocalVariable(new LocalVariableImpl("far", Undefined4DataType.dataType, -0x20000, p),
                        SourceType.DEFAULT);
                }
                if (language.equals(ProgramBuilder._X64) && i == 40) {
                    p.getReferenceManager().addStackReference(start, 0, -0x20000, RefType.WRITE,
                        SourceType.USER_DEFINED);
                }
                if (language.equals(ProgramBuilder._X64) && i == 14) {
                    f.setThunkedFunction(p.getFunctionManager().getFunctionAt(start.getNewAddress(0x1100)));
                }
            }
            p.endTransaction(setup, true);
            var manager = AutoAnalysisManager.getAnalysisManager(p);
            require(manager.getAnalyzer("GooseStack") instanceof GooseStackAnalyzer,
                "GooseStack not discovered in the packaged module");
            depths(p, workers);
            if (language.equals(ProgramBuilder._X64)) {
                errorAndSelectionChecks(p, workers);
            }
            for (int flags = 0; flags < 4; flags++) {
                List<String> expected = null;
                for (Analyzer analyzer : List.of(new StackVariableAnalyzer(), new GooseStackAnalyzer())) {
                    int tx = p.startTransaction("compare");
                    try {
                        run(p, analyzer, workers, flags, p.getMemory());
                        List<String> actual = snapshot(p);
                        if (expected == null) {
                            expected = actual;
                            require(count(actual, "R ") > 0, "empty stack reference oracle");
                        }
                        else {
                            check(expected, actual);
                            var stats = ((GooseStackAnalyzer) analyzer).statistics();
                            int skip = language.equals(ProgramBuilder._X64) || language.equals(ProgramBuilder._X86)
                                ? 1 : 0;
                            require(stats.nativeFunctions() == bytes.length - skip &&
                                stats.skipped() == skip && stats.fallback().isEmpty(),
                                "unexpected fallback or skip " + stats);
                            System.out.println("PASS " + language + " flags=" + flags + " refs=" +
                                count(actual, "R ") + " vars=" + count(actual, "V ") + " " + stats);
                        }
                    }
                    finally {
                        p.endTransaction(tx, false);
                    }
                }
            }
            if (language.equals(ProgramBuilder._X86)) {
                inlineComparison(p, workers);
            }
            if (language.equals(ProgramBuilder._X64)) {
                injectionComparison(p, workers);
            }
        }
        finally {
            b.dispose();
        }
    }

    private static void inlineComparison(Program p, int workers) throws Exception {
        var space = p.getAddressFactory().getDefaultAddressSpace();
        int setup = p.startTransaction("inline callees");
        try {
            for (int offset : List.of(0x1300, 0x1400)) {
                p.getFunctionManager().getFunctionAt(space.getAddress(offset)).setInline(true);
            }
        }
        finally {
            p.endTransaction(setup, true);
        }
        // Whole selection exercises write ordering; isolated callers show that
        // inlining can update a callee that was not selected as an analysis root.
        for (AddressSetView selection : List.of(p.getMemory(), new AddressSet(space.getAddress(0x1a00)),
                new AddressSet(space.getAddress(0x1b00)))) {
            for (int flags = 0; flags < 4; flags++) {
                List<String> expected = null;
                for (Analyzer analyzer : List.of(new StackVariableAnalyzer(), new GooseStackAnalyzer())) {
                    int tx = p.startTransaction("inline comparison");
                    try {
                        // Stock's concurrent modifications can race. Compare with
                        // its single-worker order, regardless of Goose's workers.
                        run(p, analyzer, analyzer instanceof GooseStackAnalyzer ? workers : 1,
                            flags, selection);
                        if (expected == null) {
                            expected = snapshot(p);
                            require(expected.stream().anyMatch(s -> s.startsWith("R 00001400 ")),
                                "Inline fixture did not produce a callee reference");
                        }
                        else {
                            check(expected, snapshot(p));
                            var stats = ((GooseStackAnalyzer) analyzer).statistics();
                            require(stats.nativeFunctions() > 0 && stats.fallback().isEmpty(),
                                "Inline analysis did not use Goose for all eligible functions: " + stats);
                            if (selection == p.getMemory()) {
                                require(stats.batches() < stats.nativeFunctions(),
                                    "Unrelated functions were not batched: " + stats);
                            }
                        }
                    }
                    finally {
                        p.endTransaction(tx, false);
                    }
                }
            }
        }
        System.out.println("PASS native nested and indirect inline analysis, selection and write ordering");
    }

    private static void injectionComparison(Program p, int workers) throws Exception {
        var space = p.getAddressFactory().getDefaultAddressSpace();
        Function importedFunction;
        int setup = p.startTransaction("program compiler injection");
        try {
            var extension = new SpecExtension(p);
            extension.addReplaceCompilerSpecExtension("""
                <callfixup name="goose_test_branches">
                  <pcode><body><![CDATA[
                    if (RDI == 0) goto <other>;
                    RSP = RSP + 8;
                    goto <finish>;
                    <other>
                    RSP = RSP + 16;
                    <finish>
                    RAX = 5;
                  ]]></body></pcode>
                </callfixup>
                """, MONITOR);
            extension.addReplaceCompilerSpecExtension("""
                <callfixup name="goose_test_nested_userops">
                  <pcode><body><![CDATA[
                    ECX = 8;
                    RAX = rdpmc(ECX);
                    ECX = 4;
                    RAX = rdpmc(ECX);
                    RDI = 1;
                    if (RDI == 0) goto <finish>;
                    RSP = RSP + 2;
                    <finish>
                    RAX = 1;
                  ]]></body></pcode>
                </callfixup>
                """, MONITOR);
            extension.addReplaceCompilerSpecExtension("""
                <callfixup name="goose_test_suffix_adjust">
                  <pcode><body>RSP = RSP + 8;</body></pcode>
                </callfixup>
                """, MONITOR);
            for (int address : new int[]{0x1100, 0x1200}) {
                extension.addReplaceCompilerSpecExtension("""
                    <callfixup name="goose_test_suffix_%x">
                      <pcode><body><![CDATA[
                        RDI = 1;
                        RAX = 0x%x;
                        call [RAX];
                        if (RDI == 0) goto <finish>;
                        RSP = RSP + 2;
                        <finish>
                        RAX = 1;
                      ]]></body></pcode>
                    </callfixup>
                    """.formatted(address, address), MONITOR);
            }
            extension.addReplaceCompilerSpecExtension("""
                <callotherfixup targetop="rdtsc">
                  <pcode><output name="stamp"/>
                    <body><![CDATA[
                      R10 = 0xfffffffffffffff9;
                      R11 = R10 / 3;
                      local remainder:8 = R10 % 3;
                      RSP = RSP + R11 + remainder + 11;
                      R10 = 0x8000000000000000;
                      R11 = R10 s/ 0xffffffffffffffff;
                      local overflow:8 = R10 s% 0xffffffffffffffff;
                      RSP = RSP + (R11 - R10) + overflow;
                      stamp = 5;
                    ]]></body>
                  </pcode>
                </callotherfixup>
                """, MONITOR);
            extension.addReplaceCompilerSpecExtension("""
                <callotherfixup targetop="rdpmc">
                  <pcode><input name="counter"/><output name="stamp"/>
                    <body><![CDATA[
                      RSP = RSP + zext(counter);
                      stamp = 5;
                    ]]></body>
                  </pcode>
                </callotherfixup>
                """, MONITOR);
            for (int shift : new int[]{8, 16}) {
                String name = "goose_test_return" + shift;
                String body = shift == 8 ? "RSP = RSP + 8;"
                    : "R10 = inst_dest; RSP = RSP + (R10 >> 8) - 2;";
                extension.addReplaceCompilerSpecExtension("""
                    <prototype name="%s" extrapop="8" stackshift="8">
                      <input/><output/>
                      <pcode inject="uponreturn"><body>%s</body></pcode>
                    </prototype>
                    """.formatted(name, body), MONITOR);
                p.getFunctionManager().getFunctionAt(space.getAddress(0x1000 + shift * 0x20))
                    .setCallingConvention(name);
            }
            p.getFunctionManager().getFunctionAt(space.getAddress(0x1700)).setCallFixup("goose_test_branches");
            var imported = p.getExternalManager().addExtFunction("example.dll", "sampleFixup", null,
                SourceType.IMPORTED);
            importedFunction = imported.getFunction();
            importedFunction.setCallFixup("goose_test_branches");
            p.getReferenceManager().addExternalReference(space.getAddress(0x4010), 0, imported,
                SourceType.IMPORTED, RefType.DATA);
        }
        finally {
            p.endTransaction(setup, true);
        }
        depths(p, workers);
        for (long entry : List.of(0x1600L, 0x3200L, 0x3500L, 0x3600L, 0x3900L, 0x3a00L, 0x3e00L, 0x3f00L)) {
            String reference = switch ((int) entry) {
                case 0x1600 -> "R 00001600 00001609 0 -16 ";
                case 0x3200 -> "R 00003200 00003206 1 -8 ";
                case 0x3500 -> "R 00003500 00003513 1 -8 ";
                case 0x3600 -> "R 00003600 00003606 1 -16 ";
                case 0x3900 -> "R 00003900 0000390b 0 -16 ";
                case 0x3a00 -> "R 00003a00 00003a0a 0 -16 ";
                case 0x3e00 -> "R 00003e00 00003e0b 1 -16 ";
                default -> "R 00003f00 00003f10 1 -8 ";
            };
            injectedReference(p, workers, space.getAddress(entry), reference);
        }
        int external = p.startTransaction("external runtime mechanism");
        try {
            importedFunction.setCallFixup(null);
            importedFunction.setCallingConvention("goose_test_return16");
        }
        finally {
            p.endTransaction(external, true);
        }
        long offset = -18 + (importedFunction.getEntryPoint().getOffset() >>> 8);
        depths(p, workers);
        injectedReference(p, workers, space.getAddress(0x3a00), "R 00003a00 00003a0a 0 " + offset + " ");
        System.out.println("PASS branched call fixup, compiler userop and runtime-target return injection");
        runtimeUseropComparison(p, workers);
        computedConditionalSuffix(p, workers);
    }

    private static void computedConditionalSuffix(Program p, int workers) throws Exception {
        var code = p.getAddressFactory().getDefaultAddressSpace();
        var functions = p.getFunctionManager();
        for (int address : new int[]{0x1100, 0x1200}) {
            int setup = p.startTransaction("computed injection followed by conditional P-code");
            try {
                functions.getFunctionAt(code.getAddress(0x1700))
                    .setCallFixup("goose_test_suffix_" + Integer.toHexString(address));
                functions.getFunctionAt(code.getAddress(0x1100)).setCallFixup("goose_test_suffix_adjust");
            }
            finally {
                p.endTransaction(setup, true);
            }
            depths(p, workers);
            int expectedOffset = address == 0x1100 ? -14 : 2;
            injectedReference(p, workers, code.getAddress(0x1600),
                "R 00001600 00001609 0 " + expectedOffset + " ");
        }
        System.out.println("PASS conditional continuations after computed fixups and runtime return mechanisms");
    }

    private static void runtimeUseropComparison(Program p, int workers) throws Exception {
        var library = p.getCompilerSpec().getPcodeInjectLibrary();
        var registration = PcodeInjectLibrary.class.getDeclaredMethod("registerProgramInject", List.class);
        registration.setAccessible(true); // Test-only, on this isolated Program's own compiler spec.
        var saved = library.getProgramPayloads();
        List<InjectPayloadSleigh> originals = saved == null ? List.of() : List.of(saved);
        List<InjectPayloadSleigh> replacement = new ArrayList<>(originals);
        replacement.removeIf(payload -> "rdpmc".equals(payload.getName()));
        replacement.add(new RuntimeCounterPayload());
        registration.invoke(library, replacement);
        try {
            var code = p.getAddressFactory().getDefaultAddressSpace();
            Function reader = p.getFunctionManager().getFunctionAt(code.getAddress(0x3500));
            var snapshot = new Snapshot(p, true, false);
            try (var nativeTrace = new NativeBatch.Session()) {
                var first = runtimeInputs(snapshot, reader, nativeTrace, List.of());
                require(first.probes().stream().anyMatch(probe -> probe.address() == 0x6008 && probe.width() == 4),
                    "Generated userop did not exercise the initial RAM probe");
                var second = runtimeInputs(snapshot, reader, nativeTrace, first.probes());
                require(second.dynamic().stream().anyMatch(probe -> probe.kind() == 2 &&
                    probe.address().equals(code.getAddress(0x3511)) && probe.values().equals(List.of(8L))),
                    "Generated userop did not request the resolved runtime value");
            }
            depths(p, workers);
            injectedReference(p, workers, code.getAddress(0x3500), "R 00003500 00003513 1 -4 ");
            injectedReference(p, workers, code.getAddress(0x3600), "R 00003600 00003606 1 -16 ");
            int nested = p.startTransaction("two dynamic sites in a call fixup");
            try {
                p.getFunctionManager().getFunctionAt(code.getAddress(0x1700))
                    .setCallFixup("goose_test_nested_userops");
            }
            finally {
                p.endTransaction(nested, true);
            }
            depths(p, workers);
            injectedReference(p, workers, code.getAddress(0x1600), "R 00001600 00001609 0 -2 ");
        }
        finally {
            registration.invoke(library, originals);
        }
        System.out.println("PASS generated userop with known, unknown and nested runtime arguments");
    }

    private static WriteBack.Result runtimeInputs(Snapshot snapshot, Function function,
            NativeBatch.Session trace, List<WriteBack.Probe> supplied) throws Exception {
        var input = new Packet();
        input.put(Packet.MAGIC);
        input.put(1);
        input.put(1);
        input.put(0);
        var job = snapshot.write(input, function, function.getVariables(VariableFilter.STACK_VARIABLE_FILTER),
            MONITOR, supplied, List.of());
        input.set(3, input.size() - 4);
        return WriteBack.decode(trace.run(input, MONITOR), List.of(job))[0];
    }

    private static final class RuntimeCounterPayload extends InjectPayloadCallother {
        RuntimeCounterPayload() {
            super("GooseStack generated userop fixture");
            name = "rdpmc";
        }

        @Override
        public PcodeOp[] getPcode(Program p, InjectContext context) {
            if (context.inputlist.size() != 1 || !context.inputlist.getFirst().isConstant()) {
                throw new AssertionError("Runtime fixture requires a concrete compiler input");
            }
            long selector = context.inputlist.getFirst().getOffset();
            if (selector < 0 || selector > 64) {
                return null;
            }
            var constant = p.getAddressFactory().getConstantSpace();
            Varnode sp = new Varnode(p.getRegister("RSP").getAddress(), 8);
            Varnode shift = new Varnode(constant.getAddress(selector + 4), 8);
            Varnode output = context.output.getFirst();
            Varnode stamp = new Varnode(constant.getAddress(7), output.getSize());
            if (selector == 64) {
                var unique = p.getAddressFactory().getUniqueSpace();
                var dataSpace = p.getLanguage().getDefaultDataSpace();
                Varnode memory = new Varnode(constant.getAddress(dataSpace.getSpaceID()), 4);
                Varnode address = new Varnode(p.getRegister("R8").getAddress(), 8);
                Varnode unknown = new Varnode(unique.getAddress(0x190000), 8);
                Varnode xor = new Varnode(unique.getAddress(0x190008), 8);
                Varnode sub = new Varnode(unique.getAddress(0x190010), 8);
                Varnode di = new Varnode(p.getRegister("RDI").getAddress(), 8);
                Varnode si = new Varnode(p.getRegister("RSI").getAddress(), 8);
                Address at = context.baseAddr;
                return new PcodeOp[]{
                    new PcodeOp(new SequenceNumber(at, 0), PcodeOp.LOAD, new Varnode[]{memory, address}, unknown),
                    new PcodeOp(new SequenceNumber(at, 1), PcodeOp.INT_XOR, new Varnode[]{unknown, unknown}, xor),
                    new PcodeOp(new SequenceNumber(at, 2), PcodeOp.INT_SUB, new Varnode[]{unknown, unknown}, sub),
                    new PcodeOp(new SequenceNumber(at, 3), PcodeOp.INT_ADD, new Varnode[]{sp, xor}, di),
                    new PcodeOp(new SequenceNumber(at, 4), PcodeOp.INT_ADD, new Varnode[]{sp, sub}, si),
                    new PcodeOp(new SequenceNumber(at, 5), PcodeOp.COPY, new Varnode[]{stamp}, output)
                };
            }
            return new PcodeOp[]{
                new PcodeOp(new SequenceNumber(context.baseAddr, 0), PcodeOp.INT_ADD, new Varnode[]{sp, shift}, sp),
                new PcodeOp(new SequenceNumber(context.baseAddr, 1), PcodeOp.COPY, new Varnode[]{stamp}, output)
            };
        }
    }

    private static void injectedReference(Program p, int workers, Address entry, String reference)
            throws Exception {
        var selection = new AddressSet(entry);
        for (int flags = 0; flags < 4; flags++) {
            List<String> expected = null;
            for (Analyzer analyzer : List.of(new StackVariableAnalyzer(), new GooseStackAnalyzer())) {
                int tx = p.startTransaction("compiler injection comparison");
                try {
                    run(p, analyzer, workers, flags, selection);
                    List<String> actual = snapshot(p);
                    if (expected == null) {
                        expected = actual;
                        require(actual.stream().anyMatch(s -> s.startsWith(reference)),
                            "Stock did not apply the expected compiler injection: " + reference
                                + " refs=" + actual.stream().filter(s -> s.startsWith("R ")).toList());
                    }
                    else {
                        check(expected, actual);
                        var stats = ((GooseStackAnalyzer) analyzer).statistics();
                        require(stats.nativeFunctions() == 1 && stats.fallback().isEmpty(),
                            "compiler injection delegated or skipped: " + stats);
                    }
                }
                finally {
                    p.endTransaction(tx, false);
                }
            }
        }
    }

    private static void symbolicAddressComparison(int workers) throws Exception {
        var builder = new ProgramBuilder("StackSymbolicAddresses", ProgramBuilder._X64, "gcc", null);
        try {
            Program p = builder.getProgram();
            var space = p.getAddressFactory().getDefaultAddressSpace();
            builder.createMemory("text", "1000", 0x400);
            String[] bytes = {
                // An 8 GiB displacement has the same low 32 bits as a saved stack pointer.
                "4883ec40488d4424104889442408b9ffffffff488b54cc108b42fc4883c440c3",
                // A suspect zero is not the base of AND with a normal register constant.
                "b801000000488d40ff48baffffffffffffff1f4821c248ffc24883e2fc8974d4c0894424f8c3",
                // An unknown 32-bit load must not compare equal to the previously copied register.
                "4189f58b374429ee8944b4a0894424f8c3",
                // Injected XOR and SUB on one unresolved load cannot recover a stack offset.
                "4883ec20b9400000000f338b47fc8b46f88b4424104883c420c3"
            };
            int setup = p.startTransaction("symbolic address setup");
            try {
                for (int i = 0; i < bytes.length; i++) {
                    byte[] code = HexFormat.of().parseHex(bytes[i]);
                    Address start = space.getAddress(0x1000 + i * 0x100);
                    p.getMemory().setBytes(start, code);
                    var body = new AddressSet(start, start.add(code.length - 1));
                    var disassemble = new DisassembleCommand(body, body, true);
                    disassemble.enableCodeAnalysis(false);
                    require(disassemble.applyTo(p), "symbolic address disassembly failed");
                    p.getFunctionManager().createFunction("symbolic" + i, start, body, SourceType.ANALYSIS);
                }
            }
            finally {
                p.endTransaction(setup, true);
            }
            depths(p, workers);
            injectedReference(p, workers, space.getAddress(0x1000), "R 00001000 00001009 0 -56 ");
            injectedReference(p, workers, space.getAddress(0x1100), "R 00001100 00001121 0 -8 ");
            injectedReference(p, workers, space.getAddress(0x1200), "R 00001200 0000120c 0 -8 ");
            var library = p.getCompilerSpec().getPcodeInjectLibrary();
            var registration = PcodeInjectLibrary.class.getDeclaredMethod("registerProgramInject", List.class);
            registration.setAccessible(true);
            var saved = library.getProgramPayloads();
            List<InjectPayloadSleigh> originals = saved == null ? List.of() : List.of(saved);
            List<InjectPayloadSleigh> replacement = new ArrayList<>(originals);
            replacement.removeIf(payload -> "rdpmc".equals(payload.getName()));
            replacement.add(new RuntimeCounterPayload());
            registration.invoke(library, replacement);
            try {
                injectedReference(p, workers, space.getAddress(0x1300), "R 00001300 00001311 1 -16 ");
            }
            finally {
                registration.invoke(library, originals);
            }
            System.out.println("PASS full-width symbolic memory, suspect masks and unresolved identities");
        }
        finally {
            builder.dispose();
        }
    }

    private static void detachedDelayComparison(int workers) throws Exception {
        var builder = new ProgramBuilder("StackDetachedDelay", ProgramBuilder._MIPS, null, null);
        try {
            Program p = builder.getProgram();
            var space = p.getAddressFactory().getDefaultAddressSpace();
            byte[] bytes = HexFormat.of().parseHex(
                "27bdffe010800003afa50010afa6000c8fa7000c8fa2001003e0000827bd0020");
            builder.createMemory("text", "1000", bytes.length);
            Address start = space.getAddress(0x1000);
            Address delay = start.add(8);
            int setup = p.startTransaction("detached delay setup");
            try {
                p.getMemory().setBytes(start, bytes);
                var body = new AddressSet(start, start.add(bytes.length - 1));
                var disassemble = new DisassembleCommand(body, body, true);
                disassemble.enableCodeAnalysis(false);
                require(disassemble.applyTo(p), "detached delay disassembly failed");
                body.delete(delay, delay.add(3));
                var functions = p.getFunctionManager();
                functions.createFunction("delayed_branch", start, body, SourceType.ANALYSIS);
                functions.createFunction("delay_owner", delay, new AddressSet(delay, delay.add(3)),
                    SourceType.ANALYSIS);
            }
            finally {
                p.endTransaction(setup, true);
            }
            depths(p, workers);
            injectedReference(p, workers, start, "R 00001008 00001008 1 -16 ");
            List<String> expected = null;
            for (Analyzer analyzer : List.of(new StackVariableAnalyzer(), new GooseStackAnalyzer())) {
                int tx = p.startTransaction("compare both owners of the delayed flow");
                try {
                    run(p, analyzer, 1, 3, p.getMemory());
                    List<String> actual = snapshot(p);
                    if (expected == null) {
                        expected = actual;
                    }
                    else {
                        check(expected, actual);
                        var stats = ((GooseStackAnalyzer) analyzer).statistics();
                        require(stats.fallback().isEmpty(), "detached delay used compatibility analysis: " + stats);
                    }
                }
                finally {
                    p.endTransaction(tx, false);
                }
            }
            System.out.println("PASS detached delay operand and both function owners");
        }
        finally {
            builder.dispose();
        }
    }

    private static void crossSpaceInlineComparison(int workers) throws Exception {
        var builder = new ProgramBuilder("StackInlineOverlay", ProgramBuilder._X64, "windows", null);
        try {
            Program p = builder.getProgram();
            var flat = p.getAddressFactory().getDefaultAddressSpace();
            builder.createMemory("base", "1000", 0x2000);
            int setup = p.startTransaction("inline across memory views");
            Address caller;
            try {
                var overlay = p.getMemory().createInitializedBlock("inline_shadow", flat.getAddress(0x1000),
                    0x100, (byte) 0, MONITOR, true);
                caller = overlay.getStart();
                Address callee = flat.getAddress(0x2000);
                byte[] root = HexFormat.of().parseHex(
                    "4883ec2048c7c1801000008b014889e24801c28b7af0e8e50f00004883c420c3");
                byte[] inlined = HexFormat.of().parseHex("8b0983e1034889e24801ca8b42f0c3");
                p.getMemory().setBytes(caller, root);
                p.getMemory().setBytes(callee, inlined);
                p.getMemory().setBytes(caller.add(0x80), new byte[]{1, 0, 0, 0});
                p.getMemory().setBytes(flat.getAddress(0x1080), new byte[]{2, 0, 0, 0});
                overlay.setWrite(false);
                p.getMemory().getBlock(callee).setWrite(false);
                var rootBody = new AddressSet(caller, caller.add(root.length - 1));
                var inlineBody = new AddressSet(callee, callee.add(inlined.length - 1));
                for (var body : List.of(rootBody, inlineBody)) {
                    var disassemble = new DisassembleCommand(body, body, true);
                    disassemble.enableCodeAnalysis(false);
                    require(disassemble.applyTo(p), "cross-space inline disassembly failed");
                }
                var functions = p.getFunctionManager();
                functions.createFunction("overlay_caller", caller, rootBody, SourceType.ANALYSIS);
                functions.createFunction("base_inline", callee, inlineBody, SourceType.ANALYSIS).setInline(true);
            }
            finally {
                p.endTransaction(setup, true);
            }
            depths(p, workers);
            injectedReference(p, workers, caller, "R 00002000 0000200b 1 -54 ");
            System.out.println("PASS inline calls across memory views");
        }
        finally {
            builder.dispose();
        }
    }

    private static void overlayComparison(int workers) throws Exception {
        var b = new ProgramBuilder("StackOverlay", ProgramBuilder._X64, "windows", null);
        try {
            Program p = b.getProgram();
            var raw = p.getAddressFactory().getDefaultAddressSpace();
            b.createMemory("base", "1000", 0x1000);
            int tx = p.startTransaction("overlay setup");
            Address entry;
            try {
                var block = p.getMemory().createInitializedBlock("shadow", raw.getAddress(0x1000),
                    0x1000, (byte) 0, MONITOR, true);
                block.setWrite(false);
                entry = block.getStart();
                p.getMemory().setBytes(raw.getAddress(0x1800), new byte[] {2, 0, 0, 0});
                p.getMemory().getBlock(raw.getAddress(0x1800)).setWrite(false);
                p.getMemory().setBytes(entry.add(0x800), new byte[] {1, 0, 0, 0});
                byte[] bytes = HexFormat.of().parseHex("4883ec208b0c2500180000eb0190488d048c8950f84883c420c3");
                p.getMemory().setBytes(entry, bytes);
                AddressSet body = new AddressSet(entry, entry.add(bytes.length - 1));
                var disassemble = new DisassembleCommand(body, body, true);
                disassemble.enableCodeAnalysis(false);
                require(disassemble.applyTo(p), "overlay disassembly failed");
                p.getFunctionManager().createFunction("overlaySample", entry, body, SourceType.ANALYSIS);
            }
            finally {
                p.endTransaction(tx, true);
            }
            depths(p, workers);
            for (int flags = 0; flags < 4; flags++) {
                List<String> expected = null;
                for (Analyzer analyzer : List.of(new StackVariableAnalyzer(), new GooseStackAnalyzer())) {
                    tx = p.startTransaction("overlay comparison");
                    try {
                        run(p, analyzer, workers, flags, new AddressSet(entry));
                        List<String> actual = snapshot(p);
                        if (expected == null) {
                            expected = actual;
                            require(actual.stream().anyMatch(s -> s.startsWith("R ") && s.contains(" -36 ")),
                                "Stock did not read overlay memory: " + actual);
                        }
                        else {
                            check(expected, actual);
                            var stats = ((GooseStackAnalyzer) analyzer).statistics();
                            require(stats.nativeFunctions() == 1 && stats.fallback().isEmpty(),
                                "overlay did not run natively: " + stats);
                        }
                    }
                    finally {
                        p.endTransaction(tx, false);
                    }
                }
            }
            System.out.println("PASS overlay control flow and initial memory");
        }
        finally {
            b.dispose();
        }
    }

    private static void mappedRegisterComparison(int workers) throws Exception {
        var b = new ProgramBuilder("StackMappedRegisters", "avr8:LE:16:default", "gcc", null);
        try {
            Program p = b.getProgram();
            var code = p.getAddressFactory().getDefaultAddressSpace();
            Address caller = code.getAddress(0x1000);
            Address target = code.getAddress(0x1100);
            int tx = p.startTransaction("mapped register setup");
            try {
                p.getMemory().createInitializedBlock("text", caller, 0x200, (byte) 0, MONITOR, false);
                String[] bodies = { "7fd009830895", "0895" };
                for (int i = 0; i < bodies.length; i++) {
                    Address start = i == 0 ? caller : target;
                    byte[] bytes = HexFormat.of().parseHex(bodies[i]);
                    p.getMemory().setBytes(start, bytes);
                    var body = new AddressSet(start, start.add(bytes.length - 1));
                    var disassemble = new DisassembleCommand(body, body, true);
                    disassemble.enableCodeAnalysis(false);
                    require(disassemble.applyTo(p), "mapped register disassembly failed");
                    p.getFunctionManager().createFunction("mappedSample" + i, start, body, SourceType.ANALYSIS);
                }
                new SpecExtension(p).addReplaceCompilerSpecExtension("""
                    <callfixup name="goose_avr_mapped_register">
                      <pcode><body><![CDATA[
                        Y = SP;
                        X = 0x1c;
                        local saved:2 = *[mem]:2 X;
                        Y = 0;
                        *[mem]:2 X = saved;
                        SP = SP - 4;
                      ]]></body></pcode>
                    </callfixup>
                    """, MONITOR);
                p.getFunctionManager().getFunctionAt(target).setCallFixup("goose_avr_mapped_register");
            }
            finally {
                p.endTransaction(tx, true);
            }
            depths(p, workers);
            for (int flags = 0; flags < 4; flags++) {
                List<String> expected = null;
                for (Analyzer analyzer : List.of(new StackVariableAnalyzer(), new GooseStackAnalyzer())) {
                    tx = p.startTransaction("mapped register comparison");
                    try {
                        run(p, analyzer, workers, flags, new AddressSet(caller));
                        List<String> actual = snapshot(p);
                        if (expected == null) {
                            expected = actual;
                            require(count(actual, "R ") > 0, "mapped register fixture did not produce a stack reference");
                        }
                        else {
                            check(expected, actual);
                            var stats = ((GooseStackAnalyzer) analyzer).statistics();
                            require(stats.nativeFunctions() == 1 && stats.fallback().isEmpty(),
                                "mapped registers did not run natively: " + stats);
                        }
                    }
                    finally {
                        p.endTransaction(tx, false);
                    }
                }
            }
            System.out.println("PASS byte-addressed mapped registers on word-addressed AVR8");
        }
        finally {
            b.dispose();
        }
    }

    private static byte[] reply(int... fields) {
        var data = ByteBuffer.allocate((fields.length + 2) * 4).order(ByteOrder.LITTLE_ENDIAN);
        data.putInt(Packet.MAGIC).putInt(1);
        for (int field : fields) {
            data.putInt(field);
        }
        return data.array();
    }

    private static void errorAndSelectionChecks(Program p, int workers) throws Exception {
        Function f = p.getFunctionManager().getFunctions(true).next();
        var selection = new AddressSet(f.getEntryPoint().add(2));
        List<String> initial = snapshot(p);
        int tx = p.startTransaction("selection and cancellation");
        try {
            var analyzer = new GooseStackAnalyzer();
            var cancelled = new TaskMonitorAdapter(true);
            cancelled.cancel();
            try {
                analyzer.added(p, selection, cancelled, new MessageLog());
                throw new AssertionError("Ignored cancellation");
            }
            catch (CancelledException expected) {
                check(initial, snapshot(p));
            }
            var job = new Snapshot(p, true, false).write(new Packet(), f,
                f.getVariables(VariableFilter.STACK_VARIABLE_FILTER), MONITOR);
            byte[] bad = reply(0, 0, 1, 0, 0, 99999, 0, -8);
            for (byte[] data : List.of(new byte[0], Arrays.copyOf(bad, 19), bad,
                    reply(0, 0, 0, 1, 0, -4, 8, 0, -1),  // crosses zero
                    reply(0, 0, 0, 1, 0, -8, 8, 0, 0),   // fabricated original
                    reply(0, 0, 0, 1, 0, 16, 8, 1, -1),  // disabled parameters
                    reply(0, 1, 1, 0, 0, 0, 0, -8),      // data on unsupported job
                    reply(0, 2, 1, 0, 0, p.getAddressFactory().getDefaultAddressSpace().getSpaceID(),
                        0x6000, 0, 3),                   // unsupported RAM query width
                    reply(0, 2, 1, 0, 0, p.getAddressFactory().getDefaultAddressSpace().getSpaceID(),
                        0, 0, 1),                        // invalid RAM query address
                    reply(0, 4, 1, 0, 0, 999999, 0, 1, 0, 1, 1, 0x1100, 0), // invalid instruction
                    reply(0, 4, 1, 0, 0, 0, 0, 1, 0, 1, 1, 0x1100, 0),      // unknown runtime site
                    reply(0, 0, 0, 0, 0, 0))) {          // trailing data
                try {
                    WriteBack.decode(data, List.of(job));
                    throw new AssertionError("Invalid reply accepted");
                }
                catch (IOException expected) {
                    check(initial, snapshot(p));
                }
            }
            nativePoolCheck(p, f, workers);
            run(p, analyzer, workers, 1, selection);
            require(analyzer.statistics().nativeFunctions() == 1, "overlapping selection missed entry");
            List<String> first = snapshot(p);
            require(count(first, "R ") > count(initial, "R "), "empty selection result");
            run(p, analyzer, workers, 1, selection);
            require(analyzer.statistics().skipped() == 1, "reanalyzed a referenced stack");
            check(first, snapshot(p));
            // Cancel at the first poll after a new reference appears. That function
            // must be complete so a restart cannot skip a partially defined frame.
            p.endTransaction(tx, false);
            tx = p.startTransaction("cancel while applying");
            var duringWrite = new TaskMonitorAdapter(true) {
                @Override
                public void checkCancelled() throws CancelledException {
                    for (Instruction ins : job.instructions()) {
                        for (Reference ref : ins.getReferencesFrom()) {
                            if (ref instanceof StackReference) {
                                cancel();
                            }
                        }
                    }
                    super.checkCancelled();
                }
            };
            try {
                analyzer.added(p, selection, duringWrite, new MessageLog());
                throw new AssertionError("Cancellation after a reference was ignored");
            }
            catch (CancelledException expected) {
                check(first, snapshot(p));
            }
            run(p, analyzer, workers, 1, selection);
            check(first, snapshot(p));
            System.out.println("PASS cancellation, malformed replies, selection and repeat analysis");
        }
        finally {
            p.endTransaction(tx, false);
        }
    }

    private static void nativePoolCheck(Program p, Function function, int workers) throws Exception {
        var input = new Packet();
        input.put(Packet.MAGIC);
        input.put(workers);
        input.put(1);
        int length = input.size();
        input.put(0);
        var job = new Snapshot(p, true, false).write(input, function,
            function.getVariables(VariableFilter.STACK_VARIABLE_FILTER), MONITOR);
        input.set(length, input.size() - length - 1);
        var jobs = List.of(job);
        NativeBatch.Session reused;
        long pid;
        try (var first = NativeBatch.lease()) {
            reused = first.session();
            require(!WriteBack.decode(reused.run(input, MONITOR), jobs)[0].unsupported(),
                "warm process did not analyze fixture");
            pid = reused.processId();
            first.keep();
        }
        ProcessHandle old = ProcessHandle.of(pid).orElseThrow();
        try (var next = NativeBatch.lease(); var concurrent = NativeBatch.lease()) {
            require(next.session() == reused && next.session().processId() == pid,
                "sequential inputs did not reuse the native engine");
            require(concurrent.session() != reused, "concurrent inputs shared a native stream");
            require(!WriteBack.decode(next.session().run(input, MONITOR), jobs)[0].unsupported(),
                "reused process did not analyze fixture");
            var cancelDuringExchange = new TaskMonitorAdapter(true) {
                private int polls;

                @Override
                public void checkCancelled() throws CancelledException {
                    if (++polls == 2) {
                        cancel();
                    }
                    super.checkCancelled();
                }
            };
            try {
                next.session().run(input, cancelDuringExchange);
                throw new AssertionError("Native request cancellation was ignored");
            }
            catch (CancelledException expected) {
                next.keep();  // Even a caller mistake cannot put a dead process back in the pool.
            }
        }
        old.onExit().get(10, java.util.concurrent.TimeUnit.SECONDS);
        ProcessHandle expiring;
        try (var after = NativeBatch.lease()) {
            require(after.session() != reused, "cancelled engine was borrowed again");
            WriteBack.decode(after.session().run(input, MONITOR), jobs);
            expiring = ProcessHandle.of(after.session().processId()).orElseThrow();
            after.keep();
        }
        expiring.onExit().get(12, java.util.concurrent.TimeUnit.SECONDS);
        require(!expiring.isAlive(), "idle native engine was not reaped");
        System.out.println("PASS native engine reuse, isolated leases, cancellation and idle exit");
    }

    private static long count(List<String> list, String prefix) {
        return list.stream().filter(x -> x.startsWith(prefix)).count();
    }

    private static long run(Program p, Analyzer analyzer, int workers, int flags, AddressSetView set)
            throws Exception {
        Options options = p.getOptions(Program.ANALYSIS_PROPERTIES).getOptions(analyzer.getName());
        analyzer.registerOptions(options, p);
        options.setBoolean("Create Local Variables", (flags & 1) != 0);
        options.setBoolean("Create Param Variables", (flags & 2) != 0);
        options.setInt("Max Threads", workers);
        analyzer.optionsChanged(options, p);
        MessageLog log = new MessageLog();
        long start = System.nanoTime();
        boolean success = analyzer.added(p, set, MONITOR, log);
        long duration = System.nanoTime() - start;
        require(success, analyzer.getName() + " failed " + log);
        return duration;
    }

    private static List<String> snapshot(Program p) {
        return snapshot(p, null);
    }

    private static List<String> snapshot(Program p, AddressSetView selectedSymbols) {
        List<String> state = new ArrayList<>();
        for (Function f : p.getFunctionManager().getFunctions(true)) {
            // Ignore untouched loader-created shells, but still compare any
            // real instruction body that a selected analysis could modify.
            if (selectedSymbols != null && !selectedSymbols.contains(f.getEntryPoint()) &&
                !p.getListing().getInstructions(f.getBody(), true).hasNext()) {
                continue;
            }
            StackFrame frame = f.getStackFrame();
            String id = f.getEntryPoint().toString();
            state.add("F " + id + " " + f.getSignatureSource() + " " + f.hasCustomVariableStorage() +
                " " + frame.getFrameSize() + " " + frame.getReturnAddressOffset() + " " + frame.getParameterOffset() + " " +
                f.getStackPurgeSize() + " " + f.getCallingConventionName());
            for (Variable v : f.getAllVariables()) {
                state.add("V " + id + " " + (v instanceof Parameter param ? param.getOrdinal() : "local") +
                    " " + v.getName() + " " + v.getVariableStorage() + " " + v.getDataType().getPathName() +
                    " " + v.getLength() + " " + v.getSource() + " " + v.getFirstUseOffset());
            }
            for (Instruction ins : p.getListing().getInstructions(f.getBody(), true)) {
                Integer delta = CallDepthChangeInfo.getStackDepthChange(p, ins.getMinAddress());
                if (delta != null) {
                    state.add("D " + id + " " + ins.getMinAddress() + " " + delta);
                }
                for (Reference ref : ins.getReferencesFrom()) {
                    if (ref instanceof StackReference stack) {
                        state.add("R " + id + " " + ins.getMinAddress() + " " + ref.getOperandIndex() +
                            " " + stack.getStackOffset() + " " + ref.getReferenceType() + " " +
                            ref.getSource() + " " + ref.isPrimary());
                    }
                }
            }
        }
        Collections.sort(state);
        return state;
    }

    private static void check(List<String> expected, List<String> actual) {
        if (expected.equals(actual)) {
            return;
        }
        // Both snapshots are sorted. Merge them once even on million-row inputs.
        int stockAt = 0, gooseAt = 0, missing = 0, extra = 0;
        while (stockAt < expected.size() || gooseAt < actual.size()) {
            int order = stockAt == expected.size() ? 1 :
                gooseAt == actual.size() ? -1 : expected.get(stockAt).compareTo(actual.get(gooseAt));
            if (order == 0) {
                stockAt++;
                gooseAt++;
            }
            else if (order < 0) {
                String row = expected.get(stockAt++);
                if (missing++ < 25) {
                    System.out.println("STOCK " + row);
                }
            }
            else {
                String row = actual.get(gooseAt++);
                if (extra++ < 25) {
                    System.out.println("GOOSE " + row);
                }
            }
        }
        throw new AssertionError("Different results, missing=" + missing + " extra=" + extra);
    }

    private static void depths(Program p, int workers) throws Exception {
        depths(p, workers, null);
    }

    private static void depths(Program p, int workers, AddressSetView selectedSymbols) throws Exception {
        Snapshot snapshot = new Snapshot(p, true, false, true);
        var manager = p.getFunctionManager();
        Iterator<Function> functions = selectedSymbols == null ? manager.getFunctions(true)
            : manager.getFunctionsOverlapping(selectedSymbols);
        int compared = 0, differences = 0;
        Map<String, Integer> skipped = new TreeMap<>();
        int noInstruction = 0;
        long maxDepthPacketBytes = 0;
        Function deferred = null;
        while (deferred != null || functions.hasNext()) {
            List<Snapshot.Job> jobs = new ArrayList<>();
            Packet input = new Packet();
            input.put(Packet.MAGIC);
            input.put(workers);
            input.put(0);
            while ((deferred != null || functions.hasNext()) && jobs.size() < 512 &&
                    input.size() < Packet.BATCH_WORDS) {
                Function f = deferred != null ? deferred : functions.next();
                deferred = null;
                if (f.isThunk()) {
                    continue;
                }
                if (p.getListing().getInstructionAt(f.getEntryPoint()) == null) {
                    noInstruction++;
                    continue;
                }
                int pos = input.size();
                try {
                    input.put(0);
                    jobs.add(snapshot.write(input, f, f.getVariables(VariableFilter.STACK_VARIABLE_FILTER),
                        MONITOR));
                    input.set(pos, input.size() - pos - 1);
                }
                catch (Snapshot.Unsupported e) {
                    input.truncate(pos);
                    if (Packet.LIMIT.equals(e.getMessage()) && !jobs.isEmpty()) {
                        deferred = f;
                        break;
                    }
                    int count = skipped.merge(e.getMessage(), 1, Integer::sum);
                    if (count <= 3) {
                        System.out.printf("DEPTH SKIP %s %s%n", f.getEntryPoint(), e.getMessage());
                    }
                }
            }
            if (jobs.isEmpty()) {
                continue;
            }
            input.set(2, jobs.size());
            maxDepthPacketBytes = Math.max(maxDepthPacketBytes, (long)input.size() * Integer.BYTES);
            WriteBack.Result[] reply;
            try (var session = new NativeBatch.Session()) {
                reply = ResolveMemory.run(session, snapshot, input, jobs, workers, MONITOR);
            }
            for (int i = 0; i < jobs.size(); i++) {
                if (reply[i].unsupported()) {
                    int count = skipped.merge(reply[i].reason(), 1, Integer::sum);
                    if (count <= 3) {
                        System.out.printf("DEPTH SKIP %s %s %s%n", jobs.get(i).function().getEntryPoint(),
                            reply[i].reason(), reply[i].probes().stream().limit(4).toList());
                    }
                    continue;
                }
                var job = jobs.get(i);
                var stock = new CallDepthChangeInfo(job.function());
                boolean first = true;
                require(reply[i].depths().length == job.instructions().size(), "Missing depth trace");
                for (int j = 0; j < job.tracedInstructions(); j++) {
                    Instruction ins = job.instructions().get(j);
                    int expected = stock.getDepth(ins.getMinAddress());
                    int actual = reply[i].depths()[j];
                    compared++;
                    if (expected != actual) {
                        if (first && differences < 5000) {
                            System.out.printf("DEPTH %s %s stock=%d goose=%d previous=%s%n",
                                job.function().getEntryPoint(), ins.getMinAddress(), expected, actual,
                                ins.getPrevious());
                            first = false;
                        }
                        differences++;
                    }
                }
            }
        }
        System.out.printf("Depths compared=%d differences=%d skippedFunctions=%s noEntryInstruction=%d maxPacketBytes=%d%n",
            compared, differences, skipped, noInstruction, maxDepthPacketBytes);
        require(compared > 0 && differences == 0, "stack depth mismatch");
        require(maxDepthPacketBytes >= minDepthPacketBytes && (minDepthPacketBytes == 0 || skipped.isEmpty()),
            "The expected depth packet size must be tested natively");
    }

    private static void benchmark(File binary, int rounds, int workers, int flags, boolean trace,
            Set<String> inline, boolean quickImport, File symbolRanges, boolean allowEmpty) throws Exception {
        require(binary.isFile() && rounds >= 0, "Expected binary and non-negative trial count");
        Object consumer = new Object();
        try (var loaded = ProgramLoader.builder().source(binary).load()) {
            Program p = loaded.getPrimaryDomainObject(consumer);
            try {
                benchmark(p, rounds, workers, flags, trace, inline, quickImport, symbolRanges, allowEmpty);
            }
            finally {
                p.release(consumer);
            }
        }
    }

    private static void benchmark(Program p, int rounds, int workers, int flags, boolean trace,
            Set<String> inline, boolean quickImport, File symbolRanges, boolean allowEmpty) throws Exception {
        int setup = p.startTransaction("prepare");
        AddressSetView selectedSymbols = null;
        try {
            var manager = AutoAnalysisManager.getAnalysisManager(p);
            manager.initializeOptions();
            Options options = p.getOptions(Program.ANALYSIS_PROPERTIES);
            options.setBoolean("Stack", false);
            options.setBoolean("GooseStack", false);
            if (quickImport) {
                for (String name : options.getOptionNames()) {
                    if (name.indexOf('.') < 0 &&
                        (name.startsWith("Decompiler") || name.startsWith("DWARF") ||
                            List.of("Function ID", "Apply Data Archives", "Embedded Media").contains(name))) {
                        options.setBoolean(name, false);
                    }
                }
                System.out.println("Quick import: omitted decompiler, DWARF, signature and media analyzers");
            }
            if (symbolRanges == null) {
                GhidraProject.analyze(p);
            }
            else {
                selectedSymbols = SymbolImport.apply(p, symbolRanges, MONITOR);
            }
            Set<String> found = new HashSet<>();
            if (!inline.isEmpty()) {
                for (Function f : p.getFunctionManager().getFunctions(true)) {
                    if (inline.contains(f.getName())) {
                        f.setInline(true);
                        found.add(f.getName());
                    }
                }
                require(found.equals(inline), "Inline functions not found: " + inline + " (found " + found + ")");
            }
        }
        finally {
            p.endTransaction(setup, true);
        }
        if (trace) {
            depths(p, workers, selectedSymbols);
        }
        AddressSetView selection = selectedSymbols == null ? p.getMemory() : selectedSymbols;
        int tx = p.startTransaction("compare");
        try {
            var initial = snapshot(p, selectedSymbols);
            long functions = count(initial, "F ");
            require(functions > 0, "No functions found");
            System.out.printf("Input %s %s functions=%d workers=%d existingRefs=%d%n", p.getName(),
                p.getLanguageID(), functions, workers, count(initial, "R "));
            Analyzer[] analyzers = { new StackVariableAnalyzer(), new GooseStackAnalyzer() };
            long[][] times = new long[2][rounds];
            List<String> expected = null;
            for (int round = 0; round <= rounds; round++) {
                for (int j = 0; j < 2; j++) {
                    int index = (round + j) % 2;
                    Analyzer analyzer = analyzers[index];
                    int threads = !inline.isEmpty() && analyzer instanceof StackVariableAnalyzer ? 1 : workers;
                    long elapsed = run(p, analyzer, threads, flags, selection);
                    if (round != 0) {
                        times[index][round - 1] = elapsed;
                    }
                    var actual = snapshot(p, selectedSymbols);
                    System.out.printf(Locale.ROOT, "trial=%d %s %.3f ms refs=%d vars=%d %s%n",
                        round, analyzer.getName(), elapsed / 1e6, count(actual, "R "), count(actual, "V "),
                        analyzer instanceof GooseStackAnalyzer g ? g.statistics() : "");
                    if (expected == null) {
                        expected = actual;
                        require(allowEmpty || count(expected, "R ") > count(initial, "R "),
                            "No new stack references (use -PallowEmpty only for an intentionally empty oracle)");
                    }
                    check(expected, actual);
                    p.endTransaction(tx, false);
                    tx = p.startTransaction("compare");
                    check(initial, snapshot(p, selectedSymbols));
                }
            }
            if (rounds == 0) {
                System.out.println("PASS one same-program verification pair (no benchmark)");
            }
            else {
                double stock = median(times[0]), goose = median(times[1]);
                System.out.printf(Locale.ROOT, "PASS median (%d pairs) stock=%.3f ms GooseStack=%.3f ms %.3fx%n",
                    rounds, stock / 1e6, goose / 1e6, stock / goose);
            }
        }
        finally {
            p.endTransaction(tx, false);
        }
    }

    private static double median(long[] values) {
        Arrays.sort(values);
        return (values[values.length / 2] + values[(values.length - 1) / 2]) / 2.0;
    }
}
