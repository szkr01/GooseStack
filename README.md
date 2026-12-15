# GooseStack

GooseStack is an opt-in replacement for Ghidra 12.1.4 PUBLIC's **Stack** function analyzer. It uses a parallel [Goose](https://github.com/aardappel/goose) engine to recover stack references, local variables and parameters. It does not replace the decompiler or modify the Ghidra installation.

## Build

Build on the host that will run Ghidra. Each ZIP contains one native engine, for Windows x86-64 or Linux x86-64. The target binary can use a different architecture.

The tested toolchain is JDK 21, Gradle 8.14.2, Goose v2026.3 and GCC (MinGW-w64 on Windows). Set `JAVA_HOME` to your JDK, put Java, Gradle and GCC on `PATH`, and set `GHIDRA_INSTALL_DIR` to the extracted Ghidra directory.

On Windows, install the pinned Goose compiler under `.tools` and build:

```powershell
$env:GHIDRA_INSTALL_DIR = 'C:\path\to\ghidra_12.1.4_PUBLIC'
powershell -NoProfile -ExecutionPolicy Bypass -File tools/bootstrap.ps1
gradle buildExtension
```

Alternatively, set `GOOSE` to the compiler executable or put `goose` on `PATH`. On Linux:

```sh
export GHIDRA_INSTALL_DIR=/path/to/ghidra_12.1.4_PUBLIC
export GOOSE=/path/to/goose
gradle buildExtension
```

The ZIP is in `dist/`. The installed extension does not need Goose or GCC. Pick the ZIP for your Ghidra host from [Releases](https://github.com/szkr01/GooseStack/releases) or a successful [Actions build](https://github.com/szkr01/GooseStack/actions).

## Use

1. In the Ghidra project window, open **File > Install Extensions**, choose **+**, select the ZIP and restart Ghidra.
2. Import a fresh binary. In **Auto Analyze**, disable **Stack** and enable **GooseStack**. GooseStack is off by default.
3. Choose **Create Local Variables** (default on), **Create Param Variables** (default off) and **Max Threads** (default 2, range 1–64).

For headless analysis, add `-preScript UseGooseStack.java` to the installed host's `analyzeHeadless` command. The script checks for a usable engine before changing options and copies the three Stack options when switching to GooseStack.

To switch back, turn GooseStack off and Stack on. Changing analyzers does not undo existing references or variables. Use a fresh import or the rollback comparison below to compare results.

## Compatibility

Java collects function P-code, control flow, memory and calling conventions in batches. A native process stays open across batches within one analysis pass and analyzes independent functions in parallel without accessing the program database. Java validates each reply before applying it, and observes cancellation between function updates.

Like Stack, GooseStack skips thunks and functions whose stack variables already have references. Unsupported functions (for example, nonstandard delay slots, cross-space inline traces, unresolved memory inputs or size limits) use Ghidra's stack command. GooseStack walks nested inline callees in the caller's context. It commits results in the stock single-worker order at inline boundaries, because caller analysis can update references in a callee that was not selected. Unrelated functions still run in parallel. Direct and computed calls can use branched compiler fixups, including resolved imports. Both direct calls and computed calls with target-independent ABI return injections can run natively, as can SLEIGH compiler userops whose inputs become constants. Some processor-specific dynamic payloads, target-dependent ABI injections and unusual fixup continuations still need the compatibility path. The analysis log reports the compatibility paths. Native process errors and invalid replies are failures, not reasons to silently switch engines.

## Verify and benchmark

```sh
gradle check -Pdepths
gradle compareStack -Pworkload -Pdepths -Prounds=7 -Pworkers=2
gradle compareStack -Pbinary=/path/to/binary -Pflags=1 -Pdepths -Prounds=7 -Pworkers=2
```

- `check` tests the packaged extension on x86, x86-64, ARM, AArch64, MIPS and PowerPC fixtures with all four variable-creation settings. It also exercises cancellation, malformed replies and nested and indirect inline calls.
- `-Pworkload` builds a synthetic 1,201-function DLL or shared object. Use `-Pbinary` instead for your own file. `-Pflags` selects references only (0), locals (1), parameters (2) or both (3).
- To test inline analysis on a real binary, use `-Pinline=function1,function2`. The stock pass then uses a single worker for reproducible write ordering.
- Each trial runs both analyzers on the same program, rolling back the database after each pass. The comparison checks references, variables, frame metadata and stack-depth overrides. `-Pdepths` also compares instruction-level stack depths and reports skipped functions.
- For a large corpus, use `-PquickImport` to skip costly nonessential analyzers and `-Pheap=6g` to adjust the harness heap. Compare only runs prepared with the same options.
- For a symbolized ELF that is too large for full Auto Analyze, run `bash tools/elf-symbol-ranges.sh /path/to/binary > ranges.tsv` and use `-PsymbolRanges=/path/to/ranges.tsv`. This disassembles and defines symbol ranges without otherwise auto-analyzing the program.
- Timings cover the analyzer pass, not import or total auto analysis. The harness discards a warm-up pair, alternates execution order and reports medians. Native process startup can outweigh the savings on small inputs.

On Windows, the following smoke test installs the ZIP in isolated settings and runs `analyzeHeadless` on `where.exe` by default:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File tools/smoke.ps1
```

On Linux, run the equivalent check with the native package and `wc`:

```sh
bash tools/smoke.sh
```

See the [validation results](https://github.com/szkr01/GooseStack/blob/main/docs/validation.md), [CHANGELOG.md](CHANGELOG.md) and [third-party notices](THIRD_PARTY.md).
