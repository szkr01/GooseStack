# Validation

GooseStack is tested against unmodified Ghidra 12.1.4 PUBLIC. For each trial both
analyzers receive the same imported program and options, and each run is rolled
back. The comparison checks stack references (including operand, type and source),
variables, frame metadata and depth overrides. Instruction depth is a separate
comparison with Ghidra's CallDepthChangeInfo. A delegated function is not counted
as a native depth match.

## Reproduce

- Run `gradle check -Pdepths` to exercise the packaged extension on the supplied
  fixtures with references only, locals, parameters, and both.
- Run `tools/smoke.ps1` on Windows or `bash tools/smoke.sh` on Linux to exercise the
  installed extension with `analyzeHeadless` in isolated settings.
- Run `gradle compareStack -Pworkload -Pdepths -Prounds=7 -Pworkers=6` for the
  synthetic scaling fixture. Substitute `-Pbinary=...` for your own file.
- For a symbolized ELF that is too large for full Auto Analyze, produce a TSV
  with `bash tools/elf-symbol-ranges.sh ELF` and pass `-PsymbolRanges=...` alongside
  `-Pbinary`. This is a symbol-guided comparison, not a full Auto Analyze run.
  Add `-Prounds=0` for one verification pair without running a benchmark.
  For a memory-constrained run, partition the function rows into smaller files,
  retain the same `.text` header on each, and compare the shards separately.
  Both analyzers operate on the selected function starts; snapshots also retain
  any other function with a decoded instruction.

Use `-PallowEmpty` only when the stock analyzer is expected to produce no new stack references.

The unit suite covers x86, x86-64, ARM, AArch64, MIPS, PowerPC and AVR8, including
nested inline calls, direct and indirect compiler fixups, literal and runtime
userops, segmented and overlay memory, mapped registers, delay slots and
preservation of pre-existing analysis data.

## Native process reuse

One idle engine is kept for up to five seconds after a successful analysis pass.
Concurrent analyses use separate engines. A cancelled exchange, failed exchange
or changed executable cannot leave a reusable process in the pool. The fixture
checks reuse of the same process, isolation between leases, cancellation and
idle exit on both build hosts.

In a Windows test of 20 identical, one-instruction protocol exchanges, the
median was 7.26 ms with a fresh process and 0.08 ms for an already running
process. This isolates process startup and IPC; it is not a Stack or Auto
Analyze benchmark. An 11-function x86-64 Windows input measured 52.42 ms in
Stack and 29.08 ms in GooseStack (1.80x, seven measured pairs), with all 526
instruction depths and database results matching.

## Real ELF examples

The historical coreutils, GCC and JVM results below are from `v0.1.0-beta.2`.

Debian Bookworm coreutils 9.1-1 **wc** and **sort** matched stock on all eight
inputs, with no delegation and 1,563 natively analyzed functions. The full
database snapshots matched, including all 15,851 stack references and 7,492
variables. Every compared instruction depth matched.

| Architecture | Inputs | Matching instruction depths |
| --- | --- | ---: |
| AArch64 | wc, sort | 22,280 |
| ARM hard-float | wc, sort | 18,607 |
| MIPS little-endian | wc, sort | 28,336 |
| PowerPC 64-bit little-endian | wc, sort | 25,901 |
| **Total** | **8** | **95,124** |

The Debian GCC 14.2.0-19 x86-64 **cc1** binary in the large comparison has this
SHA-256:

    02675980109a4a5496cddf67d5286de57942759edc830deaa525e36f9a2a0291

The same-program run listed 28,901 functions: 28,398 analyzed natively,
503 skipped (thunks and eight entries without a decoded instruction), and none
delegated. All 2,087,532 instruction depths, 164,933 stack references and
48,604 variables matched. With six workers, one measured pair after warm-up
took 77.22 s in Stack and 22.53 s in GooseStack (3.43x). The timing excludes
file loading, disassembly and comparison.

A separate JVM fixture exercised fields and recursion. Stock Stack is disabled
by the JVM processor spec in Auto Analyze; when both analyzers were called
explicitly, the three functions matched all 39 depths and four variables. Both
produced zero stack references and GooseStack used no delegation.

## Compiler-library and cross-architecture regressions

At `f4fe4de`, all 118,263 non-overlapping function ranges selected from
Debian's x86-64 `libLLVM.so.19.1` matched across twelve memory-bounded shards.
The Stack passes used six workers with locals enabled and parameter creation
disabled. There were no skipped or delegated functions in these selections.
All 12,132,581 depths, 1,924,480 references and 500,812 variables matched.

The ELF SHA-256 was
`3523f50f635d2a1ea47518a392451f2854b92823ceaf1345fb806099dd1a3b8a`.
Its [separate Debian symbols](https://debuginfod.debian.net/buildid/153555bb850d1955a88137c960da2deba32e4e92/debuginfo)
had the same build ID. This is a symbol-guided Stack comparison, not a
full Auto Analyze of the library.

At `2461f45`, two shards containing previous regressions matched again
across 17,990 functions, 1,959,254 depths, 315,218 references
and 79,434 variables, also without delegation. A separate targeted
run revisited seven functions with previous mismatches and matched all
8,382 depths, 2,091 references and 272 variables.

The same build matched Debian coreutils 9.1-1 `wc` and `sort` on AArch64,
ARM hard-float, MIPS little-endian and PowerPC64 little-endian with quick import
and both variable-creation options enabled. In total, 1,556 functions ran
natively with no delegation; all 87,380 depths, 14,639 references and 5,684
variables matched. These are Stack comparisons on the same imported databases,
not full Auto Analyze comparisons.

## Oversized functions

The beta.4 test fixture contains one x86-64 function with 280,007
instructions, above the previous 262,144-instruction ceiling. All depths,
both stack references and the one local variable matched on Linux
without delegation. A second fixture contains one 960,007-instruction
function and transmits a 34,560,848-byte frame, above the previous 32 MiB
transport ceiling. Stock and GooseStack match all depths, both references
and the local variable without delegation on this case as well.

```sh
bash tools/oversized-fixture.sh build/samples/oversized.so 480000
bash tools/elf-symbol-ranges.sh build/samples/oversized.so > build/samples/oversized.tsv
gradle compareStack -Pbinary=build/samples/oversized.so -PsymbolRanges=build/samples/oversized.tsv -Pdepths -PminDepthPacketBytes=33554433 -Prounds=0 -Pheap=3g
```

## Windows scaling

The `f4fe4de` build ran the 1,201-function x86-64 fixture on a Windows host
with 6 cores and 12 threads. Each row is the median of seven alternating
pairs after a warm-up, with locals enabled and parameter creation disabled.
All 43,233 depths and the full database snapshots matched at every worker
count, with no delegation.

| Workers | Stack | GooseStack | Ratio |
| ---: | ---: | ---: | ---: |
| 1 | 1,123.49 ms | 554.77 ms | 2.03x |
| 2 | 2,150.55 ms | 529.47 ms | 4.06x |
| 6 | 2,522.22 ms | 488.09 ms | 5.17x |
| 12 | 2,619.66 ms | 491.88 ms | 5.33x |

Six and twelve workers had almost identical GooseStack times on this input.
The higher ratio at twelve workers came from a slower Stack baseline.
The ratio against Stack is not a statement about total Auto Analyze speed.
The packaged Auto Analyze smoke tests separately passed on Windows (where.exe,
906 stack references and 372 locals) and Linux (wc, 920 references and 257
locals).

The fixtures define tested coverage, not a proof of equivalence for every
processor, compiler extension or database. The engine still reports
unrepresentable delay slots, unresolved compiler or memory inputs, and resource
limits rather than quietly
accepting partial results.
