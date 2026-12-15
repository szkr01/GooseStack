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

The measurements in this section and the Windows scaling baseline are from
`v0.1.0-beta.2`.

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

## Windows scaling baseline

The synthetic x86-64 fixture contained 1,201 functions. Each row is the median
of seven alternating pairs after a warm-up, with locals enabled and parameter
creation disabled. All 43,233 depths, 13,200 references and 6,002 variables
matched. GooseStack analyzed all 1,201 functions with no delegation.

| Workers | Stack | GooseStack | Ratio |
| ---: | ---: | ---: | ---: |
| 1 | 1,271.33 ms | 518.04 ms | 2.45x |
| 2 | 2,674.07 ms | 609.35 ms | 4.39x |
| 6 | 2,908.15 ms | 593.68 ms | 4.90x |
| 12 | 2,766.14 ms | 533.68 ms | 5.18x |

More workers did not improve GooseStack's time consistently on this input.
The ratio against Stack is not a statement about total Auto Analyze speed.
The packaged Auto Analyze smoke tests separately passed on Windows (where.exe,
906 stack references and 372 locals) and Linux (wc, 920 references and 257
locals).

The fixtures define tested coverage, not a proof of equivalence for every
processor, compiler extension or database. Processor-specific dynamic payloads
and target-dependent return mechanisms are examples of remaining compatibility
paths. Unresolved inputs and resource limits are reported rather than quietly
accepting partial results.
