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

Use `-PallowEmpty` only when the stock analyzer is expected to produce no new stack references.

The unit suite covers x86, x86-64, ARM, AArch64, MIPS, PowerPC and AVR8, including
nested inline calls, direct and indirect compiler fixups, literal and runtime
userops, segmented and overlay memory, mapped registers, delay slots and
preservation of pre-existing analysis data.

## Real ELF examples

Debian Bookworm coreutils 9.1-1 **wc** and **sort** were compared on ARM hard-float,
AArch64, MIPS little-endian and PPC64 little-endian. The first eight comparisons
matched the reference and variable snapshots. Later changes eliminated the RAM
and indirect ABI cases that were delegated in the initial comparisons.

The Debian GCC 14.2.0-19 x86-64 **cc1** binary in the large comparison has this
SHA-256:

    02675980109a4a5496cddf67d5286de57942759edc830deaa525e36f9a2a0291

The 157c314 runtime passed the large same-program comparison: 28,901 functions
listed, 28,397 analyzed natively, 503 skipped, one delegated. The skipped
functions included thunks and eight entries without a decoded instruction.
All 164,933 stack references and 48,604 variables matched. The 2,084,393
instruction depths produced by the native path also matched. With six workers,
one measured pair after warm-up took 65.94 s in Stack and 24.90 s in GooseStack
(2.65x); loading, disassembly and the comparison are not timed.

The delegated function was then included in a focused three-function comparison
at fa99c0d. All three used GooseStack, and 6,582 depths, 589 references and 101
variables matched. This focused comparison does not replace a full-corpus rerun.

## Windows scaling baseline

At f011467, the synthetic x86-64 fixture contained 1,201 functions. Each row is
the median of seven alternating pairs after a warm-up, with locals enabled and
parameter creation disabled. All 43,233 instruction depths and the database
snapshots matched, with no delegation.

| Workers | Stack | GooseStack | Ratio |
| ---: | ---: | ---: | ---: |
| 1 | 1,435.79 ms | 586.27 ms | 2.45x |
| 2 | 2,401.59 ms | 581.59 ms | 4.13x |
| 6 | 2,745.72 ms | 578.05 ms | 4.75x |
| 12 | 2,739.48 ms | 587.71 ms | 4.66x |

The native analyzer was nearly flat from two to twelve workers on this input.
The ratio against Stack is not a statement about total Auto Analyze speed.

The fixtures define tested coverage, not a proof of equivalence for every
processor, compiler extension or database. Processor-specific dynamic payloads
and target-dependent return mechanisms are examples of remaining compatibility
paths. Unresolved inputs and resource limits are reported rather than quietly
accepting partial results.
