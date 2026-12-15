# Changelog

## [Unreleased]

## [0.1.0-beta.5] - 2026-12-15

### Fixed

- Do not collapse unresolved memory or temporary operands to zero merely because they share storage.
- Use the same native size limit throughout the framed transport, including packets above 32 MiB.

## [0.1.0-beta.4] - 2026-12-15

### Added

- Resolve target-address-dependent return injections using the indirect destinations reached by the native trace.
- Materialize processor-generated userops when their register or memory inputs become concrete, including inside another injected snippet.
- Match delayed stack operands whose instruction belongs to a different function without tracing that instruction separately.
- Trace inline calls across address spaces using the caller's and callee's original memory views.
- Preserve conditional P-code continuations after computed or nested compiler injections.

### Fixed

- Keep full-width symbolic memory displacements from aliasing 32-bit stack offsets.
- Match Stock when bitwise masks encounter suspect register constants.
- Preserve narrow symbolic register values across extending writes and later subregister reads.

### Changed

- Process larger native functions without packing control-flow edges into a fixed instruction-index range.
- Place oversized functions in separate native frames instead of falling back because an earlier job occupied part of the frame.

## [0.1.0-beta.3] - 2026-12-15

### Added

- Select context-independent return injections by the resolved indirect call's calling convention.

### Changed

- Reuse at most one idle native engine between nearby analysis passes and reap it automatically.

### Fixed

- Match the stock symbolic propagator's division, remainder and signed overflow behavior.

## [0.1.0-beta.2] - 2026-12-15

### Added

- Dispatch branched compiler fixups for resolved computed calls and imports.
- Follow segmented memory for x86 16-bit real and protected mode, including symbolic stack offsets.

### Changed

- Track all decoded delay slots, including terminal delays outside the function body, and raise the instruction ceiling to 262,144.
- Report differences from large comparison runs without quadratic list scans.
- Resolve larger calculated RAM tables within bounded native retries.
- Avoid redundant variable conflict scans for disjoint additions to empty stack frames.
- Avoid allocating injection metadata for ordinary instructions and reuse compiler payload lookups.

### Fixed

- Preserve existing outlying stack slots and references without extending the range for newly inferred references.
- Match which register writes survive a resumed P-code branch after an injection.
- Match suspect constants and byte-width comparisons in the stock symbolic propagator.
- Skip imported symbols with neither an entry instruction nor an existing stack frame.

## [0.1.0-beta.1] - 2026-12-15

### Added

- Initial repository and Ghidra extension build configuration.
- Project goals, architecture and correctness/performance evaluation criteria.
- Installable GooseStack function analyzer with Stack-compatible options and protected-variable handling.
- Parallel Goose engine for P-code flow, stack memory, call effects, operand references and frame layout.
- Packaged-extension comparisons against Ghidra Stack, including depth traces and timed rollback trials.
- Windows and Linux x86-64 builds, a headless analyzer switch and a multi-batch benchmark.
- Single-instruction MIPS delay-slot support, including conditional branches, branch-likely and calls.
- Isolated package smoke testing on Linux.
- Windows and Linux CI compare the packaged extension and smoke-test Auto Analyze; version tags publish verified ZIPs and SHA-256 checksums.
- Native branched direct call fixups, ABI return injections for direct and computed calls, and compiler userops with literal or runtime-known arguments.

### Changed

- Limit each distribution to the extension payload and omit local compiler paths from native diagnostics.
- Analyze nested and indirect inline calls natively while preserving the stock write order.
- Reuse one native process across batches within each analysis pass.
- Report any functions that still require stock analysis.

### Fixed

- Preserve undefined variable types and reject stack slots crossing offset zero before merging.
- Track concrete memory aliases, indirect imports, register widths and repeated-instruction limits.
- Match Ghidra's constant folding when a wide register is saved to the stack and reloaded in parts.
- Keep initial RAM separate from function writes, and do not treat zero bytes read from the image as constants.
- Preserve concrete aliases across RAM pages even when the pages occur out of order in the function snapshot.
- Fetch calculated RAM inputs on demand and retry only the affected functions before writing back.
- Separate concrete RAM by address space, honor word-addressed memory, and resolve overlay branches and image reads.
- Keep mapped register reads and writes coherent across direct operands and calculated addresses, including AVR8.
- Handle reads from SLEIGH constant space without treating them as process memory.
- Finish each function before honoring cancellation, and reject malformed native replies before write-back.
- Keep Stack enabled when the native engine is unavailable and support Windows PowerShell 5.1 setup.
