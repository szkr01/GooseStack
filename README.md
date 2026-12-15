# GooseStack

A Ghidra extension that replaces the standard Stack analyzer with a native stack analysis engine written in [Goose](https://github.com/aardappel/goose).

## Goals

- Preserve Ghidra-compatible stack references, local variables, parameters and stack-depth results.
- Reduce analysis time through compact data structures and parallel analysis of functions while respecting call dependencies.
- Extract analysis inputs from Ghidra in batches, compute independently of its database and write results back in batches.
- Distribute as an installable Ghidra extension without modifying the Ghidra installation.
- Measure correctness and performance against the stock Stack analyzer on identical binaries.

## Design

The Java analyzer will extract P-code, control-flow and calling-convention data. The Goose engine will analyze the data and return results through a native interface. Java will apply the results to Ghidra. The stock analyzer can be disabled using Ghidra's analysis options.

## Build

Set `GHIDRA_INSTALL_DIR` to the root of a Ghidra installation and use the Gradle/JDK versions required by that installation.

```powershell
gradle -PGHIDRA_INSTALL_DIR="C:\path\to\ghidra" buildExtension
```

## Status

Bootstrap only. The analyzer and native engine are not implemented yet; no performance claims have been validated.

See [CHANGELOG.md](CHANGELOG.md) for development history.
