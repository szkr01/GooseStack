# Third-party components

The stack analysis implements the behavior of Ghidra 12.1.4's
`StackVariableAnalyzer`, `NewFunctionStackAnalysisCmd`, `SymbolicPropogator` and
`VarnodeContext`. The implementation adapts the analysis rules to a separate
Goose process and uses Ghidra's public APIs to update the program. Ghidra is
provided by the user. The extension does not redistribute Ghidra libraries.

* [Ghidra](https://github.com/NationalSecurityAgency/ghidra) and the
  [Goose compiler runtime](https://github.com/aardappel/goose) use the
  [Apache License, Version 2.0](licenses/Apache-2.0.txt).
* Windows builds statically link the [MinGW-w64 runtime](licenses/MinGW-w64-runtime.txt)
  and [winpthreads](licenses/winpthreads.txt).
