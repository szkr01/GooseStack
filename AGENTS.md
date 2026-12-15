# AGENTS.md

## Development

- Implement GooseStack as a Ghidra extension that replaces the built-in Stack analyzer without modifying Ghidra itself.
- Keep the Java integration thin; perform analysis in Goose with batch input/output and parallel computation independent of Ghidra's database.
- Preserve analysis semantics and compare results with the stock Stack analyzer. Measure speed on identical inputs and settings.
- Keep changes focused. Run targeted tests before committing; do not claim unmeasured performance improvements.

## CHANGELOG.md

- Update `## [Unreleased]` for each meaningful implementation change.
- Use concise bullets under `### Added`, `### Changed`, or `### Fixed` as applicable. Describe what changed, not the work process.
- Include measured performance results only when verified; omit routine commits and formatting-only edits.
- On release, move unreleased entries to a versioned heading with a date (`YYYY-MM-DD`).
