# Changelog

## 1.0.0 - 2026-12-16

First version of Yamato Security's fork of SecurityRonin/amcache-forensic: `amcache-core` 0.2.0
and `amcache-forensic` 0.2.0. (@YamatoSecurity)

### Changed
- License: ys-amcache-parser is now copyright Shirofune Security Co., Ltd. and released under the
  Reciprocal Public License 1.5 (RPL-1.5) instead of Apache-2.0. Upstream's code stays under
  Apache-2.0 (`LICENSE-APACHE`). (#7) (@YamatoSecurity)
- The crates are named after their repository: `ys-amcache-parser` (was `amcache-forensic`;
  library `amcache_forensic`) and `ys-amcache-parser-core` (was `amcache-core`; library
  `amcache_core`), version 1.0.0, on Rust's 2024 edition, and require Rust 1.99. (#6)
  (@YamatoSecurity)
- The command is named after the repository, `ys-amcache-parser` (was `amcache4n6`), in its
  messages and in the `tool.name` of its JSON and JSON Lines output. (#5) (@YamatoSecurity)

### Added
- More metadata for each file entry: the source key path and its last-written time, the original
  file name, description, long path hash, file ID, SHA-256, binary and product versions, link date,
  AppX package names, language, the PE and OS-component flags, the USN and every registry value.
  (@YamatoSecurity)
- More metadata for each device entry: hardware and compatible IDs, class and container GUIDs,
  driver details, INF files, install dates and state, filters, and matching and parent IDs.
  (@YamatoSecurity)
- Structured output with `--format json`, `jsonl` or `csv` (`Amcache_summary.csv`,
  `Amcache_findings.csv`, `Amcache_files.csv` and `Amcache_devices.csv`). See `docs/output.md`.
  (@YamatoSecurity)
- Inventory output without findings for library consumers: `output::write_inventory_text`,
  `write_inventory_jsonl` and `write_inventory_csv_directory`. (#10) (@YamatoSecurity)
