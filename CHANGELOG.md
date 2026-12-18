# Changelog

All notable changes to this project are documented in this file.

## [0.2.0] - 2026-12-18

### Added

- Added JSON-lines parser with automatic format detection.
- Added `log4j_jndi`, `webshell_probe`, `ssrf_attempt`, and `server_error_burst` rules, and expanded sensitive path coverage.
- Added `--max-5xx` threshold.
- Added common CI gate: `--format text|json|sarif`, `--fail-on`, `--min-severity`, `--ignore`, `--baseline`/`--write-baseline`.

### Changed

- Raised the coverage gate to 90% branch coverage and added gate, fuzz, and edge-case tests.
- Updated README with new input formats, gate options, a real output example, and declared limits.

## [0.1.0] - 2026-12-16

Initial release.

[0.2.0]: https://github.com/noahv10fox-byte/accesslog-audit/releases/tag/v0.2.0
[0.1.0]: https://github.com/noahv10fox-byte/accesslog-audit/releases/tag/v0.1.0
