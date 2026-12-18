# Changelog

All notable changes to this project are documented in this file.

## [0.3.0] - 2026-12-18

### Added

- Added CSV and syslog input parsers plus nested `httpRequest` JSON and CloudFront `scStatus` support.
- Added `login_bruteforce`, `request_flood`, and `recon_then_attack` correlation rules with new thresholds.
- Added `--config` JSON settings and `--correlate` cross-finding correlation.
- Added severity summary trailer in text output and documented exit codes 0/1/2.

### Changed

- Added gate tests for external config, correlations, severity overrides, and exit codes; all repositories stay above 90% branch coverage.
- Updated README with new formats, rules, config examples, and declared limits.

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

[0.3.0]: https://github.com/noahv10fox-byte/accesslog-audit/releases/tag/v0.3.0
[0.2.0]: https://github.com/noahv10fox-byte/accesslog-audit/releases/tag/v0.2.0
[0.1.0]: https://github.com/noahv10fox-byte/accesslog-audit/releases/tag/v0.1.0
