# Changelog

All notable changes to this project are documented in this file.

## [0.1.0] - 2026-12-16

### Added

- Parse Apache/Nginx common and combined access log lines.
- Detect path traversal, injection markers, sensitive paths, scanner user agents, and suspicious HTTP methods.
- Detect clients with many 404 responses or 401/403 authentication failures using configurable thresholds.
- Per-client summary with text and JSON reports.
- CLI entry point `accesslog-audit`.

[0.1.0]: https://github.com/noahv10fox-byte/accesslog-audit/releases/tag/v0.1.0
