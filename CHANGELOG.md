# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0] - 2026-08-29

### Added
- **IMAP IDLE watcher** for real-time magic link detection (Python 3.14+ `IMAP4.idle()` API)
- **Multi-account support** with per-account browser mapping (macOS bundle IDs and Linux commands)
- **6-layer security model**: sender domain, HTTPS, host, path, recipient matching, DMARC/DKIM verification
- **Per-result DKIM parsing** preventing cross-domain authentication bypass
- **Recipient validation** rejecting links with undecodable fragment addresses
- **Atomic deduplication** via `_try_reserve()` preventing race conditions across IMAP workers
- **Daemon mode** with auto-reconnect, exponential backoff, and graceful shutdown (SIGINT/SIGTERM)
- **Single-scan mode** (`--once`) for cron-style operation
- **Dry-run mode** (`--dry-run`) for safe testing
- **Desktop notifications** via osascript (macOS) and notify-send (Linux)
- **Single-instance locking** via flock in a user-private directory
- **Rotating log files** (1 MB, 3 backups) in platform-specific locations
- **Atomic state persistence** with temp-file write and rename
- **Zero dependencies** -- pure Python standard library
- **CLI** with argparse (`--config`, `--once`, `--dry-run`, `--max-age`, `--verbose`, `--version`)
- **Platform-aware paths** for config, state, logs, and lock files (macOS/Linux)
- **py.typed marker** for downstream type checking
- **CI** with 5 jobs: syntax check, version consistency, markdown links, changelog links, gitleaks
- **LaunchAgent and systemd examples** in README
- **Security documentation** (SECURITY.md) with threat model and recommendations

[Unreleased]: https://github.com/fidpa/claude-magic-link/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/fidpa/claude-magic-link/releases/tag/v0.1.0
