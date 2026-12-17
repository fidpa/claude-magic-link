# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.5.2] - 2026-12-17

### Security
- **Anyone able to intercept the IMAP connection could collect the IMAP
  password.** Up to 0.5.1 both the watcher (`ImapIdleWorker._connect()`)
  and `--check-provider` (`check_provider_probe()`) opened `IMAP4_SSL`
  without an explicit context, and imaplib's default context checks
  neither the certificate chain nor the hostname. A party on the network
  path (a hostile Wi-Fi, a compromised router, spoofed DNS) could present
  a self-signed certificate and receive the username and password on
  LOGIN, and with them the magic links in the mailbox. Both paths now
  share `open_imap()` in `imap.py`, which uses
  `ssl.create_default_context()` (`CERT_REQUIRED`, hostname check, system
  trust store); a server with a self-signed certificate is rejected
  before any credential is sent. Reported privately by Gil. Upgrading is
  recommended for every installation

### Upgrade notes
- Two setups that connected up to 0.5.1 now fail with
  `CERTIFICATE_VERIFY_FAILED`: an IMAP server with a self-signed or
  private-CA certificate, and a python.org-installer Python on macOS
  whose `Install Certificates.command` was never run (Homebrew Python is
  not affected). Both were connecting without any certificate check

## [0.5.1] - 2026-10-02

### Fixed
- The daemon no longer goes silently deaf after the Python interpreter is
  upgraded underneath it (e.g. `brew upgrade` replacing 3.14.7 with
  3.14.8). The stdlib modules the mail parser loads lazily were gone, so
  every mail was logged as `Skipping mail …: No module named
  'email.parser'` and no link opened until a manual restart. An
  `ImportError` while processing a mail now stops the daemon with exit
  code 75, and the service manager (launchd `SuccessfulExit=false`,
  systemd `Restart=`) starts a fresh process whose first scan picks up
  the pending links

### Changed
- Documentation alignment pass after v0.5.0: the README quick start shows
  `--check-provider`, the CLI reference quotes argparse's actual
  `--version` line, and the `[imap]` intro comment in
  `config.example.toml` lists `mailbox` among the per-account overrides
  it gained in v0.4.0
- README wording pass: the intro drops its problem/solution template,
  feature labels state facts instead of slogans ("Security-First",
  "Platform-Aware"), the DMARC section opens with why instead of "for
  maximum security" and is split into two paragraphs, and stock closers
  gave way to concrete sentences. Content unchanged, wording only

## [0.5.0] - 2026-08-29

### Added
- `--check-provider` evaluates the SECURITY.md onboarding probe: it
  searches each watched mailbox for probes (subject containing
  `claude-magic-link-probe`, at most 7 days old) and reports per account
  whether a forged pass for the trusted authserv-id survived delivery in
  usable form (`forged_pass_usable()` in `security.py`, judged by the
  same token parser the watcher uses, deliberately without the fail
  veto: survival is the question, not the overall verdict). Exit codes:
  0 all safe, 1 at least one unsafe, 2 not conclusive. The control-copy
  check of the fixture stays manual; the tool cannot see the sending hop

## [0.4.1] - 2026-08-29

### Changed
- Check 6's provider assumption is documented as its security boundary,
  not a footnote: `SECURITY.md` now states that the fail-first veto
  handles contradictions but cannot prove a lone pass came from the
  trusted hop, and gains a one-time onboarding fixture ("Testing your
  provider"): send a probe carrying a forged pass header claiming your
  provider's authserv-id to the watched address and to a control mailbox
  at a different provider (the control isolates the sending hop); if a
  usable forged header is still present on delivery, however
  reformatted, do not rely on auto-open for that mailbox. README and
  `config.example.toml` point to the fixture. Documentation only, no
  code change. Raised by a reviewer on Reddit

## [0.4.0] - 2026-08-29

### Added
- `mailbox` option, per `[imap]` default or per account: the watcher opens
  the configured folder (default `INBOX`) instead of always `INBOX`,
  read-only as before (`select` in `imap.py`, still with `readonly=True`).
  Pair it with a server-side rule that files Anthropic mail into a
  dedicated folder and the watcher never opens the rest of the mailbox.
  This is hygiene, not a security boundary: IMAP credentials are
  account-scoped, so a dedicated address with its own credentials remains
  the stronger scoping. Documented in README (Configuration and a new FAQ
  entry), `config.example.toml`, and as a new recommendation in
  `SECURITY.md`

## [0.3.3] - 2026-08-29

### Security
- Check 6 no longer depends on `Authentication-Results` header order: fail
  verdicts (`dmarc=fail` anywhere, `dkim=fail` for the sender domain) now
  veto across all trusted headers before any pass is accepted. Previously a
  forged pass header claiming the trusted authserv-id could short-circuit
  the scan before a genuine fail below it was seen; the authserv-id is
  attacker-controlled text and not self-authenticating (RFC 8601). The
  documented trust anchor in `SECURITY.md` now states the residual
  assumption: the provider strips foreign headers claiming its authserv-id
  or records a fail verdict for spoofed mail. README and
  `config.example.toml` describe the fail-first veto as well

## [0.3.2] - 2026-08-29

### Changed
- Double-hyphen asides (`--`) in README, `SECURITY.md`,
  `config.example.toml`, code comments, and the missing-host error message
  in `config.py` were replaced with regular punctuation (colon, semicolon,
  comma, or parentheses); they were the same dash in worse typography
- Module docstrings in `config.py` (now names all three password sources)
  and `__main__.py` (was missing one)

## [0.3.1] - 2026-08-29

### Changed
- Tagline in README, package metadata, and CLI help now leads with the
  effect ("Log in to Claude.ai without touching your inbox") instead of
  the mechanism; the old wording read as if the inbox still had to be
  opened
- README Quick Start now works from a pipx install: the configure step
  shows a minimal inline config instead of pointing at a file that only
  exists in a clone, and adds the `chmod 600` step
- README: PyPI and CI badges, example log output, a file-locations table
  (config, state, log, lock), a forwarding FAQ entry, and notes on
  reject notifications and the browser value semantics
- `SECURITY.md` and README now count the same six checks (sender, HTTPS,
  exact host, exact path, recipient match, DMARC/DKIM); the size and age
  limits are documented as hardening limits on top, not as checks

## [0.3.0] - 2026-08-29

### Added
- **`password_cmd` account option** -- read the IMAP password from a
  command's stdout (e.g. macOS Keychain, `pass`), executed once at
  startup without a shell
- **Per-account `host` / `port` overrides** -- watch mailboxes at
  different providers from one instance; `[imap]` now acts as the default
  and may be omitted when every account sets its own host

### Changed
- README: LaunchAgent and systemd examples now use `password_cmd` instead
  of a plaintext password in the service definition, and the LaunchAgent
  example mirrors a production setup (KeepAlive on failure only,
  ThrottleInterval)

## [0.2.0] - 2026-08-29

### Security
- **Exact token matching in DMARC/DKIM result parsing** -- the previous
  substring match accepted lookalike domains such as
  `header.d=mail.anthropic.com.evil.com` as a pass for `mail.anthropic.com`
- **Strict base64 validation for the recipient address in the link fragment**
  -- invalid input previously decoded to an empty string instead of being
  rejected; URL-safe base64 is now decoded correctly
- Startup warning when the config file contains an inline password but is
  readable by other users
- State, log, and lock directories are created with mode 0700

### Fixed
- Mails whose INTERNALDATE is slightly in the future (server clock ahead of
  the local clock) are no longer dropped; skew up to 120 s is clamped so
  links open reliably
- IMAP SEARCH filter now derives from `trusted_sender_domains` instead of a
  hardcoded domain, so custom sender domains are actually found
- Duplicate error output when the config file is missing
- macOS notifications now render non-ASCII text correctly
- Mails without a decodable body no longer raise an unhandled error
- Lock file is no longer unlinked on shutdown, closing a race in which two
  instances could hold locks on different inodes of the same path

### Added
- **Test suite** (pytest, 71 tests) covering the security checks including
  the documented attack cases, IMAP helpers, config loading, and state
  persistence
- **Ruff lint job and test job** in CI
- **PyPI publishing workflow** via GitHub Actions Trusted Publishing,
  triggered by published GitHub releases
- Ruff configuration and dev dependency group in `pyproject.toml`
- FAQ entries: why not stay logged in, Windows support status

### Removed
- Internal agent tooling (`.claude/`) from the public repository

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

[Unreleased]: https://github.com/fidpa/claude-magic-link/compare/v0.5.2...HEAD
[0.5.2]: https://github.com/fidpa/claude-magic-link/compare/v0.5.1...v0.5.2
[0.5.1]: https://github.com/fidpa/claude-magic-link/compare/v0.5.0...v0.5.1
[0.5.0]: https://github.com/fidpa/claude-magic-link/compare/v0.4.1...v0.5.0
[0.4.1]: https://github.com/fidpa/claude-magic-link/compare/v0.4.0...v0.4.1
[0.4.0]: https://github.com/fidpa/claude-magic-link/compare/v0.3.3...v0.4.0
[0.3.3]: https://github.com/fidpa/claude-magic-link/compare/v0.3.2...v0.3.3
[0.3.2]: https://github.com/fidpa/claude-magic-link/compare/v0.3.1...v0.3.2
[0.3.1]: https://github.com/fidpa/claude-magic-link/compare/v0.3.0...v0.3.1
[0.3.0]: https://github.com/fidpa/claude-magic-link/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/fidpa/claude-magic-link/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/fidpa/claude-magic-link/releases/tag/v0.1.0
