"""CLI entry point, link handler, and main loop."""

from __future__ import annotations

import argparse
import atexit
import contextlib
import fcntl
import logging
import logging.handlers
import os
import platform
import signal
import sys
import threading
from dataclasses import replace
from pathlib import Path
from types import FrameType

from claude_magic_link.config import Config, load_config
from claude_magic_link.imap import (
    ImapIdleWorker,
    MailCandidate,
    check_provider_probe,
)
from claude_magic_link.opener import notify, open_in_browser
from claude_magic_link.security import address_from_link, verify
from claude_magic_link.state import (
    STATE_KEEP,
    default_state_dir,
    load_state,
    save_state,
)

LOG_MAX_BYTES = 1_000_000
LOG_BACKUP_COUNT = 3
EXIT_RESTART_REQUIRED = 75  # EX_TEMPFAIL

_lock_handle = None


def _lock_path() -> Path:
    return default_state_dir().parent / 'claude-magic-link.lock'


def _log_file() -> Path:
    if platform.system() == 'Darwin':
        return Path.home() / 'Library' / 'Logs' / 'claude-magic-link.log'
    data_home = os.environ.get('XDG_DATA_HOME', '')
    base = Path(data_home) if data_home else Path.home() / '.local' / 'share'
    return base / 'claude-magic-link' / 'claude-magic-link.log'


def setup_logging(level: str) -> None:
    logger = logging.getLogger('claude-magic-link')
    log_path = _log_file()
    log_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    logger.setLevel(getattr(logging, level.upper(), logging.INFO))

    formatter = logging.Formatter('%(asctime)s [%(levelname)s] %(message)s')

    file_handler = logging.handlers.RotatingFileHandler(
        log_path,
        maxBytes=LOG_MAX_BYTES,
        backupCount=LOG_BACKUP_COUNT,
        encoding='utf-8',
    )
    file_handler.setFormatter(formatter)
    logger.addHandler(file_handler)

    stream_handler = logging.StreamHandler()
    stream_handler.setFormatter(formatter)
    logger.addHandler(stream_handler)


def acquire_lock() -> bool:
    global _lock_handle
    path = _lock_path()
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    handle = open(path, 'w', encoding='utf-8')  # noqa: SIM115
    try:
        fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        handle.close()
        logging.getLogger('claude-magic-link').error(
            'Already running (lock held by another instance)'
        )
        return False

    handle.write(str(os.getpid()))
    handle.flush()
    _lock_handle = handle
    atexit.register(_release_lock)
    return True


def _release_lock() -> None:
    global _lock_handle
    if _lock_handle is not None:
        with contextlib.suppress(OSError):
            fcntl.flock(_lock_handle.fileno(), fcntl.LOCK_UN)
            _lock_handle.close()
        _lock_handle = None
    # The lock file is deliberately left in place: unlinking it opens a
    # window in which two instances can flock different inodes of the
    # same path and both believe they hold the lock.


class LinkHandler:
    """Decides whether and how a candidate is handled.

    Shared across all IMAP workers. Thread-safe via internal lock.
    """

    def __init__(self, config: Config, dry_run: bool) -> None:
        self.config = config
        self.dry_run = dry_run
        self._lock = threading.Lock()
        self._seen = load_state()[-STATE_KEEP:]
        self._browser_map = {
            acc.email.lower(): acc.browser for acc in config.accounts
        }
        self._notified_rejects: set[str] = set()
        self._logger = logging.getLogger('claude-magic-link')

    def is_seen(self, message_id: str) -> bool:
        with self._lock:
            return message_id in self._seen

    def _reject_reason(self, cand: MailCandidate) -> str | None:
        security = replace(
            self.config.security, trusted_authserv_suffix=cand.authserv_suffix,
        )
        reason = verify(cand.sender, cand.url, cand.auth_results, security)
        if reason:
            return reason

        link_addr = address_from_link(cand.url)
        if link_addr is None:
            return "Link fragment does not contain a decodable recipient address"
        if link_addr.lower() != cand.to_addr:
            return (
                f"To header ({cand.to_addr!r}) and link address "
                f"({link_addr!r}) do not match"
            )

        if cand.to_addr not in self._browser_map:
            return f"No browser configured for {cand.to_addr!r}"
        return None

    def _report_reject(
        self, source: str, cand: MailCandidate, reason: str,
    ) -> None:
        with self._lock:
            first_time = cand.message_id not in self._notified_rejects
            self._notified_rejects.add(cand.message_id)

        if first_time:
            self._logger.error(f"[{source}] REJECTED: {reason}")
            notify('Claude link rejected', reason)
        else:
            self._logger.debug(
                f"[{source}] rejected again (already reported): {reason}"
            )

    def _try_reserve(self, message_id: str) -> bool:
        with self._lock:
            if message_id in self._seen:
                return False
            self._seen.append(message_id)
            self._seen = self._seen[-STATE_KEEP:]
            save_state(self._seen)
            return True

    def _unreserve(self, message_id: str) -> None:
        with self._lock:
            with contextlib.suppress(ValueError):
                self._seen.remove(message_id)
            save_state(self._seen)

    def handle(self, cand: MailCandidate, source: str) -> None:
        reason = self._reject_reason(cand)
        if reason:
            self._report_reject(source, cand, reason)
            return

        if not self._try_reserve(cand.message_id):
            self._logger.debug(f"[{source}] {cand.to_addr}: already opened")
            return

        browser = self._browser_map[cand.to_addr]

        if self.dry_run:
            self._logger.info(
                f"[{source}][dry-run] Would open {cand.to_addr} in "
                f"{browser} ({cand.age_seconds}s old)"
            )
            self._unreserve(cand.message_id)
            return

        if not open_in_browser(browser, cand.url):
            self._unreserve(cand.message_id)
            return

        self._logger.info(
            f"[{source}] Opened link for {cand.to_addr} in "
            f"{browser} ({cand.age_seconds}s old)"
        )


def run_once(handler: LinkHandler, config: Config) -> int:
    stop_event = threading.Event()
    workers = [
        ImapIdleWorker(acc, config, handler, stop_event)
        for acc in config.accounts
    ]
    result = 0
    for worker in workers:
        try:
            worker.scan_once()
        except Exception as exc:
            logging.getLogger('claude-magic-link').error(
                f"[imap:{worker.account.email}] Scan failed: {exc}"
            )
            result = 1

    logging.getLogger('claude-magic-link').info('Scan complete')
    return result


def run_daemon(
    handler: LinkHandler,
    config: Config,
    stop_event: threading.Event,
) -> int:
    logger = logging.getLogger('claude-magic-link')
    workers = [
        ImapIdleWorker(acc, config, handler, stop_event)
        for acc in config.accounts
    ]
    for worker in workers:
        worker.start()

    if not workers:
        logger.warning('No IMAP accounts active')

    logger.info(
        f"Daemon: IDLE on {len(workers)} account(s), "
        f"max age {config.max_age_minutes} min"
    )

    stop_event.wait()

    for worker in workers:
        worker.join(timeout=config.idle_duration + 2)
        if worker.is_alive():
            logger.debug(f"[imap:{worker.account.email}] still alive at shutdown")

    if any(worker.restart_reason for worker in workers):
        # Non-zero on purpose: launchd (KeepAlive/SuccessfulExit=false) and
        # systemd (Restart=on-failure) only restart a daemon that failed.
        logger.info('Stopped, restart required')
        return EXIT_RESTART_REQUIRED

    logger.info('Stopped')
    return 0


def run_check_provider(config: Config) -> int:
    """Report the onboarding-probe verdict per account.

    Exit codes: 0 all accounts safe, 1 at least one unsafe (takes
    precedence), 2 not conclusive for at least one account (no suffix
    configured, no probe found, or an error).
    """
    if not any(acc.trusted_authserv_suffix for acc in config.accounts):
        print(
            'Nothing to check: trusted_authserv_suffix is not configured.',
            file=sys.stderr,
        )
        return 2

    unsafe = False
    inconclusive = False
    for account in config.accounts:
        if not account.trusted_authserv_suffix:
            print(
                f"{account.email}: NOT CHECKED (no trusted_authserv_suffix "
                f"for this account)"
            )
            inconclusive = True
            continue
        try:
            status, detail = check_provider_probe(account, config)
        except Exception as exc:
            print(f"{account.email}: ERROR ({exc})")
            inconclusive = True
            continue
        if status == 'unsafe':
            print(
                f"{account.email}: UNSAFE ({detail}). Your provider does "
                f"not strip forged Authentication-Results headers; do not "
                f"rely on auto-open for this mailbox."
            )
            unsafe = True
        elif status == 'safe':
            print(f"{account.email}: OK ({detail})")
        else:
            print(
                f"{account.email}: NO PROBE ({detail}). Send the probe "
                f"from SECURITY.md first; its subject must contain "
                f"'claude-magic-link-probe'."
            )
            inconclusive = True
    if unsafe:
        return 1
    return 2 if inconclusive else 0


def warn_unverified_accounts(config: Config) -> None:
    """Warn when only some of the accounts verify DMARC/DKIM.

    The suffix belongs to the mailbox a mail is found in, not to the
    address in its To header: a mail for a protected address that lands
    in an unprotected mailbox is accepted without Check 6.
    """
    unverified = [
        acc.email for acc in config.accounts if not acc.trusted_authserv_suffix
    ]
    if unverified and len(unverified) < len(config.accounts):
        logging.getLogger('claude-magic-link').warning(
            f"No trusted_authserv_suffix for {', '.join(unverified)}: mail "
            f"found there is opened without DMARC/DKIM verification"
        )


def positive_int(value: str) -> int:
    try:
        parsed = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError(
            f"{value!r} is not an integer"
        ) from None
    if parsed <= 0:
        raise argparse.ArgumentTypeError(f"{value!r} must be greater than 0")
    return parsed


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog='claude-magic-link',
        description='Log in to Claude.ai without touching your inbox: '
                    'magic links auto-open via IMAP IDLE',
    )
    parser.add_argument(
        '--config', '-c',
        type=Path,
        default=None,
        help='Path to config.toml (default: platform-specific location)',
    )
    parser.add_argument(
        '--once',
        action='store_true',
        help='Single scan instead of continuous watching',
    )
    parser.add_argument(
        '--dry-run',
        action='store_true',
        help='Log what would happen without opening anything',
    )
    parser.add_argument(
        '--check-provider',
        action='store_true',
        help='Evaluate the SECURITY.md onboarding probe in each mailbox '
             'and exit (see "Testing your provider")',
    )
    parser.add_argument(
        '--max-age',
        type=positive_int,
        default=None,
        help='Only process mails younger than N minutes (default: from config)',
    )
    parser.add_argument(
        '--verbose', '-v',
        action='store_true',
        help='Enable debug logging',
    )
    parser.add_argument(
        '--version',
        action='version',
        version=f'%(prog)s {_get_version()}',
    )
    return parser.parse_args()


def _get_version() -> str:
    from claude_magic_link import __version__
    return __version__


def main() -> int:
    args = parse_args()

    log_level = 'DEBUG' if args.verbose else None

    try:
        config = load_config(args.config)
    except ValueError as exc:
        print(f"Configuration error: {exc}", file=sys.stderr)
        # For --check-provider, 1 is reserved for a surviving forged pass.
        return 2 if args.check_provider else 1

    if log_level:
        config.log_level = log_level
    setup_logging(config.log_level)

    if args.max_age is not None:
        config.max_age_minutes = args.max_age

    logger = logging.getLogger('claude-magic-link')
    endpoints = ', '.join(sorted({f"{a.host}:{a.port}" for a in config.accounts}))
    logger.info(
        f"Config: {len(config.accounts)} account(s), IMAP {endpoints}"
    )
    warn_unverified_accounts(config)

    if args.check_provider:
        return run_check_provider(config)

    handler = LinkHandler(config, dry_run=args.dry_run)

    if args.once:
        if not args.dry_run and not acquire_lock():
            return 1
        return run_once(handler, config)

    if not acquire_lock():
        return 1

    stop_event = threading.Event()

    def request_stop(signum: int, _frame: FrameType | None) -> None:
        logger.info(f"Signal {signum} received, shutting down")
        stop_event.set()

    signal.signal(signal.SIGINT, request_stop)
    signal.signal(signal.SIGTERM, request_stop)

    return run_daemon(handler, config, stop_event)
