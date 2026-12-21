"""IMAP IDLE worker for real-time magic link detection.

Uses the IMAP4.idle() API (Python 3.14+) for efficient push-based
notification. Operates strictly read-only (EXAMINE, BODY.PEEK): no flags
are set, no messages moved or deleted.
"""

from __future__ import annotations

import contextlib
import email
import logging
import random
import re
import ssl
import threading
import time
from email import policy
from email.utils import parseaddr
from imaplib import IMAP4, IMAP4_SSL, Internaldate2tuple
from typing import TYPE_CHECKING

from claude_magic_link.security import (
    extract_magic_link,
    forged_pass_usable,
    message_id_or_hash,
)

if TYPE_CHECKING:
    from claude_magic_link.cli import LinkHandler
    from claude_magic_link.config import AccountConfig, Config

logger = logging.getLogger('claude-magic-link')

SOCKET_TIMEOUT = 30
MAX_MAIL_BYTES = 512 * 1024
SEARCH_SINCE_DAYS = 1
CLOCK_SKEW_TOLERANCE = 120

PROBE_SUBJECT = 'claude-magic-link-probe'
PROBE_SEARCH_DAYS = 7

BACKOFF_BASE = 15.0
BACKOFF_MAX = 300.0
BACKOFF_JITTER = 10.0


class InterpreterChanged(Exception):
    """A lazy import failed while the daemon was running.

    The modules were all importable at startup, so this means the Python
    installation was replaced underneath the process (typically a package
    manager upgrading the interpreter in place). Every later mail would
    fail the same way; only a fresh process recovers.
    """


def _backoff_delay(attempt: int) -> float:
    delay = min(BACKOFF_BASE * (2 ** attempt), BACKOFF_MAX)
    return delay + random.uniform(0, BACKOFF_JITTER)  # noqa: S311


def open_imap(account: AccountConfig) -> IMAP4_SSL:
    """Open a TLS connection that verifies the server certificate.

    Without an explicit context, imaplib falls back to
    ssl._create_stdlib_context(), which checks neither the certificate
    chain nor the hostname: anyone on the network path could present
    their own certificate and receive the IMAP password on LOGIN.
    create_default_context() requires a valid chain from the system
    trust store and a matching hostname.
    """
    return IMAP4_SSL(
        account.host, account.port,
        ssl_context=ssl.create_default_context(), timeout=SOCKET_TIMEOUT,
    )


def effective_age(age_seconds: int | None) -> int | None:
    """Clamp small negative ages to zero.

    INTERNALDATE comes from the server clock; a server slightly ahead of
    the local clock would otherwise make brand-new mail look invalid and
    the link would never open (the next scan only runs on a new event).
    """
    if age_seconds is None or age_seconds < -CLOCK_SKEW_TOLERANCE:
        return None
    return max(age_seconds, 0)


def html_body(message: email.message.EmailMessage) -> str:
    part = message.get_body(preferencelist=('html', 'plain'))
    if part is None:
        return ''
    try:
        return str(part.get_content())
    except (LookupError, ValueError, UnicodeError, AttributeError, TypeError) as exc:
        logger.warning(f"Could not decode mail body ({exc})")
        return ''


def has_bare_newline(header_bytes: bytes) -> bool:
    """Whether a CR or LF stands alone in a CRLF-terminated header section.

    Python's parser starts a new header after either one. A mail server
    that does not would neither see nor strip a forged header behind it.
    A section using LF throughout is accepted.
    """
    if b'\r' not in header_bytes:
        return False
    rest = header_bytes.replace(b'\r\n', b'')
    return b'\r' in rest or b'\n' in rest


def auth_results_of(message: email.message.EmailMessage) -> list[str]:
    """Return the raw Authentication-Results values.

    message.get_all() would decode RFC 2047 encoded words. The header
    quotes sender-controlled addresses, and decoding turns their harmless
    characters into semicolons and parentheses, i.e. into forged verdicts.
    """
    return [
        str(value) for name, value in message.raw_items()
        if name.lower() == 'authentication-results'
    ]


class MailCandidate:
    __slots__ = (
        'age_seconds',
        'auth_results',
        'authserv_suffix',
        'message_id',
        'sender',
        'to_addr',
        'url',
    )

    def __init__(
        self,
        message_id: str,
        sender: str,
        to_addr: str,
        url: str,
        age_seconds: int,
        auth_results: list[str],
        authserv_suffix: str,
    ) -> None:
        self.message_id = message_id
        self.sender = sender
        self.to_addr = to_addr
        self.url = url
        self.age_seconds = age_seconds
        self.auth_results = auth_results
        # Of the mailbox the mail was found in, never derived from the To
        # header: the sender must not be able to pick the suffix.
        self.authserv_suffix = authserv_suffix


def check_provider_probe(account: AccountConfig, config: Config) -> tuple[str, str]:
    """Evaluate the SECURITY.md onboarding probe for one account.

    Searches the watched mailbox for probes (subject contains
    PROBE_SUBJECT, at most PROBE_SEARCH_DAYS old) and returns one of
    ('unsafe', detail): a forged pass survived in usable form,
    ('safe', detail): probes found, no usable forged pass,
    ('no-probe', detail): nothing to evaluate.
    Read-only like the watcher (EXAMINE, BODY.PEEK).
    """
    conn = open_imap(account)
    try:
        conn.login(account.email, account.password)
        typ, _ = conn.select(account.mailbox, readonly=True)
        if typ != 'OK':
            raise IMAP4.error(
                f"Could not open mailbox {account.mailbox!r}: {typ}"
            )

        since = time.strftime(
            '%d-%b-%Y', time.gmtime(time.time() - PROBE_SEARCH_DAYS * 86400),
        )
        typ, data = conn.uid(
            'SEARCH', 'SINCE', since, 'SUBJECT', f'"{PROBE_SUBJECT}"',
        )
        uids = data[0].split() if typ == 'OK' and data and data[0] else []
        if not uids:
            return (
                'no-probe',
                f"no mail with subject containing {PROBE_SUBJECT!r} in "
                f"{account.mailbox!r} (last {PROBE_SEARCH_DAYS} days)",
            )

        checked = 0
        for uid in uids:
            typ, meta = conn.uid('FETCH', uid, '(BODY.PEEK[HEADER])')
            if typ != 'OK':
                continue
            head_part = ImapIdleWorker._find_literal(meta)
            if head_part is None:
                continue
            checked += 1
            header = email.message_from_bytes(head_part[1], policy=policy.default)
            if forged_pass_usable(
                auth_results_of(header),
                config.security.trusted_sender_domains,
                account.trusted_authserv_suffix,
            ):
                return (
                    'unsafe',
                    f"probe {uid.decode()} still carries a usable forged "
                    f"pass for the trusted authserv-id",
                )
        if checked < len(uids):
            raise IMAP4.error(
                f"only {checked} of {len(uids)} probe(s) could be read"
            )
        return (
            'safe',
            f"{checked} probe(s) checked, no usable forged pass survived",
        )
    finally:
        with contextlib.suppress(OSError, ssl.SSLError, IMAP4.error):
            conn.logout()


class ImapIdleWorker(threading.Thread):
    """Watches one IMAP mailbox via IDLE for incoming magic links."""

    def __init__(
        self,
        account: AccountConfig,
        config: Config,
        handler: LinkHandler,
        stop_event: threading.Event,
    ) -> None:
        super().__init__(name=f"imap-{account.email}", daemon=True)
        self.account = account
        self.config = config
        self.handler = handler
        self.stop_event = stop_event
        self._conn: IMAP4_SSL | None = None
        self.restart_reason: str | None = None

    def scan_once(self) -> None:
        self._connect()
        try:
            self._scan()
        finally:
            self._close()

    def run(self) -> None:
        attempt = 0
        while not self.stop_event.is_set():
            try:
                self._connect()
                self._scan()
                attempt = 0
                while not self.stop_event.is_set():
                    if self._idle_wait():
                        self._scan()
                    attempt = 0
            except InterpreterChanged as exc:
                self.restart_reason = str(exc)
                logger.error(
                    f"[imap:{self.account.email}] {exc}. Python installation "
                    f"changed while running; exiting so the service manager "
                    f"restarts the daemon"
                )
                self.stop_event.set()
            except (OSError, ssl.SSLError, IMAP4.error) as exc:
                delay = _backoff_delay(attempt)
                attempt += 1
                logger.error(
                    f"[imap:{self.account.email}] Error: {exc}. "
                    f"Retrying in {delay:.0f}s"
                )
                self.stop_event.wait(delay)
            finally:
                self._close()

    def _connect(self) -> None:
        self._conn = open_imap(self.account)
        self._conn.login(self.account.email, self.account.password)
        typ, _ = self._conn.select(self.account.mailbox, readonly=True)
        if typ != 'OK':
            raise IMAP4.error(
                f"Could not open mailbox {self.account.mailbox!r}: {typ}"
            )
        logger.info(f"[imap:{self.account.email}] Connected, listening via IDLE")

    def _close(self) -> None:
        if self._conn is None:
            return
        with contextlib.suppress(OSError, ssl.SSLError, IMAP4.error):
            self._conn.logout()
        self._conn = None

    def _idle_wait(self) -> bool:
        conn = self._conn
        if conn is None:
            raise IMAP4.error('no connection')
        with conn.idle(duration=self.config.idle_duration) as idler:
            for typ, _data in idler:
                name = typ.decode() if isinstance(typ, bytes) else str(typ)
                if name.upper() in ('EXISTS', 'RECENT'):
                    return True
        return False

    def _scan(self) -> None:
        conn = self._conn
        if conn is None:
            return

        cutoff = time.time() - SEARCH_SINCE_DAYS * 86400
        since = time.strftime('%d-%b-%Y', time.gmtime(cutoff))
        for uid in self._search_uids(conn, since):
            try:
                cand = self._build_candidate(uid)
            except ImportError as exc:
                raise InterpreterChanged(
                    f"Cannot process mail {uid!r}: {exc}"
                ) from exc
            except Exception as exc:
                logger.error(
                    f"[imap:{self.account.email}] Skipping mail {uid!r}: {exc}"
                )
                continue
            if cand is not None:
                self.handler.handle(cand, source=f"imap:{self.account.email}")

    def _search_uids(self, conn: IMAP4_SSL, since: str) -> list[bytes]:
        uids: list[bytes] = []
        for domain in self.config.security.trusted_sender_domains:
            typ, data = conn.uid(
                'SEARCH', 'SINCE', since, 'FROM', f'"{domain}"',
            )
            if typ == 'OK' and data and data[0]:
                uids.extend(data[0].split())
        return list(dict.fromkeys(uids))

    @staticmethod
    def _find_literal(resp: list) -> tuple[bytes, bytes] | None:
        for part in resp:
            if isinstance(part, tuple) and len(part) == 2:
                return part[0], part[1]
        return None

    def _build_candidate(self, uid: bytes) -> MailCandidate | None:
        conn = self._conn
        if conn is None:
            return None

        typ, meta = conn.uid(
            'FETCH', uid, '(INTERNALDATE RFC822.SIZE BODY.PEEK[HEADER])',
        )
        if typ != 'OK':
            return None
        head_part = self._find_literal(meta)
        if head_part is None:
            return None
        info, header_bytes = head_part

        age_seconds = effective_age(self._age_from_internaldate(info))
        if age_seconds is None:
            return None
        if age_seconds > self.config.max_age_minutes * 60:
            return None

        size = self._size_from_info(info)
        if size is not None and size > MAX_MAIL_BYTES:
            logger.warning(
                f"[imap:{self.account.email}] Mail {uid!r} too large ({size} B)"
            )
            return None

        if has_bare_newline(header_bytes):
            logger.warning(
                f"[imap:{self.account.email}] Skipping mail {uid!r}: bare CR "
                f"or LF in its header section"
            )
            return None

        header = email.message_from_bytes(header_bytes, policy=policy.default)
        raw_id = header['Message-ID']
        if raw_id and self.handler.is_seen(str(raw_id).strip()):
            return None

        typ, full = conn.uid('FETCH', uid, '(BODY.PEEK[])')
        if typ != 'OK':
            return None
        body_part = self._find_literal(full)
        if body_part is None:
            return None
        message = email.message_from_bytes(body_part[1], policy=policy.default)

        url = extract_magic_link(html_body(message))
        if not url:
            return None

        return MailCandidate(
            message_id=message_id_or_hash(message['Message-ID'], url),
            sender=parseaddr(str(message['From'] or ''))[1],
            to_addr=parseaddr(str(message['To'] or ''))[1].lower(),
            url=url,
            age_seconds=age_seconds,
            auth_results=auth_results_of(message),
            authserv_suffix=self.account.trusted_authserv_suffix,
        )

    @staticmethod
    def _age_from_internaldate(info: bytes) -> int | None:
        try:
            parsed = Internaldate2tuple(info)
        except (ValueError, IMAP4.error):
            return None
        if parsed is None:
            return None
        return int(time.time() - time.mktime(parsed))

    @staticmethod
    def _size_from_info(info: bytes) -> int | None:
        match = re.search(rb'RFC822\.SIZE (\d+)', info)
        return int(match.group(1)) if match else None
