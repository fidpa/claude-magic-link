"""Tests for the connection-free helpers of the IMAP worker."""

from __future__ import annotations

import base64
import ssl
import threading
import time
from collections.abc import Callable
from email import message_from_bytes, policy
from email.message import EmailMessage
from imaplib import IMAP4
from types import SimpleNamespace
from typing import Any

import pytest

from claude_magic_link import cli
from claude_magic_link import imap as imap_module
from claude_magic_link.config import AccountConfig, Config, SecurityConfig
from claude_magic_link.imap import (
    CLOCK_SKEW_TOLERANCE,
    ImapIdleWorker,
    InterpreterChanged,
    auth_results_of,
    check_provider_probe,
    effective_age,
    has_bare_newline,
    html_body,
)


class TestEffectiveAge:
    def test_positive_age_unchanged(self) -> None:
        assert effective_age(42) == 42

    def test_zero_unchanged(self) -> None:
        assert effective_age(0) == 0

    def test_small_negative_clamped_to_zero(self) -> None:
        # Server clock slightly ahead of ours: the mail is brand new,
        # not invalid.
        assert effective_age(-5) == 0
        assert effective_age(-CLOCK_SKEW_TOLERANCE) == 0

    def test_large_negative_rejected(self) -> None:
        assert effective_age(-CLOCK_SKEW_TOLERANCE - 1) is None

    def test_none_passthrough(self) -> None:
        assert effective_age(None) is None


class TestHtmlBody:
    def test_prefers_html_part(self) -> None:
        msg = EmailMessage()
        msg.set_content('plain variant')
        msg.add_alternative('<p>html variant</p>', subtype='html')
        assert 'html variant' in html_body(msg)

    def test_falls_back_to_plain(self) -> None:
        msg = EmailMessage()
        msg.set_content('plain only')
        assert 'plain only' in html_body(msg)

    def test_empty_message(self) -> None:
        assert html_body(EmailMessage()) == ''


class TestAuthResultsOf:
    def test_collects_all_headers(self) -> None:
        msg = EmailMessage()
        msg['Authentication-Results'] = 'mx.a.example; dmarc=pass'
        msg['Authentication-Results'] = 'mx.b.example; dkim=pass'
        results = auth_results_of(msg)
        assert len(results) == 2
        assert 'dmarc=pass' in results[0]

    def test_missing_header(self) -> None:
        assert auth_results_of(EmailMessage()) == []

    def test_name_is_case_insensitive(self) -> None:
        raw = b'AUTHENTICATION-RESULTS: mx.a.example; dkim=pass\r\n\r\n'
        msg = message_from_bytes(raw, policy=policy.default)
        assert auth_results_of(msg) == ['mx.a.example; dkim=pass']


HOME = 'you@example.com'
HOME_SUFFIX = 'mx.example.com'
GLOBAL_SUFFIX = 'mx.global.example'
OPENDKIM = (
    'mx.example.com;\r\n\tdkim=pass (2048-bit key; unprotected) '
    'header.d=mail.anthropic.com header.i=@mail.anthropic.com '
    'header.a=rsa-sha256 header.s=s1 header.b=abcdefgh;\r\n'
    '\tdkim-atps=neutral'
)


def raw_mail(auth_results: str, subject: str = 'Your login link') -> bytes:
    encoded = base64.b64encode(HOME.encode()).decode()
    return (
        f'Authentication-Results: {auth_results}\r\n'
        f'From: Anthropic <login@mail.anthropic.com>\r\n'
        f'To: {HOME}\r\n'
        f'Subject: {subject}\r\n'
        f'Message-ID: <id@host>\r\n'
        f'Content-Type: text/plain; charset=utf-8\r\n\r\n'
        f'https://claude.ai/magic-link#token:{encoded}\r\n'
    ).encode()


class FakeConnection:
    """Answers the few IMAP commands the watcher uses, from one raw mail."""

    def __init__(self, raw: bytes, readable: bool = True) -> None:
        self.raw = raw
        self.readable = readable

    def login(self, _user: str, _password: str) -> None: ...

    def logout(self) -> None: ...

    def select(self, _mailbox: str, readonly: bool) -> tuple[str, list[bytes]]:
        assert readonly
        return 'OK', [b'1']

    def uid(self, command: str, *_args: Any) -> tuple[str, list[Any]]:
        if command == 'SEARCH':
            return 'OK', [b'7']
        if not self.readable:
            return 'NO', []
        stamp = time.strftime('%d-%b-%Y %H:%M:%S +0000', time.gmtime())
        info = f'1 (INTERNALDATE "{stamp}" RFC822.SIZE {len(self.raw)}'
        return 'OK', [(info.encode(), self.raw), b')']


def two_provider_config() -> Config:
    return Config(
        accounts=[AccountConfig(
            email=HOME, password='x',  # noqa: S106
            trusted_authserv_suffix=HOME_SUFFIX,
        )],
        security=SecurityConfig(trusted_authserv_suffix=GLOBAL_SUFFIX),
    )


class TestMailToVerdict:
    """Raw bytes through parser, worker and handler: Check 6 end to end."""

    @pytest.fixture
    def reject_reason(
        self, monkeypatch: pytest.MonkeyPatch,
    ) -> Callable[[str], str | None]:
        monkeypatch.setattr(cli, 'load_state', lambda: [])
        config = two_provider_config()
        handler = cli.LinkHandler(config, dry_run=True)

        def run(auth_results: str) -> str | None:
            worker = ImapIdleWorker(
                config.accounts[0], config, handler, threading.Event(),
            )
            worker._conn = FakeConnection(  # type: ignore[assignment]
                raw_mail(auth_results),
            )
            cand = worker._build_candidate(b'7')
            assert cand is not None
            return handler._reject_reason(cand)

        return run

    def test_folded_opendkim_header_accepted(
        self, reject_reason: Callable[[str], str | None],
    ) -> None:
        assert reject_reason(OPENDKIM) is None

    def test_missing_pass_rejected(
        self, reject_reason: Callable[[str], str | None],
    ) -> None:
        assert reject_reason('mx.example.com; dkim=none') is not None

    def test_global_suffix_does_not_apply_to_overriding_account(
        self, reject_reason: Callable[[str], str | None],
    ) -> None:
        header = f'{GLOBAL_SUFFIX}; dkim=pass header.d=mail.anthropic.com'
        assert reject_reason(header) is not None

    @pytest.mark.parametrize('header', [
        # In a property value that quotes the sender's own signature.
        'mx.example.com; dkim=pass header.d=evil.com header.i='
        '=?utf-8?q?x=3B_dkim=3Dpass_header=2Ed=3Dmail.anthropic.com=3B?='
        '@evil.com',
        # Inside a comment, closing it.
        'mx.example.com; spf=pass (sender '
        '=?utf-8?q?x=29=3B_dkim=3Dpass_header=2Ed=3Dmail.anthropic.com=3B=28?='
        ' ok) smtp.mailfrom=evil.com',
        # Parentheses that would hide a genuine fail.
        'mx.example.com; dkim=pass header.d=mail.anthropic.com; x='
        '=?utf-8?q?=28?= ; dmarc=fail header.from=mail.anthropic.com; y='
        '=?utf-8?q?=29?=',
    ])
    def test_encoded_words_are_not_decoded_into_verdicts(
        self, reject_reason: Callable[[str], str | None], header: str,
    ) -> None:
        assert reject_reason(header) is not None


class TestBareNewline:
    HIDDEN = b'Authentication-Results: mx.example.com; dkim=pass'

    @pytest.mark.parametrize('newline', [b'\r', b'\n'])
    def test_mail_with_hidden_header_is_skipped(self, newline: bytes) -> None:
        raw = b'X-Foo: a' + newline + self.HIDDEN + b'\r\n' + raw_mail(OPENDKIM)
        config = two_provider_config()
        worker = ImapIdleWorker(
            config.accounts[0], config,
            SimpleNamespace(is_seen=lambda _id: False),  # type: ignore[arg-type]
            threading.Event(),
        )
        worker._conn = FakeConnection(raw)  # type: ignore[assignment]
        assert worker._build_candidate(b'7') is None

    def test_uniform_line_endings_accepted(self) -> None:
        assert has_bare_newline(b'A: 1\r\nB: 2\r\n\r\n') is False
        assert has_bare_newline(b'A: 1\nB: 2\n\n') is False


class TestCheckProviderProbe:
    @staticmethod
    def _probe(
        monkeypatch: pytest.MonkeyPatch, authserv_id: str, readable: bool = True,
    ) -> tuple[str, str]:
        header = f'{authserv_id}; dkim=pass header.d=mail.anthropic.com'
        conn = FakeConnection(
            raw_mail(header, subject='claude-magic-link-probe'), readable,
        )
        monkeypatch.setattr(imap_module, 'open_imap', lambda _account: conn)
        config = two_provider_config()
        return check_provider_probe(config.accounts[0], config)

    def test_uses_suffix_of_account(self, monkeypatch: pytest.MonkeyPatch) -> None:
        assert self._probe(monkeypatch, HOME_SUFFIX)[0] == 'unsafe'
        assert self._probe(monkeypatch, f'x.{HOME_SUFFIX}')[0] == 'unsafe'
        assert self._probe(monkeypatch, GLOBAL_SUFFIX)[0] == 'safe'

    def test_unreadable_probe_is_not_safe(
        self, monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        with pytest.raises(IMAP4.error, match='0 of 1'):
            self._probe(monkeypatch, HOME_SUFFIX, readable=False)


class TestFindLiteral:
    def test_finds_tuple(self) -> None:
        resp = [(b'1 (BODY[HEADER] {42}', b'raw header'), b')']
        assert ImapIdleWorker._find_literal(resp) == (
            b'1 (BODY[HEADER] {42}', b'raw header',
        )

    def test_no_tuple(self) -> None:
        assert ImapIdleWorker._find_literal([b'1 (FLAGS ())']) is None


class TestSizeFromInfo:
    def test_extracts_size(self) -> None:
        info = b'1 (INTERNALDATE "x" RFC822.SIZE 23456 BODY[HEADER] {10}'
        assert ImapIdleWorker._size_from_info(info) == 23456

    def test_missing_size(self) -> None:
        assert ImapIdleWorker._size_from_info(b'1 (FLAGS ())') is None


class TestAgeFromInternaldate:
    def test_age_of_one_hour_old_mail(self) -> None:
        stamp = time.strftime(
            '%d-%b-%Y %H:%M:%S +0000', time.gmtime(time.time() - 3600),
        )
        info = f'1 (INTERNALDATE "{stamp}" RFC822.SIZE 100'.encode()
        age = ImapIdleWorker._age_from_internaldate(info)
        assert age is not None
        assert 3500 < age < 3700

    def test_unparseable_returns_none(self) -> None:
        assert ImapIdleWorker._age_from_internaldate(b'garbage') is None


class TestTlsVerification:
    """Every IMAP connection must verify the server certificate.

    imaplib's default context checks neither chain nor hostname, so a
    connection opened without an explicit context would hand the
    password to any server on the network path.
    """

    class _Captured(Exception):
        pass

    @pytest.fixture
    def captured(self, monkeypatch: pytest.MonkeyPatch) -> list[dict[str, Any]]:
        calls: list[dict[str, Any]] = []

        def fake_imap4_ssl(*args: Any, **kwargs: Any) -> None:
            calls.append({'args': args, **kwargs})
            raise self._Captured

        monkeypatch.setattr(imap_module, 'IMAP4_SSL', fake_imap4_ssl)
        return calls

    @staticmethod
    def _account() -> SimpleNamespace:
        return SimpleNamespace(
            host='imap.example.com', port=993, email='me@example.com',
            password='x', mailbox='INBOX',  # noqa: S106
        )

    @staticmethod
    def _assert_verifying(call: dict[str, Any]) -> None:
        context = call.get('ssl_context')
        assert isinstance(context, ssl.SSLContext)
        assert context.verify_mode == ssl.CERT_REQUIRED
        assert context.check_hostname is True
        assert call['args'] == ('imap.example.com', 993)

    def test_watcher_connection_verifies(
        self, captured: list[dict[str, Any]],
    ) -> None:
        worker = ImapIdleWorker(
            self._account(),  # type: ignore[arg-type]
            SimpleNamespace(),  # type: ignore[arg-type]
            SimpleNamespace(),  # type: ignore[arg-type]
            threading.Event(),
        )
        with pytest.raises(self._Captured):
            worker._connect()
        self._assert_verifying(captured[0])

    def test_check_provider_connection_verifies(
        self, captured: list[dict[str, Any]],
    ) -> None:
        with pytest.raises(self._Captured):
            check_provider_probe(
                self._account(),  # type: ignore[arg-type]
                SimpleNamespace(),  # type: ignore[arg-type]
            )
        self._assert_verifying(captured[0])


class TestInterpreterChanged:
    """A lazy stdlib import failing mid-run must stop the daemon, not loop."""

    @staticmethod
    def _worker(monkeypatch: pytest.MonkeyPatch) -> ImapIdleWorker:
        worker = ImapIdleWorker(
            SimpleNamespace(email='me@example.com'),  # type: ignore[arg-type]
            SimpleNamespace(idle_duration=1),  # type: ignore[arg-type]
            SimpleNamespace(),  # type: ignore[arg-type]
            threading.Event(),
        )
        worker._conn = object()  # type: ignore[assignment]

        def broken_build(_uid: bytes) -> None:
            raise ModuleNotFoundError("No module named 'email.parser'")

        monkeypatch.setattr(worker, '_search_uids', lambda _c, _s: [b'124'])
        monkeypatch.setattr(worker, '_build_candidate', broken_build)
        return worker

    def test_scan_raises_instead_of_skipping(
        self, monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        worker = self._worker(monkeypatch)
        with pytest.raises(InterpreterChanged, match=r'email\.parser'):
            worker._scan()

    def test_run_requests_stop(self, monkeypatch: pytest.MonkeyPatch) -> None:
        worker = self._worker(monkeypatch)
        monkeypatch.setattr(worker, '_connect', lambda: None)
        monkeypatch.setattr(worker, '_close', lambda: None)
        worker.run()
        assert worker.stop_event.is_set()
        assert worker.restart_reason is not None
