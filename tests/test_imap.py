"""Tests for the connection-free helpers of the IMAP worker."""

from __future__ import annotations

import ssl
import threading
import time
from email.message import EmailMessage
from types import SimpleNamespace
from typing import Any

import pytest

from claude_magic_link import imap as imap_module
from claude_magic_link.imap import (
    CLOCK_SKEW_TOLERANCE,
    ImapIdleWorker,
    InterpreterChanged,
    auth_results_of,
    check_provider_probe,
    effective_age,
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
