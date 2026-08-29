"""Tests for the connection-free helpers of the IMAP worker."""

from __future__ import annotations

import time
from email.message import EmailMessage

from claude_magic_link.imap import (
    CLOCK_SKEW_TOLERANCE,
    ImapIdleWorker,
    auth_results_of,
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
