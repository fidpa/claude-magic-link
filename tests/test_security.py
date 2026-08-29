"""Tests for the security checks: link extraction and verification."""

from __future__ import annotations

import base64

from claude_magic_link.config import SecurityConfig
from claude_magic_link.security import (
    address_from_link,
    authentication_ok,
    extract_magic_link,
    forged_pass_usable,
    message_id_or_hash,
    verify,
)

SUFFIX = 'mailhosting.example.com'
ANTHROPIC = 'mail.anthropic.com'


def b64(addr: str) -> str:
    return base64.b64encode(addr.encode()).decode()


def link_for(addr: str) -> str:
    return f'https://claude.ai/magic-link?ct=1#token:{b64(addr)}'


# ── extract_magic_link ───────────────────────────────────────────────


class TestExtractMagicLink:
    def test_finds_link_in_html_anchor(self) -> None:
        body = f'<a href="{link_for("you@example.com")}">Sign in</a>'
        assert extract_magic_link(body) == link_for('you@example.com')

    def test_unescapes_html_entities(self) -> None:
        body = 'https://claude.ai/magic-link?a=1&amp;b=2#tok:abc'
        assert extract_magic_link(body) == (
            'https://claude.ai/magic-link?a=1&b=2#tok:abc'
        )

    def test_no_link_returns_none(self) -> None:
        assert extract_magic_link('<p>Your invoice is attached.</p>') is None

    def test_requires_fragment(self) -> None:
        assert extract_magic_link('https://claude.ai/magic-link?ct=1') is None

    def test_ignores_plain_http(self) -> None:
        assert extract_magic_link('http://claude.ai/magic-link#tok:abc') is None

    def test_link_without_query(self) -> None:
        body = 'https://claude.ai/magic-link#tok:abc'
        assert extract_magic_link(body) == body


# ── address_from_link ────────────────────────────────────────────────


class TestAddressFromLink:
    def test_decodes_recipient(self) -> None:
        assert address_from_link(link_for('you@example.com')) == 'you@example.com'

    def test_unpadded_base64(self) -> None:
        encoded = b64('ab@example.com').rstrip('=')
        url = f'https://claude.ai/magic-link#token:{encoded}'
        assert address_from_link(url) == 'ab@example.com'

    def test_fragment_without_colon(self) -> None:
        assert address_from_link('https://claude.ai/magic-link#justatoken') is None

    def test_invalid_base64(self) -> None:
        assert address_from_link('https://claude.ai/magic-link#tok:!!!') is None

    def test_non_utf8_payload(self) -> None:
        encoded = base64.b64encode(b'\xff\xfe\xfd').decode()
        url = f'https://claude.ai/magic-link#tok:{encoded}'
        assert address_from_link(url) is None

    def test_urlsafe_alphabet_accepted(self) -> None:
        encoded = base64.urlsafe_b64encode(b'mixed>?@example.com')
        url = f'https://claude.ai/magic-link#tok:{encoded.decode().rstrip("=")}'
        assert address_from_link(url) == 'mixed>?@example.com'

    def test_empty_payload_rejected(self) -> None:
        assert address_from_link('https://claude.ai/magic-link#tok:') is None


# ── authentication_ok ────────────────────────────────────────────────


class TestAuthenticationOk:
    def test_empty_suffix_skips_verification(self) -> None:
        assert authentication_ok([], ANTHROPIC, '') is True

    def test_no_headers_fails(self) -> None:
        assert authentication_ok([], ANTHROPIC, SUFFIX) is False

    def test_untrusted_authserv_id_fails(self) -> None:
        ar = f'mx.other-provider.com; dmarc=pass header.from={ANTHROPIC}'
        assert authentication_ok([ar], ANTHROPIC, SUFFIX) is False

    def test_dmarc_pass_accepted(self) -> None:
        ar = f'mx.{SUFFIX}; dmarc=pass header.from={ANTHROPIC}'
        assert authentication_ok([ar], ANTHROPIC, SUFFIX) is True

    def test_dkim_pass_accepted(self) -> None:
        ar = f'mx.{SUFFIX}; dkim=pass header.d={ANTHROPIC}; spf=pass'
        assert authentication_ok([ar], ANTHROPIC, SUFFIX) is True

    def test_dmarc_fail_rejects_despite_dkim_pass(self) -> None:
        ar = (
            f'mx.{SUFFIX}; dmarc=fail header.from={ANTHROPIC}; '
            f'dkim=pass header.d={ANTHROPIC}'
        )
        assert authentication_ok([ar], ANTHROPIC, SUFFIX) is False

    def test_lookalike_dkim_domain_rejected(self) -> None:
        # Regression: substring matching accepted header.d values that
        # merely start with the trusted domain.
        ar = f'mx.{SUFFIX}; dkim=pass header.d={ANTHROPIC}.evil.com; spf=pass'
        assert authentication_ok([ar], ANTHROPIC, SUFFIX) is False

    def test_lookalike_dmarc_domain_rejected(self) -> None:
        ar = f'mx.{SUFFIX}; dmarc=pass header.from={ANTHROPIC}.evil.com'
        assert authentication_ok([ar], ANTHROPIC, SUFFIX) is False

    def test_dkim_pass_for_other_domain_fails(self) -> None:
        ar = f'mx.{SUFFIX}; dkim=pass header.d=unrelated.com'
        assert authentication_ok([ar], ANTHROPIC, SUFFIX) is False

    def test_case_insensitive(self) -> None:
        ar = f'mx.{SUFFIX}; DKIM=PASS HEADER.D={ANTHROPIC.upper()}'
        assert authentication_ok([ar], ANTHROPIC, SUFFIX) is True

    def test_cfws_comments_tolerated(self) -> None:
        ar = f'mx.{SUFFIX}; dkim=pass (2048-bit key) header.d={ANTHROPIC}'
        assert authentication_ok([ar], ANTHROPIC, SUFFIX) is True

    def test_authserv_id_with_version(self) -> None:
        ar = f'mx.{SUFFIX} 1; dmarc=pass header.from={ANTHROPIC}'
        assert authentication_ok([ar], ANTHROPIC, SUFFIX) is True

    def test_second_header_can_pass(self) -> None:
        headers = [
            'mx.other-provider.com; dmarc=pass header.from=spoofed.com',
            f'mx.{SUFFIX}; dmarc=pass header.from={ANTHROPIC}',
        ]
        assert authentication_ok(headers, ANTHROPIC, SUFFIX) is True

    def test_forged_pass_before_provider_fail_rejected(self) -> None:
        # Authentication-Results is not self-authenticating: a sender can
        # forge a header whose authserv-id matches the trusted suffix. A
        # genuine dmarc=fail below it must still veto.
        headers = [
            f'mx.{SUFFIX}; dkim=pass header.d={ANTHROPIC}',
            f'mx.{SUFFIX}; dmarc=fail header.from={ANTHROPIC}',
        ]
        assert authentication_ok(headers, ANTHROPIC, SUFFIX) is False

    def test_provider_fail_before_forged_pass_rejected(self) -> None:
        headers = [
            f'mx.{SUFFIX}; dmarc=fail header.from={ANTHROPIC}',
            f'mx.{SUFFIX}; dkim=pass header.d={ANTHROPIC}',
        ]
        assert authentication_ok(headers, ANTHROPIC, SUFFIX) is False

    def test_dkim_fail_without_dmarc_rejected(self) -> None:
        # A provider that records only DKIM results writes no dmarc=fail
        # token; the dkim=fail for the sender domain must veto instead.
        headers = [
            f'mx.{SUFFIX}; dkim=fail header.d={ANTHROPIC}; spf=fail',
            f'mx.{SUFFIX}; dkim=pass header.d={ANTHROPIC}',
        ]
        assert authentication_ok(headers, ANTHROPIC, SUFFIX) is False

    def test_dkim_fail_for_other_domain_does_not_veto(self) -> None:
        # Multi-signature mail: a broken signature from an unrelated
        # domain must not reject a valid one for the sender domain.
        ar = (
            f'mx.{SUFFIX}; dkim=fail header.d=unrelated.com; '
            f'dkim=pass header.d={ANTHROPIC}'
        )
        assert authentication_ok([ar], ANTHROPIC, SUFFIX) is True


# ── forged_pass_usable ───────────────────────────────────────────────


class TestForgedPassUsable:
    DOMAINS = (ANTHROPIC,)

    def test_surviving_forged_dkim_pass_detected(self) -> None:
        ar = f'mx.{SUFFIX}; dkim=pass header.d={ANTHROPIC}'
        assert forged_pass_usable([ar], self.DOMAINS, SUFFIX) is True

    def test_surviving_forged_dmarc_pass_detected(self) -> None:
        ar = f'mx.{SUFFIX}; dmarc=pass header.from={ANTHROPIC}'
        assert forged_pass_usable([ar], self.DOMAINS, SUFFIX) is True

    def test_reformatted_header_still_detected(self) -> None:
        # A provider that refolds or changes case has not stripped the
        # forged header; it must still count as usable.
        ar = f'MX.{SUFFIX};  DKIM=PASS   HEADER.D={ANTHROPIC.upper()}'
        assert forged_pass_usable([ar], self.DOMAINS, SUFFIX) is True

    def test_fail_verdict_does_not_rescue(self) -> None:
        # Unlike authentication_ok: survival is the question, so a fail
        # verdict next to the forged pass must not mask it.
        headers = [
            f'mx.{SUFFIX}; dmarc=fail header.from=external.example',
            f'mx.{SUFFIX}; dkim=pass header.d={ANTHROPIC}',
        ]
        assert forged_pass_usable(headers, self.DOMAINS, SUFFIX) is True

    def test_genuine_provider_header_not_flagged(self) -> None:
        # The probe carries no trusted-domain signature, so a genuine
        # header can only contain verdicts about other domains.
        ar = (
            f'mx.{SUFFIX}; spf=pass smtp.mailfrom=external.example; '
            f'dkim=pass header.d=external.example; dmarc=pass '
            f'header.from=external.example'
        )
        assert forged_pass_usable([ar], self.DOMAINS, SUFFIX) is False

    def test_untrusted_authserv_id_not_flagged(self) -> None:
        ar = f'mx.other-provider.com; dkim=pass header.d={ANTHROPIC}'
        assert forged_pass_usable([ar], self.DOMAINS, SUFFIX) is False

    def test_lookalike_domain_not_flagged(self) -> None:
        ar = f'mx.{SUFFIX}; dkim=pass header.d={ANTHROPIC}.evil.com'
        assert forged_pass_usable([ar], self.DOMAINS, SUFFIX) is False

    def test_no_headers_not_flagged(self) -> None:
        assert forged_pass_usable([], self.DOMAINS, SUFFIX) is False


# ── verify ───────────────────────────────────────────────────────────


class TestVerify:
    def setup_method(self) -> None:
        self.sec = SecurityConfig()

    def test_valid_mail_passes(self) -> None:
        assert verify(
            f'login@{ANTHROPIC}', link_for('you@example.com'), [], self.sec,
        ) is None

    def test_wrong_sender_domain(self) -> None:
        reason = verify(
            'login@evil.com', link_for('you@example.com'), [], self.sec,
        )
        assert reason is not None
        assert 'Sender' in reason

    def test_sender_suffix_trick(self) -> None:
        assert verify(
            f'x@evil{ANTHROPIC}', link_for('you@example.com'), [], self.sec,
        ) is not None

    def test_http_link_rejected(self) -> None:
        url = 'http://claude.ai/magic-link#tok:abc'
        reason = verify(f'login@{ANTHROPIC}', url, [], self.sec)
        assert reason is not None
        assert 'HTTPS' in reason

    def test_subdomain_host_rejected(self) -> None:
        url = 'https://evil.claude.ai/magic-link#tok:abc'
        assert verify(f'login@{ANTHROPIC}', url, [], self.sec) is not None

    def test_lookalike_host_rejected(self) -> None:
        url = 'https://claude.ai.evil.com/magic-link#tok:abc'
        assert verify(f'login@{ANTHROPIC}', url, [], self.sec) is not None

    def test_wrong_path_rejected(self) -> None:
        url = 'https://claude.ai/magic-link-phishing#tok:abc'
        assert verify(f'login@{ANTHROPIC}', url, [], self.sec) is not None

    def test_path_traversal_rejected(self) -> None:
        url = 'https://claude.ai/magic-link/../evil#tok:abc'
        assert verify(f'login@{ANTHROPIC}', url, [], self.sec) is not None

    def test_authserv_required_when_configured(self) -> None:
        sec = SecurityConfig(trusted_authserv_suffix=SUFFIX)
        reason = verify(
            f'login@{ANTHROPIC}', link_for('you@example.com'), [], sec,
        )
        assert reason is not None
        assert 'DMARC' in reason

    def test_authserv_pass_when_configured(self) -> None:
        sec = SecurityConfig(trusted_authserv_suffix=SUFFIX)
        ar = f'mx.{SUFFIX}; dmarc=pass header.from={ANTHROPIC}'
        assert verify(
            f'login@{ANTHROPIC}', link_for('you@example.com'), [ar], sec,
        ) is None


# ── message_id_or_hash ───────────────────────────────────────────────


class TestMessageIdOrHash:
    def test_uses_stripped_message_id(self) -> None:
        assert message_id_or_hash(' <id@host> ', 'https://x') == '<id@host>'

    def test_falls_back_to_url_hash(self) -> None:
        result = message_id_or_hash(None, 'https://claude.ai/magic-link#t:a')
        assert result.startswith('sha256:')
        assert len(result) == len('sha256:') + 64

    def test_hash_is_deterministic(self) -> None:
        url = 'https://claude.ai/magic-link#t:a'
        assert message_id_or_hash('', url) == message_id_or_hash(None, url)
