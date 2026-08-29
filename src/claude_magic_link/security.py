"""Magic link extraction and verification.

Security model (all checks must pass):
  1. Sender domain is in the trusted list
  2. Link uses HTTPS
  3. Link host is exactly the allowed host (no subdomain tricks)
  4. Link path is exactly /magic-link
  5. To header matches the base64-encoded address in the link fragment
  6. DMARC or DKIM pass for the sender domain in a trusted
     Authentication-Results header (when authserv suffix is configured);
     fail verdicts veto across all trusted headers, regardless of order
"""

from __future__ import annotations

import base64
import hashlib
import html
import re
from urllib.parse import urlsplit

from claude_magic_link.config import SecurityConfig

MAGIC_LINK_RE = re.compile(
    r'https://[a-zA-Z0-9][a-zA-Z0-9.-]+/magic-link(?:\?[^#"\'<>\s]*)?#[^"\'<>\s]+'
)


def extract_magic_link(body: str) -> str | None:
    match = MAGIC_LINK_RE.search(html.unescape(body))
    return match.group(0) if match else None


def address_from_link(url: str) -> str | None:
    fragment = urlsplit(url).fragment
    if ':' not in fragment:
        return None
    # Accept both the standard and the URL-safe alphabet; validate=True so
    # that garbage is rejected instead of silently decoding to nothing.
    encoded = fragment.rsplit(':', 1)[1].replace('-', '+').replace('_', '/')
    padded = encoded + '=' * (-len(encoded) % 4)
    try:
        decoded = base64.b64decode(padded, validate=True).decode('utf-8')
    except (ValueError, UnicodeDecodeError):
        return None
    return decoded or None


def _suffix_matched(auth_results: list[str], authserv_suffix: str) -> list[str]:
    return [
        ar for ar in auth_results
        if ar.split(';', 1)[0].strip().split(' ')[0].endswith(authserv_suffix)
    ]


def authentication_ok(
    auth_results: list[str],
    from_domain: str,
    authserv_suffix: str,
) -> bool:
    if not authserv_suffix:
        return True

    trusted = _suffix_matched(auth_results, authserv_suffix)
    if not trusted:
        return False

    fd = from_domain.lower()
    # Fail verdicts veto across ALL trusted headers, regardless of order:
    # the authserv-id is attacker-controlled text, so a forged pass header
    # must never outrank a genuine fail recorded by the provider (RFC 8601).
    passed = False
    for ar in trusted:
        for part in ar.split(';')[1:]:
            # Exact token comparison: a substring test would also accept
            # e.g. header.d=mail.anthropic.com.evil.com.
            tokens = part.strip().lower().split()
            if 'dmarc=fail' in tokens:
                return False
            if 'dkim=fail' in tokens and f'header.d={fd}' in tokens:
                return False
            if 'dmarc=pass' in tokens and f'header.from={fd}' in tokens:
                passed = True
            if 'dkim=pass' in tokens and f'header.d={fd}' in tokens:
                passed = True
    return passed


def forged_pass_usable(
    auth_results: list[str],
    trusted_domains: tuple[str, ...],
    authserv_suffix: str,
) -> bool:
    """Whether a probe's forged pass verdict survived in usable form.

    Evaluates the onboarding probe from SECURITY.md ("Testing your
    provider") for --check-provider. The probe carries no signature from
    a trusted sender domain, so a genuine provider header can never
    contain a pass for one; if a suffix-matched header does, it is the
    forged one. Deliberately no fail veto here: the question is whether
    the forged pass survived delivery, not the overall verdict.
    """
    domains = tuple(d.lower() for d in trusted_domains)
    for ar in _suffix_matched(auth_results, authserv_suffix):
        for part in ar.split(';')[1:]:
            tokens = part.strip().lower().split()
            for fd in domains:
                if 'dmarc=pass' in tokens and f'header.from={fd}' in tokens:
                    return True
                if 'dkim=pass' in tokens and f'header.d={fd}' in tokens:
                    return True
    return False


def verify(
    sender: str,
    url: str,
    auth_results: list[str],
    sec: SecurityConfig,
) -> str | None:
    sender_low = sender.lower()
    if not any(sender_low.endswith('@' + d) for d in sec.trusted_sender_domains):
        allowed = ', '.join(sec.trusted_sender_domains)
        return f"Sender '{sender}' is not from {allowed}"

    parts = urlsplit(url)
    if parts.scheme != 'https':
        return f"Link is not HTTPS: {parts.scheme!r}"
    if parts.hostname != sec.allowed_link_host:
        return f"Link host {parts.hostname!r} is not {sec.allowed_link_host}"
    if parts.path != sec.allowed_link_path:
        return f"Link path {parts.path!r} is not {sec.allowed_link_path}"

    from_domain = sender_low.rsplit('@', 1)[-1]
    if not authentication_ok(auth_results, from_domain, sec.trusted_authserv_suffix):
        return 'DMARC/DKIM verification failed or no trusted header found'
    return None


def message_id_or_hash(raw_id: str | None, url: str) -> str:
    mid = (raw_id or '').strip()
    if mid:
        return mid
    return 'sha256:' + hashlib.sha256(url.encode('utf-8')).hexdigest()
