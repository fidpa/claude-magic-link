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


# Assignments that decide a verdict; RFC 8601 allows whitespace around '='.
_ASSIGNMENT_RE = re.compile(
    r'(?<![^ \t\r\n;])(dmarc|dkim|header\.d|header\.from)[ \t\r\n]*=[ \t\r\n]*'
)
_SEPARATOR_RE = re.compile(r'[ \t\r\n]+')


def _segments(auth_result: str) -> list[list[str]] | None:
    """Split one raw Authentication-Results value into tokens per segment.

    The first segment holds the authserv-id, every further one a verdict.
    RFC 8601 allows comments and quoted strings between tokens, and both
    may contain semicolons: OpenDKIM writes
    'dkim=pass (2048-bit key; unprotected) header.d=...'. Comments are
    dropped. A quoted string stays part of its token with separators
    masked, so its content can be a value but never a verdict.

    Returns None for an unterminated comment or quoted string: everything
    after it, including a fail verdict, would be hidden.
    """
    kept: list[str] = []
    depth = 0
    quoted = False
    chars = iter(auth_result)
    for char in chars:
        if char == '\\' and (quoted or depth):
            escaped = next(chars, '')
            if quoted:
                kept.append('_' if escaped in '; \t\r\n' else escaped)
        elif quoted:
            if char == '"':
                quoted = False
            else:
                kept.append('_' if char in '; \t\r\n' else char)
        elif char == '(':
            depth += 1
            kept.append(' ')
        elif depth:
            depth -= char == ')'
        elif char == '"':
            quoted = True
            # A quoted string is only a value right after '='; elsewhere
            # the quote stays and keeps the token from matching.
            if kept[-1:] != ['=']:
                kept.append(char)
        else:
            kept.append(char)
    if quoted or depth:
        return None
    text = _ASSIGNMENT_RE.sub(r'\1=', ''.join(kept).lower())
    return [
        [token for token in _SEPARATOR_RE.split(part) if token]
        for part in text.split(';')
    ]


def _claims_authserv(
    auth_result: str, segments: list[list[str]] | None, authserv_suffix: str,
) -> bool:
    """Loose match, enough for a fail verdict: ignores case and comments.

    A malformed header has no reliable authserv-id; mentioning the suffix
    anywhere is enough for it.
    """
    suffix = authserv_suffix.lower()
    if segments is None:
        return suffix in auth_result.lower()
    return bool(segments[0]) and segments[0][0].endswith(suffix)


def _is_authserv(auth_result: str, authserv_suffix: str) -> bool:
    """Strict match, required before a pass verdict counts.

    Compares the end of the authserv-id, case-sensitively and only in its
    plain form: a provider may fail to strip a forged header whose
    authserv-id is written in an unusual way.
    """
    head = auth_result.split(';', 1)[0].split()
    return (
        bool(head) and '(' not in head[0] and head[0].endswith(authserv_suffix)
    )


def _passes(tokens: list[str], domain: str) -> bool:
    # Exact token comparison: a substring test would also accept e.g.
    # header.d=mail.anthropic.com.evil.com. A verdict naming several
    # domains is ambiguous and does not count.
    for method, prop in (('dmarc', 'header.from='), ('dkim', 'header.d=')):
        named = [token for token in tokens if token.startswith(prop)]
        if f'{method}=pass' in tokens and named == [prop + domain]:
            return True
    return False


def authentication_ok(
    auth_results: list[str],
    from_domain: str,
    authserv_suffix: str,
) -> bool:
    if not authserv_suffix:
        return True

    fd = from_domain.lower()
    # Fail verdicts veto across ALL trusted headers, regardless of order:
    # the authserv-id is attacker-controlled text, so a forged pass header
    # must never outrank a genuine fail recorded by the provider (RFC 8601).
    passed = False
    for ar in auth_results:
        segments = _segments(ar)
        if not _claims_authserv(ar, segments, authserv_suffix):
            continue
        if segments is None:
            return False
        pass_counts = _is_authserv(ar, authserv_suffix)
        for tokens in segments[1:]:
            if 'dmarc=fail' in tokens:
                return False
            if 'dkim=fail' in tokens and f'header.d={fd}' in tokens:
                return False
            if pass_counts and _passes(tokens, fd):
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
    return any(
        _passes(tokens, fd)
        for ar in auth_results
        if _is_authserv(ar, authserv_suffix)
        for tokens in (_segments(ar) or [])[1:]
        for fd in domains
    )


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
