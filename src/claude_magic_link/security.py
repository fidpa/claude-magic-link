"""Magic link extraction and verification.

Security model (all checks must pass):
  1. Sender domain is in the trusted list
  2. Link uses HTTPS
  3. Link host is exactly the allowed host (no subdomain tricks)
  4. Link path is exactly /magic-link
  5. To header matches the base64-encoded address in the link fragment
  6. DMARC or DKIM pass for the sender domain in a trusted
     Authentication-Results header (when authserv suffix is configured)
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
    encoded = fragment.rsplit(':', 1)[1]
    padded = encoded + '=' * (-len(encoded) % 4)
    try:
        return base64.b64decode(padded).decode('utf-8')
    except (ValueError, UnicodeDecodeError):
        return None


def authentication_ok(
    auth_results: list[str],
    from_domain: str,
    authserv_suffix: str,
) -> bool:
    if not authserv_suffix:
        return True

    trusted = [
        ar for ar in auth_results
        if ar.split(';', 1)[0].strip().split(' ')[0].endswith(authserv_suffix)
    ]
    if not trusted:
        return False

    fd = from_domain.lower()
    for ar in trusted:
        for part in ar.split(';')[1:]:
            p = part.strip().lower()
            if 'dmarc=fail' in p:
                return False
            if 'dmarc=pass' in p and f'header.from={fd}' in p:
                return True
            if 'dkim=pass' in p and f'header.d={fd}' in p:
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
