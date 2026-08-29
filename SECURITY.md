# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability, please report it responsibly:

1. **Do NOT** open a public issue
2. **Use GitHub Security Advisories**: Navigate to the [Security tab](https://github.com/fidpa/claude-magic-link/security/advisories) and click "Report a vulnerability"
3. **Provide details**:
   - Description of the vulnerability
   - Steps to reproduce
   - Potential impact
   - Suggested fix (if available)

## Response Timeline

- **Initial Response**: Within 72 hours
- **Status Update**: Within 7 days
- **Fix Timeline**: Depends on severity (critical issues prioritized)

## Supported Versions

| Version | Supported          |
| ------- | ------------------ |
| 0.x.x   | :white_check_mark: |

---

# Security Model

A tool that auto-opens login links from email is a sensitive component. claude-magic-link applies defense-in-depth with the following checks. **All checks must pass** for a link to be opened; a single failure rejects the mail silently.

## Check 1: Sender Domain

Only mails from `mail.anthropic.com` (configurable) are considered. Mails from any other domain are ignored.

## Check 2: HTTPS

The extracted link must use HTTPS, not HTTP or any other scheme.

## Check 3: Exact Host

The link must point to exactly `claude.ai`, not a subdomain like `evil.claude.ai` and not a lookalike like `claude.ai.evil.com`.

## Check 4: Exact Path

The link path must be `/magic-link`, not `/magic-link-phishing` or a traversal variant.

## Check 5: Recipient Matching

The `To` header address must match the base64-encoded email address embedded in the magic link's URL fragment. This prevents a forwarded or redirected mail from opening a link intended for someone else.

## Check 6: DMARC/DKIM Verification

When `trusted_authserv_suffix` is configured, the tool verifies the `Authentication-Results` headers:
- Only headers whose authserv-id matches the configured suffix are evaluated
- Fail verdicts veto first, across **all** evaluated headers and regardless of header order: any `dmarc=fail`, or a `dkim=fail` for the sender domain, rejects the mail
- Only then must DMARC or DKIM pass for the sender domain, compared token-exact (a lookalike domain such as `mail.anthropic.com.evil.com` does not pass)

This prevents spoofed `From` headers from tricking the tool. The `From` header alone is trivially forgeable; DMARC/DKIM (RFC 7489) proves the actual origin.

**Trust anchor**: `Authentication-Results` is not self-authenticating. A sender can forge a header claiming your provider's authserv-id, so the suffix match alone proves nothing. The fail-first scan ensures a forged pass never outranks a genuine fail recorded by your provider. What remains assumed is that your provider either strips or renames foreign `Authentication-Results` headers claiming its own authserv-id on receipt (RFC 8601 section 5 recommends this; major providers do it), or at least records a fail verdict for spoofed mail. If your provider does neither, a forged pass header could satisfy this check on its own; Check 5 still prevents opening a link minted for someone else's account.

## Hardening Limits

On top of the six checks, two limits shrink the attack surface:

- **Size**: Mails larger than 512 KB are skipped. Anthropic's transactional mails are ~20-40 KB.
- **Age**: Only mails younger than the configured `max_age_minutes` (default: 10) are processed; the age comes from the server-side `INTERNALDATE`, not the forgeable `Date` header. Expired magic links are worthless and processing them wastes resources.

## What This Does NOT Protect Against

- **Compromised IMAP credentials**: If an attacker has your IMAP password, they can read the magic link themselves
- **Compromised mail server**: If the mail server itself is compromised, all bets are off
- **Local machine access**: Someone with access to your machine can read the state file or intercept the browser launch
- **Man-in-the-middle on IMAP**: Use TLS (port 993) and verify your provider's certificate

## Recommendations

1. **Use app-specific passwords** for the IMAP connection where your provider supports them
2. **Configure `trusted_authserv_suffix`** for DMARC/DKIM verification
3. **Scope what the credential can reach**: the strongest option is a dedicated address that receives nothing but Claude login mail, with its own credentials. The `mailbox` option plus a server-side rule that files Anthropic mail into a dedicated folder narrows what the watcher opens, but not what the credential could read
4. **Prefer `password_cmd`** (keychain or password manager) or environment variables for passwords, not inline config values. `password_cmd` is executed once at startup without a shell; the config file is trusted input, so keep it writable only by you
5. **Keep the config file permissions tight**: `chmod 600 config.toml`
