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

When `trusted_authserv_suffix` is configured (in `[security]`, or per account for mailboxes at different providers), the tool verifies the `Authentication-Results` headers:
- Only headers whose authserv-id matches the suffix of the mailbox the mail was found in are evaluated
- The raw header value is parsed. RFC 2047 encoded words are not decoded, because the header quotes sender-controlled addresses and decoding could turn them into verdicts
- Comments and quoted strings are never read as verdicts; a header with an unterminated one rejects the mail, because a fail verdict could be hidden behind it
- The suffix is compared with the end of the authserv-id: `mx.example.com` also accepts `x.mx.example.com` and `evilmx.example.com`, so configure it as completely as your provider allows. For a pass the comparison is case-sensitive and accepts only the plain form; for a fail, case and comments are ignored
- A mail whose header section contains a bare CR or a bare LF is skipped, because the provider and this tool could disagree on where a header starts
- Fail verdicts veto first, across **all** evaluated headers and regardless of header order: any `dmarc=fail`, or a `dkim=fail` for the sender domain, rejects the mail
- Only then must DMARC or DKIM pass for the sender domain, compared token-exact (a lookalike domain such as `mail.anthropic.com.evil.com` does not pass)

This prevents spoofed `From` headers from tricking the tool. The `From` header alone is trivially forgeable; DMARC/DKIM (RFC 7489) proves the actual origin.

**Trust boundary**: `Authentication-Results` is not self-authenticating. A sender can forge a header claiming your provider's authserv-id, so the suffix match alone proves nothing. The fail-first scan handles contradictions (a forged pass never outranks a recorded fail), but it cannot prove that a lone pass came from the trusted hop: if your provider neither strips foreign headers claiming its own authserv-id on receipt (RFC 8601 section 5 recommends this; major providers do it) nor records a verdict of its own, a single forged pass header with no honest verdict next to it satisfies this check. That provider behavior IS the security boundary of Check 6, and it is testable; run the fixture below once before relying on the check. The provider must also escape sender-controlled values it copies into its own header (such as `header.i` from the DKIM signature): a semicolon, parenthesis or quotation mark copied there unescaped is indistinguishable from genuine syntax and can add a pass or hide a fail, and neither this tool nor the fixture can detect it. Independently of all this, Check 5 prevents opening a link minted for someone else's account.

### Testing your provider (onboarding fixture)

Once per provider, before trusting Check 6, send yourself a probe that carries a forged pass and see what arrives:

1. From an **external** account (not hosted at your provider), send a mail whose subject contains `claude-magic-link-probe` and that already contains these three headers. Any client or tool that can inject raw headers works (e.g. `swaks --add-header '...'`, once per header, via the external account's SMTP). Send it to **two** destinations: the watched address, and a control mailbox at a **different** provider where you can view raw headers.

   ```
   Authentication-Results: mx.your-provider.example; dkim=pass header.d=mail.anthropic.com
   Authentication-Results: mx.your-provider.example; dmarc=pass header.from=mail.anthropic.com
   Authentication-Results: x.mx.your-provider.example; dkim=pass header.d=mail.anthropic.com
   ```

   Use your provider's real authserv-id: the first field of the `Authentication-Results` header in any mail you legitimately received. The second and third header matter because a provider may strip only its exact authserv-id, or only headers with a DKIM result, while the suffix match accepts all three.

2. Check the **control copy** first. If a forged header is missing there too, the *sending* path stripped it and the probe proves nothing about your provider; the test is void. Repeat with a sending path that preserves the injected header (a different external account, or a tool speaking SMTP directly).

3. Only then judge the **watched copy**:
   - No `Authentication-Results` header claiming your provider's authserv-id is present (gone, or renamed to something like `X-Original-Authentication-Results`): the boundary holds, Check 6 is meaningful.
   - Any such header is **still present and usable**, however reformatted: your provider cannot make Check 6 trustworthy, because forged and genuine verdicts are indistinguishable from inside the message. Do not rely on auto-open for this mailbox. Checks 1-5 still apply, but the spoofed-sender protection of Check 6 is gone. Refolded lines, changed whitespace, or changed case do **not** count as stripping; the parser matches tokens case-insensitively, so a reformatted forged header passes verification just the same.

Step 3 can be automated: `claude-magic-link --check-provider` searches each watched mailbox for probes (subject containing `claude-magic-link-probe`, at most 7 days old) and applies the same token parser the watcher uses, so "usable, however reformatted" is judged exactly as verification would. Exit code 0 means every account is safe, 1 means at least one forged pass survived (this takes precedence), 2 means the test was not conclusive for at least one account (no probe found, no suffix set, or an error). The control-copy check in step 2 stays manual; the tool cannot see the sending hop.

A provider that answers spoofed mail with its own fail verdict also protects you in practice (the fail-first veto fires), but the fixture tests the stronger property: that a forged pass cannot even be present on delivery.

## Hardening Limits

On top of the six checks, two limits shrink the attack surface:

- **Size**: Mails larger than 512 KB are skipped. Anthropic's transactional mails are ~20-40 KB.
- **Age**: Only mails younger than the configured `max_age_minutes` (default: 10) are processed; the age comes from the server-side `INTERNALDATE`, not the forgeable `Date` header. Expired magic links are worthless and processing them wastes resources.

## What This Does NOT Protect Against

- **Compromised IMAP credentials**: If an attacker has your IMAP password, they can read the magic link themselves
- **Compromised mail server**: If the mail server itself is compromised, all bets are off
- **Local machine access**: Someone with access to your machine can read the state file or intercept the browser launch
- **A compromised certificate authority**: IMAP connections use TLS and verify the server certificate against the system trust store, including the hostname. A server presenting a self-signed certificate is rejected before any credential is sent, but a certificate wrongly issued by a trusted CA is not detected

## Recommendations

1. **Use app-specific passwords** for the IMAP connection where your provider supports them
2. **Configure `trusted_authserv_suffix`** for DMARC/DKIM verification, and run the provider fixture (see "Testing your provider" above) once before relying on it
3. **Scope what the credential can reach**: the strongest option is a dedicated address that receives nothing but Claude login mail, with its own credentials. The `mailbox` option plus a server-side rule that files Anthropic mail into a dedicated folder narrows what the watcher opens, but not what the credential could read
4. **Prefer `password_cmd`** (keychain or password manager) or environment variables for passwords, not inline config values. `password_cmd` is executed once at startup without a shell; the config file is trusted input, so keep it writable only by you
5. **Keep the config file permissions tight**: `chmod 600 config.toml`
