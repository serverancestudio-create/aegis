# Security Model

## Boundaries
- **No code execution**: scanned sources are only read as text/AST; ZIPs are
  extracted with zip-slip/bomb guards (`security/safezip.py`).
- **No modification**: the scanned project and the original ZIP are never
  written to; fix engine (when used) works on a temporary copy.
- **No uploads**: local-only by default. Optional online AI fallback is
  explicit, audit-logged and receives redacted context only.

## Network guardrails (web mode)
- `--authorized` is mandatory; the URL must match an include scope rule
  (default: target host + `*.host`); excludes always win.
- `DestinationGuard`: GET/HEAD only, no credentials in URLs.
- Post-resolve DNS guard: hostnames resolving to private/loopback/
  link-local/reserved IPs are blocked unless the scope literally names that IP
  (SSRF / DNS-rebinding protection).
- Redirects are followed manually per hop with scope validation.
- Per-host token-bucket rate limiter (burst 3), emergency stop checks in
  fetcher, limiter, queue and scheduler.
- External web tools are invoked with argument lists (never through a
  shell), strict rate-limit flags and fixed timeouts.

## Secrets & permissions
- Data dirs 0700, DB/evidence/reports 0600, backups 0600.
- Backups use AES-256-CBC + HMAC-SHA256 (encrypt-then-MAC); no plaintext DB
  copy is left behind.
- Redaction for PEM, JWT, GitHub/Slack/Stripe/OpenAI-style tokens, long hex
  and Authorization headers is applied to evidence, AI context and report
  outputs. TruffleHog raw secrets are redacted before storage.
- Audit failures are counted and surfaced instead of being swallowed.

## Subprocess safety
- `scanners.base.run_subprocess` uses argv lists (`shell=False`),
  new process groups, reader threads (no 64KB pipe deadlock), hard timeouts
  and group-kill on timeout/cancel; streams are closed afterwards.

## Known residual risks
- External tools implement their own HTTP clients; AEGIS constrains them via
  scope pre-checks, target-only arguments, rate flags and timeouts, but cannot
  enforce per-request DNS pinning inside those third-party tools.
