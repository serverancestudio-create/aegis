# Security Policy

AEGIS is a local, offline-first security analysis platform.

- **Intended use**: static analysis of your own code and read-only web checks
  strictly within scopes you are authorized to test (see `docs/SECURITY.md`
  for the full boundary model and guardrails).
- **Reporting a vulnerability**: open a private security advisory on the
  repository (GitHub Security tab) with reproduction steps. Please do not
  test against systems you do not own or have written permission to test.
- **Supported versions**: the latest 1.7.x release receives fixes.
- **Secret handling**: evidence and reports are redacted; backups are
  AES-256-CBC + HMAC-SHA256; data directories are 0700/0600.

Full model: [`docs/SECURITY.md`](docs/SECURITY.md).
