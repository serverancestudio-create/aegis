# AEGIS — Coverage vs OWASP WSTG v4.2 categories

Source: OWASP Web Security Testing Guide project page (fetched during this
work; WSTG v4.2 is the current versioned release). This table maps each WSTG
category to what AEGIS can automate and what remains a HUMAN task.
AEGIS never claims full coverage — untested areas stay untested.

| WSTG category | AEGIS automation | Human / out of scope |
|---|---|---|
| INFO — Information Gathering | `recon` guarded crawl (bounded), `webcheck` tech fingerprint + server/X-Powered-By disclosure finding, assets with provenance | subdomain brute force, OSINT, external tools (not wired) |
| CONF — Configuration & Deployment | `webcheck` headers: HSTS, CSP, X-Content-Type-Options, X-Frame-Options/frame-ancestors, Referrer-Policy, Permissions-Policy, CORS wildcard (+credentials), cookie Secure/HttpOnly/SameSite | server-side config files, cloud config |
| IDNT — Identity Management | schema fields for roles/usernames (`test_accounts` metadata only) | registration enumeration (active, human) |
| ATHN — Authentication | static rules (JWT verify disabled / alg none), hypothesis templates | brute force/credential stuffing: **never** (policy) |
| SESS — Session Management | cookie flag findings; evidence stores redacted exchanges only | session fixation/puzzling — human hypothesis-driven |
| INPV — Input Validation | static: SQLi, cmdi, eval, pickle/yaml/marshal, path traversal, SSRF concat, XSS sinks (JS), weak hash; hypotheses per finding | active injection payload testing — human, non-destructive only |
| ERRH — Error Handling | hypothesis templates for debug mode (`DEBUG=True`, Flask `debug=True`) | verbose error probing (active) |
| CRYP — Cryptography | weak-hash rule (md5/sha1) + crypto hypothesis | key management review |
| BUSL — Business Logic | hypothesis templates (manual triage) | entirely human |
| CLNT — Client-Side | JS XSS innerHTML rule, CSP missing finding | DOM testing (active) |
| APIT — API Testing | `ac-compare` role/session comparison harness (IDOR/BOLA helper, two OWN sessions), dependency CVEs (trivy) | deep API fuzzing — basis for human hypotheses |

## Where AEGIS focuses (bug-bounty priorities)
1. Access control / IDOR: `ac-compare` + hypothesis templates (human-run confirms).
2. Auth/session: static JWT rules + cookie-flag findings.
3. Injection & deserialization: static rules + per-finding hypotheses.
4. Info disclosure & misconfiguration: webcheck findings.
5. Dependencies: trivy (offline DB) — honest NOT_CHECKED when DB is missing.
6. Secrets: gitleaks + semgrep regex rules (always masked in output).

## Honest limits
- No automatic exploitation, no data extraction, no brute force, no DoS.
- Active web tests require `--active`; ac-compare additionally requires
  `--confirm-own-accounts`; every request passes scope+rate+redirect guards
  and the emergency stop; everything is audited.
- AI output (local or online fallback) is always an “AI suggestion (not
  verified)”; validators strip any state-changing fields.
