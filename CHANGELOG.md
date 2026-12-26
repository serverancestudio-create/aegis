# Changelog

## Unreleased

- Semgrep runs with its version check disabled, so scans no longer stall without a network.
- Fix verification finds tests in folders without `__init__.py` and uses the running interpreter.
- Tests that need external scanners are skipped when those are not installed.

## v1.7.1 — Independent QA audit, hardening of redaction, install/UI polish
- New independent QA audit (`scripts/qa_audit.py`): labeled ground-truth
  fixtures, TP/FN/FP metrics, saved to `~/AEGIS-TOOLCHAIN/reports/qa_audit.json`.
- Redaction hardening (found by QA): identifier-embedded credentials
  (AWS_SECRET_ACCESS_KEY, DB_PASSWORD, ...) and 40-char base64 tokens are now
  redacted; the raw report redacts messages/evidence/reasons too.
- Validator: advisory/version warnings (e.g. Brakeman EOLRails) and rails
  rules on non-.rb files are never labelled false_positive.
- New bundled semgrep rule `config-secret-env-assignment` (Dockerfile /
  compose / .env / .tf) closes the Dockerfile ENV-secret false negative.
- install.sh is offline-first for PySide6 (no network attempt when already
  importable); requirements relaxed to `PySide6>=6.11,<7`.
- Desktop launcher now carries an icon + StartupWMClass; Desktop icon added.
- GitHub readiness: `.github/workflows/ci.yml`, root `SECURITY.md`.
- 180 tests total (5 new QA regression tests).

## v1.7.0 — Final production completion
- **Unified finding model (`core/finding_model.py`)**: reproducible `uid`,
  normalized severity/confidence/CWE/CVE, cross-tool duplicate groups
  (never deleting originals), redacted evidence, explicitly empty
  `remediation` (describe-only rule).
- **Evidence-based validation layer**: deterministic statuses
  `confirmed` / `strongly_supported` / `potential` / `unverified` /
  `false_positive` (source-line signature check, OSV matching, cross-tool
  corroboration, taint path evidence, webcheck direct observation).
- **Transparent risk score** (0..10) with documented formula + factors.
- **Correlation engine**: multi-weakness-file, cross-tool-corroborated,
  secrets-and-vulnerable-deps.
- **Professional report engine (`core/report_engine.py`)**: optional
  `--formats json,md,html,csv,sarif` writes `findings.json`, `report.json`,
  English `report.md`, `report.html`, `findings.csv`, SARIF 2.1.0
  `report.sarif`. Default GUI/CLI run still writes exactly the two classic
  reports (unchanged contract).
- **LIGHT/DEEP for code too** (`--light` skips slow tools with recorded
  reasons) and **complete CodeQL workflow** (`--deep --online`: pack
  download → database create → analyze → SARIF parsed; offline →
  NOT_CHECKED with reason).
- Docs: INSTALLATION, SCAN_MODES, FINDING_SCHEMA, REPORTING, TOOL_SUPPORT,
  SECURITY, TROUBLESHOOTING; updated CHANGELOG/README.
- Tests: new `tests/test_final_report.py` (19 tests) → suite **175 tests**.

## v1.6.1 — Phase 3: every tool tested on real targets + fixes
- Live-tested ALL integrated tools on authorized targets (local lab +
  httpbin.org, jsonplaceholder.typicode.com, expired.badssl.com) and fixed
  8 bugs found during testing:
  - subfinder: removed invalid `-max-time` flag
  - tlsx: uses the URL port instead of hardcoded 443
  - deep web plan: tlsx/katana/nuclei were skipped for IP hosts — moved out
    of the domain-only block
  - nuclei: bounded template set (ssl + misconfiguration high/critical) so
    deep scans finish inside the timeout
  - kics: official `extracted-info.zip` queries bundle + explicit `-q/-b`
    paths (was FAILING with "unable to find queries")
  - bearer: parser rewritten for severity-bucket JSON + relative path
    anchoring (was returning 0 findings)
  - duplicate osv-scanner row removed (native adapter vs router)
  - codeql symlink fixed (~/.local/bin/codeql works)
- New regression tests (3): total 156 tests, all green.

## v1.6.0 — Phase 2: Tool Integration & Smart Routing
- **Router (`core/router.py`)**: decides which tests apply to the input —
  code (folder/file/ZIP -> language/manifest/IaC detection) or authorized URL
  (light/deep web plan). Every decision + reason is recorded in the raw report.
- **External toolchain (`core/toolchain.py`)**: gosec, brakeman, bearer,
  detect-secrets, trufflehog (redacted), osv-scanner (online-gated), checkov,
  kics, ruff, syft — JSON parsers into the unified finding model.
- **Web mode (`core/web_runner.py`)**: requires explicit `--authorized` +
  scope match + DNS/SSRF guard + rate limits. Light: AEGIS webcheck + httpx.
  Deep: + subfinder, dnsx, tlsx, katana, nuclei (authz tags marked).
  Disabled tools listed with reasons.
- **AI report rewritten for the 3B local model**: two strict Persian prompts
  (overview + group descriptions, "describe only — no solutions"),
  validators, low sampling params, deterministic full-coverage tables
  (100% of findings enumerated; AI-invented ids filtered; duplicate sentences
  removed). Role of AI = report writing only.
- New CLI: `aegis check SOURCE -o OUT [--deep] [--online] [--authorized]
  --scope ... [--no-ai]`. GUI accepts a URL in the same source field (light
  mode, same-host only) with no layout change.
- Tests: 153 total (14 new Phase-2 tests).

## v1.5.0 — Minimal GUI + two-report flow
- **GUI redesigned to the owner's exact specification**: the page contains
  ONLY (top) pick folder/file/ZIP, «بررسی کردن» + «توقف», pick output folder;
  (bottom) progress display. Nothing else on the page. Window ≤ 1366×740
  (fits the 1366×768 laptop screen).
- New backend `core/check_run.py`: runs every static tool + taint-lite and
  writes EXACTLY two files into the output folder:
  `raw-tools-report.md` (raw per-tool findings, no AI) and
  `ai-structured-report.md` (structured AI report: summary, overall
  confidence, per-finding notes, AI label).
- No auto-fix, no suggestions, no code modification, nothing else.
- Tests: `tests/test_check_gui.py` (5 tests: raw report, stub-AI structured
  report, AI-failure file, cancel, GUI widget/layout audit). Suite: 139 tests.

## v1.4.0 — Hardening & Audit Pipeline
- **P1 security hardening** (10 risks fixed, 16 new tests): no plaintext
  backup leak; 0700/0600 permissions; encrypt-then-MAC backups (HMAC-SHA256);
  DNS-resolution guard against rebinding/SSRF; extended secret redaction
  (PEM/JWT/provider tokens/hex); explicit audit-logged online-AI fallback;
  no subprocess pipe deadlock; audit failures counted & reported; emergency
  stop propagated to queue/rate-limiter/scheduler; duplicate headers preserved.
- **P2 `aegis audit-zip`**: ZIP → profiler → all scanners + taint-lite →
  report pack (`report.md/html`, `findings.json`, `manifest.json`).
- **P3 fix engine**: deterministic fixers on a working copy, sandbox-verified
  (syntax + tests under `unshare -rn` + clean rescan), `fixed-project.zip`
  and `fixes.patch` export; everything else marked `manual`.
- **P4 taint-lite**: Python AST source→sink analysis with flow-path evidence
  (SQLi, Cmdi, RCE, traversal, SSTI), wired into every scan.

## v1.3.1
- VS Code sidebar-chat extension, ac-compare, scheduler, quick one-page flow,
  CVSS 3.1, 14-section reports, backup/encrypt/restore, migrations v2.
