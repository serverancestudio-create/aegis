# AEGIS — Authorized Bug Bounty Research Platform

**Local, offline-first, scope-enforced platform for authorized security research.**
AEGIS turns static analysis, bounded guarded recon, a hypothesis engine, a local
AI assistant and an evidence/reporting workflow into one Persian-first desktop app
for researchers working inside explicit bug-bounty programs.

> **It never claims target code is "secure".** Every output states what was
> checked and what was NOT checked. Nothing is ever submitted automatically.

## Safety model (by construction)

- **No network by default.** Recon/fetch requires `--active` (CLI) and every
  request must pass the **DestinationGuard** (scope include/exclude rules,
  http/https only, GET/HEAD only, no credentials in URLs), a per-host
  **RateLimiter**, **redirect-chain re-validation on every hop**, an
  **emergency stop** event, and full audit logging.
- **Static scanning never executes target code.**
- **AI can never confirm/change anything.** Local llama.cpp model on
  127.0.0.1 only; context is minimal + redacted; output is strict-JSON
  validated, whitelisted, and labeled **"AI suggestion (not verified)"**.
- **Human gates**: REPRODUCED, CONFIRMED, FALSE_POSITIVE, DUPLICATE, SUBMITTED,
  ACCEPTED/REJECTED/RESOLVED, and hypothesis approval all require an explicit
  human decision.
- Secrets/tokens/cookies are redacted before logs, DB previews, reports, and
  AI prompts; evidence is hashed (SHA-256).

## Quick start

```bash
bash install.sh          # venv + ~/.local/bin/aegis + desktop entry (no sudo)
aegis gui                # MINIMAL Persian desktop app: pick folder/file/zip,
                         # «بررسی کردن» runs all static tools and writes exactly
                         # two reports (raw per-tool + structured AI) to a folder
aegis check ./project -o out/     # unified cycle; router picks the tools
aegis check ./project -o out/ --light              # fastest essential checks
aegis check ./project -o out/ --formats json,md,html,csv,sarif  # full report pack
aegis check https://target/ -o out/ --authorized   # authorized web mode (light)
aegis check https://target/ -o out/ --authorized --deep --scope target
aegis doctor             # tools, local AI, data paths

# the same one-page flow from the CLI
aegis quick ./path-or-zip [--ai] [--report md|html]

# deeper CLI workflow
aegis program add "My Program" --platform HackerOne --rate 1.0
aegis program policy 1 --checked --allowed-tests "idor,xss" \
      --forbidden-tests dos --requires-account --disclosure-rules "90d"
aegis account add 1 --label "acc A" --role user --username t1   # no passwords!
aegis scope check 1 https://example.com/login     # ALLOWED / DENIED + reason
aegis scan 1 ./path-or-zip                        # static source scan (offline)
aegis findings 1
aegis finding cvss 3 "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"  # optional
aegis submission 3 --submitted 2026-01-01 --bounty 300 --currency USD \
      --time-spent 45
aegis hypotheses 1 --generate-for 3               # bounded, testable hypotheses
aegis hypothesis approve 1 --human                # human decision required
aegis evidence note --finding 3 --text "..."      # redacted
aegis report build 3 --format md --approve
aegis ai explain 3 --root ./src                   # AI suggestion (not verified)
aegis ai report 3 [--apply]                       # AI draft: impact/remediation
aegis correlations 1                              # cross-finding insights
aegis webcheck 1 https://example.com/ --active    # headers/cookies/fingerprint
aegis fetch 1 https://example.com/ --active [--header "Cookie: ..."]
aegis recon 1 https://example.com --active --save-evidence
aegis schedule add --target ./src --every-days 7  # STATIC jobs only
aegis schedule run
aegis db backup --encrypt | aegis db restore PATH --encrypted | aegis db migrate
aegis ac-compare 1 https://example.com --path /api/doc/1 --path /api/doc/2 \
      --a-header "Cookie: session=A..." --b-header "Cookie: session=B..." \
      --active --confirm-own-accounts          # IDOR/BOLA helper (OWN sessions)
aegis ai ask "بهترین چک برای IDOR در API چیست؟"  # local -> online fallback
aegis ai online --base-url https://api.example.com/v1 --model MODEL --api-key KEY
aegis ai status
aegis overview 1
```

## Full audit of a project ZIP (v1.4)

```bash
# profile + all static tools + taint paths + report pack
aegis audit-zip project.zip -o audit-out/

# with local AI summary and sandbox-verified auto-fixes
aegis audit-zip project.zip -o audit-out/ --ai --fix
```

Outputs: `report.md`, `report.html`, `findings.json`, `manifest.json`
(SHA-256 of every file), `fixes.patch`, and `fixed-project.zip` **only when
fixes are verified** (syntax OK + tests under `unshare -rn` + clean rescan).
The original ZIP is never modified.

## AI fallback (local -> online)
Local llama.cpp model is tried first. If it fails OR returns invalid JSON,
AEGIS automatically falls back to the configured OpenAI-compatible endpoint
(key stored only in `config.local.json`, chmod 600, never logged; prompts are
redacted first). Configure with `aegis ai online ...` (or env
`AEGIS_ONLINE_BASE / AEGIS_ONLINE_KEY / AEGIS_ONLINE_MODEL`).

## VS Code extension (Cline-style sidebar chat)
`vscode-aegis/` is a dependency-free extension: a sidebar chat panel
(activity bar → AEGIS) + 4 commands. **Zero-config** when the `aegis`
launcher is installed (uses `~/.local/bin/aegis` or PATH), else set
`aegis.projectPath`. Build + install:
```bash
python3 scripts/build_vsix.py
code --install-extension dist/aegis-security-1.4.0.vsix --force
```
Chat: `scan` (current file, all tools + AI summary) · `scan <path>` ·
`doctor` · `help` · any other question → `aegis ai ask` (local first,
online fallback). Tested via Electron-as-node smoke test
(`vscode-aegis/test_smoke.js`).

**Design decision:** AEGIS never modifies your original sources. Optional
fixes (`audit-zip --fix`) are applied only to a working copy.

## What is checked

| Area | Tool | Mode |
|---|---|---|
| Python SAST | bandit 1.9.4 | offline |
| Multi-language SAST | semgrep 1.190.0 + bundled 20-rule local set | offline (`--metrics=off`) |
| Secrets | gitleaks | offline, redacted |
| Dependencies | trivy | offline DB; honest NOT_CHECKED if DB missing |
| C/C++ / shell / OSV | adapters present; report NOT_CHECKED until installed (osv is opt-in, network) |
| Web/API recon | AEGIS guarded fetcher + bounded mapper | **active flag required** |

## Data & privacy

- SQLite DB: `~/.local/share/aegis/aegis.db`; evidence: `.../evidence/`;
  reports: `.../reports/` (override with `AEGIS_DATA_DIR`).
- Local AI model path comes from `AEGIS_MODEL` or `config.local.json`
  (gitignored — never shipped).
- No telemetry, no uploads, nothing leaves the laptop.

## Tests

```bash
python3 -m unittest discover -s tests -v    # unit tests incl. safety & local-server recon
```

## License
MIT (see `LICENSE`).

## Documentation map
- [Installation](docs/INSTALLATION.md) · [Scan modes](docs/SCAN_MODES.md)
- [Finding schema](docs/FINDING_SCHEMA.md) · [Reporting](docs/REPORTING.md)
- [Tool support matrix](docs/TOOL_SUPPORT.md) · [Security model](docs/SECURITY.md)
- [Troubleshooting](docs/TROUBLESHOOTING.md) · [Architecture](docs/ARCHITECTURE.md)
- [Persian user guide](docs/USER_GUIDE_FA.md)
- [Changelog](CHANGELOG.md) · [License (MIT)](LICENSE) · [Security policy](SECURITY.md)

```bash
# Code (folder / file / ZIP) - router selects the right tools
aegis check ./project -o out/ --formats json,md,html,csv,sarif
# Authorized web scope (bug bounty) - explicit --authorized + scope
aegis check https://target.example/ -o out/ --authorized --deep --scope target.example
```
