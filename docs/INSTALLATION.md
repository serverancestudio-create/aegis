# Installation

## Requirements
- Linux (tested on Kali Rolling), Python 3.10+ (3.14 used), sqlite3.
- Optional security tools are auto-detected; a missing tool is reported as
  NOT_CHECKED with the exact reason — the scan still completes.

## Install
```bash
bash install.sh      # venv + ~/.local/bin/aegis + desktop entry (no sudo)
aegis doctor         # shows every tool/state, local AI and data paths
```

## External tools used by the router
AEGIS adapters: Semgrep, Bandit, Gitleaks, Trivy, Cppcheck, ShellCheck,
Flawfinder. External CLIs (looked up in PATH and `~/.local/bin`): Ruff,
Gosec, Brakeman, Bearer, detect-secrets, TruffleHog, Syft, OSV-Scanner,
Checkov, KICS, CodeQL, plus web tools httpx, Subfinder, dnsx, tlsx, Katana,
Nuclei. Optional helpers live in `~/AEGIS-TOOLCHAIN/tools` (e.g. the KICS
`assets/queries` bundle, the CodeQL toolchain).

## Offline operation
Everything works offline except: OSV-Scanner (`--online`), CodeQL query
packs (`--online`), Nuclei template updates, Trivy vulnerability DB, and
the optional online AI fallback. Without them the tool is reported
NOT_CHECKED with its reason — never silently skipped.

## Data and privacy
All data stays on the machine (`~/.local/share/aegis` by default, dirs 0700
files 0600). Scanned code is never executed and never uploaded.
