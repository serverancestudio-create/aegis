# AEGIS — Tool Matrix (measured on this machine)

| Tool | Version (live) | Role in AEGIS | Mode |
|---|---|---|---|
| semgrep | 1.190.0 | multi-language SAST (bundled 20-rule local set) | offline, `--metrics=off` |
| bandit | 1.9.4 | Python SAST | offline |
| gitleaks | (build w/o version string) | secrets, redacted | offline |
| trivy | Kali `dev` build | dependencies | offline DB (`--skip-db-update`) |
| cppcheck | 2.22.0 | C/C++ bug checks (live-tested) | offline |
| shellcheck | 0.11.0 | shell lint (live-tested) | offline |
| flawfinder | 2.0.20 | C/C++ security (live-tested, CSV) | offline |
| osv-scanner | not installed | disabled by policy (network) | — |
| AEGIS webcheck | built-in | headers/cookies/disclosure + fingerprint | guarded GET, `--active` only |
| AEGIS guarded fetcher/crawler | built-in | bounded recon | scope+rate+redirect+audit, `--active` only |
| llama-server (llama.cpp build 12774) | installed | local AI (Qwen2.5-Coder-3B) | 127.0.0.1:8124, on demand |
| subfinder / katana / ZAP | not installed | optional candidates — deliberately NOT wired into v1 (heavy, external); recon uses AEGIS's own guarded client | — |

Missing tools are reported as NOT_CHECKED with the real reason; a missing
tool never counts as "clean".
