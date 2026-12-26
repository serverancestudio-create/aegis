# Tool Support Matrix

States: **CHECKED** (ran, output parsed) · **NOT_CHECKED** (did not run;
reason is always recorded) · **FAILED** (ran but errored) · **CANCELLED**.
A tool is never marked CHECKED merely because its binary exists.

## Code mode (router-selected)
| Tool | Selected when | Online? | Notes |
|---|---|---|---|
| semgrep | always | no | 21 bundled local rules, offline JSON |
| bandit | Python | no | AEGIS adapter |
| gitleaks | always | no | AEGIS adapter |
| cppcheck / flawfinder | C/C++ | no | AEGIS adapters |
| shellcheck | Shell | no | AEGIS adapter |
| aegis-taint | Python | no | internal AST source→sink paths |
| ruff | Python | no | JSON; S/B rules → MEDIUM |
| gosec | Go | no | JSON (`-fmt=json`) |
| brakeman | Ruby / Gemfile | no | JSON; confidence → severity |
| bearer | Python/JS/TS/PHP/Ruby/Go/Java | first run only* | *fetches & caches its rule registry; then offline. Parsed by severity buckets |
| detect-secrets | always | no | JSON |
| trufflehog | always (skipped in light) | no | `--no-verification --no-update`; raw secrets redacted |
| syft | dependency manifests | no | SBOM component count (CycloneDX) |
| osv-scanner | manifests + `--online` | yes | `scan source -r --format json`; otherwise NOT_CHECKED with reason |
| trivy | manifests | offline-only (`--skip-db-update --offline-scan`) | needs a local DB; without DB/manifest → NOT_CHECKED with reason |
| checkov | IaC detected | no | `-o json --quiet --compact --skip-download` |
| kics | IaC detected | no | uses `~/AEGIS-TOOLCHAIN/tools/kics/assets/queries` (`-q/-b`); missing bundle → FAILED with reason |
| codeql | deep + `--online` | yes | full workflow implemented: `pack download codeql/<lang>-queries` → `database create` → `database analyze` (SARIF parsed). Offline → NOT_CHECKED with reason |
| kubescape / kube-bench | never auto | - | cluster-only; listed as skipped with reason |

## Web mode (requires `--authorized` + scope)
| Tool | Light | Deep | Rate limit / notes |
|---|---|---|---|
| aegis-webcheck | ✔ | ✔ | guarded fetch (DNS/SSRF guard, scope) + header/cookie/fingerprint analysis |
| httpx (PD) | ✔ | ✔ | `-rl 5`, single URL, JSON |
| subfinder | – | ✔ (domain only) | passive, `-timeout 20` |
| dnsx | – | ✔ (domain only) | resolves discovered hosts (max 60) |
| tlsx | – | ✔ | TLS version/cipher/expired/self-signed; uses the URL port |
| katana | – | ✔ | depth 2, `-rl 5`, field-scope rdn (same registered domain) |
| nuclei | – | ✔ | templates: `ssl` + `http/misconfiguration`, severity high/critical, `-rl 5 -c 2`, excludes `dos,fuzz,headless,intrusive` |
| naabu / ffuf / kr / arjun / xnLinkFinder / zaproxy / restler / schemathesis | – | – | listed as skipped with explicit reasons (need flags/wordlist/OpenAPI spec) |

## Known limitations
- testssl.sh is installed and verified on a local TLS lab; it is not part of
  the automated web plan (slow against remote hosts; NOT part of the
  current report pack).
- Bearer requires one-time network access to fetch its rules cache.
- CodeQL analysis requires downloading the language query pack (`--online`).
- Trivy requires a local vulnerability database.
