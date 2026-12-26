# Scan Modes

## Inputs
- Code: folder / single file / ZIP  -> `mode=code` (static only, offline).
- Web: `http(s)://URL` -> `mode=web` (requires `--authorized` and a scope).

## Levels
### LIGHT (`--light`)
- Code: router runs fast essential checks; slower tools (TruffleHog,
  Bearer, Syft) are recorded as skipped with a reason.
- Web: `aegis-webcheck` (headers/cookies/fingerprint via the guarded
  fetcher) + `httpx` single-URL probe at 5 req/s.
- Predictable completion time, minimal CPU/RAM.

### DEEP (default)
- Code: all applicable tools from the router; CodeQL joins when `--online`
  is given (query-pack download); OSV joins with `--online`.
- Web: adds Subfinder/DNSX/TLSX/Katana (depth 2, same registered domain,
  5 req/s) and Nuclei (ssl + misconfiguration templates, high/critical,
  `dos,fuzz,headless,intrusive` tags excluded).

## Safety (web mode)
- explicit `--authorized` required; URL must match the scope (default:
  target host plus its subdomains; override with `--scope`);
- DNS/SSRF guard blocks hostnames resolving to non-public IPs;
- every external tool is started with strict rate limits; only GET probing;
- cancellation (`الغو`/`توقف` in GUI, `cancel` in API) and the emergency stop
  propagate to running subprocess groups.

## Completion semantics
Each planned tool ends in exactly one terminal state: `CHECKED`,
`NOT_CHECKED`, `FAILED` or `CANCELLED`. The raw report and the JSON/CSV/MD
reports list every tool and its state; one failing tool never terminates
the scan.
