# Finding Schema (aegis.finding.model/1.7)

Implemented in `core/finding_model.py`. Each finding contains:

| Field | Meaning |
|---|---|
| id | sequential integer for display in this scan |
| uid | reproducible 12-hex SHA1 of (tool, rule, file, line, cwe) |
| tool / rule | original tool name and rule id (provenance preserved) |
| title / description | short title; redacted message text |
| severity | CRITICAL / HIGH / MEDIUM / LOW / INFO |
| confidence | HIGH / MEDIUM / LOW (never merged with severity) |
| category | canonical family (sqli, cmdi, secret, deserialization, iac, dependency, ...) |
| cwe / cve / advisory_id | normalized CWE; CVE or GHSA identifiers when present |
| file / line / column | source location (web: URL in `file`, line 0) |
| target | file path (code) or URL (web) |
| evidence | redacted snippet/path evidence from the tool |
| remediation | intentionally empty (project rule: reports describe, no advice) |
| verification | {status, reason, evidence} — see below |
| first_detected | UTC timestamp of the scan |
| dup_group / dup_group_size / dup_tools | cross-tool duplicate grouping (line ±3, same CWE or category) |
| risk | {score 0..10, severity_weight, confidence_multiplier, validation_multiplier, exposure_bonus, corroboration_bonus, formula} |

## Validation statuses (deterministic, evidence-based)
- **confirmed** — the reported source line matches the family signature
  (e.g. `yaml.load(`, `shell=True`, `md5`), or the observation comes directly
  from AEGIS webcheck on the live response.
- **strongly_supported** — reported by 2+ independent tools at the same
  spot, or matched from the OSV vulnerability database, or a deterministic
  AST data-flow path (aegis-taint).
- **potential** — single-tool report with evidence (or corroborated but the
  pattern was not re-found at the reported line).
- **unverified** — single-tool report without verifiable evidence.
- **false_positive** — single-tool report whose rule signature is clearly
  not present at the reported line.
- **accepted_risk** — reserved for owner triage (never set automatically).

No finding is ever deleted because another tool reported something similar;
duplicates are grouped, never merged away.

## Risk formula
`score = min(10, severity_weight × confidence_multiplier × validation_multiplier + exposure_bonus + corroboration_bonus)`

Weights: severity CRITICAL 10 / HIGH 7 / MEDIUM 4 / LOW 2 / INFO 1;
confidence HIGH 1.0 / MEDIUM 0.85 / LOW 0.65; validation confirmed 1.0 /
strongly_supported 0.85 / potential 0.65 / unverified 0.5; exposure +1.0 for
web targets, +0.5 for infra/config files (Dockerfile, compose, .tf, k8s,
yaml, .env); corroboration +0.5 when a duplicate group exists.
