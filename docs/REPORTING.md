# Reporting

## Default outputs (GUI and `aegis check`)
Exactly two files in the output folder:
- `raw-tools-report.md` — raw per-tool findings, router decisions and tool
  states; no AI involved.
- `ai-structured-report.md` — Persian structured AI report (overview +
  grouped descriptions, all finding IDs enumerated deterministically,
  100% coverage line, AI label). No remediation advice by design.

## Professional report pack (`--formats json,md,html,csv,sarif`)
Written by `core/report_engine.py` from the finding model:

| File | Content |
|---|---|
| `findings.json` | full finding model (schema aegis.finding.model/1.7) + tools + correlations + stats + plan |
| `report.json` | summary + tools + correlations + plan |
| `report.md` | professional English technical report |
| `report.html` | self-contained HTML rendering of report.md |
| `findings.csv` | flat table: id, uid, severity, confidence, validation, risk, cwe, cve, tool, rule, file, line, target, title |
| `report.sarif` | SARIF 2.1.0 (rules, results, levels error/warning/note, partialFingerprints.aegisUid, properties) |

## English report sections
1. Executive Summary · 2. Scan Scope and Configuration ·
3. Tools Executed · 4. Tools Not Executed or Incomplete (with reasons) ·
5. Coverage (terminal states; completeness rule) ·
6. Findings by Severity · 7. Validation Summary · 8. Duplicate Groups ·
9. Correlations and Risk Prioritisation (formula documented) ·
10. Findings Detail · 11. Limitations · 12. Final Assessment.

## Guarantees
- Values are copied from the finding model; nothing is invented.
- Evidence is redacted (`security/redaction.py`) before reaching any report.
- Skipped/failed tools are always shown; reports never hide missing coverage.
- No remediation advice is generated anywhere.

## Example
```bash
aegis check ./project -o out/ --formats json,md,html,csv,sarif
```
