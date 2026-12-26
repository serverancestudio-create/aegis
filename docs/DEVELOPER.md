# AEGIS Developer Guide

## Run tests
```bash
cd aegis
python3 -m unittest discover -s tests -v
```
Tests isolate their SQLite DB via `AEGIS_DATA_DIR` / `AEGIS_CONFIG_DIR`
(tempdirs per module). Recon tests start a local `127.0.0.1` HTTP server;
they never touch external hosts.

## Add a scanner adapter
1. Create `scanners/<name>.py` implementing `BaseScanner`:
   `name`, `languages` (or `wants_manifests`), `availability()`,
   `_scan(root, cancel, target) -> ScannerRunResult`.
2. Return normalized `ScannerFinding` objects; call
   `scanners.families.apply_family_defaults(f)` and set `family` via
   `family_of(rule, message, tool=...)`.
3. Missing tool ⇒ `availability()` returns `(False, reason)` — the
   orchestrator records NOT_CHECKED automatically.
4. Register the adapter in `scanners/__init__.py::default_scanners()`.
5. Add a test in `tests/` (skipUnless the tool exists).

## Conventions
- Stdlib only outside `ui/` (PySide6 is the single dependency).
- Subprocesses: argument lists, `start_new_session=True`, process-group kill
  on cancel/timeout (`scanners/base.run_subprocess`).
- All user-visible strings in the GUI are Persian; reports are English.
- New status transitions go into `validation/engine.TRANSITIONS` and, if
  impactful, `HUMAN_ONLY`.
- Anything that could carry secrets passes through `security.redaction`.
- Never fabricate: missing data is `"(not recorded)"` / NOT_CHECKED.

## Safety tests to keep green
- `tests/test_scope.py` (matcher/guard/redirect/rate limiter)
- `tests/test_recon.py` (active gate, out-of-scope block, redirect block,
  emergency stop, bounded crawl)
- `tests/test_validation.py` (human-only gates)
- `tests/test_ai_validation.py` (field whitelist; state fields stripped)
- `tests/test_safezip.py`, `tests/test_sandbox.py`

## Resource notes (measured on the dev laptop)
- Full suite: ~14 s, ~114 MB peak RSS. Source scan: ~5 s, ~110 MB.
- Local AI (llama-server + Qwen2.5-Coder-3B, ctx 4096): starts per request
  and stops afterwards to free RAM; ~2.2 GB while loaded.
  (Qwen2.5-Coder-1.5B remains a lighter fallback via config.local.json.)
