# Troubleshooting

| Symptom | Cause | What to do |
|---|---|---|
| Tool shows `NOT_CHECKED` with "نصب نیست" | binary not found in PATH or `~/.local/bin` | install the tool or ignore; the scan remains valid and coverage is reported |
| `osv-scanner` NOT_CHECKED "needs --online" | online gating | re-run with `--online` (only package names are sent to OSV.dev) |
| `codeql` NOT_CHECKED | missing `--online` for query-pack download or unsupported language | run with `--deep --online`; pack list at `docs/TOOL_SUPPORT.md` |
| `kics` FAILED "unable to find queries" | `assets/queries` bundle missing | unpack KICS `extracted-info.zip` into `~/AEGIS-TOOLCHAIN/tools/kics/` |
| `bearer` FAILED "error loading remote rules" | first-run rule registry download failed | run once with network access; rules are cached afterwards |
| `trivy` NOT_CHECKED | no local vulnerability DB / manifest | expected offline behaviour; reason is recorded |
| Web scan refused: "خارج از دامنهٔ مجاز" | URL not covered by scope | add `--scope <pattern>` matching the authorized bug-bounty scope |
| Web scan refused: "نیازمند تأیید صریح" | missing `--authorized` | only run on domains you are authorized to test |
| `nuclei` slow in deep mode | bounded template set (~416 templates at 5 req/s) | expected; deep mode takes a few minutes |
| AI report says "تولید گزارش ... ناموفق بود" | local llama-server not running | start `llama-server` (port 8124) or check `aegis doctor` |
| GUI "خطا" on URL input | no `http(s)://` or invalid host | use a full URL; GUI web mode is light and limited to that host |
| `codeql` symlink broken after moving tools | stale symlink | `ln -sf ~/AEGIS-TOOLCHAIN/tools/codeql/codeql ~/.local/bin/codeql` |
