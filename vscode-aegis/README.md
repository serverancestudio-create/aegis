# AEGIS Security — VS Code Extension

- Commands (Ctrl+Shift+P): «AEGIS: بررسی امنیتی فایل فعلی»، «… کل ورک‌اسپیس»،
  «AEGIS: وضعیت ابزارها و مدل‌ها»، «AEGIS: چت دستیار امنیتی».
- Chat panel (Cline-style): type `scan` → quick scan of the current file with
  all tools + AI summary; any other text → `aegis ai ask` (local model first,
  online AI fallback if configured).
- Settings: `aegis.projectPath` (path of the aegis project folder),
  `aegis.pythonPath` (default `python3`).
- The extension NEVER edits your code; AI output is labeled "AI suggestion".
