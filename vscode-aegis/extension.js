// AEGIS Security — VS Code extension (plain CommonJS, no build step).
// Zero-config: uses the `aegis` launcher (PATH / ~/.local/bin) or a project
// path from settings; provides a Cline-style SIDEBAR chat + commands.
const vscode = require('vscode');
const { spawn } = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');

function cfg() { return vscode.workspace.getConfiguration('aegis'); }
function pyPath() { return cfg().get('pythonPath') || 'python3'; }

// -> {cmd, prefix} or null. Zero-config friendly (launcher first).
function findAegis() {
  const set = (cfg().get('projectPath') || process.env.AEGIS_HOME || '').trim();
  if (set) {
    const main = path.join(set, 'app', 'main.py');
    if (fs.existsSync(main)) return { cmd: pyPath(), prefix: [main] };
  }
  const home = path.join(os.homedir(), '.local', 'bin', 'aegis');
  if (fs.existsSync(home)) return { cmd: home, prefix: [] };
  for (const f of (vscode.workspace.workspaceFolders || [])) {
    for (const cand of [f.uri.fsPath, path.join(f.uri.fsPath, 'aegis')]) {
      try {
        const main = path.join(cand, 'app', 'main.py');
        if (fs.existsSync(main)) return { cmd: pyPath(), prefix: [main] };
      } catch (e) { /* ignore */ }
    }
  }
  return null;
}

function currentTarget() {
  const ed = vscode.window.activeTextEditor;
  if (ed && ed.document && ed.document.uri.scheme === 'file') {
    return ed.document.uri.fsPath;
  }
  const f = (vscode.workspace.workspaceFolders || [])[0];
  return f ? f.uri.fsPath : '';
}

function runCapture(runner, args, cwd) {
  return new Promise((resolve) => {
    const p = spawn(runner.cmd, [...runner.prefix, ...args], { cwd: cwd || undefined });
    let out = '';
    p.stdout.on('data', (d) => { out += d.toString(); });
    p.stderr.on('data', (d) => { out += d.toString(); });
    p.on('close', (code) => resolve({ code: code || 0, text: out }));
    p.on('error', (e) => resolve({ code: 1, text: 'spawn error: ' + e.message }));
  });
}

function runStream(runner, args, channel) {
  channel.show(true);
  channel.appendLine('$ aegis ' + args.join(' '));
  const p = spawn(runner.cmd, [...runner.prefix, ...args]);
  p.stdout.on('data', (d) => channel.append(d.toString()));
  p.stderr.on('data', (d) => channel.append(d.toString()));
  p.on('close', (code) => channel.appendLine('\n[exit ' + code + ']'));
}

function helpText() {
  return [
    'دستورهای چت:',
    '  scan            → اسکن امنیتی فایل فعلی با همهٔ ابزارها + خلاصهٔ AI',
    '  scan <path>     → اسکن یک مسیر مشخص (فایل/پوشه/zip)',
    '  doctor          → وضعیت ابزارها و مدل‌ها',
    '  help            → همین راهنما',
    '  <هر سؤال دیگر>  → پرسش از هوش مصنوعی (اول محلی، اگر خطا/خروجی خراب بود آنلاین)',
    'یادآوری: خروجی AI همیشه «پیشنهاد AI — تأییدنشده» است و برنامه کد را ادیت نمی‌کند.',
  ].join('\n');
}

async function handleAsk(text) {
  const t = (text || '').trim();
  if (!t) return '';
  if (/^(help|راهنما)$/i.test(t)) return helpText();
  const runner = findAegis();
  if (!runner) {
    return 'AEGIS پیدا نشد. راه‌حل: یک‌بار در ترمینال install.sh را اجرا کن (launcher ساخته می‌شود) یا مسیر پروژه را در تنظیمات aegis.projectPath بگذار.';
  }
  if (/^(scan|بررسی)/i.test(t)) {
    const target = t.replace(/^(scan|بررسی)/i, '').trim() || currentTarget();
    if (!target) return 'مسیری مشخص نیست: فایلی باز کن یا بنویس: scan /path/to/target';
    return (await runCapture(runner, ['quick', target, '--ai'])).text;
  }
  if (/^doctor$/i.test(t)) {
    return (await runCapture(runner, ['doctor'])).text;
  }
  return (await runCapture(runner, ['ai', 'ask', t])).text;
}

function chatHtml() {
  return `<!DOCTYPE html><html lang="fa" dir="rtl"><head><meta charset="utf-8">
<style>body{font-family:system-ui;margin:0;padding:8px;background:#1e1e1e;color:#ddd}
#log{height:70vh;overflow-y:auto;border:1px solid #333;padding:8px;border-radius:6px;white-space:pre-wrap}
.msg{margin:6px 0;padding:6px 10px;border-radius:8px}
.user{background:#1f4d78}.bot{background:#2d2d2d}
.row{display:flex;gap:6px;margin-top:8px}
input{flex:1;padding:8px;background:#111;border:1px solid #444;color:#eee;border-radius:6px}
button{padding:8px 14px;background:#1f6fb2;color:#fff;border:0;border-radius:6px;cursor:pointer}
small{color:#888}</style></head><body>
<div id="log"></div>
<div class="row"><input id="q" placeholder="دستور بده: scan ، doctor ، help یا هر سؤال امنیتی…"><button id="s">ارسال</button></div>
<small>خروجی هوش مصنوعی همیشه «پیشنهاد AI — تأییدنشده» است. برنامه کد شما را ادیت نمی‌کند.</small>
<script>
const vscode = acquireVsCodeApi();
const log = document.getElementById('log');
function add(cls, text) {
  const d = document.createElement('div');
  d.className = 'msg ' + cls;
  d.textContent = text;
  log.appendChild(d);
  log.scrollTop = log.scrollHeight;
}
function send() {
  const el = document.getElementById('q');
  const t = el.value.trim();
  if (!t) return;
  add('user', t);
  el.value = '';
  vscode.postMessage({ command: 'ask', text: t });
}
document.getElementById('s').onclick = send;
document.getElementById('q').addEventListener('keydown', (e) => {
  if (e.key === 'Enter') send();
});
window.addEventListener('message', (ev) => {
  const m = ev.data;
  if (m.type === 'reply') add('bot', m.text);
  if (m.type === 'busy') { document.getElementById('s').disabled = !!m.on; }
});
add('bot', 'سلام! «scan» = اسکن امنیتی فایل فعلی با همهٔ ابزارها + خلاصهٔ AI. «help» = راهنما.');
</script></body></html>`;
}

let chatPanel;

function wireWebview(webview) {
  webview.onDidReceiveMessage(async (msg) => {
    if (!msg || msg.command !== 'ask') return;
    webview.postMessage({ type: 'busy', on: true });
    try {
      const reply = await handleAsk(msg.text || '');
      webview.postMessage({ type: 'reply', text: (reply || '(no output)').slice(-8000) });
    } catch (e) {
      webview.postMessage({ type: 'reply', text: 'error: ' + e.message });
    } finally {
      webview.postMessage({ type: 'busy', on: false });
    }
  });
}

function openChat() {
  if (chatPanel) { chatPanel.reveal(); return; }
  chatPanel = vscode.window.createWebviewPanel(
    'aegisChat', 'AEGIS Chat', vscode.ViewColumn.Beside, { enableScripts: true });
  chatPanel.webview.html = chatHtml();
  wireWebview(chatPanel.webview);
  chatPanel.onDidDispose(() => { chatPanel = undefined; });
}

class ChatViewProvider {
  resolveWebviewView(view) {
    view.webview.options = { enableScripts: true };
    view.webview.html = chatHtml();
    wireWebview(view.webview);
  }
}

function activate(context) {
  const channel = vscode.window.createOutputChannel('AEGIS');
  const need = () => {
    const r = findAegis();
    if (!r) {
      vscode.window.showWarningMessage(
        'AEGIS: launcher نصب نیست و مسیر پروژه هم تنظیم نشده (install.sh یا aegis.projectPath).');
    }
    return r;
  };
  context.subscriptions.push(
    vscode.commands.registerCommand('aegis.scanFile', () => {
      const r = need(); if (!r) return;
      const t = currentTarget();
      if (!t) { vscode.window.showWarningMessage('AEGIS: فایلی باز نیست.'); return; }
      runStream(r, ['quick', t, '--ai'], channel);
    }),
    vscode.commands.registerCommand('aegis.scanWorkspace', () => {
      const r = need(); if (!r) return;
      const f = (vscode.workspace.workspaceFolders || [])[0];
      if (!f) { vscode.window.showWarningMessage('AEGIS: ورک‌اسپیس باز نیست.'); return; }
      runStream(r, ['quick', f.uri.fsPath, '--ai'], channel);
    }),
    vscode.commands.registerCommand('aegis.doctor', () => {
      const r = need(); if (!r) return;
      runStream(r, ['doctor'], channel);
    }),
    vscode.commands.registerCommand('aegis.openChat', () => openChat()),
    vscode.window.registerWebviewViewProvider('aegis.chatView', new ChatViewProvider())
  );
}

function deactivate() { if (chatPanel) chatPanel.dispose(); }
module.exports = { activate, deactivate };

