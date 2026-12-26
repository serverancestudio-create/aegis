// Smoke test for the AEGIS VS Code extension, run WITHOUT node:
//   ELECTRON_RUN_AS_NODE=1 /usr/share/code/code test_smoke.js
// It stubs the `vscode` module, activates the extension, boots the sidebar
// webview provider and exercises the chat handler end-to-end (help + a REAL
// `aegis doctor` run through the launcher).
const Module = require('module');
const path = require('path');

const state = { commands: {}, views: {}, posted: [], warn: '' };

function makeWebview() {
  return {
    options: {}, html: '', _handler: null,
    onDidReceiveMessage(fn) { this._handler = fn; },
    postMessage(m) { state.posted.push(m); },
  };
}

const fakeVscode = {
  workspace: {
    getConfiguration: () => ({ get: (_k, d) => d }),
    workspaceFolders: [],
  },
  window: {
    activeTextEditor: undefined,
    createOutputChannel: () => ({ append() {}, appendLine() {}, show() {} }),
    createWebviewPanel: () => ({
      webview: makeWebview(), reveal() {}, onDidDispose() {}, dispose() {},
    }),
    registerWebviewViewProvider: (id, provider) => {
      state.views[id] = provider;
      return { dispose() {} };
    },
    showWarningMessage: (m) => { state.warn = m; },
  },
  commands: {
    registerCommand: (id, fn) => {
      state.commands[id] = fn;
      return { dispose() {} };
    },
  },
  ViewColumn: { Beside: 2 },
};

const origLoad = Module._load;
Module._load = function (request, parent, isMain) {
  if (request === 'vscode') return fakeVscode;
  return origLoad.apply(this, arguments);
};

function assert(cond, msg) {
  if (!cond) { console.error('ASSERT FAILED:', msg); process.exit(1); }
}

(async () => {
  const ext = require(path.join(__dirname, 'extension.js'));
  const ctx = { subscriptions: [] };
  ext.activate(ctx);

  assert(typeof state.commands['aegis.scanFile'] === 'function', 'scanFile registered');
  assert(typeof state.commands['aegis.scanWorkspace'] === 'function', 'scanWorkspace registered');
  assert(typeof state.commands['aegis.doctor'] === 'function', 'doctor registered');
  assert(typeof state.commands['aegis.openChat'] === 'function', 'openChat registered');
  assert(state.views['aegis.chatView'], 'sidebar view provider registered');

  // boot the sidebar webview
  const view = { webview: makeWebview() };
  state.views['aegis.chatView'].resolveWebviewView(view);
  assert(view.webview.html.includes('acquireVsCodeApi'), 'chat html rendered');
  assert(typeof view.webview._handler === 'function', 'message handler wired');

  // chat: help (no process spawned)
  await view.webview._handler({ command: 'ask', text: 'help' });
  const helpReply = state.posted.filter((m) => m.type === 'reply').pop();
  assert(helpReply && helpReply.text.includes('scan'), 'help reply contains scan');

  // chat: doctor -> REAL aegis launcher execution (fast, no model load)
  state.posted.length = 0;
  await view.webview._handler({ command: 'ask', text: 'doctor' });
  const docReply = state.posted.filter((m) => m.type === 'reply').pop();
  assert(docReply && docReply.text.includes('AEGIS v'), 'doctor output via launcher: ' + (docReply && docReply.text.slice(0, 80)));

  const busyOff = state.posted.filter((m) => m.type === 'busy').pop();
  assert(busyOff && busyOff.on === false, 'busy flag cleared');

  console.log('EXTENSION SMOKE OK — commands:', Object.keys(state.commands).join(','),
              '| sidebar:', !!state.views['aegis.chatView']);
  process.exit(0);
})().catch((e) => { console.error('SMOKE ERROR:', e); process.exit(1); });
