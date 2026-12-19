// V14.0 regression: Edit Layout "Save Layout" must work every time (owner: first save OK, the next edit session stuck on "Saving..." forever).
// Runs the REAL saveLayout / enterEditMode / cancelEditMode from static/js/dashboard.js against stub DOM + fetch.  node tests/ui_save_layout.js
const vm = require('vm'), fs = require('fs');
function fakeEl() { return { style: {}, dataset: {}, disabled: false, textContent: 'Save Layout', innerHTML: '', classList: { add() {}, remove() {}, contains() { return false; } }, querySelectorAll() { return []; }, querySelector() { return null; }, closest() { return null; }, addEventListener() {} }; }
const els = {}; const getEl = id => (els[id] = els[id] || fakeEl());
const doc = { addEventListener() {}, getElementById: getEl, querySelector() { return null; }, querySelectorAll() { return []; }, createElement: fakeEl, body: { appendChild() {} } };
const toasts = []; let posts = 0, mode = 'ok'; const realST = setTimeout;
const ctx = {
  document: doc, console, setInterval() {}, AbortController, sessionStorage: { getItem() { return 't'; } }, localStorage: { getItem() { return null; }, setItem() {} }, location: {}, navigator: {},
  setTimeout: (fn, ms) => realST(fn, ms >= 25000 ? 30 : ms), clearTimeout,
  fetch: (url, o) => { if (o && o.method === 'POST') posts++;
    if (mode === 'hang') return new Promise((_, rej) => o.signal && o.signal.addEventListener('abort', () => rej(Object.assign(new Error('aborted'), { name: 'AbortError' }))));
    return Promise.resolve({ ok: mode === 'ok', status: mode === 'ok' ? 200 : 500, json: () => Promise.resolve({}) }); },
};
ctx.window = ctx; vm.createContext(ctx);
vm.runInContext(fs.readFileSync('static/js/dashboard.js', 'utf8') + '\nthis.__t={saveLayout,enterEditMode,cancelEditMode,get editMode(){return editMode}};', ctx);
ctx.showToast = (m, t) => toasts.push(t + ':' + m); ctx.refresh = async () => {}; ctx.renderDevices = () => {}; ctx.applyViewPrefs = () => {};
let fail = 0; const ok = (c, m) => { console.log((c ? '  PASS ' : '  FAIL ') + m); if (!c) fail++; };
const btn = () => getEl('btn-save-layout');
(async () => {
  const T = ctx.__t;
  T.enterEditMode(); await T.saveLayout();
  ok(posts === 1 && toasts.some(t => /Layout saved/.test(t)), 'first save posts and shows "Layout saved"');
  ok(btn().disabled === false && btn().textContent === 'Save Layout', 'after the first save the button is usable again (this was the bug: stuck disabled "Saving...")');
  ok(T.editMode === false, 'edit mode closed after a successful save');
  T.enterEditMode();
  ok(btn().disabled === false && btn().textContent === 'Save Layout', 'second edit session opens with a working Save button');
  await T.saveLayout();
  ok(posts === 2, 'second save really posts');
  mode = 'err'; T.enterEditMode(); await T.saveLayout();
  ok(toasts.some(t => /Save failed: HTTP 500/.test(t)) && btn().disabled === false && T.editMode === true, 'HTTP error: message shown, button usable, still in edit mode so nothing is lost');
  mode = 'hang'; const p = T.saveLayout(); await p;
  ok(toasts.some(t => /did not answer/.test(t)) && btn().disabled === false, 'server never answers: times out with a message, button usable again');
  mode = 'ok'; await T.saveLayout();
  ok(posts === 5 && T.editMode === false, 'after a timeout the next save works');
  console.log(fail ? `\n${fail} FAILED` : `\n8 passed, 0 failed`); process.exit(fail ? 1 : 0);
})();
