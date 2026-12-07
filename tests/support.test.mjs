// The Ko-fi support button: where it is, where it must not be, and that the
// widget is accessible. No DOM library in this repo, so support.js is run
// against a small stand-in DOM that records what the script builds and does.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync, statSync, existsSync } from 'node:fs';
import { join, relative } from 'node:path';
import vm from 'node:vm';

const PUBLIC = new URL('../public/', import.meta.url).pathname;
const read = (p) => readFileSync(join(PUBLIC, p), 'utf8');

// Pages a teacher uses (or reads while deciding to): they carry the button.
const TEACHER_PAGES = ['how/index.html', 'why/index.html', 'admin/login/index.html',
  'admin/index.html', 'admin/progress/index.html', 'admin/codes/index.html'];

function walk(dir, out = []) {
  for (const name of readdirSync(dir)) {
    const full = join(dir, name);
    if (statSync(full).isDirectory()) walk(full, out); else out.push(full);
  }
  return out;
}
const html = walk(PUBLIC).filter((f) => f.endsWith('.html')).map((f) => relative(PUBLIC, f));
const loadsSupport = (src) => /support\.(js|css)/.test(src);

test('no page, script, stylesheet or function loads Buy Me a Coffee or any bmc code', () => {
  assert.ok(!existsSync(join(PUBLIC, 'bmc.js')), 'public/bmc.js is deleted');
  const files = [...walk(PUBLIC), ...walk(new URL('../functions/', import.meta.url).pathname)]
    .filter((f) => /\.(html|js|mjs|css|json|toml|svg)$/.test(f) && !f.includes('/vendor/'));
  for (const f of files) {
    const src = readFileSync(f, 'utf8');
    assert.doesNotMatch(src, /buymeacoffee|buy me a coffee|BMC-Widget|bmc\.js|\bbmc-/i, `${relative(PUBLIC, f)} still mentions Buy Me a Coffee`);
  }
});

test('the teacher pages load support.js and support.css', () => {
  for (const p of TEACHER_PAGES) {
    const src = read(p);
    assert.match(src, /<script src="\/support\.js" defer><\/script>/, `${p}: script`);
    assert.match(src, /<link rel="stylesheet" href="\/support\.css">/, `${p}: stylesheet`);
  }
});

test('the student and parent pages have no support script, stylesheet or button', () => {
  // public/index.html is the one document behind /, /sign/, /register/ and /register/code/.
  assert.ok(html.includes('index.html'));
  for (const p of ['index.html', '404.html', 'contact/index.html']) {
    const src = read(p);
    assert.ok(!loadsSupport(src), `${p} loads the support widget`);
    assert.doesNotMatch(src, /ko-fi|ini-support|♡ Support/i, `${p} mentions the support button`);
  }
  // And the rule in general: only the teacher pages above may load it.
  for (const p of html) {
    if (TEACHER_PAGES.includes(p)) continue;
    assert.ok(!loadsSupport(read(p)), `${p} is not a teacher page but loads the support widget`);
  }
});

test('support.js, support.css and the QR image exist, and the QR is a real 320x320 PNG', () => {
  for (const p of ['support.js', 'support.css', 'support/ko-fi.png']) assert.ok(existsSync(join(PUBLIC, p)), p);
  const png = readFileSync(join(PUBLIC, 'support/ko-fi.png'));
  assert.equal(png.subarray(1, 4).toString(), 'PNG');
  assert.equal(png.readUInt32BE(16), 320);
  assert.equal(png.readUInt32BE(20), 320);
});

test('the widget talks only to its own origin and Ko-fi: no inline script, no hot-linked image', () => {
  const js = read('support.js');
  assert.doesNotMatch(js, /https?:\/\/(?!ko-fi\.com\/shuff57)/, 'only the Ko-fi link is an absolute URL');
  assert.match(js, /qr\.src = '\/support\/ko-fi\.png'/);
  assert.doesNotMatch(js, /innerHTML|eval\(|new Function|document\.write/);
  assert.doesNotMatch(read('support.css'), /url\(\s*['"]?https?:/i);
});

// ---- run support.js against a stand-in DOM ----

class El {
  constructor(tag) { this.tag = tag; this.attrs = {}; this.children = []; this.listeners = {}; this._hidden = false; this.textContent = ''; }
  setAttribute(k, v) { this.attrs[k] = String(v); }
  getAttribute(k) { return this.attrs[k] ?? null; }
  get hidden() { return this._hidden; }
  set hidden(v) { this._hidden = !!v; }
  append(...kids) { this.children.push(...kids); }
  addEventListener(t, fn) { (this.listeners[t] ||= []).push(fn); }
  focus() { this.doc.active = this; }
  find(pred, out = []) { if (pred(this)) out.push(this); this.children.forEach((c) => c.find(pred, out)); return out; }
}
function runWidget() {
  const doc = { active: null, listeners: {}, body: new El('body'), querySelector: () => null,
    createElement(tag) { const e = new El(tag); e.doc = doc; return e; },
    addEventListener(t, fn) { (doc.listeners[t] ||= []).push(fn); } };
  doc.body.doc = doc;
  vm.runInNewContext(read('support.js'), { document: doc });
  const all = (pred) => doc.body.find(pred);
  return {
    doc, root: doc.body.children[0],
    launch: all((e) => e.className === 'ini-launch')[0],
    close: all((e) => e.className === 'ini-close')[0],
    panel: all((e) => e.tag === 'section')[0],
    img: all((e) => e.tag === 'img')[0],
    pay: all((e) => e.tag === 'a')[0],
    key: (key) => { let stopped = false; (doc.listeners.keydown || []).forEach((f) => f({ key, stopPropagation() { stopped = true; } })); return stopped; },
    click: (el) => (el.listeners.click || []).forEach((f) => f()),
  };
}

test('widget markup: the text, the QR alt text, the Ko-fi link and the aria wiring', () => {
  const w = runWidget();
  assert.equal(w.launch.textContent, '♡ Support');
  assert.equal(w.launch.tag, 'button');
  assert.equal(w.launch.type, 'button');
  assert.equal(w.close.type, 'button');
  assert.equal(w.launch.getAttribute('aria-controls'), w.panel.id);
  assert.equal(w.launch.getAttribute('aria-expanded'), 'false');
  assert.equal(w.panel.hidden, true, 'closed on load');
  assert.equal(w.panel.getAttribute('aria-labelledby'), 'ini-support-heading');
  assert.equal(w.close.getAttribute('aria-label'), 'Close support panel');
  assert.equal(w.img.alt, 'QR code for ko-fi.com/shuff57');
  assert.equal(w.pay.textContent, 'Support on Ko-fi');
  assert.equal(w.pay.href, 'https://ko-fi.com/shuff57');
  assert.equal(w.pay.rel, 'noopener noreferrer');
  assert.equal(w.pay.target, '_blank');
});

test('widget behaviour: open moves focus to Close, Escape and Close return it to the button', () => {
  const w = runWidget();
  w.click(w.launch);
  assert.equal(w.panel.hidden, false);
  assert.equal(w.launch.getAttribute('aria-expanded'), 'true');
  assert.equal(w.doc.active, w.close, 'focus moves to the close button');
  assert.equal(w.key('a'), false, 'other keys do nothing');
  assert.equal(w.panel.hidden, false);
  w.key('Escape');
  assert.equal(w.panel.hidden, true);
  assert.equal(w.launch.getAttribute('aria-expanded'), 'false');
  assert.equal(w.doc.active, w.launch, 'focus is back on the button');
  w.click(w.launch); w.click(w.close);
  assert.equal(w.panel.hidden, true);
  assert.equal(w.doc.active, w.launch);
  assert.equal(w.key('Escape'), false, 'Escape while closed is left for the page');
  w.click(w.launch); w.click(w.launch);
  assert.equal(w.panel.hidden, true, 'the button toggles');
});

test('the stylesheet gives the controls a visible focus and uses the notebook colour tokens', () => {
  const css = read('support.css');
  assert.doesNotMatch(css, /outline:\s*(none|0)/);
  assert.match(css, /var\(--paper\)/);
  assert.match(css, /var\(--ink\)/);
  assert.doesNotMatch(css, /--oc-role/, 'no LeftHandCloud tokens');
  // Focus rings come from app.css (button/a:focus-visible), which these pages load first.
  assert.match(readFileSync(join(PUBLIC, 'app.css'), 'utf8'), /button:focus-visible[\s\S]{0,120}outline: 2px solid var\(--focus\)/);
});
