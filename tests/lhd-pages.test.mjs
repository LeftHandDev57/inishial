// What the pages promise. Static checks on the HTML a teacher, student or parent
// actually receives; the behaviour behind the buttons is tested elsewhere.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { LHD_MESSAGES } from '../functions/_lib/lhd.js';

const page = (p) => readFileSync(new URL(`../public/${p}`, import.meta.url), 'utf8');
const PRIVACY = 'https://lefthanddev.com/privacy/inishial';

test('the student and parent pages carry no Buy Me a Coffee link, widget or script', () => {
  // public/index.html is the one document behind /, /sign/, /register/ and
  // /register/code/: the student and parent side.
  const html = page('index.html');
  for (const needle of [/buymeacoffee/i, /BMC-Widget/, /bmc\.js/, /bmc-row/, /bmc-button/, /Buy me a coffee/i, /i-coffee/]) {
    assert.doesNotMatch(html, needle, `${needle} is still on the student/parent page`);
  }
});

test('the teacher sign-in page offers LeftHandDev, with the privacy link and consent line beside it', () => {
  const html = page('admin/login/index.html');
  assert.match(html, />Sign in with LeftHandDev</);
  assert.match(html, /href="\/api\/admin\/lhd\/start\?next=/, 'the button is a plain link that starts the flow (set from JS with ?next=)');
  assert.ok(html.includes(`href="${PRIVACY}"`), 'privacy notice link');
  assert.match(html, /By signing in you agree to the iniSHial <a [^>]*>privacy notice<\/a>\./);
  assert.doesNotMatch(html, /href="\/admin\/signup\/"/, 'no link to sign-up: it is closed');
  assert.doesNotMatch(html, /Set one up/);
});

test('the sign-in page can say every reason the server can give', () => {
  const html = page('admin/login/index.html');
  for (const [code, text] of Object.entries(LHD_MESSAGES)) {
    assert.ok(html.includes(text), `${code}: the page and lhd.js disagree on the wording`);
  }
});

test('the password form on the sign-in page is hidden until the server says the password still works', () => {
  const html = page('admin/login/index.html');
  assert.match(html, /id="passwordBox"[^>]*hidden/);
  assert.match(html, /\/api\/admin\/lhd\/status/);
});

test('the link page asks for the old address and password and posts to the link endpoint', () => {
  const html = page('admin/link/index.html');
  assert.match(html, /\/api\/admin\/lhd\/link/);
  assert.match(html, /type="password"/);
  assert.match(html, /does not create teacher accounts/);
});

test('the sign-up page says it is closed and has no form', () => {
  const html = page('admin/signup/index.html');
  assert.doesNotMatch(html, /<form/);
  assert.doesNotMatch(html, /type="password"/);
  assert.match(html, /LeftHandDev/);
  assert.match(html, /href="\/admin\/login\/"/);
});

test('the reset page no longer links to sign-up', () => {
  assert.doesNotMatch(page('admin/reset/index.html'), /href="\/admin\/signup\/"/);
});
