// The grace date TEACHER_PASSWORD_UNTIL must never lock every teacher out because
// LeftHandDev sign-in was not finished. While LeftHandDev is NOT configured
// (issuer, client id, secret, APP_URL, SESSION_SECRET), passwords keep working
// whatever the date says. Once it IS configured, the date decides as before.

import { test, before, after, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { onRequestPost as login } from '../functions/api/admin/login.js';
import { onRequestPost as resetPost, onRequestPut as resetPut } from '../functions/api/admin/reset.js';
import { onRequestGet as status } from '../functions/api/admin/lhd/status.js';
import { onRequestGet as setup } from '../functions/api/admin/lhd/setup.js';
import { onRequestPost as link } from '../functions/api/admin/lhd/link.js';
import {
  passwordGraceActive, passwordDateState, lhdSetupWarning, lhdSetupWarningBefore, LHD_SETUP_WARNING, resetLhdCaches,
} from '../functions/_lib/lhd.js';
import { hashCode, verifyCode } from '../functions/_lib/codes.js';
import { freshEnv, seedTeacher, jsonRequest, teacherCookie, TEACHER_PASSWORD, mailEnv } from './helpers.mjs';
import { createRauthy, CLIENT_ID, CLIENT_SECRET, ISSUER, APP_URL, cookieNamed } from './fake-rauthy.mjs';
import { readFileSync } from 'node:fs';

const realFetch = globalThis.fetch;
let rauthy;
before(async () => { rauthy = await createRauthy(); globalThis.fetch = rauthy.fetch; });
after(() => { globalThis.fetch = realFetch; });
beforeEach(() => { resetLhdCaches(); rauthy.state.mutate = {}; });

const NOW = Math.floor(Date.now() / 1000);
const FUTURE = new Date((NOW + 86400 * 30) * 1000).toISOString();
const PAST = '2020-01-01';
const BAD = 'next tuesday';
const LHD = { LHD_ISSUER: ISSUER, LHD_CLIENT_ID: CLIENT_ID, LHD_CLIENT_SECRET: CLIENT_SECRET, APP_URL };
const configured = (extra = {}) => freshEnv({ ...LHD, ADMIN_EMAILS: '', ...extra });
// Not configured: the three ways the spec names, plus an empty-string client id.
const NOT_CONFIGURED = {
  'no LeftHandDev settings at all': {},
  'client id set, secret missing': { LHD_ISSUER: ISSUER, LHD_CLIENT_ID: CLIENT_ID, APP_URL },
  'client id set, secret empty': { LHD_ISSUER: ISSUER, LHD_CLIENT_ID: CLIENT_ID, LHD_CLIENT_SECRET: '', APP_URL },
  'secret set, client id empty': { LHD_ISSUER: ISSUER, LHD_CLIENT_ID: '', LHD_CLIENT_SECRET: CLIENT_SECRET, APP_URL },
};
const bare = (vars, extra = {}) => freshEnv({ ADMIN_EMAILS: '', ...vars, ...extra });

const pwLogin = (env, email, password = TEACHER_PASSWORD, ip = '1.1.1.1') => login({
  request: new Request('https://x/api/admin/login', {
    method: 'POST', headers: { 'Content-Type': 'application/json', 'CF-Connecting-IP': ip }, body: JSON.stringify({ email, password }),
  }), env,
});
const rowOf = (env, id) => env._raw.prepare('SELECT * FROM teachers WHERE id = ?').get(id);
const setupReq = (env, cookie) => setup({
  request: new Request('https://x/api/admin/lhd/setup', { headers: cookie ? { Cookie: cookie } : {} }), env,
});

// ---------- the date, in three-plus states ----------

test('passwordDateState tells unset, open, ended and invalid apart', () => {
  assert.equal(passwordDateState({}, NOW), 'unset');
  assert.equal(passwordDateState({ TEACHER_PASSWORD_UNTIL: '   ' }, NOW), 'unset');
  assert.equal(passwordDateState({ TEACHER_PASSWORD_UNTIL: FUTURE }, NOW), 'open');
  assert.equal(passwordDateState({ TEACHER_PASSWORD_UNTIL: PAST }, NOW), 'ended');
  assert.equal(passwordDateState({ TEACHER_PASSWORD_UNTIL: BAD }, NOW), 'invalid');
});

// ---------- the rule itself ----------

test('LeftHandDev NOT configured: passwordGraceActive is true for every date, good or bad', () => {
  for (const [why, vars] of Object.entries(NOT_CONFIGURED)) {
    for (const until of [undefined, '', FUTURE, PAST, BAD]) {
      assert.equal(passwordGraceActive({ ...vars, TEACHER_PASSWORD_UNTIL: until }, NOW), true, `${why}, until=${until}`);
    }
  }
});

test('LeftHandDev configured: the date decides as before (ended and unparseable end passwords)', () => {
  const env = (until) => ({ ...LHD, SESSION_SECRET: 's', TEACHER_PASSWORD_UNTIL: until });
  assert.equal(passwordGraceActive(env(undefined), NOW), true);
  assert.equal(passwordGraceActive(env(FUTURE), NOW), true);
  assert.equal(passwordGraceActive(env(PAST), NOW), false);
  assert.equal(passwordGraceActive(env(BAD), NOW), false);
});

// ---------- password sign-in ----------

test('date passed + LeftHandDev not configured => an unlinked teacher still signs in', async () => {
  for (const [why, vars] of Object.entries(NOT_CONFIGURED)) {
    const env = bare(vars, { TEACHER_PASSWORD_UNTIL: PAST });
    await seedTeacher(env, { email: 't@school.test' });
    const res = await pwLogin(env, 't@school.test');
    assert.equal(res.status, 200, why);
    assert.ok(cookieNamed(res, 'inishial_session'), `${why}: a session is minted`);
  }
});

test('date passed + client id set but secret missing => passwords still work', async () => {
  const env = bare({ LHD_ISSUER: ISSUER, LHD_CLIENT_ID: CLIENT_ID, APP_URL }, { TEACHER_PASSWORD_UNTIL: PAST });
  await seedTeacher(env, { email: 't@school.test' });
  assert.equal((await pwLogin(env, 't@school.test')).status, 200);
});

test('unparseable date + LeftHandDev not configured => passwords still work', async () => {
  const env = bare({}, { TEACHER_PASSWORD_UNTIL: BAD });
  await seedTeacher(env, { email: 't@school.test' });
  assert.equal((await pwLogin(env, 't@school.test')).status, 200);
});

test('date passed + LeftHandDev configured => refused, as before', async () => {
  const env = configured({ TEACHER_PASSWORD_UNTIL: PAST });
  await seedTeacher(env, { email: 't@school.test' });
  const res = await pwLogin(env, 't@school.test');
  assert.equal(res.status, 403);
  assert.equal(cookieNamed(res, 'inishial_session'), null);
});

test('unparseable date + LeftHandDev configured => refused, as before', async () => {
  const env = configured({ TEACHER_PASSWORD_UNTIL: BAD });
  await seedTeacher(env, { email: 't@school.test' });
  assert.equal((await pwLogin(env, 't@school.test')).status, 403);
});

test('a teacher LINKED to LeftHandDev is still refused with the right password when LeftHandDev is configured', async () => {
  for (const until of [undefined, FUTURE, PAST]) {
    const env = configured({ TEACHER_PASSWORD_UNTIL: until });
    const t = await seedTeacher(env, { email: 't@school.test', lhdSub: 'sub-1' });
    const res = await pwLogin(env, 't@school.test');
    assert.equal(res.status, 403, `until=${until}`);
    assert.equal(cookieNamed(res, 'inishial_session'), null);
    assert.equal(rowOf(env, t.id).last_login_at, null);
  }
});

// ---------- password reset ----------

test('reset (ask for a link) keeps working with a passed or unparseable date while LeftHandDev is not configured', async () => {
  for (const until of [PAST, BAD]) {
    const mail = mailEnv({ TEACHER_PASSWORD_UNTIL: until });
    await seedTeacher(mail.env, { email: 't@school.test' });
    const res = await resetPost({ request: jsonRequest('https://x/api/admin/reset', { email: 't@school.test' }), env: mail.env });
    assert.equal(res.status, 200, `until=${until}`);
    assert.equal(mail.sent.length, 1, `until=${until}: the link is mailed`);
  }
});

test('reset (set the new password) keeps working with a passed date while LeftHandDev is not configured', async () => {
  const env = bare({}, { TEACHER_PASSWORD_UNTIL: PAST });
  const t = await seedTeacher(env, { email: 't@school.test' });
  env._raw.prepare('UPDATE teachers SET reset_hash = ?, reset_expires_at = ? WHERE id = ?').run(await hashCode('tok'), NOW + 600, t.id);
  const res = await resetPut({ request: new Request('https://x/api/admin/reset', {
    method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ token: 'tok', password: 'a brand new long password' }),
  }), env });
  assert.equal(res.status, 200);
  assert.equal(await verifyCode('a brand new long password', rowOf(env, t.id).password_hash), true);
});

test('reset is refused with a passed or unparseable date once LeftHandDev IS configured', async () => {
  for (const until of [PAST, BAD]) {
    const mail = mailEnv({ ...LHD, TEACHER_PASSWORD_UNTIL: until });
    await seedTeacher(mail.env, { email: 't@school.test' });
    const ask = await resetPost({ request: jsonRequest('https://x/api/admin/reset', { email: 't@school.test' }), env: mail.env });
    assert.equal(ask.status, 403, `ask, until=${until}`);
    assert.equal(mail.sent.length, 0);
    const put = await resetPut({ request: new Request('https://x/api/admin/reset', {
      method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ token: 'tok', password: 'a brand new long password' }),
    }), env: mail.env });
    assert.equal(put.status, 403, `put, until=${until}`);
  }
});

// ---------- the link flow needs LeftHandDev configured, whatever the date ----------

test('the link flow is unavailable (503) while LeftHandDev is not configured, even with a passed date', async () => {
  const env = bare({}, { TEACHER_PASSWORD_UNTIL: PAST });
  const res = await link({
    request: new Request('https://x/api/admin/lhd/link', {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ email: 't@school.test', password: TEACHER_PASSWORD }),
    }), env,
  });
  assert.equal(res.status, 503);
});

// ---------- the sign-in page's public status ----------

test('public status says passwords are allowed while LeftHandDev is not configured, with a passed date', async () => {
  const off = await status({ request: new Request('https://x/api/admin/lhd/status'), env: bare({ LHD_ISSUER: ISSUER, LHD_CLIENT_ID: CLIENT_ID, APP_URL }, { TEACHER_PASSWORD_UNTIL: PAST }) }).json();
  assert.deepEqual(off, { lhd: false, password: true, signup: false });
  const on = await status({ request: new Request('https://x/api/admin/lhd/status'), env: configured({ TEACHER_PASSWORD_UNTIL: PAST }) }).json();
  assert.deepEqual(on, { lhd: true, password: false, signup: false });
});

// ---------- the warning ----------

test('the warning text is the plain sentence the owner asked for', () => {
  assert.equal(LHD_SETUP_WARNING,
    'LeftHandDev sign-in is not set up, so passwords are still allowed. Finish the LeftHandDev setup before teachers lose their passwords.');
});

test('lhdSetupWarning: shown only when LeftHandDev is not configured, and the plain one only when the date has passed, is unparseable or is unset', () => {
  const off = {};
  assert.equal(lhdSetupWarning({ ...off, TEACHER_PASSWORD_UNTIL: PAST }, NOW), LHD_SETUP_WARNING, 'passed');
  assert.equal(lhdSetupWarning({ ...off, TEACHER_PASSWORD_UNTIL: BAD }, NOW), LHD_SETUP_WARNING, 'unparseable');
  assert.equal(lhdSetupWarning({ ...off }, NOW), LHD_SETUP_WARNING, 'unset');
  assert.equal(lhdSetupWarning({ ...off, TEACHER_PASSWORD_UNTIL: '' }, NOW), LHD_SETUP_WARNING, 'blank');
  // A future date is not the same warning: it says the day (see the dated tests below).
  assert.notEqual(lhdSetupWarning({ ...off, TEACHER_PASSWORD_UNTIL: FUTURE }, NOW), LHD_SETUP_WARNING);
  // Configured: never, whatever the date.
  const on = { ...LHD, SESSION_SECRET: 's' };
  for (const until of [undefined, '', FUTURE, PAST, BAD]) {
    assert.equal(lhdSetupWarning({ ...on, TEACHER_PASSWORD_UNTIL: until }, NOW), null, `configured, until=${until}`);
  }
  // Half-configured counts as not configured.
  assert.equal(lhdSetupWarning({ LHD_ISSUER: ISSUER, LHD_CLIENT_ID: CLIENT_ID, APP_URL, TEACHER_PASSWORD_UNTIL: PAST }, NOW), LHD_SETUP_WARNING);
});

test('lhdSetupWarning: not configured and the end date is still ahead gives the dated warning', () => {
  for (const [why, vars] of Object.entries(NOT_CONFIGURED)) {
    assert.equal(lhdSetupWarning({ ...vars, TEACHER_PASSWORD_UNTIL: '2099-03-05' }, NOW),
      'LeftHandDev sign-in is not set up yet. Teacher passwords are set to end on 2099-03-05; '
      + 'finish the LeftHandDev setup before then, or teachers will be locked out.', why);
  }
});

test('the date in the warning is YYYY-MM-DD in UTC, from the parsed value, never the raw string', () => {
  const w = (until) => lhdSetupWarning({ TEACHER_PASSWORD_UNTIL: until }, NOW);
  // A full timestamp with an offset: 23:30 at -05:00 is already the next day in UTC.
  assert.match(w('2099-03-05T23:30:00-05:00'), /end on 2099-03-06;/);
  assert.match(w('2099-03-05T01:00:00+09:00'), /end on 2099-03-04;/);
  // Padding around the value and a date-only value (start of that day, UTC).
  assert.match(w('  2099-12-31  '), /end on 2099-12-31;/);
  // A looser spelling is normalised, and the raw text is not echoed.
  const loose = w('March 5, 2099 12:00:00 UTC');
  assert.match(loose, /end on 2099-03-05;/);
  assert.doesNotMatch(loose, /March|12:00/);
});

test('configured and a future end date: no warning at all', () => {
  const on = { ...LHD, SESSION_SECRET: 's' };
  assert.equal(lhdSetupWarning({ ...on, TEACHER_PASSWORD_UNTIL: '2099-03-05' }, NOW), null);
  assert.equal(lhdSetupWarning({ ...on, TEACHER_PASSWORD_UNTIL: FUTURE }, NOW), null);
});

test('GET /api/admin/lhd/setup: a signed-in teacher gets the warning only in the unconfigured case', async () => {
  for (const until of [PAST, BAD, undefined]) {
    const env = bare({}, { TEACHER_PASSWORD_UNTIL: until });
    const t = await seedTeacher(env, { email: 't@school.test' });
    const res = await setupReq(env, await teacherCookie(env, t));
    assert.equal(res.status, 200);
    assert.equal(res.headers.get('Cache-Control'), 'no-store');
    assert.deepEqual(await res.json(), { warning: LHD_SETUP_WARNING }, `until=${until}`);
  }
  const future = bare({}, { TEACHER_PASSWORD_UNTIL: FUTURE });
  const tf = await seedTeacher(future, { email: 't@school.test' });
  assert.deepEqual(await (await setupReq(future, await teacherCookie(future, tf))).json(),
    { warning: lhdSetupWarningBefore(Date.parse(FUTURE)) }, 'a future date gets the dated warning over the API too');

  for (const until of [PAST, BAD, undefined]) {
    const env = configured({ TEACHER_PASSWORD_UNTIL: until });
    const t = await seedTeacher(env, { email: 't@school.test' });
    assert.deepEqual(await (await setupReq(env, await teacherCookie(env, t))).json(), { warning: null }, `configured, until=${until}`);
  }
});

test('GET /api/admin/lhd/setup refuses someone who is not signed in', async () => {
  const env = bare({}, { TEACHER_PASSWORD_UNTIL: PAST });
  assert.equal((await setupReq(env)).status, 401);
});

test('the teacher admin page asks for the warning and shows it in a warning notice', () => {
  const html = readFileSync(new URL('../public/admin/index.html', import.meta.url), 'utf8');
  assert.match(html, /fetch\('\/api\/admin\/lhd\/setup'/);
  assert.match(html, /id="lhdSetupBanner"[^>]*class="notice warn"[^>]*hidden|class="notice warn"[^>]*id="lhdSetupBanner"[^>]*hidden/);
});
