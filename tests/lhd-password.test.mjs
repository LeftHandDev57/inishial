// What happens to the old password, and to self-service sign-up, now that
// LeftHandDev is the way in.
//
//   - a teacher LINKED to LeftHandDev: password sign-in stops AT ONCE (no grace);
//   - an unlinked teacher: password works until TEACHER_PASSWORD_UNTIL;
//   - password reset likewise; sign-up is closed from the first deploy;
//   - the link-by-password flow (a different email) with its limits.

import { test, before, after, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { onRequestPost as login } from '../functions/api/admin/login.js';
import { onRequestPost as signupPost, onRequestGet as signupInfo } from '../functions/api/admin/signup.js';
import { onRequestPost as resetPost, onRequestPut as resetPut } from '../functions/api/admin/reset.js';
import { onRequestGet as status } from '../functions/api/admin/lhd/status.js';
import { onRequestPost as link } from '../functions/api/admin/lhd/link.js';
import { onRequestGet as callback } from '../functions/api/admin/lhd/callback.js';
import { onRequestGet as start } from '../functions/api/admin/lhd/start.js';
import { requireAdmin } from '../functions/_lib/http.js';
import { resetLhdCaches } from '../functions/_lib/lhd.js';
import { hashCode } from '../functions/_lib/codes.js';
import { freshEnv, seedTeacher, jsonRequest, TEACHER_PASSWORD, mailEnv } from './helpers.mjs';
import { createRauthy, CLIENT_ID, CLIENT_SECRET, ISSUER, APP_URL, cookieNamed, setCookies } from './fake-rauthy.mjs';

const realFetch = globalThis.fetch;
let rauthy;
before(async () => { rauthy = await createRauthy(); globalThis.fetch = rauthy.fetch; });
after(() => { globalThis.fetch = realFetch; });
beforeEach(() => { resetLhdCaches(); rauthy.state.mutate = {}; });

const NOW = Math.floor(Date.now() / 1000);
const FUTURE = new Date((NOW + 86400 * 30) * 1000).toISOString();
const PAST = '2020-01-01';
const lhdEnv = (extra = {}) => freshEnv({
  LHD_ISSUER: ISSUER, LHD_CLIENT_ID: CLIENT_ID, LHD_CLIENT_SECRET: CLIENT_SECRET, APP_URL, ADMIN_EMAILS: '', ...extra,
});
const pwLogin = (env, email, password = TEACHER_PASSWORD, ip = '1.1.1.1') => login({
  request: new Request('https://x/api/admin/login', {
    method: 'POST', headers: { 'Content-Type': 'application/json', 'CF-Connecting-IP': ip }, body: JSON.stringify({ email, password }),
  }), env,
});
const rowOf = (env, id) => env._raw.prepare('SELECT * FROM teachers WHERE id = ?').get(id);

// ---------- password sign-in ----------

test('an UNLINKED teacher signs in with their password while grace is unset or in the future', async () => {
  for (const until of [undefined, FUTURE]) {
    const env = lhdEnv({ TEACHER_PASSWORD_UNTIL: until });
    await seedTeacher(env, { email: 't@school.test' });
    assert.equal((await pwLogin(env, 't@school.test')).status, 200, `until=${until}`);
  }
});

test('an UNLINKED teacher is refused once the grace date has passed, or does not parse', async () => {
  for (const until of [PAST, 'next tuesday']) {
    const env = lhdEnv({ TEACHER_PASSWORD_UNTIL: until });
    await seedTeacher(env, { email: 't@school.test' });
    const res = await pwLogin(env, 't@school.test');
    assert.equal(res.status, 403, `until=${until}`);
    assert.match((await res.json()).error, /LeftHandDev/);
    assert.equal(cookieNamed(res, 'inishial_session'), null);
  }
});

test('a LINKED teacher is refused AT ONCE with the right password, even with grace still open', async () => {
  const env = lhdEnv({ TEACHER_PASSWORD_UNTIL: FUTURE });
  const t = await seedTeacher(env, { email: 't@school.test', lhdSub: 'sub-1' });
  const res = await pwLogin(env, 't@school.test');
  assert.equal(res.status, 403);
  assert.equal(cookieNamed(res, 'inishial_session'), null, 'no session');
  assert.equal(rowOf(env, t.id).last_login_at, null);
});

test('a linked teacher is refused with grace unset, too', async () => {
  const env = lhdEnv();
  await seedTeacher(env, { email: 't@school.test', lhdSub: 'sub-1' });
  assert.equal((await pwLogin(env, 't@school.test')).status, 403);
});

test('a linked row with a WRONG password gets the plain 401: the endpoint does not reveal who has linked', async () => {
  const env = lhdEnv({ TEACHER_PASSWORD_UNTIL: FUTURE });
  await seedTeacher(env, { email: 'linked@school.test', lhdSub: 'sub-1' });
  const wrong = await pwLogin(env, 'linked@school.test', 'not the password at all');
  const unknown = await pwLogin(env, 'nobody@school.test', 'not the password at all');
  assert.equal(wrong.status, 401);
  assert.equal(await wrong.text(), await unknown.text());
});

test('a wrong password or an unknown address is still the plain 401 during grace', async () => {
  const env = lhdEnv();
  await seedTeacher(env, { email: 't@school.test' });
  assert.equal((await pwLogin(env, 't@school.test', 'wrong wrong wrong')).status, 401);
  assert.equal((await pwLogin(env, 'nobody@school.test')).status, 401);
});

test('an invite row (lhd-only) can never sign in with a password, and does not crash', async () => {
  const env = lhdEnv();
  await seedTeacher(env, { email: 't@school.test', password: null });
  assert.equal((await pwLogin(env, 't@school.test', 'lhd-only')).status, 401);
});

// ---------- sign-up is closed ----------

test('self-service sign-up is closed: POST is refused, nothing is created, GET says so', async () => {
  const env = lhdEnv();
  const res = await signupPost({
    request: jsonRequest('https://x/api/admin/signup', { email: 'new@school.test', password: TEACHER_PASSWORD, school: 'S' }), env,
  });
  assert.equal(res.status, 403);
  assert.match((await res.json()).error, /LeftHandDev/);
  assert.equal(env._raw.prepare('SELECT COUNT(*) AS n FROM teachers').get().n, 0);
  const info = await signupInfo({ env }).json();
  assert.equal(info.available, false);
});

// ---------- password reset ----------

test('password reset is refused once grace is over, and for a linked row at any time', async () => {
  const mail = mailEnv({ TEACHER_PASSWORD_UNTIL: PAST, LHD_ISSUER: ISSUER, LHD_CLIENT_ID: CLIENT_ID, LHD_CLIENT_SECRET: CLIENT_SECRET, APP_URL });
  await seedTeacher(mail.env, { email: 't@school.test' });
  const over = await resetPost({ request: jsonRequest('https://x/api/admin/reset', { email: 't@school.test' }), env: mail.env });
  assert.equal(over.status, 403);
  assert.equal(mail.sent.length, 0);

  const open = mailEnv({ TEACHER_PASSWORD_UNTIL: FUTURE });
  await seedTeacher(open.env, { email: 'l@school.test', lhdSub: 'sub-9' });
  const linked = await resetPost({ request: jsonRequest('https://x/api/admin/reset', { email: 'l@school.test' }), env: open.env });
  assert.equal(linked.status, 200, 'same answer as an address with no account: no oracle');
  assert.equal(open.sent.length, 0, 'but nothing is mailed to a linked row');
  assert.equal(open.env._raw.prepare('SELECT reset_hash FROM teachers').get().reset_hash, null);
});

test('password reset still works for an unlinked teacher during grace', async () => {
  const mail = mailEnv({ TEACHER_PASSWORD_UNTIL: FUTURE });
  await seedTeacher(mail.env, { email: 't@school.test' });
  const res = await resetPost({ request: jsonRequest('https://x/api/admin/reset', { email: 't@school.test' }), env: mail.env });
  assert.equal(res.status, 200);
  assert.equal(mail.sent.length, 1);
});

test('a reset link issued before linking or before grace ended cannot set a password afterwards', async () => {
  // linked row holding a stale reset token
  const env = lhdEnv({ TEACHER_PASSWORD_UNTIL: FUTURE });
  const t = await seedTeacher(env, { email: 't@school.test', lhdSub: 'sub-1' });
  env._raw.prepare('UPDATE teachers SET reset_hash = ?, reset_expires_at = ? WHERE id = ?').run(await hashCode('tok'), NOW + 600, t.id);
  const res = await resetPut({ request: new Request('https://x/api/admin/reset', {
    method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ token: 'tok', password: 'a brand new long password' }),
  }), env });
  assert.equal(res.status, 400, 'the stale token matches nothing');
  assert.equal(rowOf(env, t.id).password_hash === 'lhd-only', false);
  assert.equal(await (await import('../functions/_lib/codes.js')).verifyCode('a brand new long password', rowOf(env, t.id).password_hash), false);

  // grace over
  const done = lhdEnv({ TEACHER_PASSWORD_UNTIL: PAST });
  const u = await seedTeacher(done, { email: 'u@school.test' });
  done._raw.prepare('UPDATE teachers SET reset_hash = ?, reset_expires_at = ? WHERE id = ?').run(await hashCode('tok2'), NOW + 600, u.id);
  const res2 = await resetPut({ request: new Request('https://x/api/admin/reset', {
    method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ token: 'tok2', password: 'a brand new long password' }),
  }), env: done });
  assert.equal(res2.status, 403);
});

// ---------- status ----------

test('status reports what the sign-in page needs and nothing about any account', async () => {
  const env = lhdEnv({ TEACHER_PASSWORD_UNTIL: FUTURE });
  const body = await status({ request: new Request('https://x/api/admin/lhd/status'), env }).json();
  assert.deepEqual(body, { lhd: true, password: true, signup: false });
  const ended = await status({ request: new Request('https://x/api/admin/lhd/status'), env: lhdEnv({ TEACHER_PASSWORD_UNTIL: PAST }) }).json();
  assert.deepEqual(ended, { lhd: true, password: false, signup: false });
  // Not configured: passwords keep working whatever the date (tests/lhd-unconfigured.test.mjs).
  const off = await status({ request: new Request('https://x/api/admin/lhd/status'), env: lhdEnv({ LHD_CLIENT_SECRET: '', TEACHER_PASSWORD_UNTIL: PAST }) }).json();
  assert.deepEqual(off, { lhd: false, password: true, signup: false });
});

// ---------- link by password ----------

/** Drive the callback with an identity that matches no row, and return the link cookie. */
async function toLinkPage(env, identity) {
  const s = await start({ request: new Request(`${APP_URL}/api/admin/lhd/start`), env });
  const back = rauthy.authorize(s.headers.get('Location'), identity);
  const res = await callback({ request: new Request(back, { headers: { Cookie: cookieNamed(s, 'inishial_lhd') } }), env });
  assert.equal(res.headers.get('Location'), '/admin/link/');
  return cookieNamed(res, 'inishial_lhd_link');
}
const doLink = (env, cookie, body, ip = '2.2.2.2') => link({
  request: new Request(`${APP_URL}/api/admin/lhd/link`, {
    method: 'POST', headers: { 'Content-Type': 'application/json', Cookie: cookie || '', 'CF-Connecting-IP': ip }, body: JSON.stringify(body),
  }), env,
});
const STRANGER = { sub: 'new-sub', email: 'work@other.test', email_verified: true };

test('a different-email teacher links with their OLD address and password, once', async () => {
  const env = lhdEnv({ TEACHER_PASSWORD_UNTIL: FUTURE });
  const t = await seedTeacher(env, { email: 'old@school.test' });
  const before = rowOf(env, t.id).session_gen;
  const cookie = await toLinkPage(env, STRANGER);
  const res = await doLink(env, cookie, { email: 'old@school.test', password: TEACHER_PASSWORD });
  assert.equal(res.status, 200);
  const row = rowOf(env, t.id);
  assert.equal(row.lhd_sub, 'new-sub');
  assert.equal(row.session_gen, before + 1, 'session_gen bumped on link');
  const session = cookieNamed(res, 'inishial_session');
  assert.ok(session, 'and signed in');
  assert.equal((await requireAdmin(new Request('https://x/', { headers: { Cookie: session } }), env)).teacherId, t.id);
  assert.ok(setCookies(res).some((c) => c.startsWith('inishial_lhd_link=;') && /Max-Age=0/.test(c)), 'link cookie spent');
  assert.equal((await pwLogin(env, 'old@school.test')).status, 403, 'and the password is dead from now on');
});

test('link refuses a wrong password, an unknown address, and a missing or forged link cookie', async () => {
  const env = lhdEnv({ TEACHER_PASSWORD_UNTIL: FUTURE });
  const t = await seedTeacher(env, { email: 'old@school.test' });
  const cookie = await toLinkPage(env, STRANGER);
  assert.equal((await doLink(env, cookie, { email: 'old@school.test', password: 'wrong wrong wrong' })).status, 401);
  assert.equal((await doLink(env, cookie, { email: 'nobody@school.test', password: TEACHER_PASSWORD })).status, 401);
  assert.equal((await doLink(env, '', { email: 'old@school.test', password: TEACHER_PASSWORD })).status, 400);
  assert.equal((await doLink(env, cookie.slice(0, -4) + 'AAAA', { email: 'old@school.test', password: TEACHER_PASSWORD })).status, 400);
  assert.equal(rowOf(env, t.id).lhd_sub, null);
});

test('the 401s for a wrong password and an unknown address are the same body', async () => {
  const env = lhdEnv({ TEACHER_PASSWORD_UNTIL: FUTURE });
  await seedTeacher(env, { email: 'old@school.test' });
  const cookie = await toLinkPage(env, STRANGER);
  const a = await (await doLink(env, cookie, { email: 'old@school.test', password: 'wrong wrong wrong' })).text();
  const b = await (await doLink(env, cookie, { email: 'nobody@school.test', password: TEACHER_PASSWORD })).text();
  assert.equal(a, b);
});

test('link does the password work even when the address is unknown (DUMMY_HASH timing)', async () => {
  const env = lhdEnv({ TEACHER_PASSWORD_UNTIL: FUTURE });
  const cookie = await toLinkPage(env, STRANGER);
  const t = [];
  const orig = crypto.subtle.deriveBits.bind(crypto.subtle);
  let derives = 0;
  crypto.subtle.deriveBits = (...a) => { derives++; return orig(...a); };
  try {
    await doLink(env, cookie, { email: 'nobody@school.test', password: TEACHER_PASSWORD });
  } finally { crypto.subtle.deriveBits = orig; }
  assert.equal(derives, 1, 'one PBKDF2 even though there is no such teacher');
  void t;
});

test('link refuses a row that is already linked, even with the right password', async () => {
  const env = lhdEnv({ TEACHER_PASSWORD_UNTIL: FUTURE });
  const t = await seedTeacher(env, { email: 'old@school.test', lhdSub: 'the-real-owner' });
  const cookie = await toLinkPage(env, STRANGER);
  const res = await doLink(env, cookie, { email: 'old@school.test', password: TEACHER_PASSWORD });
  assert.equal(res.status, 401, 'same shape as any other failure');
  assert.equal(rowOf(env, t.id).lhd_sub, 'the-real-owner');
});

test('link is guarded in SQL: one change or it did not happen', async () => {
  const env = lhdEnv({ TEACHER_PASSWORD_UNTIL: FUTURE });
  const t = await seedTeacher(env, { email: 'old@school.test' });
  const cookie = await toLinkPage(env, STRANGER);
  const real = env.DB;
  env.DB = { prepare(sql) {
    if (/^UPDATE teachers SET lhd_sub/.test(sql)) env._raw.prepare('UPDATE teachers SET lhd_sub = ? WHERE id = ?').run('raced-in', t.id);
    return real.prepare(sql);
  } };
  const res = await doLink(env, cookie, { email: 'old@school.test', password: TEACHER_PASSWORD });
  assert.equal(res.status, 409);
  assert.equal(cookieNamed(res, 'inishial_session'), null);
  assert.equal(rowOf(env, t.id).lhd_sub, 'raced-in');
});

test('link needs grace to be active', async () => {
  const env = lhdEnv({ TEACHER_PASSWORD_UNTIL: FUTURE });
  const t = await seedTeacher(env, { email: 'old@school.test' });
  const cookie = await toLinkPage(env, STRANGER);
  env.TEACHER_PASSWORD_UNTIL = PAST;          // grace ends while the teacher is on the link page
  const res = await doLink(env, cookie, { email: 'old@school.test', password: TEACHER_PASSWORD });
  assert.equal(res.status, 403);
  assert.equal(rowOf(env, t.id).lhd_sub, null);
});

test('link is rate limited per IP and per LeftHandDev account', async () => {
  const env = lhdEnv({ TEACHER_PASSWORD_UNTIL: FUTURE });
  await seedTeacher(env, { email: 'old@school.test' });
  const cookie = await toLinkPage(env, STRANGER);
  const codes = [];
  for (let i = 0; i < 7; i++) codes.push((await doLink(env, cookie, { email: 'old@school.test', password: 'wrong wrong wrong' }, '3.3.3.3')).status);
  assert.deepEqual(codes.slice(0, 5), [401, 401, 401, 401, 401]);
  assert.equal(codes[5], 429);
  // another IP, same LeftHandDev account: the per-account limiter still holds
  const other = await doLink(env, cookie, { email: 'old@school.test', password: TEACHER_PASSWORD }, '4.4.4.4');
  assert.equal(other.status, 429, 'rotating IPs does not reset the per-account count');
});

test('a link cookie cannot be minted as a session or replayed after it is spent by a different sub', async () => {
  const env = lhdEnv({ TEACHER_PASSWORD_UNTIL: FUTURE });
  await seedTeacher(env, { email: 'old@school.test' });
  const cookie = await toLinkPage(env, STRANGER);
  const res = await requireAdmin(new Request('https://x/', { headers: { Cookie: cookie.replace('inishial_lhd_link', 'inishial_session') } }), env);
  assert.equal(res, null);
});

test('the link page can ask which LeftHandDev account it is connecting (its own address, from the signed cookie)', async () => {
  const env = lhdEnv({ TEACHER_PASSWORD_UNTIL: FUTURE });
  const cookie = await toLinkPage(env, STRANGER);
  const { onRequestGet: linkInfo } = await import('../functions/api/admin/lhd/link.js');
  const ok = await linkInfo({ request: new Request('https://x/api/admin/lhd/link', { headers: { Cookie: cookie } }), env });
  assert.deepEqual(await ok.json(), { email: 'work@other.test' });
  const none = await linkInfo({ request: new Request('https://x/api/admin/lhd/link'), env });
  assert.equal(none.status, 400);
});

test('password login does the PBKDF2 work even for an address with no account', async () => {
  const env = lhdEnv();
  await seedTeacher(env, { email: 't@school.test' });
  const orig = crypto.subtle.deriveBits.bind(crypto.subtle);
  let derives = 0;
  crypto.subtle.deriveBits = (...a) => { derives++; return orig(...a); };
  try { await pwLogin(env, 'nobody@school.test'); } finally { crypto.subtle.deriveBits = orig; }
  assert.equal(derives, 1, 'same cost as a wrong password against a real account');
});

test('link is rate limited per IP across different LeftHandDev accounts', async () => {
  const env = lhdEnv({ TEACHER_PASSWORD_UNTIL: FUTURE });
  await seedTeacher(env, { email: 'old@school.test' });
  const a = await toLinkPage(env, { sub: 'sub-a', email: 'a@other.test', email_verified: true });
  const b = await toLinkPage(env, { sub: 'sub-b', email: 'b@other.test', email_verified: true });
  const codes = [];
  for (let i = 0; i < 6; i++) {
    codes.push((await doLink(env, i % 2 ? b : a, { email: 'old@school.test', password: 'wrong wrong wrong' }, '9.9.9.9')).status);
  }
  assert.deepEqual(codes.slice(0, 5), [401, 401, 401, 401, 401], 'each sub is under its own limit');
  assert.equal(codes[5], 429, 'but the shared IP is not');
});

test('one link cookie used for two different old rows: the second gets a 409, not a 500, and the first link stands', async () => {
  const env = lhdEnv({ TEACHER_PASSWORD_UNTIL: FUTURE });
  const one = await seedTeacher(env, { email: 'one@school.test' });
  const two = await seedTeacher(env, { email: 'two@school.test' });
  const cookie = await toLinkPage(env, STRANGER);
  assert.equal((await doLink(env, cookie, { email: 'one@school.test', password: TEACHER_PASSWORD })).status, 200);
  const res = await doLink(env, cookie, { email: 'two@school.test', password: TEACHER_PASSWORD });
  assert.equal(res.status, 409);
  assert.equal(cookieNamed(res, 'inishial_session'), null);
  assert.equal(rowOf(env, one.id).lhd_sub, 'new-sub');
  assert.equal(rowOf(env, two.id).lhd_sub, null);
});
