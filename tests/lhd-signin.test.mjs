// Teacher sign-in through LeftHandDev, end to end against a fake Rauthy:
// /api/admin/lhd/start -> (the provider) -> /api/admin/lhd/callback -> a teacher
// session that the REAL requireAdmin accepts.

import { test, before, after, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { onRequestGet as start } from '../functions/api/admin/lhd/start.js';
import { onRequestGet as callback } from '../functions/api/admin/lhd/callback.js';
import { onRequestDelete as signOut } from '../functions/api/admin/login.js';
import { requireAdmin } from '../functions/_lib/http.js';
import { resetLhdCaches } from '../functions/_lib/lhd.js';
import { freshEnv, seedTeacher } from './helpers.mjs';
import { createRauthy, CLIENT_ID, CLIENT_SECRET, ISSUER, APP_URL, cookieNamed, setCookies } from './fake-rauthy.mjs';

const realFetch = globalThis.fetch;
let rauthy;
before(async () => { rauthy = await createRauthy(); globalThis.fetch = rauthy.fetch; });
after(() => { globalThis.fetch = realFetch; });
beforeEach(() => { resetLhdCaches(); rauthy.state.mutate = {}; rauthy.state.tokenStatus = 200; rauthy.state.hang = false; });

const lhdEnv = (extra = {}) => freshEnv({
  LHD_ISSUER: ISSUER, LHD_CLIENT_ID: CLIENT_ID, LHD_CLIENT_SECRET: CLIENT_SECRET, APP_URL, ADMIN_EMAILS: '', ...extra,
});
const ID = { sub: 'lhd-sub-1', email: 'teacher@school.test', email_verified: true };
const teacherCount = (env) => env._raw.prepare('SELECT COUNT(*) AS n FROM teachers').get().n;
const rowOf = (env, id) => env._raw.prepare('SELECT * FROM teachers WHERE id = ?').get(id);

/** Run the whole round trip. Returns the start and callback responses. */
async function signIn(env, { identity = ID, next, startCookie = '', tamper } = {}) {
  const q = next === undefined ? '' : `?next=${encodeURIComponent(next)}`;
  const s = await start({ request: new Request(`${APP_URL}/api/admin/lhd/start${q}`, { headers: { Cookie: startCookie, Host: 'evil.test' } }), env });
  let stateCookie = cookieNamed(s, 'inishial_lhd');
  if (tamper) stateCookie = tamper(stateCookie);
  const back = rauthy.authorize(s.headers.get('Location'), identity);
  const res = await callback({
    request: new Request(back, { headers: { Cookie: stateCookie || '' } }), env,
  });
  return { s, res, back, stateCookie };
}
const sessionCookieOf = (res) => cookieNamed(res, 'inishial_session');
const where = (res) => res.headers.get('Location');
const refusal = (res) => {
  const loc = where(res);
  assert.match(loc, /^\/admin\/login\/\?lhd=[a-z]+$/, `a fixed code in the URL, never message text: ${loc}`);
  assert.equal(sessionCookieOf(res), null, 'and no session');
  return loc.split('=')[1];
};
async function adminOf(env, res) {
  const c = sessionCookieOf(res);
  assert.ok(c, 'a session cookie was set');
  return requireAdmin(new Request('https://x/api/admin/courses', { headers: { Cookie: c } }), env);
}

// ---------- /start ----------

test('start sends the browser to the provider with PKCE S256, state, nonce and our own redirect URI', async () => {
  const env = lhdEnv();
  const res = await start({ request: new Request(`${APP_URL}/api/admin/lhd/start`, { headers: { Host: 'evil.test' } }), env });
  assert.equal(res.status, 302);
  const u = new URL(where(res));
  assert.equal(u.origin + u.pathname, `${ISSUER}/oidc/authorize`);
  const q = u.searchParams;
  assert.equal(q.get('response_type'), 'code');
  assert.equal(q.get('client_id'), CLIENT_ID);
  assert.equal(q.get('redirect_uri'), 'https://inishial.test/api/admin/lhd/callback', 'built from APP_URL, never the Host header');
  assert.equal(q.get('scope'), 'openid email');
  assert.equal(q.get('code_challenge_method'), 'S256');
  assert.ok(q.get('code_challenge').length >= 40 && q.get('state').length >= 30 && q.get('nonce').length >= 30);
  assert.equal(q.get('prompt'), null, 'no prompt unless the teacher just signed out');
  assert.ok(!where(res).includes(CLIENT_SECRET), 'the secret never appears in a URL');
});

test('the state cookie is HttpOnly, Secure, SameSite=Lax and scoped to the callback path', async () => {
  const res = await start({ request: new Request(`${APP_URL}/api/admin/lhd/start`), env: lhdEnv() });
  const line = setCookies(res).find((c) => c.startsWith('inishial_lhd='));
  assert.match(line, /HttpOnly/); assert.match(line, /Secure/); assert.match(line, /SameSite=Lax/);
  assert.match(line, /Path=\/api\/admin\/lhd\/callback(;|$)/); assert.match(line, /Max-Age=600/);
});

test('with LeftHandDev not configured, start sends the teacher back to the sign-in page', async () => {
  for (const missing of ['LHD_ISSUER', 'LHD_CLIENT_ID', 'LHD_CLIENT_SECRET']) {
    const res = await start({ request: new Request(`${APP_URL}/api/admin/lhd/start`), env: lhdEnv({ [missing]: '' }) });
    assert.equal(refusal(res), 'unavailable');
    assert.equal(cookieNamed(res, 'inishial_lhd'), null);
  }
});

test('an explicit sign-out makes the NEXT start ask for credentials (prompt=login), once', async () => {
  const env = lhdEnv();
  const t = await seedTeacher(env, { email: 'teacher@school.test' });
  const out = await signOut({ request: new Request('https://x/api/admin/login', { method: 'DELETE' }), env });
  const marker = cookieNamed(out, 'inishial_lhd_prompt');
  assert.ok(marker, 'sign-out leaves the marker');
  assert.ok(setCookies(out).some((c) => c.startsWith('inishial_session=;') && /Max-Age=0/.test(c)), 'and still clears the session');

  const again = await start({ request: new Request(`${APP_URL}/api/admin/lhd/start`, { headers: { Cookie: marker } }), env });
  assert.equal(new URL(where(again)).searchParams.get('prompt'), 'login');
  assert.ok(setCookies(again).some((c) => c.startsWith('inishial_lhd_prompt=;') && /Max-Age=0/.test(c)), 'the marker is spent');
  void t;
});

// ---------- /callback: the happy paths ----------

test('a linked teacher signs in by lhd_sub and lands on ?next=; the session passes requireAdmin', async () => {
  const env = lhdEnv();
  const t = await seedTeacher(env, { email: 'old-address@school.test', lhdSub: 'lhd-sub-1' });
  const { res } = await signIn(env, { next: '/admin/codes/?x=1' });
  assert.equal(res.status, 302);
  assert.equal(where(res), '/admin/codes/?x=1');
  const admin = await adminOf(env, res);
  assert.equal(admin.teacherId, t.id, 'the same teacher session the password login mints');
  assert.equal(admin.email, 'old-address@school.test', 'identified by lhd_sub, not by the email the provider says today');
  assert.ok(rowOf(env, t.id).last_login_at, 'last_login_at is stamped like a password login');
  assert.ok(setCookies(res).some((c) => c.startsWith('inishial_lhd=;') && /Max-Age=0/.test(c)), 'the state cookie is spent');
});

test('a verified email equal to an unlinked row links it, then signs in', async () => {
  const env = lhdEnv();
  const t = await seedTeacher(env, { email: 'teacher@school.test' });
  env._raw.prepare('UPDATE teachers SET reset_hash = ?, reset_expires_at = ? WHERE id = ?').run('h', 9e9, t.id);
  const before = rowOf(env, t.id).session_gen;
  const { res } = await signIn(env, { identity: { ...ID, email: ' Teacher@School.TEST ' } });
  assert.equal(where(res), '/admin/');
  const row = rowOf(env, t.id);
  assert.equal(row.lhd_sub, 'lhd-sub-1');
  assert.ok(row.lhd_linked_at > 0);
  assert.equal(row.session_gen, before + 1, 'linking ends every older session');
  assert.equal(row.reset_hash, null, 'and any password-reset link that was pending');
  const admin = await adminOf(env, res);       // the cookie carries the NEW generation, so it is alive
  assert.equal(admin.teacherId, t.id);
});

test('an invite row (password_hash lhd-only) links on first sign-in', async () => {
  const env = lhdEnv();
  const t = await seedTeacher(env, { email: 'teacher@school.test', password: null });
  const { res } = await signIn(env);
  assert.equal((await adminOf(env, res)).teacherId, t.id);
});

test('a token that expires 30 s ago is inside the 60 s leeway and still signs in', async () => {
  const env = lhdEnv();
  await seedTeacher(env, { email: 'teacher@school.test', lhdSub: 'lhd-sub-1' });
  rauthy.state.mutate = { exp: Math.floor(Date.now() / 1000) - 30 };
  const { res } = await signIn(env);
  assert.ok(sessionCookieOf(res));
});

// ---------- /callback: refusals ----------

test('a LeftHandDev identity with NO teacher row is refused and creates nothing (grace over)', async () => {
  const env = lhdEnv({ TEACHER_PASSWORD_UNTIL: '2020-01-01' });
  await seedTeacher(env, { email: 'someone-else@school.test' });
  const { res } = await signIn(env, { identity: { sub: 'stranger', email: 'stranger@elsewhere.test', email_verified: true } });
  assert.equal(refusal(res), 'noaccount');
  assert.equal(teacherCount(env), 1, 'no teacher row is ever created from a sign-in');
});

test('during grace a no-row identity gets the link page, still creating nothing and signing nobody in', async () => {
  const env = lhdEnv();
  await seedTeacher(env, { email: 'someone-else@school.test' });
  const { res } = await signIn(env, { identity: { sub: 'stranger', email: 'stranger@elsewhere.test', email_verified: true } });
  assert.equal(where(res), '/admin/link/');
  assert.equal(sessionCookieOf(res), null);
  const line = setCookies(res).find((c) => c.startsWith('inishial_lhd_link='));
  assert.match(line, /HttpOnly/); assert.match(line, /Secure/); assert.match(line, /SameSite=Lax/); assert.match(line, /Path=\/api\/admin\/lhd(;|$)/);
  assert.equal(teacherCount(env), 1);
});

test('email_verified must be the boolean true: the string "true", false, or absent is refused', async () => {
  for (const emailVerified of ['true', false, 1, null, undefined]) {
    const env = lhdEnv();
    const t = await seedTeacher(env, { email: 'teacher@school.test' });
    rauthy.state.mutate = emailVerified === undefined ? { drop: ['email_verified'] } : { emailVerified };
    resetLhdCaches();
    const { res } = await signIn(env);
    assert.equal(refusal(res), 'unverified', `email_verified=${JSON.stringify(emailVerified)}`);
    assert.equal(rowOf(env, t.id).lhd_sub, null, 'and nothing was linked');
  }
});

test('an unverified email is refused even for an already-linked row', async () => {
  const env = lhdEnv();
  await seedTeacher(env, { email: 'teacher@school.test', lhdSub: 'lhd-sub-1' });
  rauthy.state.mutate = { emailVerified: 'true' };
  assert.equal(refusal((await signIn(env)).res), 'unverified');
});

test('a token with no email is refused', async () => {
  const env = lhdEnv();
  await seedTeacher(env, { email: 'teacher@school.test', lhdSub: 'lhd-sub-1' });
  rauthy.state.mutate = { drop: ['email'] };
  assert.equal(refusal((await signIn(env)).res), 'unverified');
});

test('a row already linked to a DIFFERENT LeftHandDev account is never re-pointed', async () => {
  const env = lhdEnv();
  const t = await seedTeacher(env, { email: 'teacher@school.test', lhdSub: 'the-real-owner' });
  const { res } = await signIn(env, { identity: { ...ID, sub: 'someone-who-got-the-address' } });
  assert.equal(refusal(res), 'taken');
  assert.equal(rowOf(env, t.id).lhd_sub, 'the-real-owner');
});

test('the link is guarded in SQL: a row linked between the lookup and the write is not overwritten', async () => {
  const env = lhdEnv();
  const t = await seedTeacher(env, { email: 'teacher@school.test' });
  const real = env.DB;
  env.DB = {
    prepare(sql) {
      // Someone else links the row after we looked and before we write.
      if (/^UPDATE teachers SET lhd_sub/.test(sql)) env._raw.prepare('UPDATE teachers SET lhd_sub = ? WHERE id = ?').run('raced-in', t.id);
      return real.prepare(sql);
    },
  };
  const { res } = await signIn(env);
  assert.equal(refusal(res), 'taken');
  assert.equal(rowOf(env, t.id).lhd_sub, 'raced-in', 'the first link wins and is left alone');
});

test('every way of forging or breaking the ID token ends with no session and a fixed error code', async () => {
  const cases = {
    'wrong issuer': { iss: 'https://evil.test/auth/v1' },
    'wrong audience': { aud: 'another-client' },
    expired: { exp: Math.floor(Date.now() / 1000) - 3600 },
    'wrong nonce': { nonce: 'replayed-from-another-sign-in' },
    'unknown kid': { kid: 'not-in-the-jwks' },
    'alg none': { alg: 'none' },
    'HS256 with the public key': { alg: 'HS256-public-key' },
    'signed by another key': { signWith: 'attacker' },
  };
  for (const [name, mutate] of Object.entries(cases)) {
    const env = lhdEnv();
    const t = await seedTeacher(env, { email: 'teacher@school.test', lhdSub: 'lhd-sub-1' });
    resetLhdCaches();
    rauthy.state.mutate = mutate;
    assert.equal(refusal((await signIn(env)).res), 'token', name);
    assert.equal(rowOf(env, t.id).session_gen, 0, `${name}: nothing changed`);
  }
});

test('a wrong, missing or tampered state cookie is refused', async () => {
  const env = lhdEnv();
  await seedTeacher(env, { email: 'teacher@school.test', lhdSub: 'lhd-sub-1' });
  assert.equal(refusal((await signIn(env, { tamper: () => null })).res), 'state', 'no cookie (a callback not started here)');
  assert.equal(refusal((await signIn(env, { tamper: (c) => c.slice(0, -4) + 'AAAA' })).res), 'state', 'edited signature');
  assert.equal(refusal((await signIn(env, { tamper: () => 'inishial_lhd=x.y' })).res), 'state', 'garbage');
});

test('a state cookie from a DIFFERENT sign-in does not match the returned state', async () => {
  const env = lhdEnv();
  await seedTeacher(env, { email: 'teacher@school.test', lhdSub: 'lhd-sub-1' });
  const other = cookieNamed(await start({ request: new Request(`${APP_URL}/api/admin/lhd/start`), env }), 'inishial_lhd');
  assert.equal(refusal((await signIn(env, { tamper: () => other })).res), 'state');
});

test('a link cookie is not accepted as a state cookie', async () => {
  const env = lhdEnv();
  await seedTeacher(env, { email: 'teacher@school.test', lhdSub: 'lhd-sub-1' });
  const { signBlob } = await import('../functions/_lib/lhd.js');
  const forged = 'inishial_lhd=' + await signBlob(env, 'lhd-link', { sub: 'x', email: 'y@z.test' }, Math.floor(Date.now() / 1000), 600);
  assert.equal(refusal((await signIn(env, { tamper: () => forged })).res), 'state');
});

test('the provider reporting an error (access_denied) is a refusal, not a crash', async () => {
  const env = lhdEnv();
  const s = await start({ request: new Request(`${APP_URL}/api/admin/lhd/start`), env });
  const st = new URL(where(s)).searchParams.get('state');
  const res = await callback({
    request: new Request(`${APP_URL}/api/admin/lhd/callback?error=access_denied&state=${st}`, { headers: { Cookie: cookieNamed(s, 'inishial_lhd') } }), env,
  });
  assert.equal(refusal(res), 'denied');
});

test('a code can be used once: replaying the same callback fails', async () => {
  const env = lhdEnv();
  await seedTeacher(env, { email: 'teacher@school.test', lhdSub: 'lhd-sub-1' });
  const { back, stateCookie } = await signIn(env);
  const again = await callback({ request: new Request(back, { headers: { Cookie: stateCookie } }), env });
  assert.equal(refusal(again), 'exchange');
});

test('a token-endpoint outage is a refusal', async () => {
  const env = lhdEnv();
  await seedTeacher(env, { email: 'teacher@school.test', lhdSub: 'lhd-sub-1' });
  rauthy.state.tokenStatus = 500;
  assert.equal(refusal((await signIn(env)).res), 'exchange');
});

test('a token endpoint that never answers is given up on after 5 seconds', { timeout: 20000 }, async () => {
  const env = lhdEnv();
  await seedTeacher(env, { email: 'teacher@school.test', lhdSub: 'lhd-sub-1' });
  rauthy.state.hang = true;
  // Node does not keep the event loop alive for AbortSignal.timeout (Workers does
  // not need this), so hold it open ourselves while the fake never answers.
  const keepAlive = setInterval(() => {}, 100);
  const t0 = Date.now();
  try {
    assert.equal(refusal((await signIn(env)).res), 'exchange');
  } finally { clearInterval(keepAlive); }
  const took = Date.now() - t0;
  assert.ok(took >= 4500 && took < 9000, `gave up after ${took} ms`);
});

test('callback with LeftHandDev switched off is a refusal', async () => {
  const env = lhdEnv({ LHD_CLIENT_SECRET: '' });
  const res = await callback({ request: new Request(`${APP_URL}/api/admin/lhd/callback?code=x&state=y`), env });
  assert.equal(refusal(res), 'unavailable');
});

// ---------- ?next= ----------

test('?next= cannot send a signed-in teacher anywhere but a path on this site', async () => {
  const env = lhdEnv();
  await seedTeacher(env, { email: 'teacher@school.test', lhdSub: 'lhd-sub-1' });
  for (const next of ['//evil.test', '/\\evil.test', '/\t/evil.test', 'https://evil.test/', '/\n/evil.test']) {
    resetLhdCaches();
    const { res } = await signIn(env, { next });
    assert.equal(where(res), '/admin/', `refuses ${JSON.stringify(next)}`);
  }
});

test('callback re-checks ?next= from the signed state even if a bad one got in', async () => {
  const env = lhdEnv();
  await seedTeacher(env, { email: 'teacher@school.test', lhdSub: 'lhd-sub-1' });
  const { signBlob } = await import('../functions/_lib/lhd.js');
  const verifier = 'v'.repeat(48), state = 'st-1', nonce = 'no-1';
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(verifier));
  const challenge = btoa(String.fromCharCode(...new Uint8Array(digest))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  for (const next of ['//evil.test', '/\\evil.test', 'https://evil.test/']) {
    resetLhdCaches();
    const blob = await signBlob(env, 'lhd-state', { state, nonce, verifier, next }, Math.floor(Date.now() / 1000), 600);
    const authorizeUrl = `${ISSUER}/oidc/authorize?` + new URLSearchParams({
      redirect_uri: `${APP_URL}/api/admin/lhd/callback`, state, nonce, code_challenge: challenge, client_id: CLIENT_ID,
    });
    const back = rauthy.authorize(authorizeUrl, ID);
    const res = await callback({ request: new Request(back, { headers: { Cookie: `inishial_lhd=${blob}` } }), env });
    assert.equal(where(res), '/admin/', `refuses ${next}`);
    assert.ok(sessionCookieOf(res), 'and still signs in');
  }
});

test('callback: the same LeftHandDev account linked to another row mid-flight is a refusal, not a crash', async () => {
  const env = lhdEnv();
  await seedTeacher(env, { email: 'other@school.test' });
  const t = await seedTeacher(env, { email: 'teacher@school.test' });
  const real = env.DB;
  env.DB = { prepare(sql) {
    if (/^UPDATE teachers SET lhd_sub/.test(sql)) env._raw.prepare("UPDATE teachers SET lhd_sub = 'lhd-sub-1' WHERE email = 'other@school.test'").run();
    return real.prepare(sql);
  } };
  const { res } = await signIn(env);
  assert.equal(refusal(res), 'taken');
  assert.equal(rowOf(env, t.id).lhd_sub, null);
});
