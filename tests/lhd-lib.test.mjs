// functions/_lib/lhd.js: the parts of the LeftHandDev sign-in that decide whether
// an ID token is believed. Every rule here has a test that fails if the rule is
// skipped (see the mutation checks in the commit notes).

import { test, before, after, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import {
  lhdConfig, resetLhdCaches, verifyIdToken, safeNext, passwordGraceActive, signBlob, verifyBlob,
} from '../functions/_lib/lhd.js';
import { createRauthy, ISSUER, CLIENT_ID, CLIENT_SECRET, APP_URL } from './fake-rauthy.mjs';

const realFetch = globalThis.fetch;
let rauthy;
const env = (extra = {}) => ({
  LHD_ISSUER: ISSUER, LHD_CLIENT_ID: CLIENT_ID, LHD_CLIENT_SECRET: CLIENT_SECRET, APP_URL,
  SESSION_SECRET: 'test-secret-not-used-anywhere-real', ...extra,
});
const now = () => Math.floor(Date.now() / 1000);

before(async () => { rauthy = await createRauthy(); globalThis.fetch = rauthy.fetch; });
after(() => { globalThis.fetch = realFetch; });
beforeEach(() => { resetLhdCaches(); rauthy.state.mutate = {}; rauthy.state.discovery = {}; });

const verify = async (extra = {}, nonce = 'n-1') =>
  verifyIdToken(env(extra), await rauthy.token(now(), 'n-1'), { nonce, nowSec: now() });
const rejects = async (mutate, code, { nonce = 'n-1' } = {}) => {
  rauthy.state.mutate = mutate;
  await assert.rejects(verify({}, nonce), (e) => e.code === code, `${JSON.stringify(mutate)} should fail with ${code}`);
};

// ---- config ----

test('config needs every LeftHandDev setting, and never reads the Host header', () => {
  assert.ok(lhdConfig(env()));
  for (const k of ['LHD_ISSUER', 'LHD_CLIENT_ID', 'LHD_CLIENT_SECRET', 'APP_URL', 'SESSION_SECRET']) {
    assert.equal(lhdConfig(env({ [k]: '' })), null, `${k} missing => not configured`);
  }
  assert.equal(lhdConfig(env()).redirectUri, 'https://inishial.test/api/admin/lhd/callback');
  assert.equal(lhdConfig(env({ APP_URL: 'https://inishial.test/' })).redirectUri, 'https://inishial.test/api/admin/lhd/callback');
});

// ---- the ID token ----

test('a good RS256 token verifies and yields its claims', async () => {
  const c = await verify();
  assert.equal(c.sub, 'lhd-sub-1');
  assert.equal(c.email, 'teacher@school.test');
});

test('only RS256 is accepted, whatever the label on a genuine RS256 signature', async () => {
  for (const algLabel of ['RS384', 'RS512', 'PS256', 'ES256']) await rejects({ algLabel }, 'token');
});
test('a wrong issuer is refused', () => rejects({ iss: 'https://evil.test/auth/v1' }, 'token'));
test('a wrong audience is refused', () => rejects({ aud: 'someone-elses-client' }, 'token'));
test('an audience list must name us AND have us as the authorized party', async () => {
  await rejects({ aud: [CLIENT_ID, 'other'] }, 'token');                                  // no azp
  await rejects({ aud: [CLIENT_ID, 'other'], claims: { azp: 'other' } }, 'token');       // azp is someone else
  rauthy.state.mutate = { aud: [CLIENT_ID, 'other'], claims: { azp: CLIENT_ID } };
  assert.ok(await verify());
});
test('an expired token is refused (60 s leeway)', async () => {
  await rejects({ exp: now() - 120 }, 'token');
  rauthy.state.mutate = { exp: now() - 30 };   // inside the leeway
  assert.ok(await verify());
});
test('a token issued in the future is refused', () => rejects({ claims: { iat: now() + 600 } }, 'token'));
test('a token that is not valid yet (nbf) is refused', () => rejects({ claims: { nbf: now() + 600 } }, 'token'));
test('a missing exp is refused', () => rejects({ drop: ['exp'] }, 'token'));
test('a missing sub is refused', () => rejects({ drop: ['sub'] }, 'token'));
test('a wrong nonce is refused', () => rejects({ nonce: 'someone-elses' }, 'token'));
test('a missing nonce is refused', () => rejects({ drop: ['nonce'] }, 'token'));
test('alg none is refused', () => rejects({ alg: 'none' }, 'token'));
test('HS256 signed with the public key (algorithm confusion) is refused', () => rejects({ alg: 'HS256-public-key' }, 'token'));
test('a token signed by some other key under our kid is refused', () => rejects({ signWith: 'attacker' }, 'token'));
test('an unknown kid is refused after exactly one JWKS refetch', async () => {
  await verify();                                       // warms the cache: 1 fetch
  const before = rauthy.log.jwks;
  await rejects({ kid: 'nope' }, 'token');
  assert.equal(rauthy.log.jwks - before, 1, 'one refetch, not a loop');
});
test('a rotated key is picked up by refetching once', async () => {
  await verify();
  await rauthy.rotateKey('key-2');
  assert.ok(await verify(), 'new kid is not in the cache, so the JWKS is refetched and it verifies');
});
test('the JWKS is cached, not fetched per sign-in', async () => {
  const start = rauthy.log.jwks;
  await verify(); await verify(); await verify();
  assert.equal(rauthy.log.jwks - start, 1);
});
test('a token with no kid is refused', async () => {
  rauthy.state.mutate = { kid: '' };
  await assert.rejects(verify(), (e) => e.code === 'token');
});
test('a malformed token is refused, never thrown as a 500', async () => {
  for (const t of ['', 'a.b', 'a.b.c', 'x'.repeat(50), '..']) {
    await assert.rejects(verifyIdToken(env(), t, { nonce: 'n-1', nowSec: now() }), (e) => e.code === 'token');
  }
});

test('a discovery document naming a different issuer is refused', async () => {
  rauthy.state.discovery = { issuer: 'https://evil.test/auth/v1' };
  await assert.rejects(verify(), (e) => e.code === 'token');
});
test('discovery endpoints that leave the issuer origin are refused (jwks_uri, token_endpoint, authorization_endpoint)', async () => {
  for (const k of ['jwks_uri', 'token_endpoint', 'authorization_endpoint']) {
    resetLhdCaches();
    rauthy.state.discovery = { [k]: 'https://evil.test/x' };
    await assert.rejects(verify(), (e) => e.code === 'token', k);
  }
});

test('the discovery document must name the configured issuer', async () => {
  await assert.rejects(
    verifyIdToken(env({ LHD_ISSUER: 'https://login.test/auth/other' }), await rauthy.token(), { nonce: 'n-1', nowSec: now() }),
    (e) => e.code === 'token' || e.code === 'exchange');
});

// ---- ?next= ----

test('safeNext only lets a same-site path through', () => {
  const ok = ['/admin/', '/admin/codes/?course=3', '/admin/#x'];
  for (const p of ok) assert.equal(safeNext(p, APP_URL), p);
  const bad = ['//evil.test', '/\\evil.test', '/\t/evil.test', '/\n/evil.test', 'https://evil.test/', 'admin', '',
    null, undefined, '/\u0000x', '/ x', '/\\\\evil.test', '///evil.test'];
  for (const p of bad) assert.equal(safeNext(p, APP_URL), '/admin/', `refuses ${JSON.stringify(p)}`);
});

// ---- the grace switch ----

test('TEACHER_PASSWORD_UNTIL (LeftHandDev configured): unset allows, unparseable ends, a date decides', () => {
  const t = Date.parse('2027-01-15T00:00:00Z') / 1000;
  // Configured: the date decides. (Not configured, passwords never end: tests/lhd-unconfigured.test.mjs.)
  const on = (until) => env({ TEACHER_PASSWORD_UNTIL: until });
  assert.equal(passwordGraceActive(on(undefined), t), true);
  assert.equal(passwordGraceActive(on(''), t), true);
  assert.equal(passwordGraceActive(on('next tuesday'), t), false);
  assert.equal(passwordGraceActive(on('2027-02-01'), t), true);
  assert.equal(passwordGraceActive(on('2027-01-01'), t), false);
  assert.equal(passwordGraceActive(on('2027-01-15T00:00:00Z'), t), false, 'the end instant itself is over');
});

// ---- the signed cookie payloads ----

test('signed blobs: tampering, wrong type, expiry and a wrong secret are all refused', async () => {
  const e = env();
  const t = now();
  const blob = await signBlob(e, 'lhd-state', { a: 1 }, t, 600);
  assert.equal((await verifyBlob(e, 'lhd-state', blob, t)).a, 1);
  assert.equal(await verifyBlob(e, 'lhd-link', blob, t), null, 'a state blob is not a link blob');
  assert.equal(await verifyBlob(e, 'lhd-state', blob, t + 601), null, 'expired');
  assert.equal(await verifyBlob(env({ SESSION_SECRET: 'another-secret' }), 'lhd-state', blob, t), null);
  const [p, s] = blob.split('.');
  const forged = btoa(JSON.stringify({ typ: 'lhd-state', a: 2, exp: t + 600 })).replace(/=+$/, '');
  assert.equal(await verifyBlob(e, 'lhd-state', `${forged}.${s}`, t), null, 'payload edited, signature kept');
  assert.equal(await verifyBlob(e, 'lhd-state', p, t), null);
  assert.equal(await verifyBlob(e, 'lhd-state', 'garbage', t), null);
});
