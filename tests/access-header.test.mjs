// The Cloudflare Access header is only trusted when ADMIN_EMAILS says who may use it.
//
// It used to be trusted whenever ADMIN_EMAILS was empty -- and it IS empty in
// wrangler.toml. Anyone able to send `Cf-Access-Authenticated-User-Email: x` to a
// deployment with no Access application in front of it was then an admin identity.
// Empty now means "no Access identities", not "every Access identity".

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readAdminEmail, requireAdmin } from '../functions/_lib/http.js';
import { freshEnv } from './helpers.mjs';

const withHeader = (email) => new Request('https://x/api/admin/courses', { headers: { 'Cf-Access-Authenticated-User-Email': email } });

test('an Access header is ignored when ADMIN_EMAILS is empty or unset', async () => {
  for (const ADMIN_EMAILS of ['', '  ', ',', undefined]) {
    const env = freshEnv({ ADMIN_EMAILS });
    assert.equal(readAdminEmail(withHeader('anyone@anywhere.test'), env), null, JSON.stringify(ADMIN_EMAILS));
    assert.equal(await requireAdmin(withHeader('anyone@anywhere.test'), env), null);
  }
});

test('an Access header is trusted only for an address listed in ADMIN_EMAILS', async () => {
  const env = freshEnv({ ADMIN_EMAILS: 'Owner@School.test, other@school.test' });
  assert.equal(readAdminEmail(withHeader('owner@school.test'), env), 'owner@school.test');
  assert.equal(readAdminEmail(withHeader('stranger@school.test'), env), null);
  assert.deepEqual(await requireAdmin(withHeader('other@school.test'), env), { via: 'access', email: 'other@school.test', teacherId: null });
});

test('no header, no identity', () => {
  assert.equal(readAdminEmail(new Request('https://x/'), freshEnv({ ADMIN_EMAILS: 'a@b.test' })), null);
});
