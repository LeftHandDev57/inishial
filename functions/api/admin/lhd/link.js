// POST /api/admin/lhd/link   { email, password }
//
// For a teacher whose LeftHandDev email is NOT the one their iniSHial account
// was made with. They arrive here from the callback holding a signed link cookie
// (a verified LeftHandDev identity: sub + email) and prove they own the OLD
// account by giving its address and password, once. Then the two are joined.
//
// Needs LeftHandDev configured (503 otherwise), and only while TEACHER_PASSWORD_UNTIL is open (after that the password is no proof
// of anything we still accept) and never onto a row that is already linked.
//
// Everything a password-guessing endpoint should be: rate limited per IP AND per
// LeftHandDev account (rotating IPs does not help), the same 401 whether the
// address is unknown, the password is wrong or the row is already taken, and the
// same PBKDF2 work in every case (DUMMY_HASH).

import { readJson } from '../../../_lib/http.js';
import { verifyCode } from '../../../_lib/codes.js';
import { hit, reset, clientIp } from '../../../_lib/ratelimit.js';
import { signSession, sessionCookie } from '../../../_lib/session.js';
import { normalizeEmail } from '../../../_lib/teachers.js';
import {
  lhdConfig, verifyBlob, passwordGraceActive, readCookie, LINK_COOKIE, clearLinkCookie, jsonWithCookies,
  usableHash, openTeacherSession, safeNext,
} from '../../../_lib/lhd.js';

const BAD_LINK = 'That sign-in has timed out. Go back to the sign-in page and choose Sign in with LeftHandDev again.';
const WRONG = 'Incorrect email or password for the old account.';

/** Which LeftHandDev account the page is connecting: the address in the signed
 *  link cookie (the teacher's own), so they can tell they came in as the right one. */
export async function onRequestGet({ request, env }) {
  if (!lhdConfig(env)) return jsonWithCookies({ error: 'Sign-in with LeftHandDev is not set up on this site yet.' }, 503);
  const claims = await verifyBlob(env, 'lhd-link', readCookie(request, LINK_COOKIE), Math.floor(Date.now() / 1000));
  if (!claims) return jsonWithCookies({ error: BAD_LINK }, 400);
  return jsonWithCookies({ email: claims.email }, 200, [], { 'Cache-Control': 'no-store' });
}

export async function onRequestPost({ request, env }) {
  const cfg = lhdConfig(env);
  if (!cfg || !env.DB) return jsonWithCookies({ error: 'Sign-in with LeftHandDev is not set up on this site yet.' }, 503);

  const nowSec = Math.floor(Date.now() / 1000);
  const claims = await verifyBlob(env, 'lhd-link', readCookie(request, LINK_COOKIE), nowSec);
  if (!claims) return jsonWithCookies({ error: BAD_LINK }, 400);

  if (!passwordGraceActive(env, nowSec)) {
    return jsonWithCookies({ error: 'Connecting an old password account has ended. Ask the person who runs iniSHial to add you.' }, 403, [clearLinkCookie()]);
  }

  // Both counted BEFORE any password work, so failures and successes cost quota.
  const ip = `lhdlink:ip:${clientIp(request)}`;
  const acct = `lhdlink:sub:${claims.sub}`;
  const opts = { max: 5, windowSec: 30 * 60 };
  const byIp = await hit(env.DB, ip, nowSec, opts);
  const bySub = await hit(env.DB, acct, nowSec, opts);
  if (!byIp.allowed || !bySub.allowed) {
    const retry = Math.max(byIp.allowed ? 0 : byIp.retryAfter, bySub.allowed ? 0 : bySub.retryAfter);
    return jsonWithCookies({ error: 'Too many attempts. Try again later.' }, 429, [], { 'Retry-After': String(retry) });
  }

  const body = await readJson(request);
  const email = normalizeEmail(body?.email);
  const password = String(body?.password ?? '');

  const teacher = email
    ? await env.DB.prepare('SELECT id, password_hash, lhd_sub FROM teachers WHERE email = ?1').bind(email).first()
    : null;
  // Same work whether or not there is a row to check against.
  const ok = await verifyCode(password, usableHash(teacher?.password_hash));
  if (!teacher || !ok || teacher.lhd_sub) return jsonWithCookies({ error: WRONG }, 401);

  // The guard that matters: `lhd_sub IS NULL`. A row linked a moment ago (two tabs,
  // two people) is not overwritten; exactly one change or it did not happen.
  // The unique index on lhd_sub can also refuse this (the same LeftHandDev account
  // already holds a different row: two tabs, one link cookie). That is the same
  // answer as losing the race, not a crash.
  let done;
  try {
    done = await env.DB.prepare(
      `UPDATE teachers SET lhd_sub = ?1, lhd_linked_at = ?2, session_gen = session_gen + 1,
              reset_hash = NULL, reset_expires_at = NULL
        WHERE id = ?3 AND lhd_sub IS NULL`,
    ).bind(claims.sub, nowSec, teacher.id).run();
  } catch (err) {
    if (!/UNIQUE|constraint/i.test(String(err?.message))) throw err;
    done = { meta: { changes: 0 } };
  }
  if (done.meta?.changes !== 1) {
    return jsonWithCookies({ error: 'That account was connected to a LeftHandDev account a moment ago. Go back and sign in again.' }, 409, [clearLinkCookie()]);
  }

  await reset(env.DB, ip);
  await reset(env.DB, acct);
  const session = await openTeacherSession(env, teacher.id, nowSec, { signSession, sessionCookie });
  return jsonWithCookies({ ok: true, email: session.email, next: safeNext(claims.next, cfg.appUrl) }, 200,
    [clearLinkCookie(), session.cookie]);
}
