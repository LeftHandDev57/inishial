// GET /api/admin/lhd/callback?code=..&state=..   -- LeftHandDev sends the teacher back here
//
// Decides ONE thing: which teacher row, if any, this LeftHandDev identity is.
//
//   1. a row already linked to this `sub`              -> sign in
//   2. else a row with this VERIFIED email, unlinked   -> link it, sign in
//   3. else (grace on)  a link page: prove the old password once
//      else (grace over) refuse -- and in NO case is a teacher row created here.
//
// `domainAllowed` and TEACHER_DOMAINS are deliberately not consulted: an empty
// list means "allow everyone", which is the wrong default for "who is a teacher".

import { signSession, sessionCookie } from '../../../_lib/session.js';
import {
  lhdConfig, verifyBlob, exchangeCode, verifyIdToken, safeNext, passwordGraceActive, signBlob, timingSafeEqualStr,
  readCookie, STATE_COOKIE, clearStateCookie, linkCookie, STATE_TTL_SEC, LhdError, redirect, refuse, openTeacherSession,
} from '../../../_lib/lhd.js';

export async function onRequestGet({ request, env }) {
  const cfg = lhdConfig(env);
  if (!cfg || !env.DB) return refuse('unavailable', [clearStateCookie()]);

  const nowSec = Math.floor(Date.now() / 1000);
  const params = new URL(request.url).searchParams;
  // Every outcome from here on spends the state cookie: one cookie, one attempt.
  const spent = [clearStateCookie()];

  const saved = await verifyBlob(env, 'lhd-state', readCookie(request, STATE_COOKIE), nowSec);
  const returned = params.get('state');
  if (!saved || !returned || !timingSafeEqualStr(returned, saved.state)) return refuse('state', spent);

  if (params.get('error')) return refuse('denied', spent);
  const code = params.get('code');
  if (!code) return refuse('state', spent);

  let claims;
  try {
    const idToken = await exchangeCode(env, code, saved.verifier, nowSec);
    claims = await verifyIdToken(env, idToken, { nonce: saved.nonce, nowSec });
  } catch (err) {
    return refuse(err instanceof LhdError && err.code === 'token' ? 'token' : 'exchange', spent);
  }

  // A verified mailbox is the minimum for a teacher. `=== true`: the string
  // "true" is not a boolean, and neither is anything a lax provider might send.
  const email = typeof claims.email === 'string' ? claims.email.trim().toLowerCase() : '';
  if (claims.email_verified !== true || !email) return refuse('unverified', spent);

  const next = safeNext(saved.next, cfg.appUrl);

  // 1. Already linked to this LeftHandDev account.
  let teacher = await env.DB.prepare('SELECT id FROM teachers WHERE lhd_sub = ?1').bind(claims.sub).first();

  if (!teacher) {
    // 2. A row whose address this verified mailbox proves.
    const row = await env.DB.prepare('SELECT id, lhd_sub FROM teachers WHERE email = ?1').bind(email).first();
    if (row) {
      if (row.lhd_sub) return refuse('taken', spent);        // someone else's: never re-pointed
      // `lhd_sub IS NULL` in the WHERE is the whole point: the SELECT above is a
      // moment ago. One change or it did not happen. session_gen moves so every
      // session older than this link is dead; the pending reset link is dropped.
      // The unique index can refuse this too (this LeftHandDev account already
      // holds another row): the same answer as losing the race, never a crash.
      let done;
      try {
        done = await env.DB.prepare(
          `UPDATE teachers SET lhd_sub = ?1, lhd_linked_at = ?2, session_gen = session_gen + 1,
                  reset_hash = NULL, reset_expires_at = NULL
            WHERE id = ?3 AND lhd_sub IS NULL`,
        ).bind(claims.sub, nowSec, row.id).run();
      } catch (err) {
        if (!/UNIQUE|constraint/i.test(String(err?.message))) throw err;
        done = { meta: { changes: 0 } };
      }
      if (done.meta?.changes !== 1) return refuse('taken', spent);
      teacher = { id: row.id };
    }
  }

  if (!teacher) {
    // 3. No row. Grace on: the old password can still connect a row with a
    // different email (api/admin/lhd/link.js). Grace over: refused.
    if (!passwordGraceActive(env, nowSec)) return refuse('noaccount', spent);
    const blob = await signBlob(env, 'lhd-link', { sub: claims.sub, email, next }, nowSec, STATE_TTL_SEC);
    return redirect('/admin/link/', [...spent, linkCookie(blob)]);
  }

  const session = await openTeacherSession(env, teacher.id, nowSec, { signSession, sessionCookie });
  if (!session) return refuse('noaccount', spent);
  return redirect(next, [...spent, session.cookie]);
}
