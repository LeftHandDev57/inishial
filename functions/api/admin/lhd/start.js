// GET /api/admin/lhd/start?next=/admin/...   -- begin the LeftHandDev sign-in
//
// A browser navigation: it answers with a 302 to the provider and a signed state
// cookie, never JSON. Anything that goes wrong sends the teacher back to the
// sign-in page with a fixed code (see lhd.js `refuse`).

import {
  lhdConfig, startAuthorization, stateCookie, clearPromptCookie, readCookie, PROMPT_COOKIE, redirect, refuse,
} from '../../../_lib/lhd.js';

export async function onRequestGet({ request, env }) {
  const cfg = lhdConfig(env);
  if (!cfg) return refuse('unavailable');

  const nowSec = Math.floor(Date.now() / 1000);
  const next = new URL(request.url).searchParams.get('next');
  // Set by an explicit sign-out. LeftHandDev keeps its own session, so without
  // prompt=login a shared Chromebook would sign the next person straight in as
  // the last teacher. Spent here, so it costs one extra password, once.
  const forceLogin = readCookie(request, PROMPT_COOKIE) === '1';

  let started;
  try {
    started = await startAuthorization(env, { nowSec, next, forceLogin });
  } catch {
    return refuse('exchange');
  }
  const cookies = [stateCookie(started.blob)];
  if (forceLogin) cookies.push(clearPromptCookie());
  return redirect(started.location, cookies);
}
