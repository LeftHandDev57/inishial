// LeftHandDev sign-in for TEACHERS: OpenID Connect authorization-code flow with
// PKCE (S256), written by hand on Web Crypto. No Better Auth here; this is the
// whole client. Rauthy 0.37.2 is the provider (https://login.lefthanddev.com/auth/v1).
//
// What is trusted, and why it is narrow:
//   - the ID token, and only if it is RS256, signed by a key in the provider's
//     JWKS (looked up by `kid`), and its iss / aud / azp / exp / iat / nbf / nonce
//     all say it was minted for THIS sign-in. `alg` comes from our pin, never from
//     the token: that is how "alg: none" and the HS256-with-the-public-key forgery
//     are shut out.
//   - the redirect URI is built from APP_URL, never from the Host header.
//   - state, nonce and the PKCE verifier travel in an HMAC-signed cookie (below).
//
// An LHD sign-in mints the SAME teacher session as the password login does
// (session.js is untouched), so nothing downstream knows or cares how you got in.

import { readCookie } from './session.js';

const enc = new TextEncoder();
const dec = new TextDecoder();

export const CALLBACK_PATH = '/api/admin/lhd/callback';
export const LHD_PATH = '/api/admin/lhd';
export const DEFAULT_NEXT = '/admin/';
export const STATE_COOKIE = 'inishial_lhd';
export const LINK_COOKIE = 'inishial_lhd_link';
export const PROMPT_COOKIE = 'inishial_lhd_prompt';

const LEEWAY_SEC = 60;
const CACHE_SEC = 10 * 60;
const TIMEOUT_MS = 5000;
export const STATE_TTL_SEC = 10 * 60;

/** A failure with a short machine code the callback maps to fixed user text. */
export class LhdError extends Error {
  constructor(code, detail) { super(detail || code); this.code = code; }
}

// ---------- configuration ----------

/** The LeftHandDev settings, or null if ANY is missing (the button then hides and
 *  the password path is unaffected). Nothing here reads the request. */
export function lhdConfig(env) {
  const issuer = String(env.LHD_ISSUER || '').trim().replace(/\/+$/, '');
  const clientId = String(env.LHD_CLIENT_ID || '').trim();
  const clientSecret = String(env.LHD_CLIENT_SECRET || '');
  const appUrl = String(env.APP_URL || '').trim().replace(/\/+$/, '');
  if (!issuer || !clientId || !clientSecret || !appUrl || !env.SESSION_SECRET) return null;
  try {
    if (new URL(issuer).protocol !== 'https:') return null;
    new URL(appUrl);
  } catch { return null; }
  return { issuer, clientId, clientSecret, appUrl, redirectUri: appUrl + CALLBACK_PATH };
}

/**
 * Is the old password still accepted for teachers who have not linked yet?
 *
 * If LeftHandDev sign-in is NOT configured (lhdConfig is null: no client id, no
 * secret, ...), YES whatever the date says: passwords are then the only way in, and
 * ending them would lock every teacher out. The admin page warns about it
 * (lhdSetupWarning).
 *
 * With LeftHandDev configured: TEACHER_PASSWORD_UNTIL unset or blank = yes, with no
 * end date. Anything set that does not parse as a date = NO: a typo must end the
 * grace, not extend it forever. A date-only value means the start of that day UTC.
 * Read at request time, so a redeploy with a new date is the whole change.
 */
export function passwordGraceActive(env, nowSec) {
  // No LeftHandDev, no way to sign in but the password: the date must not end it.
  if (lhdConfig(env) === null) return true;
  const state = passwordDateState(env, nowSec);
  return state === 'unset' || state === 'open';
}

/** What TEACHER_PASSWORD_UNTIL says on its own, ignoring whether LeftHandDev is set up:
 *  'unset' (blank), 'open' (a date still ahead), 'ended' (a date at or before now),
 *  or 'invalid' (set but not a date). */
export function passwordDateState(env, nowSec) {
  const raw = String(env.TEACHER_PASSWORD_UNTIL ?? '').trim();
  if (!raw) return 'unset';
  const until = Date.parse(raw);
  if (Number.isNaN(until)) return 'invalid';
  return nowSec * 1000 < until ? 'open' : 'ended';
}

export const LHD_SETUP_WARNING =
  'LeftHandDev sign-in is not set up, so passwords are still allowed. Finish the LeftHandDev setup before teachers lose their passwords.';

/** The warning when LeftHandDev is not set up but a password end date is still ahead:
 *  says which day (UTC) passwords end, so the teacher knows how long there is. The date is
 *  re-formatted from the parsed value, never the raw env string. */
export function lhdSetupWarningBefore(until) {
  const day = new Date(until).toISOString().slice(0, 10);
  return `LeftHandDev sign-in is not set up yet. Teacher passwords are set to end on ${day}; `
    + 'finish the LeftHandDev setup before then, or teachers will be locked out.';
}

/** The warning for the teacher admin page, or null. Shown only when LeftHandDev is
 *  NOT configured: LHD_SETUP_WARNING when the date has passed, is unparseable or is
 *  unset (the cases that would otherwise have ended passwords), and the dated one
 *  (lhdSetupWarningBefore) when the date is still ahead. Configured: never. */
export function lhdSetupWarning(env, nowSec) {
  if (lhdConfig(env) !== null) return null;
  if (passwordDateState(env, nowSec) !== 'open') return LHD_SETUP_WARNING;
  return lhdSetupWarningBefore(Date.parse(String(env.TEACHER_PASSWORD_UNTIL).trim()));
}

/**
 * A same-site path to land on after sign-in, or the admin home.
 *
 * Rooted, one slash, no backslash (browsers read `/\` as `//`), and no control
 * character or space anywhere: a browser strips tab and newline from a URL, so
 * `/<TAB>/evil.test` would otherwise turn into `//evil.test`. The final
 * same-origin check against APP_URL is belt and braces.
 */
export function safeNext(raw, appUrl) {
  if (typeof raw !== 'string' || raw.length > 512) return DEFAULT_NEXT;
  if (!/^\/(?!\/|\\)/.test(raw)) return DEFAULT_NEXT;
  if (/[\x00-\x20\x7f\\]/.test(raw)) return DEFAULT_NEXT;
  try {
    const base = new URL(appUrl || 'https://inishial.invalid');
    if (new URL(raw, base).origin !== base.origin) return DEFAULT_NEXT;
  } catch { return DEFAULT_NEXT; }
  return raw;
}

// ---------- base64url / signed blobs ----------

function b64u(bytes) {
  let s = '';
  for (const b of new Uint8Array(bytes)) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
function unb64u(str) {
  const padded = str.replace(/-/g, '+').replace(/_/g, '/');
  const s = atob(padded + '==='.slice((padded.length + 3) % 4));
  const out = new Uint8Array(s.length);
  for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i);
  return out;
}

// One HMAC key per purpose, derived from SESSION_SECRET, so a state cookie can
// never be replayed as a link cookie (or as a session: that one is a three-part
// JWT under the raw secret, and this is two parts under a derived key).
async function blobKey(env, typ) {
  const root = await crypto.subtle.importKey('raw', enc.encode(env.SESSION_SECRET), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const derived = await crypto.subtle.sign('HMAC', root, enc.encode(`inishial-lhd-v1:${typ}`));
  return crypto.subtle.importKey('raw', derived, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign', 'verify']);
}

/** `payload.signature`, payload JSON carrying `typ` and `exp`. */
export async function signBlob(env, typ, payload, nowSec, ttlSec) {
  if (!env.SESSION_SECRET) throw new Error('SESSION_SECRET is not configured');
  const body = b64u(enc.encode(JSON.stringify({ ...payload, typ, exp: nowSec + ttlSec })));
  const sig = await crypto.subtle.sign('HMAC', await blobKey(env, typ), enc.encode(body));
  return `${body}.${b64u(sig)}`;
}

/** The payload if the signature, type and expiry all hold; otherwise null. Never throws. */
export async function verifyBlob(env, typ, token, nowSec) {
  if (!env.SESSION_SECRET || typeof token !== 'string') return null;
  const parts = token.split('.');
  if (parts.length !== 2) return null;
  try {
    const ok = await crypto.subtle.verify('HMAC', await blobKey(env, typ), unb64u(parts[1]), enc.encode(parts[0]));
    if (!ok) return null;
    const payload = JSON.parse(dec.decode(unb64u(parts[0])));
    if (!payload || payload.typ !== typ || typeof payload.exp !== 'number' || payload.exp < nowSec) return null;
    return payload;
  } catch { return null; }
}

export function timingSafeEqualStr(a, b) {
  const x = enc.encode(String(a)); const y = enc.encode(String(b));
  let diff = x.length ^ y.length;
  const n = Math.max(x.length, y.length);
  for (let i = 0; i < n; i++) diff |= (x[i] || 0) ^ (y[i] || 0);
  return diff === 0;
}

// ---------- cookies ----------

const cookieAttrs = (path, maxAge) => `HttpOnly; Secure; SameSite=Lax; Path=${path}; Max-Age=${maxAge}`;
/** State cookie: scoped to the callback path, the only place it is read. */
export const stateCookie = (token) => `${STATE_COOKIE}=${token}; ${cookieAttrs(CALLBACK_PATH, STATE_TTL_SEC)}`;
export const clearStateCookie = () => `${STATE_COOKIE}=; ${cookieAttrs(CALLBACK_PATH, 0)}`;
export const linkCookie = (token) => `${LINK_COOKIE}=${token}; ${cookieAttrs(LHD_PATH, STATE_TTL_SEC)}`;
export const clearLinkCookie = () => `${LINK_COOKIE}=; ${cookieAttrs(LHD_PATH, 0)}`;
/** Set on an explicit sign-out, read (and cleared) by the next /start. */
export const promptCookie = () => `${PROMPT_COOKIE}=1; ${cookieAttrs(LHD_PATH, 60 * 60 * 24)}`;
export const clearPromptCookie = () => `${PROMPT_COOKIE}=; ${cookieAttrs(LHD_PATH, 0)}`;
export { readCookie };

// ---------- provider metadata (discovery + JWKS), cached ----------

let discoveryCache = null;   // { issuer(config), doc, at }
let jwksCache = null;        // { uri, keys: Map<kid, CryptoKey>, at }
export function resetLhdCaches() { discoveryCache = null; jwksCache = null; }

async function getJson(url, code) {
  let res;
  try {
    res = await fetch(url, { headers: { Accept: 'application/json' }, signal: AbortSignal.timeout(TIMEOUT_MS) });
  } catch { throw new LhdError(code, 'provider unreachable'); }
  if (!res.ok) throw new LhdError(code, `provider answered ${res.status}`);
  try { return await res.json(); } catch { throw new LhdError(code, 'provider sent bad JSON'); }
}

/** The provider's discovery document, checked to belong to the configured issuer
 *  and to point only at endpoints on the issuer's own origin. */
export async function discover(cfg, nowSec) {
  if (discoveryCache && discoveryCache.issuer === cfg.issuer && nowSec - discoveryCache.at < CACHE_SEC) return discoveryCache.doc;
  const doc = await getJson(`${cfg.issuer}/.well-known/openid-configuration`, 'exchange');
  const strip = (s) => String(s || '').replace(/\/+$/, '');
  if (strip(doc.issuer) !== cfg.issuer) throw new LhdError('exchange', 'discovery issuer mismatch');
  const origin = new URL(cfg.issuer).origin;
  for (const k of ['authorization_endpoint', 'token_endpoint', 'jwks_uri']) {
    let u;
    try { u = new URL(doc[k]); } catch { throw new LhdError('exchange', `discovery ${k} missing`); }
    if (u.origin !== origin) throw new LhdError('exchange', `discovery ${k} is off-origin`);
  }
  discoveryCache = { issuer: cfg.issuer, doc, at: nowSec };
  return doc;
}

async function importJwk(jwk) {
  return crypto.subtle.importKey('jwk', { kty: 'RSA', n: jwk.n, e: jwk.e, alg: 'RS256', ext: true },
    { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['verify']);
}

async function loadJwks(uri, nowSec) {
  const body = await getJson(uri, 'token');
  const keys = new Map();
  for (const jwk of Array.isArray(body.keys) ? body.keys : []) {
    if (jwk?.kty !== 'RSA' || typeof jwk.kid !== 'string' || !jwk.kid) continue;
    if (jwk.use && jwk.use !== 'sig') continue;
    if (jwk.alg && jwk.alg !== 'RS256') continue;
    try { keys.set(jwk.kid, await importJwk(jwk)); } catch { /* skip an unusable key */ }
  }
  jwksCache = { uri, keys, at: nowSec };
  return keys;
}

/** The verification key for `kid`: from cache, else (on an unknown kid, ONCE) refetched. */
async function keyFor(uri, kid, nowSec) {
  if (jwksCache && jwksCache.uri === uri && nowSec - jwksCache.at < CACHE_SEC && jwksCache.keys.has(kid)) {
    return jwksCache.keys.get(kid);
  }
  const keys = await loadJwks(uri, nowSec);          // a miss or a stale cache: one refetch
  return keys.get(kid) || null;
}

// ---------- ID token ----------

const bad = (why) => new LhdError('token', why);

/**
 * Verify an ID token. Returns its claims or throws LhdError('token').
 * RS256 only; `nonce` is the value this very sign-in sent.
 */
export async function verifyIdToken(env, idToken, { nonce, nowSec }) {
  const cfg = lhdConfig(env);
  if (!cfg) throw new LhdError('unavailable');
  if (typeof idToken !== 'string') throw bad('no token');
  const parts = idToken.split('.');
  if (parts.length !== 3 || !parts[0] || !parts[1] || !parts[2]) throw bad('shape');

  let header; let claims;
  try {
    header = JSON.parse(dec.decode(unb64u(parts[0])));
    claims = JSON.parse(dec.decode(unb64u(parts[1])));
  } catch { throw bad('not JSON'); }
  if (!header || typeof header !== 'object' || !claims || typeof claims !== 'object') throw bad('not an object');

  // Pinned. The token does not get to pick its own algorithm.
  if (header.alg !== 'RS256') throw bad('alg');
  if (typeof header.kid !== 'string' || !header.kid) throw bad('kid');

  let doc;
  try { doc = await discover(cfg, nowSec); } catch (e) { throw bad(e.message); }
  const key = await keyFor(doc.jwks_uri, header.kid, nowSec);
  if (!key) throw bad('unknown kid');

  let sigOk = false;
  try {
    sigOk = await crypto.subtle.verify('RSASSA-PKCS1-v1_5', key, unb64u(parts[2]), enc.encode(`${parts[0]}.${parts[1]}`));
  } catch { sigOk = false; }
  if (!sigOk) throw bad('signature');

  // The issuer WE configured (a trailing slash is the only latitude), not merely
  // whatever the discovery document says: the two are checked independently.
  if (typeof claims.iss !== 'string' || claims.iss.replace(/\/+$/, '') !== cfg.issuer) throw bad('iss');

  const aud = claims.aud;
  const audOk = typeof aud === 'string'
    ? aud === cfg.clientId
    : Array.isArray(aud) && aud.includes(cfg.clientId) && claims.azp === cfg.clientId;
  if (!audOk) throw bad('aud');

  if (typeof claims.exp !== 'number' || claims.exp + LEEWAY_SEC < nowSec) throw bad('exp');
  if (typeof claims.iat !== 'number' || claims.iat - LEEWAY_SEC > nowSec) throw bad('iat');
  if (claims.nbf !== undefined && (typeof claims.nbf !== 'number' || claims.nbf - LEEWAY_SEC > nowSec)) throw bad('nbf');

  if (typeof claims.nonce !== 'string' || typeof nonce !== 'string' || !timingSafeEqualStr(claims.nonce, nonce)) throw bad('nonce');
  if (typeof claims.sub !== 'string' || !claims.sub || claims.sub.length > 255) throw bad('sub');
  return claims;
}

// ---------- the flow ----------

function randomToken(bytes = 32) { return b64u(crypto.getRandomValues(new Uint8Array(bytes))); }

/**
 * Begin a sign-in: where to send the browser, and the signed state cookie value.
 * `forceLogin` adds prompt=login (after an explicit sign-out, so a shared
 * Chromebook asks for credentials instead of silently re-using the last teacher's).
 */
export async function startAuthorization(env, { nowSec, next, forceLogin }) {
  const cfg = lhdConfig(env);
  if (!cfg) throw new LhdError('unavailable');
  const doc = await discover(cfg, nowSec);
  const state = randomToken(); const nonce = randomToken(); const verifier = randomToken(48);
  const challenge = b64u(await crypto.subtle.digest('SHA-256', enc.encode(verifier)));

  const url = new URL(doc.authorization_endpoint);
  url.searchParams.set('response_type', 'code');
  url.searchParams.set('client_id', cfg.clientId);
  url.searchParams.set('redirect_uri', cfg.redirectUri);
  url.searchParams.set('scope', 'openid email');
  url.searchParams.set('state', state);
  url.searchParams.set('nonce', nonce);
  url.searchParams.set('code_challenge', challenge);
  url.searchParams.set('code_challenge_method', 'S256');
  if (forceLogin) url.searchParams.set('prompt', 'login');

  const blob = await signBlob(env, 'lhd-state', { state, nonce, verifier, next: safeNext(next, cfg.appUrl) }, nowSec, STATE_TTL_SEC);
  return { location: url.toString(), blob };
}

/** Trade the code for an ID token. 5 s timeout; the secret goes in a Basic header. */
export async function exchangeCode(env, code, verifier, nowSec) {
  const cfg = lhdConfig(env);
  if (!cfg) throw new LhdError('unavailable');
  const doc = await discover(cfg, nowSec);
  let res;
  try {
    res = await fetch(doc.token_endpoint, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        Accept: 'application/json',
        Authorization: 'Basic ' + btoa(`${encodeURIComponent(cfg.clientId)}:${encodeURIComponent(cfg.clientSecret)}`),
      },
      body: new URLSearchParams({
        grant_type: 'authorization_code', code, redirect_uri: cfg.redirectUri, code_verifier: verifier,
      }).toString(),
      signal: AbortSignal.timeout(TIMEOUT_MS),
    });
  } catch { throw new LhdError('exchange', 'token endpoint unreachable'); }
  if (!res.ok) throw new LhdError('exchange', `token endpoint answered ${res.status}`);
  let body;
  try { body = await res.json(); } catch { throw new LhdError('exchange', 'token endpoint sent bad JSON'); }
  if (!body || typeof body.id_token !== 'string') throw new LhdError('exchange', 'no id_token');
  return body.id_token;
}

// ---------- responses and the shared sign-in step ----------

/** A 302 that can carry several Set-Cookie headers (json() takes a plain object, which cannot). */
export function redirect(location, cookies = []) {
  const headers = new Headers({ Location: location, 'Cache-Control': 'no-store' });
  for (const c of cookies) headers.append('Set-Cookie', c);
  return new Response(null, { status: 302, headers });
}

/** Back to the sign-in page with a short fixed code. The page maps the code to
 *  its own text; message text never travels in the URL. */
export const refuse = (code, cookies = []) => redirect(`/admin/login/?lhd=${code}`, cookies);

/**
 * Open the teacher session for a row: stamp the sign-in, and mint the SAME cookie
 * the password login mints (api/admin/login.js), stamped with the row's CURRENT
 * session generation -- read here, after any link bumped it.
 */
export async function openTeacherSession(env, teacherId, nowSec, { signSession, sessionCookie }) {
  const row = await env.DB.prepare('SELECT id, email, session_gen FROM teachers WHERE id = ?1').bind(teacherId).first();
  if (!row) return null;
  await env.DB.prepare('UPDATE teachers SET last_login_at = ?1 WHERE id = ?2').bind(nowSec, row.id).run();
  const token = await signSession(env, row.id, 'teacher', nowSec, { email: row.email, gen: row.session_gen });
  return { cookie: sessionCookie(token), email: row.email };
}

/** The sentinel/blank/foreign `password_hash` a row may hold instead of a real
 *  PBKDF2 hash (an invite row holds `lhd-only`). Used so every password check
 *  runs a full hash either way and an invite row is not a timing tell. */
export const usableHash = (stored) => (typeof stored === 'string' && stored.startsWith('pbkdf2$') ? stored : DUMMY_HASH);

// A real PBKDF2 hash of a value nothing can submit, so "no such teacher" costs the
// same 100k iterations as a wrong password against a real account.
export const DUMMY_HASH = 'pbkdf2$100000$AAAAAAAAAAAAAAAAAAAAAA==$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=';

/** JSON with several Set-Cookie headers (http.js json() takes a plain object, so it cannot). */
export function jsonWithCookies(body, status = 200, cookies = [], extra = {}) {
  const headers = new Headers({ 'Content-Type': 'application/json; charset=utf-8', ...extra });
  for (const c of cookies) headers.append('Set-Cookie', c);
  return new Response(JSON.stringify(body), { status, headers });
}

/** The words shown for each `?lhd=` code on the sign-in page (kept here so the
 *  tests and the page agree on what was promised). */
export const LHD_MESSAGES = {
  unavailable: 'Sign-in with LeftHandDev is not set up on this site yet.',
  state: 'That sign-in did not start here, or it took too long. Please try again.',
  denied: 'The LeftHandDev sign-in was cancelled.',
  token: 'LeftHandDev sent an answer we could not trust, so we did not sign you in. Please try again.',
  exchange: 'We could not reach LeftHandDev just now. Please try again in a moment.',
  unverified: 'Your LeftHandDev email address is not verified yet. Verify it in your LeftHandDev account, then sign in again.',
  taken: 'This school account is already connected to a different LeftHandDev account. Sign in with that one, or ask the person who runs iniSHial to help.',
  noaccount: 'There is no iniSHial teacher account for this LeftHandDev account. iniSHial does not create teacher accounts when you sign in. Ask the person who runs your iniSHial to add you, then sign in again.',
};
