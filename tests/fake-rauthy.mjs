// A fake Rauthy: just enough of the OIDC provider to drive the real sign-in code.
//
// Real RSA keys (crypto.subtle), a real JWKS, a discovery document, and a token
// endpoint that does what the real one does -- checks the client's Basic
// credentials, the redirect URI, and the PKCE verifier against the challenge it
// saw at /authorize -- so a bug in the client's PKCE or redirect handling fails
// here rather than in front of a teacher.
//
// `mutate` bends one thing in the next ID token, so each security rule has a
// test that fails when the rule is skipped. No client secret appears anywhere
// but the throwaway value below.

const enc = new TextEncoder();

export const ISSUER = 'https://login.test/auth/v1';
export const CLIENT_ID = 'inishial-test';
export const CLIENT_SECRET = 'not-a-real-secret-test-only';
export const APP_URL = 'https://inishial.test';
export const REDIRECT_URI = `${APP_URL}/api/admin/lhd/callback`;

const b64u = (bytes) => {
  let s = '';
  for (const b of new Uint8Array(bytes)) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
};
const b64uJson = (o) => b64u(enc.encode(JSON.stringify(o)));

async function newKey(kid) {
  const pair = await crypto.subtle.generateKey(
    { name: 'RSASSA-PKCS1-v1_5', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' },
    true, ['sign', 'verify']);
  const jwk = await crypto.subtle.exportKey('jwk', pair.publicKey);
  const spki = new Uint8Array(await crypto.subtle.exportKey('spki', pair.publicKey));
  return { kid, privateKey: pair.privateKey, spki, jwk: { kty: 'RSA', n: jwk.n, e: jwk.e, kid, alg: 'RS256', use: 'sig' } };
}

export async function createRauthy() {
  let keys = [await newKey('key-1')];
  const grants = new Map();               // code -> what /authorize recorded
  const log = { discovery: 0, jwks: 0, token: 0 };
  const state = {
    mutate: {},                            // see idToken()
    tokenStatus: 200,                      // set to 500 to simulate an outage
    hang: false,                           // never answer the token request
    discovery: {},                         // overrides for the discovery document
    identity: { sub: 'lhd-sub-1', email: 'teacher@school.test', email_verified: true },
  };

  async function sign(header, payload, key = keys[0]) {
    const input = `${b64uJson(header)}.${b64uJson(payload)}`;
    const sig = await crypto.subtle.sign('RSASSA-PKCS1-v1_5', key.privateKey, enc.encode(input));
    return `${input}.${b64u(sig)}`;
  }

  async function idToken(grant, nowSec) {
    const m = state.mutate;
    const id = grant.identity;
    const claims = {
      iss: ISSUER, sub: id.sub, aud: CLIENT_ID, exp: nowSec + 300, iat: nowSec,
      nonce: grant.nonce, email: id.email, email_verified: id.email_verified,
    };
    if (m.claims) Object.assign(claims, m.claims);
    for (const k of m.drop || []) delete claims[k];
    if (m.iss !== undefined) claims.iss = m.iss;
    if (m.aud !== undefined) claims.aud = m.aud;
    if (m.exp !== undefined) claims.exp = m.exp;
    if (m.nonce !== undefined) claims.nonce = m.nonce;
    if (m.emailVerified !== undefined) claims.email_verified = m.emailVerified;

    const header = { alg: 'RS256', typ: 'JWT', kid: keys[0].kid };
    if (m.kid !== undefined) header.kid = m.kid;

    if (m.algLabel) header.alg = m.algLabel;      // a genuine RS256 signature under a different label
    if (m.alg === 'none') return `${b64uJson({ alg: 'none', typ: 'JWT', kid: header.kid })}.${b64uJson(claims)}.`;
    if (m.alg === 'HS256-public-key') {
      // The classic forgery: HMAC the token with the PUBLIC key as the secret and
      // call it HS256. A verifier that trusts the header's alg accepts it.
      const input = `${b64uJson({ alg: 'HS256', typ: 'JWT', kid: header.kid })}.${b64uJson(claims)}`;
      const k = await crypto.subtle.importKey('raw', keys[0].spki, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
      return `${input}.${b64u(await crypto.subtle.sign('HMAC', k, enc.encode(input)))}`;
    }
    if (m.signWith === 'attacker') {
      const other = await newKey(header.kid);
      return sign(header, claims, other);        // right kid, wrong key
    }
    return sign(header, claims);
  }

  async function fetchImpl(input, init = {}) {
    const url = typeof input === 'string' ? input : input.url;
    const u = new URL(url);
    if (u.origin !== 'https://login.test') throw new Error(`fake rauthy got an unexpected fetch: ${url}`);
    if (u.pathname === '/auth/v1/.well-known/openid-configuration') {
      log.discovery++;
      return Response.json({
        issuer: ISSUER,
        authorization_endpoint: `${ISSUER}/oidc/authorize`,
        token_endpoint: `${ISSUER}/oidc/token`,
        jwks_uri: `${ISSUER}/oidc/certs`,
        ...state.discovery,
      });
    }
    if (u.pathname === '/auth/v1/oidc/certs') {
      log.jwks++;
      return Response.json({ keys: keys.map((k) => k.jwk) });
    }
    if (u.pathname === '/auth/v1/oidc/token') {
      log.token++;
      if (state.hang) {
        return new Promise((_, reject) => {
          init.signal?.addEventListener('abort', () => reject(init.signal.reason));
        });
      }
      if (state.tokenStatus !== 200) return new Response('boom', { status: state.tokenStatus });
      const auth = new Headers(init.headers).get('Authorization') || '';
      const expected = 'Basic ' + btoa(`${encodeURIComponent(CLIENT_ID)}:${encodeURIComponent(CLIENT_SECRET)}`);
      if (auth !== expected) return Response.json({ error: 'invalid_client' }, { status: 401 });
      const form = new URLSearchParams(String(init.body));
      const grant = grants.get(form.get('code'));
      grants.delete(form.get('code'));                         // codes are single-use
      if (!grant || form.get('grant_type') !== 'authorization_code') return Response.json({ error: 'invalid_grant' }, { status: 400 });
      if (form.get('redirect_uri') !== grant.redirect_uri) return Response.json({ error: 'invalid_grant', why: 'redirect_uri' }, { status: 400 });
      const digest = await crypto.subtle.digest('SHA-256', enc.encode(form.get('code_verifier') || ''));
      if (b64u(digest) !== grant.challenge) return Response.json({ error: 'invalid_grant', why: 'pkce' }, { status: 400 });
      const nowSec = Math.floor(Date.now() / 1000);
      return Response.json({ access_token: 'x', token_type: 'Bearer', id_token: await idToken(grant, nowSec) });
    }
    return new Response('not found', { status: 404 });
  }

  /** The browser's trip to /authorize and back: takes the URL our /start sent the
   *  teacher to, records the grant, and returns the callback URL Rauthy would
   *  redirect to. */
  function authorize(location, identity = state.identity, { code = null } = {}) {
    const u = new URL(location);
    if (u.origin + u.pathname !== `${ISSUER}/oidc/authorize`) throw new Error(`not the authorize endpoint: ${location}`);
    const q = u.searchParams;
    const grantCode = code || `code-${crypto.randomUUID()}`;
    grants.set(grantCode, {
      nonce: q.get('nonce'), challenge: q.get('code_challenge'), redirect_uri: q.get('redirect_uri'),
      client_id: q.get('client_id'), identity,
    });
    const back = new URL(q.get('redirect_uri'));
    back.searchParams.set('code', grantCode);
    back.searchParams.set('state', q.get('state'));
    return back.toString();
  }

  return {
    state, log, authorize, fetch: fetchImpl,
    /** Rotate the signing key: the old kid disappears from the JWKS. */
    async rotateKey(kid = 'key-2') { keys = [await newKey(kid)]; },
    /** Build a token directly, for verifyIdToken unit tests. */
    token(nowSec = Math.floor(Date.now() / 1000), nonce = 'n-1') {
      return idToken({ nonce, identity: state.identity }, nowSec);
    },
  };
}

/** The Set-Cookie headers of a response as an array (a Response can carry several). */
export const setCookies = (res) => res.headers.getSetCookie();

/** `name=value` for one cookie out of a response, ready to send back. */
export function cookieNamed(res, name) {
  const line = setCookies(res).find((c) => c.startsWith(`${name}=`));
  return line ? line.split(';')[0] : null;
}
