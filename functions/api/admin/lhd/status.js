// GET /api/admin/lhd/status -- what the teacher sign-in page should offer.
//
// Three booleans and nothing about any account. `signup` is always false: new
// password accounts are closed (api/admin/signup.js).

import { json } from '../../../_lib/http.js';
import { lhdConfig, passwordGraceActive } from '../../../_lib/lhd.js';

export function onRequestGet({ env }) {
  return json({
    lhd: lhdConfig(env) !== null,
    password: passwordGraceActive(env, Math.floor(Date.now() / 1000)),
    signup: false,
  }, 200, { 'Cache-Control': 'no-store' });
}
