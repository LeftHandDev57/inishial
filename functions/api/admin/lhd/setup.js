// GET /api/admin/lhd/setup -- a warning for the teacher admin page, or null.
import { json, unauthorized, requireAdmin } from '../../../_lib/http.js';
import { lhdSetupWarning } from '../../../_lib/lhd.js';

export async function onRequestGet({ request, env }) {
  const admin = await requireAdmin(request, env);
  if (!admin) return unauthorized();
  return json({ warning: lhdSetupWarning(env, Math.floor(Date.now() / 1000)) }, 200, { 'Cache-Control': 'no-store' });
}
