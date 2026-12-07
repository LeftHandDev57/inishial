// POST /api/admin/signup   -- CLOSED
// GET  /api/admin/signup   -- reports that it is closed
//
// Teachers no longer create password accounts here. Teacher sign-in is LeftHandDev
// (api/admin/lhd/*), and a LeftHandDev identity with no teacher row is refused:
// an operator adds the row (see README, "Adding a teacher"). It closes at once,
// with no grace, because every password account created during a grace period is
// one more thing to migrate and one more unverified address.
//
// The old handler (domain gate, school find-or-create, adopting unowned courses)
// is in git history before this commit.

import { json } from '../../_lib/http.js';

const CLOSED = 'New teacher accounts are not created here any more. Teachers sign in with LeftHandDev, and the person who runs iniSHial adds you first.';

export function onRequestGet() {
  return json({ available: false, domains: [], message: CLOSED });
}

export function onRequestPost() {
  return json({ error: CLOSED }, 403);
}
