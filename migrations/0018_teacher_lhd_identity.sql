-- A teacher can sign in through LeftHandDev (OIDC) instead of a password.
--
-- lhd_sub        the LeftHandDev account id (the ID token's `sub`) this teacher
--                row is linked to. NULL = not linked yet: the old password still
--                works until TEACHER_PASSWORD_UNTIL passes. Once set, the
--                password stops working for this row AT ONCE (see api/admin/login.js).
--                The app never re-points a linked row: every write that sets it
--                is guarded by `WHERE lhd_sub IS NULL`.
-- lhd_linked_at  unix seconds, when the link was made.
--
-- "Verified email" for teachers: a row counts as verified once it is linked,
-- because LeftHandDev only releases `email_verified: true` for a mailbox its
-- owner has proved. teachers.email was never verified before this (nothing ever
-- mailed it), so unlinked rows are treated as unverified: they keep their
-- password only for the grace period and are verified by linking.
--
-- Apply with:  node scripts/migrate.mjs --remote --from 18
-- Not run against any remote database by whoever wrote it.

ALTER TABLE teachers ADD COLUMN lhd_sub       TEXT;
ALTER TABLE teachers ADD COLUMN lhd_linked_at INTEGER;

-- One LeftHandDev account maps to at most one teacher row. Partial, so the many
-- unlinked rows (NULL) do not collide with each other.
CREATE UNIQUE INDEX idx_teachers_lhd_sub ON teachers(lhd_sub) WHERE lhd_sub IS NOT NULL;
