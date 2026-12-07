# Deploying iniSHial

## Already done

- **D1 database created and migrated.** Name `inishial`, id
  `26a2ff24-a632-4b74-9034-3b40622b15fa`, primary region WNAM. All 9 tables
  exist in production. `wrangler.toml` already points at it.
- **`SESSION_SECRET` generated** — 48 random bytes, base64url. It is sitting in
  `.secrets.local`, which is gitignored. It has never been committed and is not
  in the repo.

## What has to be done by you

Deploying Pages needs an authenticated Cloudflare session. An API token can
only be minted from the dashboard by the account owner, so these steps need
your hands.

### 1. Authenticate

```bash
npm install
npx wrangler login          # opens a browser
```

Or, if you would rather use a scoped token than a browser session, create one
at **dashboard → My Profile → API Tokens → Create Token** with:

| Permission | Scope |
|---|---|
| Account · Cloudflare Pages | Edit |
| Account · D1 | Edit |
| Account · Workers Scripts | Edit |

Then `export CLOUDFLARE_API_TOKEN=...` before the commands below.

### 2. Create the Pages project

```bash
npx wrangler pages project create inishial --production-branch main
```

### 3. Push the session secret

```bash
# reads the value out of .secrets.local without printing it
grep -oP '(?<=SESSION_SECRET=).*' .secrets.local \
  | npx wrangler pages secret put SESSION_SECRET --project-name inishial
```

### 4. Deploy

```bash
npx wrangler pages deploy public --project-name inishial
```

### 5. Lock down admin — do this before uploading a real roster

`requireAdmin` accepts EITHER of two independent credentials, so the admin side
is reachable without Access:

- a teacher's signed session: LeftHandDev sign-in at `/admin/login/` or, until
  `TEACHER_PASSWORD_UNTIL`, an unlinked teacher's email + password
- a Cloudflare Access identity, which owns nothing — unowned courses only, and
  honoured only for an address listed in `ADMIN_EMAILS`

It used to be true that admin "fails closed without Access" — that was written
before teacher accounts existed and is no longer the case. Access is a second
gate in front of teacher accounts, not the only one. Configure it when you want
the admin side unreachable to anyone who has not already passed an identity
check at the edge, which is worth doing before a real roster is uploaded.

**`ADMIN_PASSWORD_HASH` is retired.** There was a third credential: a shared
password that signed in with no account at all. It was break-glass for a teacher
who had lost theirs — a problem it could not actually solve, since it was scoped
to unowned courses and so could never reach the locked-out teacher's class. What
it did do was hand whoever ran the deployment a standing key to courses they did
not own, in a session that carried no account row and therefore could not be
revoked. The password reset added in `migrations/0015` answers the real problem,
so the shared password was removed. If the secret is still set on your project
it now does nothing; delete it:

```bash
npx wrangler pages secret delete ADMIN_PASSWORD_HASH --project-name inishial
```

1. **Zero Trust → Access → Applications → Add an application → Self-hosted**
2. Domain: your Pages domain. Path: `/api/admin`
3. Policy: Allow → Emails → your address
4. Add a second application for `/admin` when the dashboard UI lands

Then narrow it in code as well, so a loose Access policy is not the only gate:

```bash
npx wrangler pages secret put ADMIN_EMAILS --project-name inishial
# or set it as a plain var in wrangler.toml — it is not secret
```

### 5a. What the operator can and cannot see

Running this app does not make you able to read other people's students, and
that is enforced rather than promised. The one credential that is not a teacher
account — a Cloudflare Access identity — resolves to `teacherId: null`, and
`owns()` in `_lib/http.js` reads that as **unowned courses only**, never
"everything":

```js
admin.teacherId == null ? ownerId == null : ownerId === admin.teacherId
```

So a course belonging to a signed-up teacher is invisible to it. Asking for one
answers "No such course" — the same words as a course that does not exist, so
the boundary cannot be used to enumerate what other teachers have. Sign in as
yourself and you are a teacher like any other: your own courses, nobody else's.
`tests/adminauth.test.mjs` pins all of it, including that a token minted by the
retired shared password is refused rather than left to expire.

Two things this does NOT cover, stated plainly because it would be easy to read
the above as more than it is:

- **Direct database access.** Anyone who can query D1 reads a great deal, and no
  amount of in-app authorisation changes that. What a dump does and does not
  give up, since migration 0017:

  | column | in a dump | why |
  |---|---|---|
  | given name | **absent** | not stored at all — it was only ever displayed |
  | surname | sealed + keyed digest | must be matchable at registration |
  | student ID | **clear** | registration looks the row up by it |
  | parent email | **clear** | the code email is addressed with no teacher present |
  | access codes, passwords | hashed (codes also sealed) | as before |

  Read the surname row honestly. Sealing it defends a COPY of the database — a
  stray export, an old backup — from someone who does not also hold
  `CODE_SECRET`. It does **not** defend against whoever runs the deployment,
  who holds both; and surnames come from a small guess space, so confirming a
  guessed one costs a single HMAC. `tests/name-privacy.test.mjs` pins that
  limit deliberately rather than leaving it implied.

  The floor underneath all of it is self-service registration. A student types
  a surname and a student ID while nobody is signed in, and the server has to
  match on both — so the server holds the key, so the operator does. The only
  way past it is to stop students signing themselves up and have the teacher
  hand out codes; everything could then be sealed under a key derived from the
  teacher's password, and a dump would be unreadable. That trade was considered
  and not taken.

  **Upgrading a database that already has rosters:** 0017 adds `last_enc` and
  `last_idx`, then drops `first` and `last`. It cannot backfill — SQL cannot
  encrypt — so rows predating it keep a NULL digest and will not match at
  registration. **Re-import each roster CSV after migrating.** When this shipped
  the only production rows were five synthetic demo students, so nothing real
  needed preserving.
- **`adoptUnownedCourses`.** The first teacher to sign up (or any address in
  `ADMIN_EMAILS`) absorbs every course with no owner. That is how legacy classes
  find a home, but it does mean the first account can end up owning a class
  somebody else imported under the shared password. Set `ADMIN_EMAILS` before
  anyone else signs up.

### 5b. Teacher sign-in (LeftHandDev); sign-up is closed

Self-service teacher sign-up at `/admin/signup/` is **closed**. Teachers sign in
with LeftHandDev, and an operator adds each teacher first. `TEACHER_DOMAINS` no
longer opens anything. See "Teacher sign-in: LeftHandDev" in `README.md` for the
rules, the settings and the SQL for adding a teacher.

Go-live order for the LeftHandDev change:

1. In Rauthy, create the client: confidential, authorization code, PKCE S256,
   ID tokens RS256, scopes `openid email`, redirect URI exactly
   `https://inishial.lefthanddev.com/api/admin/lhd/callback`.
2. `npx wrangler pages secret put LHD_CLIENT_SECRET --project-name inishial`
   (paste at the prompt; never into a file or onto a command line).
3. Add `LHD_CLIENT_ID` (and, when you want the password to end,
   `TEACHER_PASSWORD_UNTIL`; it only takes effect once the client id **and** the
   secret are both set: until then passwords keep working whatever the date, and
   the teacher admin page warns about it, with the end date while it is still
   ahead) to `[vars]` **and** `[env.production.vars]` in
   `wrangler.toml`: Pages with a `wrangler.toml` ignores dashboard vars.
   `LHD_ISSUER` is already there.
4. `node scripts/migrate.mjs --remote --from 18`, BEFORE the deploy (see below).
5. Deploy. Sign-up closes at once; a teacher who has linked LeftHandDev loses
   the password at once; unlinked teachers keep it until `TEACHER_PASSWORD_UNTIL` (and for as long as
   LeftHandDev is not fully configured, whatever the date).
6. Check who has not linked yet: `SELECT COUNT(*) FROM teachers WHERE lhd_sub IS NULL;`
7. Courses with no owner (imported before teacher accounts) were reachable only
   through the Access header or by the first sign-up adopting them; both are gone.
   Check `SELECT COUNT(*) FROM courses WHERE owner_id IS NULL;` and, if it is not
   zero, give each an owner: `UPDATE courses SET owner_id = <teacher id> WHERE id = <course id>;`

`ADMIN_EMAILS`: set it only if Cloudflare Access really fronts `/admin/*` and
`/api/admin/*`. Empty means the Access header is ignored. It also decides who
adopts courses that predate teacher accounts, which now happens only through
the database (the sign-up that did it is gone).

Upgrading a database that already has data:

```bash
npm run db:upgrade      # applies migrations/0006 onward to production
```

`db:upgrade` starts at 0006 because that is what a database deployed before
those migrations is missing. If yours is older, say where to start:

```bash
node scripts/migrate.mjs --remote --from 4
```

**Every migration on disk has to reach production.** The commands above read
the `migrations/` directory rather than a list, because the list they replaced
went stale: 0006 and 0007 shipped while all three db: scripts still stopped at
0005, so a deployment ran without a column the Classes page selects. The
symptom was not obviously a schema problem — the page reported "Could not load
classes", and every class was still in the table. After adding a migration,
deploy it and run the upgrade; the page failing to list classes is worth
checking here first.

**Migrate BEFORE you deploy the code, not after.** The two steps are separate
commands and nothing enforces the order, so it is worth stating: new code reads
columns the migration adds, and a Function that selects a column the database
does not have fails the whole request rather than degrading. Running 0014's
code against a pre-0014 database does not produce a missing session feature —
it produces `no such column: si.parent_session_gen` on every attempt to sign
in, which is the whole sign-in surface down.

How long that gap is safe depends on the migration, and the two shipped
together here are not the same:

- **0014, 0015, 0016 and 0018 are additive.** They only add columns with defaults, so
  the old code neither knows nor cares. Migrate whenever; deploy whenever
  after. Sessions issued before the deploy keep working — a token with no
  generation claim reads as generation 0, which is what every untouched row
  holds, so nobody is signed out by the deploy itself.
- **0013 (school-scoped usernames) REWRITES values**, and the old code derives
  the old shape. Between running it and deploying, `904511@s` is what the
  running code builds and looks for while `904511@s1` is what the database
  holds — so sign-in fails for everyone until the deploy lands. Run it as close
  to the deploy as you can, and do not roll the code back past it without
  reversing the rewrite.

One thing that is NOT a migration and is worth knowing: every admin session can
now be ended. Teacher accounts carry a session generation (0016), so signing out
or resetting a password kills their tokens. The one session that could not be
revoked belonged to the shared password, which no longer exists — and tokens
minted under it are refused outright rather than left to run out their two
hours.

The tests cover the migrated schema only, since the suite applies every
migration in `migrations/` before it runs. The half-migrated state is not
covered by anything and is not meant to last longer than the deploy.

### 6. Optional, for the AI authoring pass

```bash
npx wrangler pages secret put OLLAMA_API_KEY --project-name inishial
```

Not needed until the editor exists.

### 7. Optional, for the donation button

The `Buy Steven a coffee` card uses BMC's hosted widget loaded from
`cdnjs.buymeacoffee.com`. No backend, no secrets, no Stripe keys.

It is **not** on the student and parent pages any more (`public/index.html`, the
one document behind `/`, `/sign/` and `/register/`). It still runs on the teacher
pages (sign-in, Classes, access codes, Who has signed) and on `/how/` and `/why/`.
Not the syllabus editor: BMC pins its chip at `--nav-h + 24px`, which on that
page lands inside the sticky toolbar.

To switch handles later, edit `data-id="shuff57"` in the BMC `<script>` tag on
each page that carries it — `grep -rl 'BMC-Widget' public/` lists them — plus
Behaviour and the panel's
height cap live in `public/bmc.js`, which every page shares.

The suggested amounts on the panel (`+10 / +25 / +50`) are NOT set here. They
come back from BMC's server against the account: the embed can only send
`description` and `color`. Change them in the Buy Me a Coffee dashboard, in the
setting their API calls `suggested_amounts`.

## Verifying the deploy

```bash
curl -s https://inishial.pages.dev/api/sign/syllabus            # expect 401
curl -s https://inishial.pages.dev/api/admin/roster             # expect 401
curl -s -o /dev/null -w '%{http_code}\n' https://inishial.pages.dev/   # expect 200
```

Two 401s and a 200 is the correct shape: nothing readable without a session,
nothing administrable without Access, and the landing page public.

## Rotating the session secret

Rotating invalidates every open signing session — parents mid-syllabus will be
asked to re-enter their code. Signatures already recorded are unaffected.

```bash
node -e "console.log(require('crypto').randomBytes(48).toString('base64url'))" \
  | npx wrangler pages secret put SESSION_SECRET --project-name inishial
```

## Note on production data

The production database is **empty**. The demo roster and seeded Algebra I
syllabus exist only in the local `.dev.sqlite` and were never uploaded. Nothing
in production contains student data until you upload a real roster.
