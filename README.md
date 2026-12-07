# iniSHial

**No backpack required.**

A living, editable syllabus that parents initial section by section — so a
signature proves they read the late-work policy, not that they scrolled past it
and ticked one box at the end.

## Why this exists

Every e-signature product treats a document as a frozen envelope. Change the
syllabus next year and you re-upload it and re-send everything. DocuSign's
Responsive Signing will even render your upload as reflowing HTML with
collapsible sections — but the source of truth is still that upload.

iniSHial keeps the syllabus editable and versions the signatures instead.
Fix a typo and nobody re-signs. Change the attendance policy and only that
section needs re-initialing.

## How it works

```
  AUTHOR (once a year)
  syllabus.docx
      │  mammoth.js / pdf.js  — exact extraction, in the browser
      ▼
  clean HTML ──> Ollama structures it ──> drag, edit, mark sections
                                                   │
                                            PUBLISH (freeze a version)
  ─────────────────────────────────────────────────┼─────────────────
                                                   ▼
  STUDENT (day 1, QR)        PARENT                      TEACHER
  student ID + last name     opens the link              dashboard
    ↓ matched to roster        ↓                         who is missing
  picks a username           student ID + access code    print signed copy
    ↓                          ↓                         credential CSV
  gives parent's email       initials each section          │
                               ↓                            ▼
                             signature rows written    you mail the link
                                                       from your own account
```

Nothing is emailed by the app. You send the link yourself, which is what keeps
the whole stack open source.

## Stack

Cloudflare Pages + Functions + D1. Static HTML and vanilla JS, no build step.
Every dependency is open source: Mammoth (DOCX), pdf.js (PDF), Ollama
(authoring-time AI). WebCrypto for hashing — already in the runtime, nothing
installed.

## Setup

```bash
npm install
npx wrangler d1 create inishial     # paste the id into wrangler.toml
npm run db:local                     # apply the schema locally
npm run dev
npm test
```

Then put a Cloudflare Access application in front of `/api/admin/*`. The
Functions fail closed without it, but failing closed is not the same as being
protected. Narrow it further with the `ADMIN_EMAILS` var.

### Teacher sign-in: LeftHandDev

Teachers sign in with their LeftHandDev account (OpenID Connect, authorization
code + PKCE, against `https://login.lefthanddev.com/auth/v1`). The code is
`functions/_lib/lhd.js` and `functions/api/admin/lhd/{start,callback,link,status}.js`;
an LHD sign-in mints the same signed teacher session the password login did.
Parents and students are untouched: they still sign in with a username and an
access code.

Settings (names only; set them where the other vars live):

| name | kind | what |
| --- | --- | --- |
| `LHD_ISSUER` | var | `https://login.lefthanddev.com/auth/v1` |
| `LHD_CLIENT_ID` | var | the Rauthy client id for this site |
| `LHD_CLIENT_SECRET` | **Pages secret** | `npx wrangler pages secret put LHD_CLIENT_SECRET --project-name inishial` |
| `TEACHER_PASSWORD_UNTIL` | var | the end of the password grace period, e.g. `2027-01-31`. Unset = passwords stay allowed with no end. **Only once LeftHandDev is set up** (issuer, client id, secret): then a date that has passed, or is set but unparseable, ends passwords. **While LeftHandDev is not set up the date is ignored and passwords keep working** |
| `APP_URL` | var | already set; the redirect URI is built from it (never from the Host header) |

The Rauthy client: confidential, authorization code, PKCE **S256**, ID tokens
**RS256**, scopes `openid email`, redirect URI exactly
`<APP_URL>/api/admin/lhd/callback`. No groups. Preview hosts cannot sign in
(the redirect URI is exact).

**Who is a teacher.** A teacher is a row in `teachers`. A LeftHandDev sign-in
never creates one:

1. a row already linked to this LeftHandDev account (`lhd_sub`) signs in;
2. else a **verified** LeftHandDev email (`email_verified` must be the boolean
   `true`) equal to the email of a row that is not linked yet links that row
   and signs in. Linking ends every older session of that row;
3. else, while `TEACHER_PASSWORD_UNTIL` is open, `/admin/link/` lets the
   teacher prove the *old* address and password once and connects the two
   (rate limited per IP and per LeftHandDev account);
4. else the sign-in is refused with "There is no iniSHial teacher account for
   this LeftHandDev account…".

**The old password.** A teacher whose row is linked can no longer sign in with
the password: it stops at once for that row, grace period or not. Unlinked
teachers keep it until `TEACHER_PASSWORD_UNTIL`; after it, password sign-in and
password reset answer 403 for everyone. That applies **only while LeftHandDev
sign-in is configured** (client id, client secret, issuer, `APP_URL`): if it is
not, passwords and password reset keep working whatever the date says, so a
half-finished setup can never lock every teacher out. In that state the teacher
admin page shows a warning (`GET /api/admin/lhd/setup`). When the date has
passed, is unparseable or is unset: "LeftHandDev sign-in is not set up, so
passwords are still allowed. Finish the LeftHandDev setup before teachers lose
their passwords." When the date is still ahead: "LeftHandDev sign-in is not set
up yet. Teacher passwords are set to end on 2027-01-31; finish the LeftHandDev
setup before then, or teachers will be locked out." (the date is the parsed
value in UTC, as YYYY-MM-DD). Configured: no warning. Sign-up (`/admin/signup/`) is closed.

**Email verification.** `teachers.email` was never verified (nothing mailed
it). A row is verified when it is linked **by email match**, because LeftHandDev
only returns `email_verified: true` for a mailbox its owner proved and that
mailbox equals the row's address. A row linked **by old password** (different
email) keeps its old, never-verified address in `teachers.email` (it is what
goes in the session and the roster-import audit trail); what was proven is the
LeftHandDev mailbox, which is recorded only as the link. Unlinked rows are
unverified: they have the password until the grace date and are verified by
linking. Nothing else can create or re-point a link; the SQL is
`UPDATE … WHERE id = ? AND lhd_sub IS NULL`, must change exactly one row, and a
unique-index refusal is treated as "taken".

**Adding a teacher** (an operator, in D1; the invited person then signs in with
LeftHandDev using that email and the row links itself):

```sql
INSERT INTO teachers (email, password_hash, school_id, created_at)
VALUES ('teacher@school.org', 'lhd-only', 1, strftime('%s','now'));
```

`lhd-only` is a hash nothing can verify, so the row has no password. Use the
right `school_id` (see `schools`).

**Signing out** also leaves a short marker so the next LeftHandDev sign-in
sends `prompt=login` and asks for credentials again: LeftHandDev keeps its own
session, and on a shared Chromebook the next person would otherwise be signed
in as the last teacher.

**Cloudflare Access.** `ADMIN_EMAILS` is now required for the Access header to
mean anything: with it empty, the `Cf-Access-Authenticated-User-Email` header
is ignored. (It used to be trusted when empty, so a forged header on a
deployment with no Access application in front was an admin identity.) Even
with a list the header's text is trusted; verifying `Cf-Access-Jwt-Assertion`
is the stronger form and is not built. Teachers do not use this path.

Each teacher account owns its own classes: rosters carry student names, student
IDs and parent email addresses, so one teacher cannot read another's.

## Design

`docs/plans/2026-07-27-interactive-syllabus-design.md` — decisions, the
versioning model, security boundaries, and what was deliberately left out.
