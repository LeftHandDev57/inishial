// Course isolation between teachers, and the pure helpers behind the old sign-up.
//
// Teachers are no longer created by a public sign-up (it is closed: see
// tests/lhd-password.test.mjs); `create` below seeds a row the way an operator
// would. What is pinned here is the part that outlived sign-up:
//
//   An account sees ONLY its own courses. Rosters carry student names,
//      student IDs and parent email addresses, so one teacher reading another
//      teacher's class is a PII disclosure, not a UI wart.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { freshEnv, seedStudent, seedSyllabus, seedAccount, ADMIN_HEADERS, jsonRequest, cookieFrom, signup } from './helpers.mjs';
import { hashCode } from '../functions/_lib/codes.js';
import { onRequestPost as login } from '../functions/api/admin/login.js';
import { onRequestGet as courses } from '../functions/api/admin/roster.js';
import { onRequestGet as progress } from '../functions/api/admin/progress.js';
import { onRequestGet as credentials } from '../functions/api/admin/credentials.js';
import { onRequestGet as syllabusGet, onRequestPut as publish } from '../functions/api/admin/syllabus.js';
import { onRequestGet as signedRecord } from '../functions/admin/signed.js';
import { domainAllowed, passwordProblem, looksLikeEmail, listFrom } from '../functions/_lib/teachers.js';

const PASSWORD = 'chalk dust and coffee';
const DOMAIN = 'pvhs.example.org';

const env = (extra = {}) => freshEnv({ TEACHER_DOMAINS: DOMAIN, ADMIN_EMAILS: '', ...extra });

const create = (e, email, password = PASSWORD, name, school = 'Pleasant Valley High') =>
  signup({ request: jsonRequest('https://x/api/admin/signup', { email, password, name, school }), env: e });

const signIn = (e, email, password) =>
  login({ request: jsonRequest('https://x/api/admin/login', { email, password }), env: e });

const get = (e, url, cookie) =>
  new Request(url, { headers: cookie ? { Cookie: cookie } : {} });

/** Sign up and return the session cookie. */
async function teacher(e, email) {
  const res = await create(e, email);
  assert.equal(res.status, 200, `sign-up failed: ${await res.clone().text()}`);
  return cookieFrom(res);
}

// ---- the domain gate ----

test('a seeded teacher gets a session (the helper stands in for the old sign-up)', async () => {
  const e = env();
  const res = await create(e, 'S.Huff@' + DOMAIN, PASSWORD, 'S. Huff');
  assert.equal(res.status, 200);
  assert.equal((await res.json()).email, 's.huff@' + DOMAIN, 'stored and returned lowercased');
  assert.match(res.headers.get('Set-Cookie'), /HttpOnly/, 'sign-up signs you in');
});

test('subdomains are opt-in, not automatic', () => {
  assert.equal(domainAllowed('t@math.school.org', ['school.org']), false);
  assert.equal(domainAllowed('t@math.school.org', ['.school.org']), true);
  assert.equal(domainAllowed('t@school.org', ['.school.org']), true, 'the apex counts too');
  assert.equal(domainAllowed('t@notschool.org', ['.school.org']), false);
});

test('listFrom tolerates the spacing people actually type', () => {
  assert.deepEqual(listFrom(' A.org , b.ORG ,,'), ['a.org', 'b.org']);
  assert.deepEqual(listFrom(undefined), []);
});

// ---- passwords ----

test('a password containing the email address is refused', () => {
  assert.match(passwordProblem('SHuff-SHuff-SHuff', 'shuff@' + DOMAIN), /email address/);
  assert.equal(passwordProblem('chalk dust and coffee', 'shuff@' + DOMAIN), null);
});

test('the password is stored hashed, never in the clear', async () => {
  const e = env();
  await create(e, 'a@' + DOMAIN);
  const row = e._raw.prepare('SELECT password_hash FROM teachers').get();
  assert.match(row.password_hash, /^pbkdf2\$\d+\$/);
  assert.ok(!row.password_hash.includes(PASSWORD));
});

// ---- one account per address ----

// ---- sign-in ----

test('a teacher signs in with their email and password', async () => {
  const e = env();
  await create(e, 'a@' + DOMAIN);
  const res = await signIn(e, 'A@' + DOMAIN, PASSWORD);
  assert.equal(res.status, 200);
  assert.match(res.headers.get('Set-Cookie'), /HttpOnly/);
  assert.ok(e._raw.prepare('SELECT last_login_at FROM teachers').get().last_login_at);
});

test('a wrong password is refused, and says nothing about which half was wrong', async () => {
  const e = env();
  await create(e, 'a@' + DOMAIN);
  const wrongPass = await signIn(e, 'a@' + DOMAIN, 'not the password at all');
  const noSuch = await signIn(e, 'nobody@' + DOMAIN, PASSWORD);
  assert.equal(wrongPass.status, 401);
  assert.equal(noSuch.status, 401);
  assert.equal((await wrongPass.json()).error, (await noSuch.json()).error,
    'a different message would enumerate which addresses have accounts');
});

test('the shared admin password no longer works alongside teacher accounts', async () => {
  // It used to sign in on its own and open every unowned course. Retired: a
  // teacher who loses their account resets it by email now (migrations/0015),
  // which answers the same problem without leaving the operator a standing key
  // to courses they do not own -- and without a session that cannot be revoked.
  const e = env({ ADMIN_PASSWORD_HASH: await hashCode('the-shared-one-9999') });
  await create(e, 'a@' + DOMAIN);
  const res = await login({ request: jsonRequest('https://x/api/admin/login', { password: 'the-shared-one-9999' }), env: e });
  assert.equal(res.status, 400, 'even with the secret still set, there is no password-only path');
  assert.equal((await courses({ request: get(e, 'https://x/api/admin/roster', ''), env: e })).status, 401);
});

// ---- course isolation ----

/** Two teachers, one course each, plus a student in the first teacher's class. */
async function twoTeachers() {
  // ADMIN_EMAILS names the owner these tests act as through ADMIN_HEADERS: the
  // Access header is only honoured for a listed address.
  const e = env({ ADMIN_EMAILS: ADMIN_HEADERS['Cf-Access-Authenticated-User-Email'] });
  const alice = await teacher(e, 'alice@' + DOMAIN);
  const bob = await teacher(e, 'bob@' + DOMAIN);
  const ids = e._raw.prepare('SELECT id, email FROM teachers ORDER BY id').all();
  const aliceId = ids.find((t) => t.email.startsWith('alice')).id;
  const bobId = ids.find((t) => t.email.startsWith('bob')).id;

  const { courseId, rosterId } = await seedStudent(e, { course: 'Statistics' });
  e._raw.prepare('UPDATE courses SET owner_id = ? WHERE id = ?').run(aliceId, courseId);
  const { accountId } = await seedAccount(e._raw, rosterId);
  const { syllabusId } = seedSyllabus(e._raw, courseId, [{ type: 'initial', html: 'I agree.', needs_initials: true }]);

  // Bob has a class of his own, so "sees nothing" is distinguishable from
  // "sees an empty list because nothing exists".
  const bobCourse = Number(e._raw.prepare('INSERT INTO courses (name, created_at, owner_id) VALUES (?, ?, ?)')
    .run('Statistics', 1000, bobId).lastInsertRowid);

  return { e, alice, bob, courseId, bobCourse, accountId, syllabusId };
}

test("a teacher's course list holds only their own", async () => {
  const { e, alice, bob, courseId, bobCourse } = await twoTeachers();
  const listFor = async (cookie) => (await (await courses({ request: get(e, 'https://x/api/admin/roster', cookie), env: e })).json()).courses;

  assert.deepEqual((await listFor(alice)).map((c) => c.id), [courseId]);
  assert.deepEqual((await listFor(bob)).map((c) => c.id), [bobCourse]);
});

test('two teachers may both have a course of the same name', async () => {
  const { e, courseId, bobCourse } = await twoTeachers();
  assert.notEqual(courseId, bobCourse);
  const names = e._raw.prepare('SELECT name FROM courses').all().map((c) => c.name);
  assert.deepEqual(names, ['Statistics', 'Statistics'],
    'course names are not unique across a school, and must not have to be');
});

test("another teacher cannot read a class's progress, codes, or syllabus", async () => {
  const { e, bob, courseId } = await twoTeachers();
  const q = `?course_id=${courseId}`;
  for (const [what, handler, url] of [
    ['progress', progress, 'https://x/api/admin/progress' + q],
    ['credentials', credentials, 'https://x/api/admin/credentials' + q],
    ['syllabus', syllabusGet, 'https://x/api/admin/syllabus' + q],
  ]) {
    const res = await handler({ request: get(e, url, bob), env: e });
    assert.equal(res.status, 400, `${what} served another teacher's course`);
    assert.match((await res.json()).error, /No such course/,
      'and must not confirm the course exists');
  }
});

test('the credentials export is the one that matters most', async () => {
  // Parent email addresses and live access codes for every student in a class.
  const { e, bob, alice, courseId } = await twoTeachers();
  const url = `https://x/api/admin/credentials?course_id=${courseId}`;
  assert.equal((await credentials({ request: get(e, url, bob), env: e })).status, 400);

  const mine = await credentials({ request: get(e, url, alice), env: e });
  assert.equal(mine.status, 200);
  assert.match(await mine.text(), /Alvarez/);
});

test("another teacher cannot open a student's signed record", async () => {
  const { e, alice, bob, accountId } = await twoTeachers();
  const url = `https://x/admin/signed?account_id=${accountId}`;
  assert.equal((await signedRecord({ request: get(e, url, bob), env: e })).status, 400);
  assert.equal((await signedRecord({ request: get(e, url, alice), env: e })).status, 200);
});

test('another teacher cannot publish over a syllabus', async () => {
  // Publishing is addressed by syllabus_id rather than course_id, so it needs
  // its own check -- and it is the one action that resets who has signed.
  const { e, bob, syllabusId } = await twoTeachers();
  const res = await publish({
    request: new Request('https://x/api/admin/syllabus', {
      method: 'PUT',
      headers: { Cookie: bob, 'Content-Type': 'application/json' },
      body: JSON.stringify({ syllabus_id: syllabusId }),
    }),
    env: e,
  });
  assert.equal(res.status, 400);
  assert.match((await res.json()).error, /No such syllabus/);
});

// ---- the site owner ----

// The site owner used to see EVERY course, which made the shared password a
// skeleton key to every class in the school -- names, parents' addresses and
// signing codes for students belonging to someone else. It now sees the
// unowned bucket and nothing more.

test('the site owner sees unowned courses, not other teachers\' classes', async () => {
  const { e, courseId, bobCourse } = await twoTeachers();
  const orphan = Number(e._raw.prepare('INSERT INTO courses (name, created_at, owner_id) VALUES (?, ?, NULL)')
    .run('Legacy Chemistry', 1000).lastInsertRowid);

  const res = await courses({ request: new Request('https://x/api/admin/roster', { headers: ADMIN_HEADERS }), env: e });
  const ids = (await res.json()).courses.map((c) => c.id).sort();

  assert.deepEqual(ids, [orphan], 'only the course that has no teacher yet');
  assert.ok(!ids.includes(courseId) && !ids.includes(bobCourse),
    "the shared password is not a way into a colleague's roster");
});

test('the site owner cannot reach another teacher\'s students by id', async () => {
  const { e, courseId, accountId } = await twoTeachers();   // courseId is Alice's

  // Every door into one class's PII, tried with the shared-password identity.
  const asOwner = (url) => new Request(url, { headers: ADMIN_HEADERS });

  const codes = await credentials({ request: asOwner(`https://x/api/admin/credentials?course_id=${courseId}`), env: e });
  assert.equal(codes.status, 400, 'access codes and parent emails for a class that is not theirs');

  const prog = await progress({ request: asOwner(`https://x/api/admin/progress?course_id=${courseId}`), env: e });
  assert.equal(prog.status, 400, 'who has signed, for a class that is not theirs');

  const record = await signedRecord({ request: asOwner(`https://x/admin/signed?account_id=${accountId}`), env: e });
  assert.equal(record.status, 400, 'a named student\'s signed record, addressed directly');
});

test('the first sign-up adopts courses that predate teacher accounts', async () => {
  const e = env();
  const { courseId } = await seedStudent(e);
  assert.equal(e._raw.prepare('SELECT owner_id FROM courses WHERE id = ?').get(courseId).owner_id, null);

  await create(e, 'first@' + DOMAIN);
  const owner = e._raw.prepare('SELECT owner_id FROM courses WHERE id = ?').get(courseId).owner_id;
  assert.equal(owner, e._raw.prepare('SELECT id FROM teachers').get().id);

  // And the second teacher inherits nothing.
  await create(e, 'second@' + DOMAIN);
  assert.equal(e._raw.prepare('SELECT owner_id FROM courses WHERE id = ?').get(courseId).owner_id, owner);
});

test('with ADMIN_EMAILS set, only that address adopts them', async () => {
  const e = env({ ADMIN_EMAILS: 'owner@' + DOMAIN });
  const { courseId } = await seedStudent(e);

  await create(e, 'someone.else@' + DOMAIN, PASSWORD, '', 'Pleasant Valley High');
  assert.equal(e._raw.prepare('SELECT owner_id FROM courses WHERE id = ?').get(courseId).owner_id, null,
    'a colleague signing up first must not walk off with the deployment owner\'s classes');

  await create(e, 'owner@' + DOMAIN, PASSWORD, '', 'Pleasant Valley High');
  assert.ok(e._raw.prepare('SELECT owner_id FROM courses WHERE id = ?').get(courseId).owner_id);
});

// ---- school scoping on sign-up ----

test('signing up with an existing school name joins that school (case-insensitive)', async () => {
  const e = env();
  // Seed the school directly, mimicking a prior teacher who already signed up.
  const existingId = Number(e._raw.prepare('INSERT INTO schools (name) VALUES (?)').run('Northside High').lastInsertRowid);
  const before = e._raw.prepare('SELECT COUNT(*) AS n FROM schools').get().n;

  const res = await create(e, 'alice@' + DOMAIN, PASSWORD, 'Alice', 'NORTHSIDE HIGH');
  assert.equal(res.status, 200, await res.clone().text());

  const teacher = e._raw.prepare('SELECT school_id FROM teachers WHERE email = ?').get('alice@' + DOMAIN);
  assert.equal(teacher.school_id, existingId, 'teacher should join the existing school row');
  assert.equal(e._raw.prepare('SELECT COUNT(*) AS n FROM schools').get().n, before,
    'no duplicate created');
});

test('signing up with a new school name creates a new school row', async () => {
  const e = env();
  const before = e._raw.prepare('SELECT COUNT(*) AS n FROM schools').get().n;
  const res = await create(e, 'bob@' + DOMAIN, PASSWORD, 'Bob', 'Southside High');
  assert.equal(res.status, 200, await res.clone().text());

  const school = e._raw.prepare('SELECT * FROM schools WHERE name = ?').get('Southside High');
  assert.ok(school, 'new school row was created');

  const teacher = e._raw.prepare('SELECT school_id FROM teachers WHERE email = ?').get('bob@' + DOMAIN);
  assert.equal(teacher.school_id, school.id);
  assert.equal(e._raw.prepare('SELECT COUNT(*) AS n FROM schools').get().n, before + 1,
    'exactly one new row created');
});

test('signing up with a different school name creates a separate school row', async () => {
  const e = env();
  await create(e, 'first@' + DOMAIN, PASSWORD, '', 'Chico High');
  await create(e, 'second@' + DOMAIN, PASSWORD, '', 'Chico High School');

  const rows = e._raw.prepare('SELECT name FROM schools WHERE name IN (?, ?) ORDER BY name')
    .all('Chico High', 'Chico High School').map((r) => r.name);
  assert.deepEqual(rows, ['Chico High', 'Chico High School'],
    'two different names stay two different schools, and neither collapses into the other');
});

// ---- rate limiting ----


// ---- sign-up is closed ----

test('the sign-up endpoint creates nothing and says why', async () => {
  const { onRequestPost, onRequestGet } = await import('../functions/api/admin/signup.js');
  const e = env();
  const res = await onRequestPost({ request: jsonRequest('https://x/api/admin/signup', { email: 'a@' + DOMAIN, password: PASSWORD, school: 'S' }), env: e });
  assert.equal(res.status, 403);
  assert.equal(e._raw.prepare('SELECT COUNT(*) AS n FROM teachers').get().n, 0);
  assert.equal((await onRequestGet({ env: e }).json()).available, false);
});
