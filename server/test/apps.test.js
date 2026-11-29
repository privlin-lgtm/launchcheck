import { after, before, test } from 'node:test';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { app } from '../src/app.js';
import { pool } from '../src/db/pool.js';
import { cleanLiveUrl, cleanRepoUrl } from '../src/routes/apps.js';

// Apps routes against the real app and a real database, like auth.test.js.
// The key promise tested here: a user only ever sees and changes their own apps.
const server = app.listen(0);
await new Promise((resolve) => server.once('listening', resolve));
const base = `http://localhost:${server.address().port}`;

const run = randomUUID().slice(0, 8);

after(async () => {
  // Deleting the users deletes their apps too (on delete cascade).
  await pool.query('delete from users where email like $1', [`test-apps-${run}%`]);
  server.close();
  await pool.end();
});

// Sign up a fresh user and return their "token=..." cookie. Each gets its own
// made-up IP so the per-IP sign-up limit never trips.
let ipCounter = 0;
async function newUser(name) {
  const res = await fetch(`${base}/api/auth/signup`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', 'x-forwarded-for': `198.51.100.${++ipCounter}` },
    body: JSON.stringify({ email: `test-apps-${run}-${name}@example.com`, password: 'correct horse battery' }),
  });
  assert.equal(res.status, 201);
  const { user } = await res.json();
  const cookie = res.headers.getSetCookie().find((c) => c.startsWith('token=')).split(';')[0];
  return { id: user.id, cookie };
}

// Call /api/apps with an optional cookie and JSON body.
function api(path, { method = 'GET', cookie, body } = {}) {
  const headers = {};
  if (cookie) headers.cookie = cookie;
  if (body) headers['content-type'] = 'application/json';
  return fetch(`${base}/api/apps${path}`, { method, headers, body: body && JSON.stringify(body) });
}

const validApp = { repo_url: 'https://github.com/someone/their-app', live_url: 'https://their-app.vercel.app' };

let alice;
let bob;
before(async () => {
  alice = await newUser('alice');
  bob = await newUser('bob');
});

test('every apps route refuses a visitor who is not logged in', async () => {
  assert.equal((await api('/')).status, 401);
  assert.equal((await api('/', { method: 'POST', body: validApp })).status, 401);
  assert.equal((await api(`/${randomUUID()}`, { method: 'DELETE' })).status, 401);
});

test('a logged-in user adds an app and sees it in their list', async () => {
  const res = await api('/', {
    method: 'POST',
    cookie: alice.cookie,
    body: { repo_url: ' https://github.com/someone/their-app.git ', live_url: 'https://their-app.vercel.app/#top' },
  });
  assert.equal(res.status, 201);
  const { app: created } = await res.json();
  assert.equal(created.repo_url, 'https://github.com/someone/their-app', '.git and spaces removed');
  assert.equal(created.live_url, 'https://their-app.vercel.app/', 'the #fragment is dropped');
  assert.equal(created.user_id, undefined, 'the owner id is not sent back');

  const list = await (await api('/', { cookie: alice.cookie })).json();
  assert.deepEqual(
    list.apps.map((a) => a.id),
    [created.id],
  );
});

test("a user can neither see nor delete another user's app", async () => {
  const { app: alicesApp } = await (
    await api('/', { method: 'POST', cookie: alice.cookie, body: validApp })
  ).json();

  const bobsList = await (await api('/', { cookie: bob.cookie })).json();
  assert.deepEqual(bobsList.apps, [], "Bob's list is empty");

  const del = await api(`/${alicesApp.id}`, { method: 'DELETE', cookie: bob.cookie });
  assert.equal(del.status, 404, 'same answer as a missing app, so ids cannot be probed');
  const { rowCount } = await pool.query('select 1 from apps where id = $1', [alicesApp.id]);
  assert.equal(rowCount, 1, "Alice's app is still there");
});

test('the owner deletes their app; a second delete and a malformed id get 404', async () => {
  const { app: created } = await (await api('/', { method: 'POST', cookie: bob.cookie, body: validApp })).json();
  assert.equal((await api(`/${created.id}`, { method: 'DELETE', cookie: bob.cookie })).status, 204);
  assert.equal((await api(`/${created.id}`, { method: 'DELETE', cookie: bob.cookie })).status, 404);
  assert.equal((await api('/not-a-uuid', { method: 'DELETE', cookie: bob.cookie })).status, 404);
});

test('adding an app with a bad URL returns 400 and saves nothing', async () => {
  const bad = [
    { ...validApp, repo_url: 'https://gitlab.com/someone/their-app' },
    { ...validApp, repo_url: 'https://github.com/someone' },
    { ...validApp, live_url: 'http://their-app.vercel.app' },
    { ...validApp, live_url: 'https://localhost' },
    { ...validApp, live_url: 'https://127.0.0.1' },
    { ...validApp, live_url: 'https://their-app.vercel.app:8443' },
    { ...validApp, live_url: 'https://user:pass@their-app.vercel.app' },
    { repo_url: validApp.repo_url },
  ];
  for (const body of bad) {
    const res = await api('/', { method: 'POST', cookie: bob.cookie, body });
    assert.equal(res.status, 400, JSON.stringify(body));
  }
  const { apps } = await (await api('/', { cookie: bob.cookie })).json();
  assert.equal(apps.length, 0);
});

test('an account is capped at 20 apps', async () => {
  const carol = await newUser('carol');
  // Fill to the cap directly in the database; the API is tested on the 21st.
  await pool.query(
    `insert into apps (user_id, repo_url, live_url)
     select $1, 'https://github.com/a/b', 'https://b.example.com/' from generate_series(1, 20)`,
    [carol.id],
  );
  const res = await api('/', { method: 'POST', cookie: carol.cookie, body: validApp });
  assert.equal(res.status, 409);
});

test('URL cleaners accept the normal forms and reject the rest', () => {
  assert.equal(cleanRepoUrl('https://github.com/a-b/c.d_e/'), 'https://github.com/a-b/c.d_e');
  assert.equal(cleanRepoUrl('https://github.com/a/b/tree/main'), null);
  assert.equal(cleanRepoUrl(42), null);
  assert.equal(cleanRepoUrl('https://github.com/a/..'), null);
  assert.equal(cleanRepoUrl('https://github.com/a/.git'), null);
  assert.equal(cleanLiveUrl('https://app.example.com/path?q=1'), 'https://app.example.com/path?q=1');
  assert.equal(cleanLiveUrl('https://[::1]/'), null);
  assert.equal(cleanLiveUrl('javascript:alert(1)'), null);
  assert.equal(cleanLiveUrl(`https://a.com/${'x'.repeat(2048)}`), null);
});
