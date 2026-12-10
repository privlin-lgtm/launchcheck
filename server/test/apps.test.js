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
  assert.equal((await api(`/${randomUUID()}/scans`)).status, 401);
  assert.equal((await api(`/${randomUUID()}/scans/${randomUUID()}`)).status, 401);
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

// The report routes (card 8). Each test uses its own users, so the counts in the tests above stay
// right. Scans and findings go straight into the database: the scan route itself needs the network.

// Add an app for this user through the API and return its id.
async function newApp(user) {
  const res = await api('/', { method: 'POST', cookie: user.cookie, body: validApp });
  assert.equal(res.status, 201);
  return (await res.json()).app.id;
}

// Save a scan for this app and return its id. started_at is minutesAgo before now, so tests set
// the order; checks and the AI summary are null unless given, like a scan from before card 7.
async function addScan(appId, { minutesAgo = 0, status = 'done', score = null, checks = null, summary = null, steps = null } = {}) {
  const { rows } = await pool.query(
    `insert into scans (app_id, status, score, checks, ai_summary, ai_steps, started_at)
     values ($1, $2, $3, $4, $5, $6, now() - make_interval(mins => $7))
     returning id`,
    [appId, status, score, checks && JSON.stringify(checks), summary, steps, minutesAgo],
  );
  return rows[0].id;
}

test("the report routes give another user's app or scan, and a scan under the wrong app, the same 404 as a missing one", async () => {
  const dave = await newUser('dave');
  const erin = await newUser('erin');
  const davesApp = await newApp(dave);
  const davesOtherApp = await newApp(dave);
  const scanId = await addScan(davesApp);

  // The owner gets both, so the 404s below come from the scoping, not from a broken route.
  assert.equal((await api(`/${davesApp}/scans`, { cookie: dave.cookie })).status, 200);
  assert.equal((await api(`/${davesApp}/scans/${scanId}`, { cookie: dave.cookie })).status, 200);

  const missingApp = await api(`/${randomUUID()}/scans`, { cookie: dave.cookie });
  const missingScan = await api(`/${davesApp}/scans/${randomUUID()}`, { cookie: dave.cookie });
  assert.equal(missingApp.status, 404);
  assert.equal(missingScan.status, 404);
  const appNotFound = await missingApp.json();
  const scanNotFound = await missingScan.json();

  const refused = [
    ["Erin lists Dave's scans", await api(`/${davesApp}/scans`, { cookie: erin.cookie }), appNotFound],
    ["Erin opens Dave's scan", await api(`/${davesApp}/scans/${scanId}`, { cookie: erin.cookie }), scanNotFound],
    ['Dave opens his scan under his other app', await api(`/${davesOtherApp}/scans/${scanId}`, { cookie: dave.cookie }), scanNotFound],
  ];
  for (const [what, res, missing] of refused) {
    assert.equal(res.status, 404, what);
    assert.deepEqual(await res.json(), missing, `${what}: same answer as a missing one`);
  }
});

test('the scan list is newest first, stops at 20 and carries no findings', async () => {
  const frank = await newUser('frank');
  const appId = await newApp(frank);

  const empty = await api(`/${appId}/scans`, { cookie: frank.cookie });
  assert.equal(empty.status, 200);
  assert.deepEqual((await empty.json()).scans, [], 'an app with no scans gets an empty list');

  // 21 scans one minute apart, saved oldest first; ids[0] is the newest.
  const ids = [];
  for (let minutesAgo = 20; minutesAgo >= 0; minutesAgo--) ids.unshift(await addScan(appId, { minutesAgo, score: 90 }));
  await pool.query(
    `insert into findings (scan_id, check_type, severity, title) values ($1, 'headers', 'low', 'A finding')`,
    [ids[0]],
  );

  const { scans } = await (await api(`/${appId}/scans`, { cookie: frank.cookie })).json();
  assert.deepEqual(
    scans.map((s) => s.id),
    ids.slice(0, 20),
    'the newest 20, newest first',
  );
  assert.deepEqual(Object.keys(scans[0]).sort(), ['finished_at', 'id', 'score', 'started_at', 'status'], 'no findings');
});

test('one scan comes back with its checks, findings and stored summary; a scan from before card 7 still opens', async () => {
  const gina = await newUser('gina');
  const appId = await newApp(gina);
  const checks = { headers: 'done', secrets: 'done', supabase: 'skipped' };
  const scanId = await addScan(appId, {
    score: 84,
    checks,
    summary: 'Two security headers are missing.',
    steps: ['Add a Content-Security-Policy header.', 'Add a Strict-Transport-Security header.'],
  });
  await pool.query(
    `insert into findings (scan_id, check_type, severity, title, details) values
       ($1, 'headers', 'medium', 'No Content-Security-Policy header', '{"header": "content-security-policy"}'),
       ($1, 'headers', 'medium', 'No Strict-Transport-Security header', '{"header": "strict-transport-security"}')`,
    [scanId],
  );

  const res = await api(`/${appId}/scans/${scanId}`, { cookie: gina.cookie });
  assert.equal(res.status, 200);
  const body = await res.json();
  assert.equal(body.scan.id, scanId);
  assert.equal(body.scan.status, 'done');
  assert.equal(body.scan.score, 84);
  assert.equal(body.scan.ai_summary, undefined, 'the summary is not repeated inside scan');
  assert.deepEqual(body.checks, checks);
  assert.deepEqual(body.summary, {
    text: 'Two security headers are missing.',
    steps: ['Add a Content-Security-Policy header.', 'Add a Strict-Transport-Security header.'],
  });
  assert.deepEqual(
    body.findings.map((f) => f.details.header).sort(),
    ['content-security-policy', 'strict-transport-security'],
  );
  assert.deepEqual(Object.keys(body.findings[0]).sort(), ['check_type', 'details', 'severity', 'title']);

  // From before card 7: no checks, no score, no summary, only findings.
  const oldId = await addScan(appId, { minutesAgo: 60 * 24 });
  await pool.query(
    `insert into findings (scan_id, check_type, severity, title, details)
     values ($1, 'secrets', 'critical', 'Stripe secret key', '{"file": "server.js", "line": 3}')`,
    [oldId],
  );
  const oldRes = await api(`/${appId}/scans/${oldId}`, { cookie: gina.cookie });
  assert.equal(oldRes.status, 200);
  const old = await oldRes.json();
  assert.equal(old.checks, null);
  assert.equal(old.summary, null);
  assert.equal(old.scan.score, null);
  assert.deepEqual(
    old.findings.map((f) => f.title),
    ['Stripe secret key'],
  );
});

test('a malformed app or scan id on the report routes gets 404 before any database query', async () => {
  const hank = await newUser('hank');
  // Count every query the app makes while these requests run. requireAuth only reads the cookie.
  const realQuery = pool.query;
  let queries = 0;
  pool.query = (...args) => {
    queries += 1;
    return realQuery.apply(pool, args);
  };
  try {
    assert.equal((await api('/not-a-uuid/scans', { cookie: hank.cookie })).status, 404);
    assert.equal((await api(`/not-a-uuid/scans/${randomUUID()}`, { cookie: hank.cookie })).status, 404);
    assert.equal((await api(`/${randomUUID()}/scans/not-a-uuid`, { cookie: hank.cookie })).status, 404);
  } finally {
    pool.query = realQuery;
  }
  assert.equal(queries, 0);
});

test("a scan still 'running' 5 minutes after it started reads as interrupted; a newer one still reads running", async () => {
  const ivy = await newUser('ivy');
  const appId = await newApp(ivy);
  const stale = await addScan(appId, { status: 'running', minutesAgo: 10 });
  const live = await addScan(appId, { status: 'running', minutesAgo: 0 });

  const { scans } = await (await api(`/${appId}/scans`, { cookie: ivy.cookie })).json();
  assert.deepEqual(
    scans.map((s) => [s.id, s.status]),
    [
      [live, 'running'],
      [stale, 'interrupted'],
    ],
  );
  const report = await (await api(`/${appId}/scans/${stale}`, { cookie: ivy.cookie })).json();
  assert.equal(report.scan.status, 'interrupted');
  assert.deepEqual(report.findings, [], 'a scan with no findings gets an empty list');

  const { rows } = await pool.query('select status from scans where id = $1', [stale]);
  assert.equal(rows[0].status, 'running', 'reading a scan never changes its row');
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
