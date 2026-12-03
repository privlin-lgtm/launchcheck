import { after, before, mock, test } from 'node:test';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { app } from '../src/app.js';
import { supabaseFailureReason, supabaseFindings, supabaseKeyKind } from '../src/checks/supabase.js';
import { pool } from '../src/db/pool.js';
import { cleanSupabaseUrl, cleanTableNames } from '../src/routes/apps.js';

// Check 3 (Supabase public tables): the URL, key and table-name rules, the one-row probe,
// and the scan route. Supabase is never called: fetch is replaced by a fake for supabase.co
// addresses, and real projects are checked by hand (launchcheck-demo).
const server = app.listen(0);
await new Promise((resolve) => server.once('listening', resolve));
const base = `http://localhost:${server.address().port}`;

const run = randomUUID().slice(0, 8);
const realFetch = globalThis.fetch;

after(async () => {
  // Deleting the users deletes their apps, scans and findings (on delete cascade).
  await pool.query('delete from users where email like $1', [`test-supabase-${run}%`]);
  server.close();
  await pool.end();
});

// Fake keys, built at run time so this file holds no key-shaped text for LaunchCheck's own
// secrets check to flag when it scans this repo.
const PROJECT = 'https://abcdefghijklmnopqrst.supabase.co';
const PUBLISHABLE = `sb_publishable_${'A'.repeat(24)}`;
const SECRET = `sb_secret_${'B'.repeat(24)}`;
const jwt = (role) =>
  ['eyJhbGciOiJIUzI1NiJ9', Buffer.from(JSON.stringify({ iss: 'supabase', ref: 'abcdefghijklmnopqrst', role })).toString('base64url'), 'c2ln'].join('.');

// A fake Supabase: answers by table name. Each answer is [status, JSON body]. Every request
// is recorded, so tests can check the address and headers. Other addresses (the test's own
// calls to the local server) go to the real fetch.
function fakeSupabase(answers) {
  const calls = [];
  const fake = mock.method(globalThis, 'fetch', async (url, options) => {
    if (!String(url).startsWith(PROJECT)) return realFetch(url, options);
    calls.push({ url: String(url), options });
    const table = new URL(url).pathname.split('/').at(-1);
    const [status, body] = answers[table] ?? [404, { code: 'PGRST205' }];
    return new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });
  });
  return { calls, restore: () => fake.mock.restore() };
}

let ipCounter = 0;
async function newUser(name) {
  const res = await realFetch(`${base}/api/auth/signup`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', 'x-forwarded-for': `203.0.113.${++ipCounter}` },
    body: JSON.stringify({ email: `test-supabase-${run}-${name}@example.com`, password: 'correct horse battery' }),
  });
  assert.equal(res.status, 201);
  const { user } = await res.json();
  const cookie = res.headers.getSetCookie().find((c) => c.startsWith('token=')).split(';')[0];
  return { id: user.id, cookie };
}

// POST to /api/apps... with the user's cookie and a JSON body.
const post = (path, cookie, body) =>
  realFetch(`${base}/api/apps${path}`, {
    method: 'POST',
    headers: { cookie, 'content-type': 'application/json' },
    body: JSON.stringify(body),
  });

// "localhost." passes the URL rules but resolves to a private address, so the headers check
// fails at once without the internet (see headers.test.js).
const appBody = (supabase) => ({
  repo_url: 'https://github.com/someone/their-app',
  live_url: 'https://localhost./',
  ...supabase,
});
const withSupabase = (tables = 'customers') =>
  appBody({ supabase_url: `${PROJECT}/`, supabase_key: PUBLISHABLE, supabase_tables: tables });

let alice;
before(async () => {
  alice = await newUser('alice');
});

test('key kinds: publishable and anon keys are public; sb_secret_ and service_role are secret', () => {
  assert.equal(supabaseKeyKind(` ${PUBLISHABLE} `), 'publishable');
  assert.equal(supabaseKeyKind(jwt('anon')), 'anon');
  assert.equal(supabaseKeyKind(SECRET), 'secret');
  assert.equal(supabaseKeyKind(jwt('service_role')), 'secret');
  // A logged-in user's token, a broken JWT, a short publishable key, or not a string: not a key.
  for (const value of [jwt('authenticated'), 'eyJ.notbase64.x', 'sb_publishable_abc', 'hello', 42, undefined]) {
    assert.equal(supabaseKeyKind(value), null, String(value));
  }
});

test('the project URL must be https://<ref>.supabase.co, nothing else', () => {
  assert.equal(cleanSupabaseUrl(' HTTPS://ABCDEFGHIJKLMNOPQRST.supabase.co/ '), PROJECT);
  for (const value of [
    'http://abcdefghijklmnopqrst.supabase.co',
    'https://abcdefghijklmnopqrst.supabase.co/rest/v1/',
    'https://abcdefghijklmnopqrst.supabase.co:8443',
    'https://abcdefghijklmnopqrst.supabase.co.evil.com',
    'https://evil.com/abcdefghijklmnopqrst.supabase.co',
    'https://db.example.com',
    'https://a.b.supabase.co',
    42,
  ]) {
    assert.equal(cleanSupabaseUrl(value), null, String(value));
  }
});

test('table names: comma-separated, letters, digits and _ only, at most 20', () => {
  assert.deepEqual(cleanTableNames(' customers, orders ,customers,, '), ['customers', 'orders']);
  const twenty = Array.from({ length: 20 }, (_, i) => `t${i}`).join(',');
  assert.equal(cleanTableNames(twenty).length, 20);
  for (const value of ['', ' , ', `${twenty},t20`, 'customers;drop', 'my table', 'orders?select=*', '../auth', 42]) {
    assert.equal(cleanTableNames(value), null, String(value));
  }
});

test('a table that returns a row is critical; [] and permission denied are not findings', async () => {
  const fake = fakeSupabase({
    customers: [200, [{ id: 1, email: 'someone@example.com' }]],
    orders: [200, []],
    payments: [401, { code: '42501', message: 'permission denied for table payments' }],
  });
  try {
    const findings = await supabaseFindings({ url: PROJECT, key: PUBLISHABLE, tables: ['customers', 'orders', 'payments'] });
    assert.deepEqual(findings, [
      {
        check_type: 'supabase',
        severity: 'critical',
        title: 'Table customers is readable with the public key',
        details: { table: 'customers' },
      },
    ]);
    assert.equal(JSON.stringify(findings).includes('someone@example.com'), false, 'row content is never kept');
    const call = fake.calls.find((c) => c.url.includes('/customers'));
    assert.equal(call.url, `${PROJECT}/rest/v1/customers?select=*&limit=1`);
    assert.equal(call.options.redirect, 'error');
    assert.equal(call.options.headers.apikey, PUBLISHABLE);
    assert.equal(call.options.headers.authorization, undefined, 'a publishable key is not sent as a bearer token');
    // One shared time limit for every table, so the whole check ends within 15 s.
    assert.ok(call.options.signal instanceof AbortSignal);
    assert.ok(fake.calls.every((c) => c.options.signal === call.options.signal), 'one signal for all tables');
  } finally {
    fake.restore();
  }
});

test('one table failing for another reason still keeps the open table, and a bare 404 is not "not found"', async () => {
  const fake = fakeSupabase({ customers: [200, [{ id: 1 }]], big_view: [500, { message: 'boom' }], odd: [404, {}] });
  try {
    await assert.rejects(supabaseFindings({ url: PROJECT, key: PUBLISHABLE, tables: ['customers', 'big_view'] }), (err) => {
      assert.equal(err.userMessage, 'Supabase answered HTTP 500 for table big_view');
      assert.deepEqual(err.findings.map((f) => f.details.table), ['customers']);
      return true;
    });
    await assert.rejects(supabaseFindings({ url: PROJECT, key: PUBLISHABLE, tables: ['odd'] }), {
      userMessage: 'Supabase answered HTTP 404 for table odd',
    });
  } finally {
    fake.restore();
  }
});

test('timeouts and network errors get a plain reason', async () => {
  const fake = mock.method(globalThis, 'fetch', async () => {
    throw new DOMException('The operation timed out.', 'TimeoutError');
  });
  try {
    const err = await supabaseFindings({ url: PROJECT, key: PUBLISHABLE, tables: ['customers'] }).catch((e) => e);
    assert.equal(
      supabaseFailureReason(err, PROJECT),
      'Could not check the Supabase project abcdefghijklmnopqrst.supabase.co: it took longer than 15 seconds.',
    );
  } finally {
    fake.mock.restore();
  }
  const dns = new TypeError('fetch failed', { cause: { code: 'ENOTFOUND' } });
  assert.match(supabaseFailureReason(dns, PROJECT), /abcdefghijklmnopqrst\.supabase\.co was not found in DNS\.$/);
  const redirect = new TypeError('fetch failed', { cause: new Error('unexpected redirect') });
  assert.match(supabaseFailureReason(redirect, PROJECT), /the request failed \(unexpected redirect\)\.$/);
});

test('a legacy anon key is also sent as a bearer token', async () => {
  const key = jwt('anon');
  const fake = fakeSupabase({ customers: [200, []] });
  try {
    assert.deepEqual(await supabaseFindings({ url: PROJECT, key, tables: ['customers'] }), []);
    assert.equal(fake.calls[0].options.headers.authorization, `Bearer ${key}`);
  } finally {
    fake.restore();
  }
});

test('a table that is not found fails the check by name, and the other findings ride along', async () => {
  const fake = fakeSupabase({ customers: [200, [{ id: 1 }]] });
  try {
    await assert.rejects(supabaseFindings({ url: PROJECT, key: PUBLISHABLE, tables: ['customers', 'custmers'] }), (err) => {
      assert.match(err.userMessage, /^table custmers not found in the project's API/);
      assert.deepEqual(err.findings.map((f) => f.details.table), ['customers']);
      return true;
    });
  } finally {
    fake.restore();
  }
});

test('a refused key fails the check with a reason', async () => {
  const fake = fakeSupabase({ customers: [401, { message: 'Invalid API key' }] });
  try {
    await assert.rejects(supabaseFindings({ url: PROJECT, key: PUBLISHABLE, tables: ['customers'] }), /Supabase refused the key/);
  } finally {
    fake.restore();
  }
});

test('only the start of an answer is read: an endless row still ends the probe', async () => {
  let cancelled = false;
  const endless = new ReadableStream({
    start(controller) {
      controller.enqueue(new TextEncoder().encode('[{"blob":"'));
    },
    pull(controller) {
      controller.enqueue(new TextEncoder().encode('x'.repeat(1024)));
    },
    cancel() {
      cancelled = true;
    },
  });
  const fake = mock.method(globalThis, 'fetch', async () => new Response(endless, { status: 200 }));
  try {
    const findings = await supabaseFindings({ url: PROJECT, key: PUBLISHABLE, tables: ['customers'] });
    assert.equal(findings.length, 1);
    assert.equal(cancelled, true, 'the rest of the answer was dropped');
  } finally {
    fake.mock.restore();
  }
});

test('a secret key or another host saved by hand is never used', async () => {
  const fake = fakeSupabase({});
  try {
    await assert.rejects(supabaseFindings({ url: PROJECT, key: SECRET, tables: ['customers'] }), /not a public Supabase key/);
    await assert.rejects(
      supabaseFindings({ url: 'https://evil.example.com', key: PUBLISHABLE, tables: ['customers'] }),
      /not a supabase\.co address/,
    );
    assert.equal(fake.calls.length, 0, 'nothing was sent');
  } finally {
    fake.restore();
  }
});

test('adding an app with Supabase saves the URL and tables, and never sends the key back', async () => {
  const res = await post('/', alice.cookie, withSupabase(' customers, orders '));
  assert.equal(res.status, 201);
  const { app: created } = await res.json();
  assert.equal(created.supabase_url, PROJECT);
  assert.deepEqual(created.supabase_tables, ['customers', 'orders']);
  assert.equal(JSON.stringify(created).includes(PUBLISHABLE), false, 'the key is not in the answer');
  const { rows } = await pool.query('select supabase_anon_key from apps where id = $1', [created.id]);
  assert.equal(rows[0].supabase_anon_key, PUBLISHABLE);
});

test('adding an app with a secret key, or half the Supabase fields, is refused and saves nothing', async () => {
  const bob = await newUser('bob');
  for (const key of [SECRET, jwt('service_role')]) {
    const res = await post('/', bob.cookie, appBody({ supabase_url: PROJECT, supabase_key: key, supabase_tables: 'customers' }));
    assert.equal(res.status, 400);
    assert.match((await res.json()).error, /secret Supabase key .* never takes it/);
  }
  for (const supabase of [
    { supabase_url: PROJECT },
    { supabase_url: PROJECT, supabase_key: PUBLISHABLE },
    { supabase_key: PUBLISHABLE, supabase_tables: 'customers' },
    { supabase_url: PROJECT, supabase_key: 'not-a-key', supabase_tables: 'customers' },
  ]) {
    const res = await post('/', bob.cookie, appBody(supabase));
    assert.equal(res.status, 400, JSON.stringify(supabase));
  }
  const { rowCount } = await pool.query('select 1 from apps where user_id = $1', [bob.id]);
  assert.equal(rowCount, 0);
});

test('scan: without the tick the Supabase check is not run, and the scan says so', async () => {
  const carol = await newUser('carol');
  const { app: created } = await (await post('/', carol.cookie, withSupabase())).json();
  const fake = fakeSupabase({ customers: [200, [{ id: 1 }]] });
  try {
    const result = await (await post(`/${created.id}/scans`, carol.cookie, {})).json();
    assert.equal(result.checks.supabase, 'not_run');
    assert.match(result.scan.error, /Supabase check not run: tick "I confirm this app is mine"/);
    assert.equal(fake.calls.length, 0, 'Supabase was not called');
  } finally {
    fake.restore();
  }
});

test('scan: with the tick, a readable table is saved as a critical finding with its name only', async () => {
  const dave = await newUser('dave');
  const { app: created } = await (await post('/', dave.cookie, withSupabase('customers, orders'))).json();
  const fake = fakeSupabase({ customers: [200, [{ id: 1, email: 'someone@example.com' }]], orders: [200, []] });
  // Keeps the secrets check off the network (it fails loudly without a token).
  const saved = process.env.GITHUB_TOKEN;
  delete process.env.GITHUB_TOKEN;
  try {
    const result = await (await post(`/${created.id}/scans`, dave.cookie, { confirm_repo: true })).json();
    assert.equal(result.checks.supabase, 'done');
    const { rows } = await pool.query(
      `select severity, title, details from findings where scan_id = $1 and check_type = 'supabase'`,
      [result.scan.id],
    );
    assert.deepEqual(rows, [
      { severity: 'critical', title: 'Table customers is readable with the public key', details: { table: 'customers' } },
    ]);
  } finally {
    fake.restore();
    if (saved !== undefined) process.env.GITHUB_TOKEN = saved;
  }
});

test('scan: a wrong table name fails the check by name, and the readable table is still saved', async () => {
  const erin = await newUser('erin');
  const { app: created } = await (await post('/', erin.cookie, withSupabase('customers, nope'))).json();
  const fake = fakeSupabase({ customers: [200, [{ id: 1 }]] });
  const saved = process.env.GITHUB_TOKEN;
  delete process.env.GITHUB_TOKEN;
  try {
    const result = await (await post(`/${created.id}/scans`, erin.cookie, { confirm_repo: true })).json();
    assert.equal(result.checks.supabase, 'failed');
    assert.match(
      result.scan.error,
      /Could not check the Supabase project abcdefghijklmnopqrst\.supabase\.co: table nope not found/,
    );
    assert.deepEqual(
      result.findings.filter((f) => f.check_type === 'supabase').map((f) => f.details.table),
      ['customers'],
    );
  } finally {
    fake.restore();
    if (saved !== undefined) process.env.GITHUB_TOKEN = saved;
  }
});
