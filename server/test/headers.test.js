import { after, before, mock, test } from 'node:test';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import http from 'node:http';
import https from 'node:https';
import { createServer } from 'node:net';
import { setTimeout as sleep } from 'node:timers/promises';
import { app } from '../src/app.js';
import { fetchHeaders, headerFindings, isPrivateAddress } from '../src/checks/headers.js';
import { pool } from '../src/db/pool.js';

// Check 2 (security headers): the pure header rules, the private-network guard,
// and the scan route (both checks, and the repo confirmation the secrets check needs).
// No test needs the internet: real sites are checked by hand.
const server = app.listen(0);
await new Promise((resolve) => server.once('listening', resolve));
const base = `http://localhost:${server.address().port}`;

const run = randomUUID().slice(0, 8);

after(async () => {
  // Deleting the users deletes their apps, scans and findings (on delete cascade).
  await pool.query('delete from users where email like $1', [`test-scan-${run}%`]);
  server.close();
  await pool.end();
});

// Sign up a fresh user; returns their id and "token=..." cookie.
let ipCounter = 0;
async function newUser(name) {
  const res = await fetch(`${base}/api/auth/signup`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', 'x-forwarded-for': `192.0.2.${++ipCounter}` },
    body: JSON.stringify({ email: `test-scan-${run}-${name}@example.com`, password: 'correct horse battery' }),
  });
  assert.equal(res.status, 201);
  const { user } = await res.json();
  const cookie = res.headers.getSetCookie().find((c) => c.startsWith('token=')).split(';')[0];
  return { id: user.id, cookie };
}

// An app row inserted straight into the database. "localhost." (trailing dot) passes the
// URL rules but resolves to 127.0.0.1 / ::1 without internet, so it stands in for any
// public-looking host name that points at a private address: only the DNS guard stops it.
async function appFor(user, liveUrl = 'https://localhost./') {
  const { rows } = await pool.query(
    `insert into apps (user_id, repo_url, live_url) values ($1, 'https://github.com/a/b', $2) returning id`,
    [user.id, liveUrl],
  );
  return rows[0].id;
}

// Start a scan; body is the optional JSON body ({ confirm_repo }).
const scan = (appId, cookie, body) =>
  fetch(`${base}/api/apps/${appId}/scans`, {
    method: 'POST',
    headers: { ...(cookie && { cookie }), ...(body && { 'content-type': 'application/json' }) },
    body: body && JSON.stringify(body),
  });

let alice;
let bob;
before(async () => {
  alice = await newUser('alice');
  bob = await newUser('bob');
});

test('a page with no security headers gets one finding per missing header', () => {
  const findings = headerFindings({});
  assert.deepEqual(findings.map((f) => f.details.header).sort(), [
    'content-security-policy',
    'permissions-policy',
    'referrer-policy',
    'strict-transport-security',
    'x-content-type-options',
    'x-frame-options',
  ]);
  assert.ok(findings.every((f) => f.check_type === 'headers' && f.title));
  assert.equal(findings.find((f) => f.details.header === 'content-security-policy').severity, 'high');
});

test('a well-configured page gets no findings', () => {
  const findings = headerFindings({
    'content-security-policy': "default-src 'self'; frame-ancestors 'none'",
    'strict-transport-security': 'max-age=63072000; includeSubDomains',
    'x-content-type-options': 'nosniff',
    'referrer-policy': 'strict-origin-when-cross-origin',
    'permissions-policy': 'camera=()',
  });
  assert.deepEqual(findings, [], 'CSP frame-ancestors counts as framing protection');
});

test('valid but unusual forms are not flagged: quoted HSTS max-age, nosniff sent twice', () => {
  const findings = headerFindings({
    'content-security-policy': "default-src 'self'; frame-ancestors 'none'",
    'strict-transport-security': 'max-age="31536000"',
    'x-content-type-options': 'nosniff, nosniff',
    'referrer-policy': 'no-referrer',
    'permissions-policy': 'camera=()',
  });
  assert.deepEqual(findings, []);
});

test('weak values are findings too: short HSTS, wrong nosniff, X-Powered-By', () => {
  const findings = headerFindings({
    'content-security-policy': "default-src 'self'",
    'x-frame-options': 'DENY',
    'strict-transport-security': 'max-age=3600',
    'x-content-type-options': 'sniff',
    'referrer-policy': 'no-referrer',
    'permissions-policy': 'camera=()',
    'x-powered-by': 'Express',
  });
  assert.deepEqual(findings.map((f) => [f.details.header, f.details.value]), [
    ['strict-transport-security', 'max-age=3600'],
    ['x-content-type-options', 'sniff'],
    ['x-powered-by', 'Express'],
  ]);
});

test('the private-network guard covers loopback, private, metadata and mapped addresses', () => {
  for (const ip of ['127.0.0.1', '10.1.2.3', '172.20.0.1', '192.168.1.1', '169.254.169.254', '::1', 'fd00::1', '::ffff:127.0.0.1', '::7f00:1', '::ffff:0:7f00:1', '64:ff9b:1::a00:1', '2002:7f00:1::']) {
    assert.equal(isPrivateAddress(ip), true, ip);
  }
  for (const ip of ['8.8.8.8', '76.76.21.21', '2606:4700::1111']) {
    assert.equal(isPrivateAddress(ip), false, ip);
  }
});

test('fetchHeaders refuses private targets and plain http before sending anything', async () => {
  await assert.rejects(fetchHeaders('https://localhost./'), { code: 'PRIVATE_ADDRESS' });
  await assert.rejects(fetchHeaders('https://localhost/'), /without a domain name/);
  await assert.rejects(fetchHeaders('https://127.0.0.1/'), /private network/);
  await assert.rejects(fetchHeaders('https://[::1]/'), /private network/);
  await assert.rejects(fetchHeaders('http://example.com/'), /non-https/);
  await assert.rejects(fetchHeaders('https://some-internal-name/'), /without a domain name/);
});

test('a site that answers 101 Switching Protocols fails the check instead of hanging it', async () => {
  // A check that never ends would keep its scan's place (MAX_SCANS_IN_FLIGHT in routes/apps.js)
  // until the server restarts, and three of those would refuse every scan.
  const site = createServer((socket) => {
    socket.on('error', () => {}); // the check drops the connection
    socket.once('data', () =>
      socket.write('HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n'),
    );
  });
  await new Promise((resolve) => site.listen(0, '127.0.0.1', resolve));
  // The check's own request, sent to the local site instead.
  const fake = mock.method(https, 'request', (_url, options, onResponse) =>
    http.request(`http://127.0.0.1:${site.address().port}/`, { ...options, lookup: undefined }, onResponse),
  );
  try {
    const stillWaiting = sleep(2000, 'still waiting', { ref: false });
    const answer = await Promise.race([fetchHeaders('https://their-app.example.com/').catch((err) => err), stillWaiting]);
    assert.equal(answer.userMessage, 'it did not answer with a web page', `got: ${answer}`);
  } finally {
    fake.mock.restore();
    site.close();
  }
});

test('scanning needs a login, and only the owner can scan an app', async () => {
  const appId = await appFor(alice);
  assert.equal((await scan(appId)).status, 401);
  assert.equal((await scan(appId, bob.cookie)).status, 404, "Bob cannot scan Alice's app");
  const { rowCount } = await pool.query('select 1 from scans where app_id = $1', [appId]);
  assert.equal(rowCount, 0, 'no scan row was created');
});

test('an unreachable or private target saves a failed scan with the reason', async () => {
  const appId = await appFor(alice);
  const res = await scan(appId, alice.cookie);
  assert.equal(res.status, 201);
  const body = await res.json();
  assert.equal(body.scan.status, 'failed');
  assert.match(body.scan.error, /private network address/);
  assert.deepEqual(body.findings, []);
  // Card 6: a failed check means no score, even with no findings (strict: undefined fails too).
  assert.equal(body.scan.score, null);

  const { rows } = await pool.query('select status, error, score, finished_at from scans where id = $1', [body.scan.id]);
  assert.equal(rows[0].status, 'failed');
  assert.equal(rows[0].score, null, 'no score stored');
  assert.ok(rows[0].finished_at, 'the scan is finished, not left running');
});

test('without "I confirm this app is mine" the secrets check is refused, and the scan says so', async () => {
  const appId = await appFor(alice);
  // No body, and a string "true" instead of true: neither counts as a confirmation.
  for (const body of [undefined, { confirm_repo: 'true' }]) {
    const res = await scan(appId, alice.cookie, body);
    assert.equal(res.status, 201);
    const result = await res.json();
    assert.deepEqual(result.checks, { headers: 'failed', secrets: 'not_run', supabase: 'skipped' });
    assert.equal(result.scan.repo_confirmed, false);
    assert.match(result.scan.error, /Secrets check not run: tick "I confirm this app is mine"/);
    const { rows } = await pool.query('select repo_confirmed from scans where id = $1', [result.scan.id]);
    assert.equal(rows[0].repo_confirmed, false, 'stored with the scan');
  }
});

test('with the confirmation, the choice is stored and the secrets check runs (here: no token, so it fails loudly)', async () => {
  const appId = await appFor(alice);
  // The app runs in this process, so removing the token here keeps the test off the network.
  const saved = process.env.GITHUB_TOKEN;
  delete process.env.GITHUB_TOKEN;
  try {
    const res = await scan(appId, alice.cookie, { confirm_repo: true });
    assert.equal(res.status, 201);
    const result = await res.json();
    assert.deepEqual(result.checks, { headers: 'failed', secrets: 'failed', supabase: 'skipped' });
    assert.equal(result.scan.repo_confirmed, true);
    assert.match(result.scan.error, /Could not read the GitHub repo a\/b: the server is missing its GitHub token\./);
    const { rows } = await pool.query('select repo_confirmed from scans where id = $1', [result.scan.id]);
    assert.equal(rows[0].repo_confirmed, true, 'stored with the scan');
  } finally {
    if (saved !== undefined) process.env.GITHUB_TOKEN = saved;
  }
});

test('an account can run 10 scans per 15 minutes', async () => {
  const carol = await newUser('carol');
  const appId = await appFor(carol);
  for (let i = 0; i < 10; i++) assert.equal((await scan(appId, carol.cookie)).status, 201);
  assert.equal((await scan(appId, carol.cookie)).status, 429);
});
