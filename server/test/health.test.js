import { after, test } from 'node:test';
import assert from 'node:assert/strict';
import { app } from '../src/app.js';
import { pool } from '../src/db/pool.js';

// Start the real app on a random free port and call it over HTTP.
// Needs a reachable database (DATABASE_URL) and JWT_SECRET, like the app itself.
// Point DATABASE_URL at a local database, never production: other tests write rows.
const server = app.listen(0);
await new Promise((resolve) => server.once('listening', resolve));
const base = `http://localhost:${server.address().port}`;

after(async () => {
  server.close();
  await pool.end();
});

test('GET /api/health reports API and database ok, with security headers', async () => {
  const res = await fetch(`${base}/api/health`);
  assert.equal(res.status, 200);
  assert.deepEqual(await res.json(), { api: 'ok', db: 'ok' });
  assert.ok(res.headers.get('content-security-policy'), 'helmet sets a CSP header');
  assert.equal(res.headers.get('x-powered-by'), null, 'Express banner is hidden');
});

test('unknown API route returns a JSON 404', async () => {
  const res = await fetch(`${base}/api/nope`);
  assert.equal(res.status, 404);
  assert.deepEqual(await res.json(), { error: 'Not found' });
});

test('invalid JSON body returns 400, not 500', async () => {
  const res = await fetch(`${base}/api/health`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: '{bad json',
  });
  assert.equal(res.status, 400);
});
