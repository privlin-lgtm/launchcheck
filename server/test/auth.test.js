import { after, test } from 'node:test';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import jwt from 'jsonwebtoken';
import { app } from '../src/app.js';
import { pool } from '../src/db/pool.js';
// Auth flow against the real app and a real database, like health.test.js.
// Needs DATABASE_URL (a local database, never production) and JWT_SECRET in server/.env.
const server = app.listen(0);
await new Promise((resolve) => server.once('listening', resolve));
const base = `http://localhost:${server.address().port}`;

// Unique emails per run, so reruns never collide; all are deleted at the end.
const run = randomUUID().slice(0, 8);
const email = `test-${run}@example.com`;
const password = 'correct horse battery';

after(async () => {
  await pool.query('delete from users where email like $1', [`test-${run}%`]);
  server.close();
  await pool.end();
});

// A made-up client IP. With trust proxy set, X-Forwarded-For decides req.ip, so giving
// each test its own IP keeps the per-IP limit from leaking between tests.
let ipCounter = 0;
const newIp = () => `203.0.113.${++ipCounter}`;

// POST JSON to the API, from the given (made-up) client IP. `forwarded` sets the
// Forwarded header that Vercel adds live.
function post(path, body, { ip = newIp(), cookie, forwarded } = {}) {
  const headers = { 'content-type': 'application/json', 'x-forwarded-for': ip };
  if (cookie) headers.cookie = cookie;
  if (forwarded) headers.forwarded = forwarded;
  return fetch(`${base}${path}`, { method: 'POST', headers, body: JSON.stringify(body) });
}

// GET /api/auth/me with the given Cookie header and return the parsed body.
async function me(cookie) {
  const res = await fetch(`${base}/api/auth/me`, { headers: cookie ? { cookie } : {} });
  assert.equal(res.status, 200);
  return res.json();
}

// The full Set-Cookie line for the token, and the "token=..." part to send back.
const setCookieLine = (res) => res.headers.getSetCookie().find((c) => c.startsWith('token='));
const tokenCookie = (res) => setCookieLine(res)?.split(';')[0];

let userId;

test('sign-up creates the account and sets a locked-down cookie', async () => {
  const res = await post('/api/auth/signup', { email: `  TEST-${run}@Example.com `, password });
  assert.equal(res.status, 201);
  const { user } = await res.json();
  userId = user.id;
  assert.equal(user.email, email, 'email is trimmed and lowercased');
  assert.equal(user.password_hash, undefined, 'the hash never leaves the server');

  const cookie = setCookieLine(res);
  assert.match(cookie, /HttpOnly/);
  assert.match(cookie, /Secure/);
  assert.match(cookie, /SameSite=Strict/);
  assert.match(cookie, /Path=\/api/);
});

test('sign-up with an existing email returns 409', async () => {
  const res = await post('/api/auth/signup', { email, password });
  assert.equal(res.status, 409);
});

test('sign-up rejects a bad email and a short password', async () => {
  assert.equal((await post('/api/auth/signup', { email: 'not-an-email', password })).status, 400);
  assert.equal(
    (await post('/api/auth/signup', { email: `test-${run}-b@example.com`, password: 'short' })).status,
    400,
  );
});

test('wrong password and unknown email get the same 401 answer', async () => {
  const wrong = await post('/api/auth/login', { email, password: 'wrong password' });
  const unknown = await post('/api/auth/login', { email: `test-${run}-nobody@example.com`, password });
  assert.equal(wrong.status, 401);
  assert.equal(unknown.status, 401);
  assert.deepEqual(await wrong.json(), await unknown.json());
  assert.equal(tokenCookie(wrong), undefined, 'no cookie on failure');
});

test('log-in, then /me returns the user; log-out clears the cookie on the same path', async () => {
  const login = await post('/api/auth/login', { email: email.toUpperCase(), password });
  assert.equal(login.status, 200);
  const cookie = tokenCookie(login);
  assert.equal((await me(cookie)).user.email, email);

  const logout = await post('/api/auth/logout', {}, { cookie });
  assert.equal(logout.status, 204);
  const cleared = setCookieLine(logout);
  assert.match(cleared, /Expires=Thu, 01 Jan 1970/);
  assert.match(cleared, /Path=\/api/, 'a different path would leave the real cookie in place');
});

test('/me answers user null without a token or with a bad one', async () => {
  const secret = process.env.JWT_SECRET;
  const valid = jwt.sign({ sub: userId }, secret, { algorithm: 'HS256', expiresIn: '1h' });
  assert.equal((await me(`token=${valid}`)).user.id, userId, 'control: a valid token works');

  // Same signature, payload swapped for another user id.
  const [header, , signature] = valid.split('.');
  const otherPayload = Buffer.from(JSON.stringify({ sub: randomUUID() })).toString('base64url');
  const tampered = `${header}.${otherPayload}.${signature}`;
  const wrongKey = jwt.sign({ sub: userId }, 'x'.repeat(32) + 'wrong', { algorithm: 'HS256' });
  const algNone = jwt.sign({ sub: userId }, null, { algorithm: 'none' });
  const expired = jwt.sign({ sub: userId }, secret, { algorithm: 'HS256', expiresIn: -1 });

  assert.deepEqual(await me(), { user: null }, 'no cookie');
  for (const [name, token] of Object.entries({ tampered, wrongKey, algNone, expired })) {
    assert.deepEqual(await me(`token=${token}`), { user: null }, name);
  }
});

test('after 5 failed log-ins an account is locked for everyone, even with the right password', async () => {
  const target = `test-${run}-target@example.com`;
  assert.equal((await post('/api/auth/signup', { email: target, password })).status, 201);
  // A successful log-in does not count towards the limit.
  assert.equal((await post('/api/auth/login', { email: target, password })).status, 200);

  // Five wrong passwords, from five different IPs, with the email written differently:
  // all count against the same account.
  const variants = [target, target.toUpperCase(), ` ${target} `, target, target];
  for (const variant of variants) {
    const res = await post('/api/auth/login', { email: variant, password: 'wrong password!' });
    assert.equal(res.status, 401);
  }
  // The documented trade-off: the owner is locked out too, for 15 minutes.
  assert.equal((await post('/api/auth/login', { email: target, password })).status, 429);
});

test('an email padded past 254 characters still counts towards the per-account limit', async () => {
  const target = `test-${run}-padded@example.com`;
  const padded = target + ' '.repeat(300);
  assert.equal((await post('/api/auth/signup', { email: target, password })).status, 201);
  // The padding is trimmed, so it reaches the real account: the right password logs in.
  assert.equal((await post('/api/auth/login', { email: padded, password })).status, 200);

  for (let i = 0; i < 5; i++) {
    const res = await post('/api/auth/login', { email: padded, password: 'wrong password!' });
    assert.equal(res.status, 401);
  }
  const sixth = await post('/api/auth/login', { email: padded, password: 'wrong password!' });
  assert.equal(sixth.status, 429);
  // The count is the account's own, so the plain email is locked too.
  assert.equal((await post('/api/auth/login', { email: target, password })).status, 429);
});

test('an email with a null character is refused, not a server error', async () => {
  const bad = `test-${run}-null@example.com\u0000`;
  assert.equal((await post('/api/auth/login', { email: bad, password })).status, 401);
  assert.equal((await post('/api/auth/signup', { email: bad, password })).status, 400);
});

test('tabs, newlines and capitals around an email count against the same account', async () => {
  const target = `test-${run}-spacing@example.com`;
  assert.equal((await post('/api/auth/signup', { email: target, password })).status, 201);

  // Five failures, each written differently. All five must count for the sixth to be blocked.
  const variants = [
    `\t${target}\t`,
    `${target}\n`,
    target.toUpperCase(),
    '\t'.repeat(300) + target,
    target + '\n'.repeat(300),
  ];
  for (const variant of variants) {
    const res = await post('/api/auth/login', { email: variant, password: 'wrong password!' });
    assert.equal(res.status, 401);
  }
  const sixth = await post('/api/auth/login', { email: target, password: 'wrong password!' });
  assert.equal(sixth.status, 429);
});

test('the 21st sign-up or log-in request from one IP within 15 minutes is blocked', async () => {
  const ip = newIp();
  for (let i = 0; i < 20; i++) {
    const res = await post('/api/auth/signup', { email: 'not-an-email', password }, { ip });
    assert.equal(res.status, 400);
  }
  const blocked = await post('/api/auth/login', { email, password }, { ip });
  assert.equal(blocked.status, 429);
  assert.ok((await blocked.json()).error, 'the client gets a readable message');
});

test('the per-IP limit counts by the Forwarded header, so a new X-Forwarded-For does not reset it', async () => {
  const forwarded = 'for=198.51.100.60;proto=https';
  // 20 requests from one visitor, each with a different (faked) X-Forwarded-For.
  for (let i = 0; i < 20; i++) {
    const res = await post('/api/auth/signup', { email: 'not-an-email', password }, { forwarded });
    assert.equal(res.status, 400);
  }
  assert.equal((await post('/api/auth/login', { email, password }, { forwarded })).status, 429);
  // A different visitor behind the same proxy address still gets in.
  const other = await post('/api/auth/signup', { email: 'not-an-email', password }, { forwarded: 'for=198.51.100.61' });
  assert.equal(other.status, 400);
});
