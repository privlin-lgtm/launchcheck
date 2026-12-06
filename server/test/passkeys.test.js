import { after, test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, randomBytes, randomUUID, sign } from 'node:crypto';
import { SettingsService } from '@simplewebauthn/server';
import { isoCBOR } from '@simplewebauthn/server/helpers';
import { app } from '../src/app.js';
import { pool } from '../src/db/pool.js';
import { relyingPartyProblem } from '../src/routes/passkeys.js';
// Passkey routes against the real app and a real database, like auth.test.js. No real
// authenticator: softPasskey() below signs the way a passkey does, with a Node key pair.
// Needs DATABASE_URL (a local database, never production), JWT_SECRET, WEBAUTHN_RP_ID and
// WEBAUTHN_ORIGIN (e.g. localhost and http://localhost:5174), and migration 004 applied.
const server = app.listen(0);
await new Promise((resolve) => server.once('listening', resolve));
const base = `http://localhost:${server.address().port}`;
const rpID = process.env.WEBAUTHN_RP_ID;
const origin = process.env.WEBAUTHN_ORIGIN;

// Unique emails per run; deleting the users at the end also deletes their passkeys and
// register challenges. Log-in challenges have no user, so their ids are collected here.
const run = randomUUID().slice(0, 8);
const loginChallengeIds = [];
after(async () => {
  await pool.query('delete from users where email like $1', [`test-pk-${run}%`]);
  await pool.query('delete from passkey_challenges where id = any($1::uuid[])', [loginChallengeIds]);
  server.close();
  await pool.end();
});

// Each request from its own made-up IP, so the shared per-IP limit never trips (see auth.test.js).
let ipCounter = 0;
function call(method, path, { body, cookie } = {}) {
  const headers = { 'x-forwarded-for': `203.0.113.${++ipCounter}` };
  if (body !== undefined) headers['content-type'] = 'application/json';
  if (cookie) headers.cookie = cookie;
  return fetch(`${base}${path}`, { method, headers, body: body === undefined ? undefined : JSON.stringify(body) });
}
const cookieLine = (res, name) => res.headers.getSetCookie().find((c) => c.startsWith(`${name}=`));
const cookiePair = (res, name) => cookieLine(res, name)?.split(';')[0];
const both = (...cookies) => cookies.filter(Boolean).join('; ');
const PK = '/api/auth/passkey';

// Sign up a fresh user; returns { id, email, token } where token is the "token=..." cookie.
async function newUser(name) {
  const email = `test-pk-${run}-${name}@example.com`;
  const res = await call('POST', '/api/auth/signup', { body: { email, password: 'correct horse battery' } });
  assert.equal(res.status, 201);
  return { id: (await res.json()).user.id, email, token: cookiePair(res, 'token') };
}

// Ask for log-in options; returns { options, cookie } and remembers the row for clean-up.
async function loginOptions() {
  const res = await call('POST', `${PK}/login/options`);
  assert.equal(res.status, 200);
  const cookie = cookiePair(res, 'pk_challenge');
  loginChallengeIds.push(cookie.split('=')[1]);
  return { options: await res.json(), cookie };
}

// Ask for register options as a user; returns { options, cookie }.
async function registerOptions(user) {
  const res = await call('POST', `${PK}/register/options`, { cookie: user.token });
  assert.equal(res.status, 200);
  return { options: await res.json(), cookie: cookiePair(res, 'pk_challenge') };
}

// Store a placeholder passkey row straight in the database (no signing needed for list/delete).
async function fakePasskey(user, transports = null) {
  const id = `fake-${randomUUID()}`;
  await pool.query(
    'insert into passkeys (id, user_id, public_key, transports) values ($1, $2, $3, $4)',
    [id, user.id, Buffer.from([0]), transports],
  );
  return id;
}

// A challenge row that ran out a minute ago; returns its cookie.
async function expiredChallenge(purpose, userId = null) {
  const { rows } = await pool.query(
    `insert into passkey_challenges (challenge, purpose, user_id, expires_at)
     values ('old', $1, $2, now() - interval '1 minute') returning id`,
    [purpose, userId],
  );
  if (!userId) loginChallengeIds.push(rows[0].id);
  return `pk_challenge=${rows[0].id}`;
}
const challengeRows = async (cookie) =>
  (await pool.query('select 1 from passkey_challenges where id = $1', [cookie.split('=')[1]])).rowCount;

// A software passkey: an ES256 (P-256) key pair and a random credential ID. register() and
// login() build the same JSON that the browser's startRegistration() / startAuthentication()
// return, signed over the real challenge, origin and RP ID, so the server's checks all run.
const sha256 = (data) => createHash('sha256').update(data).digest();
const b64 = (bytes) => Buffer.from(bytes).toString('base64url');
function authenticatorData(flags, counter, attested = Buffer.alloc(0)) {
  const count = Buffer.alloc(4);
  count.writeUInt32BE(counter);
  return Buffer.concat([sha256(rpID), Buffer.from([flags]), count, attested]);
}
function softPasskey() {
  const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const { x, y } = publicKey.export({ format: 'jwk' });
  // COSE key: kty 2 (EC2), alg -7 (ES256), crv 1 (P-256), then the x and y coordinates.
  const coseKey = isoCBOR.encode(new Map([
    [1, 2], [3, -7], [-1, 1],
    [-2, new Uint8Array(Buffer.from(x, 'base64url'))],
    [-3, new Uint8Array(Buffer.from(y, 'base64url'))],
  ]));
  const rawId = randomBytes(32);
  const id = b64(rawId);
  return {
    id,
    register(challenge) {
      const clientDataJSON = Buffer.from(JSON.stringify({ type: 'webauthn.create', challenge, origin, crossOrigin: false }));
      const idLength = Buffer.alloc(2);
      idLength.writeUInt16BE(rawId.length);
      // Flags 0x5d: user present, user verified, backup eligible, backed up, attested data.
      const authData = authenticatorData(0x5d, 0, Buffer.concat([Buffer.alloc(16), idLength, rawId, coseKey]));
      const attestationObject = isoCBOR.encode(new Map([
        ['fmt', 'none'], ['attStmt', new Map()], ['authData', new Uint8Array(authData)],
      ]));
      return {
        id, rawId: id, type: 'public-key', clientExtensionResults: {},
        response: { clientDataJSON: b64(clientDataJSON), attestationObject: b64(attestationObject), transports: ['internal'] },
      };
    },
    login(challenge, counter, userId) {
      const clientDataJSON = Buffer.from(JSON.stringify({ type: 'webauthn.get', challenge, origin, crossOrigin: false }));
      // Flags 0x1d: user present, user verified, backup eligible, backed up.
      const authData = authenticatorData(0x1d, counter);
      const signature = sign('sha256', Buffer.concat([authData, sha256(clientDataJSON)]), privateKey);
      return {
        id, rawId: id, type: 'public-key', clientExtensionResults: {},
        response: {
          clientDataJSON: b64(clientDataJSON), authenticatorData: b64(authData),
          signature: b64(signature), userHandle: b64(Buffer.from(userId)),
        },
      };
    },
  };
}

const alice = await newUser('alice');
const bob = await newUser('bob');
const EXPIRED = 'The passkey request expired or was already used. Try again.';

test('log-in options return a challenge and set a locked-down challenge cookie', async () => {
  const res = await call('POST', `${PK}/login/options`);
  assert.equal(res.status, 200);
  const options = await res.json();
  assert.match(options.challenge, /^[A-Za-z0-9_-]{20,}$/);
  assert.equal(options.rpId, rpID, 'the RP ID comes from the env var');
  assert.equal(options.userVerification, 'preferred');
  assert.deepEqual(options.allowCredentials ?? [], [], 'discoverable: no credential list');

  const line = cookieLine(res, 'pk_challenge');
  assert.match(line, /HttpOnly/);
  assert.match(line, /Secure/);
  assert.match(line, /SameSite=Strict/);
  assert.match(line, /Path=\/api\/auth\/passkey(;|$)/);
  assert.match(line, /Max-Age=300/);
  const id = line.split(';')[0].split('=')[1];
  loginChallengeIds.push(id);
  const { rows } = await pool.query('select challenge, purpose, user_id from passkey_challenges where id = $1', [id]);
  assert.deepEqual(rows[0], { challenge: options.challenge, purpose: 'login', user_id: null });
});

test('register options, register verify, list and delete refuse without a login', async () => {
  for (const [method, path] of [
    ['POST', `${PK}/register/options`],
    ['POST', `${PK}/register/verify`],
    ['GET', PK],
    ['DELETE', `${PK}/anything`],
  ]) {
    const res = await call(method, path, method === 'POST' ? { body: {} } : {});
    assert.equal(res.status, 401, `${method} ${path}`);
  }
});

test('register options: discoverable, the email as name, existing passkeys excluded', async () => {
  const existing = await fakePasskey(alice, ['usb']);
  const res = await call('POST', `${PK}/register/options`, { cookie: alice.token });
  assert.equal(res.status, 200);
  const options = await res.json();
  assert.equal(options.rp.id, rpID);
  assert.equal(options.user.name, alice.email);
  assert.equal(Buffer.from(options.user.id, 'base64url').toString(), alice.id, 'user handle = the account uuid');
  assert.equal(options.attestation, 'none');
  assert.equal(options.authenticatorSelection.residentKey, 'required');
  assert.equal(options.authenticatorSelection.userVerification, 'preferred');
  assert.deepEqual(options.excludeCredentials.map((c) => [c.id, c.transports]), [[existing, ['usb']]]);

  const line = cookieLine(res, 'pk_challenge');
  assert.match(line, /HttpOnly/);
  assert.match(line, /SameSite=Strict/);
  const { rows } = await pool.query('select purpose, user_id from passkey_challenges where id = $1', [line.split(';')[0].split('=')[1]]);
  assert.deepEqual(rows[0], { purpose: 'register', user_id: alice.id });
  await pool.query('delete from passkeys where id = $1', [existing]);
});

test('verify refuses a missing, malformed or expired challenge', async () => {
  const noChallenge = await call('POST', `${PK}/login/verify`, { body: {} });
  assert.equal(noChallenge.status, 401);
  const generic = await noChallenge.json();
  assert.match(generic.error, /Passkey log-in failed/);

  const malformed = await call('POST', `${PK}/login/verify`, { body: {}, cookie: 'pk_challenge=not-a-uuid' });
  assert.equal(malformed.status, 401, 'a junk cookie is refused, not a 500');

  const expiredLogin = await expiredChallenge('login');
  const login = await call('POST', `${PK}/login/verify`, { body: {}, cookie: expiredLogin });
  assert.equal(login.status, 401);
  assert.deepEqual(await login.json(), generic);
  assert.equal(await challengeRows(expiredLogin), 0, 'the expired row is used up too');

  const register = await call('POST', `${PK}/register/verify`, { body: {}, cookie: alice.token });
  assert.equal(register.status, 400);
  assert.equal((await register.json()).error, EXPIRED);

  const expiredRegister = await expiredChallenge('register', alice.id);
  const late = await call('POST', `${PK}/register/verify`, { body: {}, cookie: both(alice.token, expiredRegister) });
  assert.equal((await late.json()).error, EXPIRED);
});

test('a challenge is used up by its first verify, pass or fail, and only fits its own purpose and user', async () => {
  // First verify gets past the challenge (the library then rejects the empty response)...
  const { cookie } = await registerOptions(alice);
  const first = await call('POST', `${PK}/register/verify`, { body: {}, cookie: both(alice.token, cookie) });
  assert.equal(first.status, 400);
  assert.match((await first.json()).error, /^Could not add the passkey: /);
  assert.equal(await challengeRows(cookie), 0, 'gone after a failed verify');
  // ...and the same cookie a second time does not.
  const again = await call('POST', `${PK}/register/verify`, { body: {}, cookie: both(alice.token, cookie) });
  assert.equal((await again.json()).error, EXPIRED);

  // A log-in challenge cannot add a passkey.
  const loginChallenge = (await loginOptions()).cookie;
  const wrongPurpose = await call('POST', `${PK}/register/verify`, { body: {}, cookie: both(alice.token, loginChallenge) });
  assert.equal((await wrongPurpose.json()).error, EXPIRED);

  // Bob's register challenge cannot add a passkey to Alice's account.
  const bobs = (await registerOptions(bob)).cookie;
  const wrongUser = await call('POST', `${PK}/register/verify`, { body: {}, cookie: both(alice.token, bobs) });
  assert.equal((await wrongUser.json()).error, EXPIRED);
});

test('log-in verify with an unknown credential gets the same 401 as no challenge', async () => {
  const generic = await (await call('POST', `${PK}/login/verify`, { body: {} })).json();
  const { cookie } = await loginOptions();
  const res = await call('POST', `${PK}/login/verify`, {
    body: { id: 'no-such-credential', rawId: 'no-such-credential', type: 'public-key', response: {} },
    cookie,
  });
  assert.equal(res.status, 401);
  assert.deepEqual(await res.json(), generic);
  assert.equal(cookiePair(res, 'token'), undefined, 'no login cookie on failure');
  assert.equal(await challengeRows(cookie), 0);

  // Postgres refuses a NUL byte in text, so this id must be turned away before the query.
  const nul = await loginOptions();
  const junk = await call('POST', `${PK}/login/verify`, { body: { id: 'a\u0000b', response: {} }, cookie: nul.cookie });
  assert.equal(junk.status, 401, 'a junk id is refused, not a 500');
  assert.deepEqual(await junk.json(), generic);
});

test('delete removes only the caller\'s own passkey; the list shows only the caller\'s', async () => {
  const alices = await fakePasskey(alice);
  const bobs = await fakePasskey(bob);

  const list = await (await call('GET', PK, { cookie: alice.token })).json();
  assert.deepEqual(list.passkeys.map((p) => p.id), [alices]);

  const notHers = await call('DELETE', `${PK}/${bobs}`, { cookie: alice.token });
  assert.equal(notHers.status, 404);
  assert.equal((await pool.query('select 1 from passkeys where id = $1', [bobs])).rowCount, 1, 'Bob\'s passkey is still there');

  const hers = await call('DELETE', `${PK}/${alices}`, { cookie: alice.token });
  assert.equal(hers.status, 204);
  assert.equal((await pool.query('select 1 from passkeys where id = $1', [alices])).rowCount, 0);
  await pool.query('delete from passkeys where id = $1', [bobs]);
});

test('a software passkey is added, then logs in with the same session as the password log-in', async () => {
  const passkey = softPasskey();

  // Add it to Alice's account.
  const reg = await registerOptions(alice);
  const added = await call('POST', `${PK}/register/verify`, {
    body: passkey.register(reg.options.challenge),
    cookie: both(alice.token, reg.cookie),
  });
  assert.equal(added.status, 201, JSON.stringify(await added.clone().json()));
  const stored = (await pool.query('select user_id, counter, transports, device_type, backed_up from passkeys where id = $1', [passkey.id])).rows[0];
  assert.deepEqual(stored, { user_id: alice.id, counter: '0', transports: ['internal'], device_type: 'multiDevice', backed_up: true });

  // Log in with it: no email, no password, no login cookie sent.
  const first = await loginOptions();
  const login = await call('POST', `${PK}/login/verify`, { body: passkey.login(first.options.challenge, 1, alice.id), cookie: first.cookie });
  assert.equal(login.status, 200);
  assert.deepEqual((await login.json()).user, { id: alice.id, email: alice.email });
  const session = cookieLine(login, 'token');
  for (const flag of [/HttpOnly/, /Secure/, /SameSite=Strict/, /Path=\/api(;|$)/, /Max-Age=604800/]) {
    assert.match(session, flag, 'same cookie flags as the password log-in');
  }
  const me = await (await call('GET', '/api/auth/me', { cookie: session.split(';')[0] })).json();
  assert.equal(me.user.id, alice.id);
  const used = (await pool.query('select counter, last_used_at from passkeys where id = $1', [passkey.id])).rows[0];
  assert.equal(used.counter, '1');
  assert.ok(used.last_used_at, 'last used is set');

  // The challenge was used up by the log-in that passed: a fresh, valid answer to it is refused.
  assert.equal(await challengeRows(first.cookie), 0, 'gone after a verify that passed');
  const reused = await call('POST', `${PK}/login/verify`, { body: passkey.login(first.options.challenge, 2, alice.id), cookie: first.cookie });
  assert.equal(reused.status, 401);

  // A register challenge cannot log in, even with a valid signature over it.
  const forRegister = await registerOptions(alice);
  const wrongPurpose = await call('POST', `${PK}/login/verify`, { body: passkey.login(forRegister.options.challenge, 2, alice.id), cookie: forRegister.cookie });
  assert.equal(wrongPurpose.status, 401);
  assert.match((await wrongPurpose.json()).error, /Passkey log-in failed/);

  // A credential that is already stored cannot be added again, on any account.
  const bobs = await registerOptions(bob);
  const duplicate = await call('POST', `${PK}/register/verify`, { body: passkey.register(bobs.options.challenge), cookie: both(bob.token, bobs.cookie) });
  assert.equal(duplicate.status, 409);

  // The same signed answer cannot be replayed against a new challenge.
  const replay = await loginOptions();
  const replayed = await call('POST', `${PK}/login/verify`, { body: passkey.login(first.options.challenge, 1, alice.id), cookie: replay.cookie });
  assert.equal(replayed.status, 401);

  // A counter that did not go up (a cloned key) is refused, which proves the counter was saved.
  const clone = await loginOptions();
  const cloned = await call('POST', `${PK}/login/verify`, { body: passkey.login(clone.options.challenge, 1, alice.id), cookie: clone.cookie });
  assert.equal(cloned.status, 401);

  // A user handle that is not the passkey owner's is refused, even with a valid signature.
  const other = await loginOptions();
  const wrongHandle = await call('POST', `${PK}/login/verify`, { body: passkey.login(other.options.challenge, 2, bob.id), cookie: other.cookie });
  assert.equal(wrongHandle.status, 401);

  // The list shows when it was last used.
  const list = await (await call('GET', PK, { cookie: alice.token })).json();
  assert.equal(list.passkeys.length, 1);
  assert.ok(list.passkeys[0].last_used_at);
});

// With a trusted root set, the library fetches URLs named in certificates the caller sends.
test('no attestation roots are trusted, so adding a passkey never fetches a URL the caller chose', () => {
  for (const identifier of ['android-key', 'android-safetynet', 'apple', 'fido-u2f', 'packed', 'tpm']) {
    assert.equal(SettingsService.getRootCertificates({ identifier }).length, 0, identifier);
  }
});

test('relying-party settings: only a bare RP ID and an exact origin on that host are accepted', () => {
  assert.equal(relyingPartyProblem('localhost', 'http://localhost:5174'), null);
  assert.equal(relyingPartyProblem('launchcheck-kappa.vercel.app', 'https://launchcheck-kappa.vercel.app'), null);
  const bad = [
    [undefined, 'https://launchcheck-kappa.vercel.app'],
    ['https://launchcheck-kappa.vercel.app', 'https://launchcheck-kappa.vercel.app'],
    ['launchcheck-kappa.vercel.app', undefined],
    ['launchcheck-kappa.vercel.app', 'https://launchcheck-kappa.vercel.app/'],
    ['launchcheck-kappa.vercel.app', 'launchcheck-kappa.vercel.app'],
    ['launchcheck-kappa.vercel.app', 'https://launchcheck-api-rtk0.onrender.com'],
    ['example.com', 'http://example.com'],
  ];
  for (const [rp, o] of bad) assert.ok(relyingPartyProblem(rp, o), `${rp} / ${o} is refused`);
});
