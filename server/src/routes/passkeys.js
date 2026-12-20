import { Router } from 'express';
import {
  SettingsService,
  generateAuthenticationOptions,
  generateRegistrationOptions,
  verifyAuthenticationResponse,
  verifyRegistrationResponse,
} from '@simplewebauthn/server';
import { requireAuth } from '../auth.js';
import { pool } from '../db/pool.js';
import { ipLimiter, startSession } from './auth.js';

// Passkey sign-in: add, list and remove passkeys, and log in with one. Mounted at
// /api/auth/passkey. A passkey is an extra way into an existing account (no passkey-only
// sign-up), and a passkey log-in ends in the same session as the password log-in.
export const passkeyRouter = Router();

// What is wrong with the relying-party settings, or null if they are usable.
// The RP ID is the site the passkeys belong to; the browser refuses a passkey on any other
// host. The origin is the exact page address the browser reports when it signs.
export function relyingPartyProblem(rpID, origin) {
  if (!rpID) return 'WEBAUTHN_RP_ID is not set.';
  if (!origin) return 'WEBAUTHN_ORIGIN is not set.';
  if (!/^[a-z0-9-]+(\.[a-z0-9-]+)*$/.test(rpID)) {
    return 'WEBAUTHN_RP_ID must be a bare host name such as launchcheck-kappa.vercel.app (no https://, port or path).';
  }
  if (!URL.canParse(origin) || new URL(origin).origin !== origin) {
    return 'WEBAUTHN_ORIGIN must be exactly scheme://host[:port], such as https://launchcheck-kappa.vercel.app, with no path or trailing slash.';
  }
  const url = new URL(origin);
  if (url.hostname !== rpID && !url.hostname.endsWith(`.${rpID}`)) {
    return 'WEBAUTHN_ORIGIN must be on the WEBAUTHN_RP_ID host (or a subdomain of it).';
  }
  // Browsers allow passkeys on http only for localhost.
  if (url.protocol !== 'https:' && url.hostname !== 'localhost') {
    return 'WEBAUTHN_ORIGIN must use https (only localhost may use http).';
  }
  return null;
}

// Fail at startup, loudly, if the relying party is missing or malformed, like JWT_SECRET in auth.js.
// Both come only from these env vars, never from the Host or Origin request headers: live,
// requests reach Render through the Vercel rewrite, so Render sees its own onrender.com host.
const rpID = process.env.WEBAUTHN_RP_ID;
const origin = process.env.WEBAUTHN_ORIGIN;
const rpProblem = relyingPartyProblem(rpID, origin);
if (rpProblem) {
  throw new Error(
    `${rpProblem} Locally: add WEBAUTHN_RP_ID=localhost and WEBAUTHN_ORIGIN=http://localhost:5173 ` +
      '(the address Vite prints) to server/.env. On Render: check the service Environment (render.yaml sets both).',
  );
}

// We ask for no attestation (below), so trust no attestation roots. The library ships roots for
// these three formats. When a caller's certificates chain to one, it fetches the revocation URL
// they name, without checking that each signer is a CA, so a caller can choose that URL (SSRF).
for (const identifier of ['android-key', 'android-safetynet', 'apple']) {
  SettingsService.setRootCertificates({ identifier, certificates: [] });
}

// The challenge cookie holds only the id of a passkey_challenges row (a random uuid). It is
// not a JWT, so it can never pass as a login token; the purpose and the user live in the row.
// httpOnly, secure and sameSite strict for the same reasons as the login cookie (auth.js).
// path /api/auth/passkey: the browser sends it only to these routes.
const CHALLENGE_COOKIE = 'pk_challenge';
const CHALLENGE_MINUTES = 5;
const challengeCookie = {
  httpOnly: true,
  secure: true,
  sameSite: 'strict',
  path: '/api/auth/passkey',
  maxAge: CHALLENGE_MINUTES * 60 * 1000,
};
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

// Store a new challenge for 5 minutes (database clock) and put its row id in the cookie.
// Rows left behind by abandoned ceremonies are swept here, so the table stays small.
async function saveChallenge(res, challenge, purpose, userId = null) {
  await pool.query('delete from passkey_challenges where expires_at < now()');
  const { rows } = await pool.query(
    `insert into passkey_challenges (challenge, purpose, user_id, expires_at)
     values ($1, $2, $3, now() + $4::int * interval '1 minute') returning id`,
    [challenge, purpose, userId, CHALLENGE_MINUTES],
  );
  res.cookie(CHALLENGE_COOKIE, rows[0].id, challengeCookie);
}

// Use up the request's challenge and return it, or null if it is missing, expired, already
// used, for the other purpose or (when adding a passkey) another user's.
// The cookie is cleared and the row deleted before anything is checked, so a challenge is
// gone whether the verify passes or fails, and two racing requests cannot both use it.
async function takeChallenge(req, res, purpose, userId = null) {
  res.clearCookie(CHALLENGE_COOKIE, challengeCookie);
  const id = req.cookies?.[CHALLENGE_COOKIE];
  if (typeof id !== 'string' || !UUID.test(id)) return null;
  const { rows } = await pool.query(
    `delete from passkey_challenges where id = $1
     returning challenge, purpose, user_id, expires_at > now() as fresh`,
    [id],
  );
  const row = rows[0];
  if (!row || !row.fresh || row.purpose !== purpose || row.user_id !== userId) return null;
  return row.challenge;
}

// POST /api/auth/passkey/register/options  ->  200 options for the browser's
// startRegistration(), and the challenge cookie. Needs a login.
passkeyRouter.post('/register/options', requireAuth, async (req, res) => {
  const { rows: users } = await pool.query('select email from users where id = $1', [req.userId]);
  if (!users[0]) return res.status(401).json({ error: 'Not logged in' });
  const { rows: existing } = await pool.query(
    'select id, transports from passkeys where user_id = $1',
    [req.userId],
  );
  const options = await generateRegistrationOptions({
    rpName: 'LaunchCheck',
    rpID,
    // Shown in the browser's passkey picker, so the user can tell their accounts apart.
    userName: users[0].email,
    // The user handle saved on the authenticator: the account's uuid, stable and free of
    // personal data. The log-in checks it against the passkey's owner.
    userID: new TextEncoder().encode(req.userId),
    // No attestation: LaunchCheck does not restrict which authenticators may be used.
    attestationType: 'none',
    // The browser refuses to make a second passkey on an authenticator that already has one here.
    excludeCredentials: existing.map((p) => ({ id: p.id, transports: p.transports ?? undefined })),
    // residentKey required: a discoverable credential, so log-in needs no email.
    // userVerification preferred: fingerprint, face or PIN when the device has one.
    authenticatorSelection: { residentKey: 'required', userVerification: 'preferred' },
  });
  await saveChallenge(res, options.challenge, 'register', req.userId);
  res.json(options);
});

// POST /api/auth/passkey/register/verify  { startRegistration() result }
//   ->  201 { passkey }. Needs a login and this user's unused register challenge.
passkeyRouter.post('/register/verify', requireAuth, async (req, res) => {
  const challenge = await takeChallenge(req, res, 'register', req.userId);
  if (!challenge) {
    return res.status(400).json({ error: 'The passkey request expired or was already used. Try again.' });
  }
  let verification;
  try {
    verification = await verifyRegistrationResponse({
      response: req.body,
      expectedChallenge: challenge,
      expectedOrigin: origin,
      expectedRPID: rpID,
      // Matches userVerification 'preferred' (SimpleWebAuthn's passkeys guide): requiring it
      // here would refuse a PIN-less security key after the user has already touched it.
      requireUserVerification: false,
    });
  } catch (err) {
    // The user is logged in and needs the reason to fix it, so the library's message is shown.
    return res.status(400).json({ error: `Could not add the passkey: ${err.message}` });
  }
  if (!verification.verified) {
    return res.status(400).json({ error: 'Could not add the passkey: the response did not verify.' });
  }
  const { credential, credentialDeviceType, credentialBackedUp } = verification.registrationInfo;
  try {
    const { rows } = await pool.query(
      `insert into passkeys (id, user_id, public_key, counter, transports, device_type, backed_up)
       values ($1, $2, $3, $4, $5, $6, $7)
       returning id, created_at, last_used_at, device_type, backed_up`,
      [
        credential.id,
        req.userId,
        Buffer.from(credential.publicKey),
        credential.counter,
        credential.transports ?? null,
        credentialDeviceType,
        credentialBackedUp,
      ],
    );
    res.status(201).json({ passkey: rows[0] });
  } catch (err) {
    // 23505 = unique violation: this credential ID is already stored (on any account).
    if (err.code === '23505') return res.status(409).json({ error: 'This passkey is already added.' });
    throw err;
  }
});

// POST /api/auth/passkey/login/options  ->  200 options for the browser's
// startAuthentication(), and the challenge cookie. No login needed; counts towards the
// same per-IP limit as sign-up and the password log-in.
passkeyRouter.post('/login/options', ipLimiter, async (req, res) => {
  const options = await generateAuthenticationOptions({
    rpID,
    // Empty: the browser offers every passkey it holds for this site, so no email is asked for.
    allowCredentials: [],
    userVerification: 'preferred',
  });
  await saveChallenge(res, options.challenge, 'login');
  res.json(options);
});

// Same answer for every failed passkey log-in, like the password log-in, so a caller never
// learns whether a credential exists. The reason goes to the server log only.
const LOGIN_FAILED = { error: 'Passkey log-in failed. Try again, or log in with your email and password.' };

// POST /api/auth/passkey/login/verify  { startAuthentication() result }
//   ->  200 { user } and the login cookie, exactly as POST /api/auth/login.
passkeyRouter.post('/login/verify', ipLimiter, async (req, res) => {
  const fail = (reason) => {
    // Capped and quoted, because parts of the reason (such as the challenge) come from the
    // caller: JSON.stringify turns a line break into \n, so nobody can fake a log line.
    console.warn(`Passkey log-in refused: ${JSON.stringify(String(reason)).slice(0, 200)}`);
    return res.status(401).json(LOGIN_FAILED);
  };
  const challenge = await takeChallenge(req, res, 'login');
  if (!challenge) return fail('no valid challenge');

  // A credential ID is base64url, at most 1,023 bytes (1,364 characters). Anything else is
  // refused here: a NUL byte would make the query below answer 500 instead of the one 401.
  const credentialId = req.body?.id;
  if (typeof credentialId !== 'string' || !/^[A-Za-z0-9_-]{1,1364}$/.test(credentialId)) return fail('no credential id');
  // The one passkey query not filtered by req.userId: nobody is logged in yet, and the
  // credential ID (unique across all users) is what says whose passkey this is.
  const { rows } = await pool.query(
    `select p.id, p.user_id, p.public_key, p.counter, p.transports, u.email
     from passkeys p join users u on u.id = p.user_id
     where p.id = $1`,
    [credentialId],
  );
  const passkey = rows[0];
  if (!passkey) return fail('unknown credential');

  // WebAuthn asks the site to check that the user handle the authenticator returns belongs to
  // the passkey's owner; SimpleWebAuthn leaves that to the caller. Registration stored the
  // account's uuid as the handle.
  const userHandle = req.body.response?.userHandle;
  if (typeof userHandle !== 'string' || Buffer.from(userHandle, 'base64url').toString() !== passkey.user_id) {
    return fail('user handle does not match the passkey owner');
  }

  let verification;
  try {
    verification = await verifyAuthenticationResponse({
      response: req.body,
      expectedChallenge: challenge,
      expectedOrigin: origin,
      expectedRPID: rpID,
      credential: {
        id: passkey.id,
        publicKey: new Uint8Array(passkey.public_key),
        // pg returns bigint as a string.
        counter: Number(passkey.counter),
        transports: passkey.transports ?? undefined,
      },
      // Same reason as in register/verify.
      requireUserVerification: false,
    });
  } catch (err) {
    return fail(err.message);
  }
  if (!verification.verified) return fail('signature did not verify');

  // The library refuses a counter that went backwards; store the new one for next time.
  // greatest: of two log-ins at the same moment, the slower one must not lower the counter.
  await pool.query(
    'update passkeys set counter = greatest(counter, $2), last_used_at = now() where id = $1',
    [passkey.id, verification.authenticationInfo.newCounter],
  );
  startSession(res, { id: passkey.user_id, email: passkey.email }, 200);
});

// GET /api/auth/passkey  ->  200 { passkeys }: the logged-in user's passkeys, oldest first.
passkeyRouter.get('/', requireAuth, async (req, res) => {
  const { rows } = await pool.query(
    `select id, created_at, last_used_at, device_type, backed_up
     from passkeys where user_id = $1 order by created_at`,
    [req.userId],
  );
  res.json({ passkeys: rows });
});

// DELETE /api/auth/passkey/:id  ->  204, or 404 if the logged-in user has no such passkey.
// Another user's passkey ID gets the same 404, so IDs cannot be probed.
passkeyRouter.delete('/:id', requireAuth, async (req, res) => {
  const { rowCount } = await pool.query(
    'delete from passkeys where id = $1 and user_id = $2',
    [req.params.id, req.userId],
  );
  if (rowCount === 0) return res.status(404).json({ error: 'Passkey not found' });
  res.status(204).end();
});
