import bcrypt from 'bcryptjs';
import { Router } from 'express';
import { isIP } from 'node:net';
import { ipKeyGenerator, rateLimit } from 'express-rate-limit';
import { COOKIE_NAME, cookieOptions, signToken, userIdFrom } from '../auth.js';
import { pool } from '../db/pool.js';

// Sign up, log in, log out and "who am I". Mounted at /api/auth.
export const authRouter = Router();

// bcrypt work factor: makes guessing passwords from a stolen database slow.
// 10 is OWASP's minimum. 12 took 255 ms on a laptop, which on Render's free
// 0.1 CPU would mean seconds per log-in; 10 takes about a quarter of that.
const BCRYPT_ROUNDS = 10;

// Used when the email is unknown, so a failed login takes as long as a wrong
// password and the response time does not reveal which emails have accounts.
const DUMMY_HASH = bcrypt.hashSync('no such user', BCRYPT_ROUNDS);

const FIFTEEN_MINUTES = 15 * 60 * 1000;
const tooMany = { error: 'Too many attempts. Try again in 15 minutes.' };

// The visitor's IP, for the per-IP limit. Live, every request comes through Vercel's
// rewrite, and Vercel always replaces the Forwarded header with the address it saw.
// Tested live on 30 Nov: a faked Forwarded was overwritten, but a faked X-Forwarded-For
// (leftmost entry) and X-Vercel-Forwarded-For were passed through, so neither can be
// trusted and no trust proxy hop count finds the real IP. The last element is used, so
// if Vercel ever appends instead of replacing, its own entry still wins, as long as
// Cloudflare and Render keep not touching Forwarded (true on 30 Nov). If either starts
// appending, every visitor shares one bucket: re-check after any hosting change.
// Without a usable header (local dev, tests, direct onrender.com calls) req.ip is used.
// shortcut: a request sent straight to the onrender.com URL can set Forwarded itself, so it
// can dodge the per-IP limit or fill another IP's count (locking that IP out of log-in for
// 15 minutes); the per-account log-in limit still holds. To close it, have Vercel middleware
// add a secret request header and refuse /api requests without it.
// At most one warning an hour, so a direct onrender.com caller can't use up the only one.
const WARN_EVERY = 60 * 60 * 1000;
let lastFallbackWarning = -Infinity;
export function visitorIp(req) {
  const last = (req.headers.forwarded ?? '').split(',').pop();
  const value = (/(?:^|;)\s*for="?([^";]+)/i.exec(last)?.[1] ?? '').trim();
  // "[2001:db8::1]:443" -> 2001:db8::1, "1.2.3.4:5678" -> 1.2.3.4, plain values unchanged.
  const ip = value.startsWith('[')
    ? value.slice(1, value.indexOf(']'))
    : value.split(':').length === 2 ? value.split(':')[0] : value;
  if (isIP(ip)) return ip;
  // Came through proxies but no usable Forwarded: Vercel likely changed its format, and
  // req.ip is a Vercel address shared by many visitors. Say so instead of failing silently.
  if (req.headers['x-forwarded-for'] && Date.now() - lastFallbackWarning >= WARN_EVERY) {
    lastFallbackWarning = Date.now();
    console.warn('Per-IP limit: no usable Forwarded header behind a proxy, counting by req.ip.',
      { forwarded: String(req.headers.forwarded ?? '(missing)').slice(0, 200) });
  }
  return req.ip;
}

// Per IP address: 20 sign-up or log-in requests per 15 minutes.
// ipKeyGenerator groups IPv6 addresses by /56, so one visitor can't rotate through their range.
// shortcut: counts are kept in memory, so they reset on restart and are not shared
// between instances. Fine for one free Render instance; move to Postgres or Redis to scale out.
// Exported so the passkey log-in (routes/passkeys.js) shares this same count.
export const ipLimiter = rateLimit({
  windowMs: FIFTEEN_MINUTES,
  limit: 20,
  standardHeaders: 'draft-8',
  legacyHeaders: false,
  keyGenerator: (req) => ipKeyGenerator(visitorIp(req)),
  message: tooMany,
});

// The per-account limit and readCredentials must see the same email and the same length limit.
// When the limiter measured the untrimmed email, padding it with spaces skipped the limit.
const MAX_EMAIL_LENGTH = 254;
const normaliseEmail = (email) => email.trim().toLowerCase();

// Per account: 5 failed log-ins per 15 minutes, from any IP. This protects one
// account even from an attacker who rotates IP addresses. Successful log-ins do not count.
// Accepted trade-off: anyone can lock an account for 15 minutes with 5 wrong passwords,
// and the owner is blocked too during that time. Brute-force protection wins over that.
// Emails longer than validation allows are skipped, so junk keys cannot fill the memory store.
const emailLimiter = rateLimit({
  windowMs: FIFTEEN_MINUTES,
  limit: 5,
  skipSuccessfulRequests: true,
  standardHeaders: 'draft-8',
  legacyHeaders: false,
  skip: (req) => typeof req.body?.email !== 'string'
    || normaliseEmail(req.body.email).length > MAX_EMAIL_LENGTH,
  keyGenerator: (req) => normaliseEmail(req.body.email),
  message: tooMany,
});

// Check and normalise the sign-up / log-in body. Returns { email, password } or { error }.
// Email is trimmed and lowercased, matching the check constraint on users.email.
function readCredentials(body) {
  const { email, password } = body ?? {};
  if (typeof email !== 'string' || typeof password !== 'string') {
    return { error: 'Email and password are required' };
  }
  const cleanEmail = normaliseEmail(email);
  // \0 is refused because Postgres cannot store it and would answer with an error.
  if (cleanEmail.length > MAX_EMAIL_LENGTH || cleanEmail.includes('\0')
    || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(cleanEmail)) {
    return { error: 'Enter a valid email address' };
  }
  // bcrypt reads only the first 72 bytes, so longer passwords are refused, not silently cut.
  if (password.length < 8 || Buffer.byteLength(password) > 72) {
    return { error: 'Password must be 8 to 72 characters' };
  }
  return { email: cleanEmail, password };
}

// Log the user in: put a fresh token in the cookie and return the public user fields.
// The passkey log-in calls this too, so both ways in end in exactly the same session.
export function startSession(res, user, status) {
  res.cookie(COOKIE_NAME, signToken(user.id), cookieOptions);
  res.status(status).json({ user: { id: user.id, email: user.email } });
}

// POST /api/auth/signup  { email, password }  ->  201 { user } and the login cookie.
authRouter.post('/signup', ipLimiter, async (req, res) => {
  const creds = readCredentials(req.body);
  if (creds.error) return res.status(400).json({ error: creds.error });

  const hash = await bcrypt.hash(creds.password, BCRYPT_ROUNDS);
  try {
    const { rows } = await pool.query(
      'insert into users (email, password_hash) values ($1, $2) returning id, email',
      [creds.email, hash],
    );
    startSession(res, rows[0], 201);
  } catch (err) {
    // 23505 = unique violation: the email already has an account. Catching it here,
    // instead of checking first, also covers two sign-ups racing each other.
    if (err.code === '23505') {
      return res.status(409).json({ error: 'An account with this email already exists' });
    }
    throw err;
  }
});

// POST /api/auth/login  { email, password }  ->  200 { user } and the login cookie.
authRouter.post('/login', ipLimiter, emailLimiter, async (req, res) => {
  const creds = readCredentials(req.body);
  // Same message for every failure, so the form never confirms which part was wrong.
  const fail = () => res.status(401).json({ error: 'Wrong email or password' });
  if (creds.error) return fail();

  const { rows } = await pool.query(
    'select id, email, password_hash from users where email = $1',
    [creds.email],
  );
  const user = rows[0];
  const ok = await bcrypt.compare(creds.password, user?.password_hash ?? DUMMY_HASH);
  if (!user || !ok) return fail();
  startSession(res, user, 200);
});

// POST /api/auth/logout  ->  204. Clears the cookie. The flags (above all the path)
// must match the ones it was set with, or the browser keeps it.
// Express ignores maxAge here and sets an expiry date in the past.
// shortcut: the token itself stays valid until it expires (7 days); log-out only removes
// it from this browser. Add a token_version column on users to revoke tokens server-side.
authRouter.post('/logout', (req, res) => {
  res.clearCookie(COOKIE_NAME, cookieOptions);
  res.status(204).end();
});

// GET /api/auth/me  ->  200 { user }, or 200 { user: null } when nobody is logged in.
// The client calls it on every page load to restore the login. "Nobody" is a normal
// answer here, not an error, so a logged-out visitor's console stays clean.
// It reads the database, so a deleted account is logged out at once.
authRouter.get('/me', async (req, res) => {
  const userId = userIdFrom(req);
  if (!userId) return res.json({ user: null });
  const { rows } = await pool.query('select id, email from users where id = $1', [userId]);
  res.json({ user: rows[0] ?? null });
});
