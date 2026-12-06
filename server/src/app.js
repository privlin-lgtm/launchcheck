import cookieParser from 'cookie-parser';
import express from 'express';
import helmet from 'helmet';
import { pool } from './db/pool.js';
import { appsRouter } from './routes/apps.js';
import { authRouter } from './routes/auth.js';
import { passkeyRouter } from './routes/passkeys.js';

// Builds the Express app. index.js starts it; tests start it on a random port.
export const app = express();

// In production a request passes three proxies: Vercel's rewrite, Render's edge, then
// Render's load balancer. No hop count makes req.ip the visitor's IP: Vercel lets the
// caller set the leftmost X-Forwarded-For entry (tested live 30 Nov), so with 3 hops
// req.ip is a Vercel address the caller cannot fake. The per-IP log-in limit therefore
// reads Vercel's Forwarded header instead (visitorIp in routes/auth.js).
// Check after any hosting change: repeated log-in requests through Vercel must lower the
// RateLimit header's r= value, faked X-Forwarded-For or Forwarded headers must not reset it,
// and a second visitor IP (a phone on mobile data) must get its own count.
app.set('trust proxy', 3);

// Security headers on every response. LaunchCheck checks other sites' headers,
// so its own API must pass the same check.
app.use(helmet());

// Parse JSON request bodies, capped at 100 kB so a huge body cannot tie up the server.
app.use(express.json({ limit: '100kb' }));

// Read cookies into req.cookies; the login token travels in one.
app.use(cookieParser());

// Sign up, log in, log out, who am I.
app.use('/api/auth', authRouter);

// Passkeys: add, list, remove, and log in with one (same session as the password log-in).
app.use('/api/auth/passkey', passkeyRouter);

// The logged-in user's apps. Every route there needs a login.
app.use('/api/apps', appsRouter);

// Health check: proves the API is running and can reach Postgres.
// The client home page shows it, and the hosting platform can poll it.
app.get('/api/health', async (req, res) => {
  try {
    await pool.query('select 1');
    res.json({ api: 'ok', db: 'ok' });
  } catch (err) {
    // Log the full error, and return only the error code, so a broken deploy is
    // obvious without leaking the database host name to the public.
    console.error('Health check: database unreachable', err);
    res.status(503).json({ api: 'ok', db: 'down', reason: err.code ?? 'unknown' });
  }
});

// Any other /api path: a JSON 404 instead of Express's default HTML page.
app.use('/api', (req, res) => {
  res.status(404).json({ error: 'Not found' });
});

// Last-resort error handler. Express 5 sends errors from async routes here too.
// Client errors (4xx, such as invalid JSON) keep their message; anything else
// is logged and hidden behind a generic message so internals never reach the browser.
app.use((err, req, res, next) => {
  const status = err.status ?? 500;
  if (status >= 500) console.error(err);
  res.status(status).json({ error: status < 500 ? err.message : 'Internal server error' });
});
