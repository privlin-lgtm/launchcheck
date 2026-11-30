import cookieParser from 'cookie-parser';
import express from 'express';
import helmet from 'helmet';
import { pool } from './db/pool.js';
import { appsRouter } from './routes/apps.js';
import { authRouter } from './routes/auth.js';

// Builds the Express app. index.js starts it; tests start it on a random port.
export const app = express();

// In production a request passes three proxies: Vercel's rewrite, Render's edge, then
// Render's load balancer. Live test on 26 Nov: with 2, req.ip changed on every request
// (the rate-limit count never went down). Trusting exactly 3 hops makes req.ip the
// visitor's real IP, which the rate limits count by. Trusting more would let a visitor
// fake their IP by sending their own X-Forwarded-For header.
// shortcut: a request sent straight to the onrender.com URL has fewer proxy hops, so its
// sender can fake the IP and dodge the per-IP limit; the per-account log-in limit still holds.
// To close it, have Vercel add a secret header and refuse /api requests without it.
// Check after any hosting change: repeated requests must lower the RateLimit header's r= value,
// and a faked X-Forwarded-For sent through Vercel must not reset it.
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

// TEMPORARY (30 Nov): shows how the proxies in front of the API report the visitor's IP,
// so the per-IP rate-limit key can be set from real data instead of guessed hop counts.
// Returns only the caller's own addresses and a fixed list of proxy headers (never cookies).
// Remove in the PR that fixes the rate-limit key.
const IP_HEADERS = [
  'x-forwarded-for', 'x-real-ip', 'x-vercel-forwarded-for',
  'cf-connecting-ip', 'true-client-ip', 'forwarded',
];
app.get('/api/debug/ip', (req, res) => {
  const headers = Object.fromEntries(IP_HEADERS.map((h) => [h, req.headers[h] ?? null]));
  res.set('Cache-Control', 'no-store');
  res.json({ ip: req.ip, ips: req.ips, socket: req.socket.remoteAddress, headers });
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
