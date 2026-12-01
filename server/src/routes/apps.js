import { isIP } from 'node:net';
import { Router } from 'express';
import { rateLimit } from 'express-rate-limit';
import { requireAuth } from '../auth.js';
import { fetchHeaders, headerFindings, scanError, scanFailureReason } from '../checks/headers.js';
import { repoSecretFindings, secretsFailureReason } from '../checks/secrets.js';
import { pool } from '../db/pool.js';

// The logged-in user's apps: list, add, remove. Mounted at /api/apps.
// Every route needs a login, and every query filters by req.userId, so a user can
// never read or change another user's app, even by guessing its id.
export const appsRouter = Router();
appsRouter.use(requireAuth);

// Cap per account, so one account cannot fill the database or queue endless scans.
const MAX_APPS = 20;

// The columns the client may see. Never select * here: later columns (the Supabase
// anon key) must be added to this list on purpose, not leak by default.
const APP_FIELDS = 'id, repo_url, live_url, created_at';

// A public GitHub repo URL: https://github.com/<owner>/<repo>. The secrets check reads
// the repo through the GitHub API, so only github.com is accepted.
// Owner: letters, digits, hyphens, up to 39. Repo: letters, digits, . _ -, up to 100.
const GITHUB_REPO = /^https:\/\/github\.com\/([A-Za-z0-9-]{1,39})\/([A-Za-z0-9._-]{1,100}?)(\.git)?\/?$/;

// Returns the cleaned repo URL (no trailing slash or .git), or null if it is not a GitHub repo.
export function cleanRepoUrl(value) {
  if (typeof value !== 'string') return null;
  const match = GITHUB_REPO.exec(value.trim());
  // GitHub forbids repos named only dots or ".git"; ".." would also turn the API path
  // /repos/<owner>/.. into /repos/ when the secrets check builds it.
  if (!match || /^\.+$/.test(match[2]) || match[2].toLowerCase() === '.git') return null;
  return `https://github.com/${match[1]}/${match[2]}`;
}

// Returns the cleaned live URL, or null if it is not a plain public https address.
// The headers check fetches this URL from our server, so the rules here are the first
// guard against it being pointed at our own network (the check guards again at fetch time):
// https only; no user:password@; no custom port; a domain name, not a raw IP address.
export function cleanLiveUrl(value) {
  if (typeof value !== 'string' || value.length > 2048) return null;
  let url;
  try {
    url = new URL(value.trim());
  } catch {
    return null;
  }
  const host = url.hostname.replace(/^\[|\]$/g, '');
  if (url.protocol !== 'https:' || url.username || url.password || url.port) return null;
  if (isIP(host) || !host.includes('.')) return null;
  url.hash = '';
  return url.href;
}

// Ids are UUIDs. Anything else is answered with 404 before it reaches Postgres,
// which would otherwise fail with a type error (a 500).
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
appsRouter.param('id', (req, res, next, id) => {
  if (!UUID.test(id)) return res.status(404).json({ error: 'App not found' });
  next();
});

// GET /api/apps  ->  200 { apps }, newest first. Only the caller's own apps.
appsRouter.get('/', async (req, res) => {
  const { rows } = await pool.query(
    `select ${APP_FIELDS} from apps where user_id = $1 order by created_at desc`,
    [req.userId],
  );
  res.json({ apps: rows });
});

// POST /api/apps  { repo_url, live_url }  ->  201 { app }.
// 400 on a bad URL, 409 when the account already has MAX_APPS apps.
appsRouter.post('/', async (req, res) => {
  const repoUrl = cleanRepoUrl(req.body?.repo_url);
  const liveUrl = cleanLiveUrl(req.body?.live_url);
  if (!repoUrl) {
    return res.status(400).json({ error: 'Enter a GitHub repo URL, like https://github.com/you/your-app' });
  }
  if (!liveUrl) {
    return res.status(400).json({ error: 'Enter the live https URL of your app, like https://your-app.vercel.app' });
  }

  // The count check and the insert are one statement, so the cap holds in one query.
  // shortcut: two adds racing each other can both pass the count and go one over the cap.
  // Harmless at this size; a trigger or a per-user lock would make it exact.
  const { rows } = await pool.query(
    `insert into apps (user_id, repo_url, live_url)
     select $1, $2, $3
     where (select count(*) from apps where user_id = $1) < $4
     returning ${APP_FIELDS}`,
    [req.userId, repoUrl, liveUrl, MAX_APPS],
  );
  if (!rows[0]) {
    return res.status(409).json({ error: `You can add up to ${MAX_APPS} apps. Remove one first.` });
  }
  res.status(201).json({ app: rows[0] });
});

// DELETE /api/apps/:id  ->  204. Its scans and findings go too (on delete cascade).
// Someone else's app id gets the same 404 as a missing one, so ids cannot be probed.
appsRouter.delete('/:id', async (req, res) => {
  const { rowCount } = await pool.query('delete from apps where id = $1 and user_id = $2', [
    req.params.id,
    req.userId,
  ]);
  if (!rowCount) return res.status(404).json({ error: 'App not found' });
  res.status(204).end();
});

// Per account: 10 scans per 15 minutes. Each scan makes our server request the app's
// live URL and download its repo, so this stops anyone using LaunchCheck to hammer a site
// or use up the GitHub token's hourly allowance.
// shortcut: in memory, like the auth limits (see routes/auth.js).
const scanLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 10,
  standardHeaders: 'draft-8',
  legacyHeaders: false,
  keyGenerator: (req) => req.userId,
  message: { error: 'Too many scans. Try again in 15 minutes.' },
});

// POST /api/apps/:id/scans  { confirm_repo }  ->  201 { scan, checks, findings }.
// Runs the security headers check and the secrets check side by side and saves the scan
// with all findings. checks says how each check ended: 'done', 'failed' or 'not_run'.
// The secrets check reads the whole repo, so it runs only when the user ticked
// "I confirm this repo is mine" (confirm_repo: true); the choice is stored on the scan.
// If a check fails or is not run, the other check's findings are still saved, and the
// scan is saved as failed with every reason, so a missing check is never silent.
// shortcut: runs inside the request (each check at most 15 s, in parallel). If scans get
// slower (card 5), move them to a background job and poll.
appsRouter.post('/:id/scans', scanLimiter, async (req, res) => {
  const { rows: apps } = await pool.query('select repo_url, live_url from apps where id = $1 and user_id = $2', [
    req.params.id,
    req.userId,
  ]);
  if (!apps[0]) return res.status(404).json({ error: 'App not found' });
  const { repo_url: repoUrl, live_url: liveUrl } = apps[0];
  // Only a real true counts; "true", 1 or a missing body do not.
  const repoConfirmed = req.body?.confirm_repo === true;

  // The scan row exists from the start, status 'running', so a crash mid-check leaves a trace.
  const { rows: scans } = await pool.query(
    'insert into scans (app_id, repo_confirmed) values ($1, $2) returning id',
    [req.params.id, repoConfirmed],
  );
  const scanId = scans[0].id;

  // Each check: its name, its run, and how its failure is told to the user.
  const notConfirmed = scanError('Secrets check not run: tick "I confirm this repo is mine" to scan the repo.');
  const checks = [
    {
      name: 'headers',
      run: async () => headerFindings((await fetchHeaders(liveUrl)).headers),
      reason: (err) => scanFailureReason(err, liveUrl),
    },
    {
      name: 'secrets',
      run: async () => {
        if (!repoConfirmed) throw notConfirmed;
        return repoSecretFindings(repoUrl);
      },
      reason: (err) => secretsFailureReason(err, repoUrl),
    },
  ];
  const results = await Promise.allSettled(checks.map((check) => check.run()));

  const findings = [];
  const reasons = [];
  const outcome = {};
  results.forEach((result, i) => {
    const { name, reason } = checks[i];
    if (result.status === 'fulfilled') {
      findings.push(...result.value);
      outcome[name] = 'done';
    } else if (result.reason === notConfirmed) {
      // Refused on purpose, not an error: no log line, just the reason for the user.
      reasons.push(notConfirmed.userMessage);
      outcome[name] = 'not_run';
    } else {
      reasons.push(reason(result.reason));
      outcome[name] = 'failed';
      console.error(`Scan ${scanId}: ${name} check failed`, result.reason);
    }
  });
  const error = reasons.length ? reasons.join(' ') : null;

  // Save all findings and finish the scan in one statement, so it is all or nothing.
  // "where exists": the user may have removed the app (and with it this scan) mid-check.
  let done;
  try {
    ({ rows: done } = await pool.query(
      `with saved as (
         insert into findings (scan_id, check_type, severity, title, details)
         select $1, f.check_type, f.severity, f.title, f.details
         from jsonb_to_recordset($4::jsonb) as f(check_type text, severity text, title text, details jsonb)
         where exists (select 1 from scans where id = $1)
       )
       update scans set status = $2, error = $3, finished_at = now()
       where id = $1
       returning id, status, error, repo_confirmed, started_at, finished_at`,
      [scanId, error ? 'failed' : 'done', error, JSON.stringify(findings)],
    ));
  } catch (err) {
    // 23503: the scan was deleted in the same instant (foreign key). Same answer as below.
    if (err.code === '23503') return res.status(404).json({ error: 'App not found' });
    // Any other failure: never leave the scan 'running'. Best effort; the original error wins.
    await pool
      .query(`update scans set status = 'failed', error = 'Could not save the results', finished_at = now() where id = $1`, [scanId])
      .catch(() => {});
    throw err;
  }
  if (!done[0]) return res.status(404).json({ error: 'App not found' });
  // shortcut: a server restart during the check still leaves the scan 'running'.
  // The report page (card 8) should treat old 'running' scans as interrupted.
  res.status(201).json({ scan: done[0], checks: outcome, findings });
});
