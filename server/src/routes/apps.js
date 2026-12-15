import { isIP } from 'node:net';
import { Router } from 'express';
import { rateLimit } from 'express-rate-limit';
import { requireAuth } from '../auth.js';
import { fetchHeaders, headerFindings, scanError, scanFailureReason } from '../checks/headers.js';
import { repoSecretFindings, secretsFailureReason } from '../checks/secrets.js';
import { supabaseFailureReason, supabaseFindings, supabaseKeyKind } from '../checks/supabase.js';
import { pool } from '../db/pool.js';
import { scanScore } from '../score.js';
import { ai, writeSummary } from '../summary.js';

// The logged-in user's apps: list, add, remove. Mounted at /api/apps.
// Every route needs a login, and every query filters by req.userId, so a user can
// never read or change another user's app, even by guessing its id.
export const appsRouter = Router();
appsRouter.use(requireAuth);

// Cap per account, so one account cannot fill the database or queue endless scans.
const MAX_APPS = 20;

// How many past scans the history list shows per app (card 8).
// shortcut: older scans stay saved and still open by id, but the list stops here.
// Add "load more" if anyone needs them.
const MAX_HISTORY = 20;

// The columns the client may see. Never select * here: a new column must be added to this
// list on purpose, not leak by default. The Supabase key is left out: the browser never
// needs it back.
const APP_FIELDS = 'id, repo_url, live_url, supabase_url, supabase_tables, created_at';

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

// A Supabase project URL: https://<project-ref>.supabase.co, nothing else (no custom domain,
// no path). The Supabase check sends requests there, so the host is fixed to supabase.co.
// Returns it without a trailing slash, or null.
const SUPABASE_URL = /^https:\/\/([a-z0-9]{10,40})\.supabase\.co\/?$/;
export function cleanSupabaseUrl(value) {
  if (typeof value !== 'string') return null;
  const match = SUPABASE_URL.exec(value.trim().toLowerCase());
  return match ? `https://${match[1]}.supabase.co` : null;
}

// The tables the Supabase check reads, typed as "customers, orders": letters, digits and
// underscores only, at most 20, duplicates dropped. Returns the list, or null if it is empty
// or any name breaks the rules.
const MAX_TABLES = 20;
export function cleanTableNames(value) {
  if (typeof value !== 'string') return null;
  const names = [...new Set(value.split(',').map((name) => name.trim()).filter(Boolean))];
  if (!names.length || names.length > MAX_TABLES || !names.every((name) => /^[A-Za-z0-9_]{1,63}$/.test(name))) {
    return null;
  }
  return names;
}

// The optional Supabase part of a new app: URL, key and table names, all three or none.
// Returns { supabase } (null when none was given) or { error } with the message for the user.
function cleanSupabase(body) {
  const { supabase_url: url, supabase_key: key, supabase_tables: tables } = body ?? {};
  if (![url, key, tables].some((v) => typeof v === 'string' && v.trim())) return { supabase: null };
  const cleanUrl = cleanSupabaseUrl(url);
  if (!cleanUrl) return { error: 'Enter the Supabase project URL, like https://abcdefghijklmnopqrst.supabase.co' };
  const kind = supabaseKeyKind(key);
  // A secret key bypasses row-level security: the check would report nothing, and we would hold
  // a key that opens the whole database. Refused, never stored.
  if (kind === 'secret') {
    return {
      error:
        'That is a secret Supabase key (service_role or sb_secret_). It bypasses row-level security, so LaunchCheck never takes it. Enter the publishable key (sb_publishable_...) or the legacy anon key.',
    };
  }
  if (!kind) return { error: "Enter the project's publishable key (sb_publishable_...) or its legacy anon key." };
  const cleanTables = cleanTableNames(tables);
  if (!cleanTables) {
    return { error: `Enter up to ${MAX_TABLES} table names, separated by commas (letters, digits and _ only).` };
  }
  return { supabase: { url: cleanUrl, key: key.trim(), tables: cleanTables } };
}

// Ids are UUIDs. Anything else is answered with 404 before it reaches Postgres,
// which would otherwise fail with a type error (a 500).
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
appsRouter.param('id', (req, res, next, id) => {
  if (!UUID.test(id)) return res.status(404).json({ error: 'App not found' });
  next();
});
appsRouter.param('scanId', (req, res, next, id) => {
  if (!UUID.test(id)) return res.status(404).json({ error: 'Scan not found' });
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

// POST /api/apps  { repo_url, live_url, supabase_url?, supabase_key?, supabase_tables? }
//   ->  201 { app }.
// 400 on a bad URL, key or table list, 409 when the account already has MAX_APPS apps.
appsRouter.post('/', async (req, res) => {
  const repoUrl = cleanRepoUrl(req.body?.repo_url);
  const liveUrl = cleanLiveUrl(req.body?.live_url);
  if (!repoUrl) {
    return res.status(400).json({ error: 'Enter a GitHub repo URL, like https://github.com/you/your-app' });
  }
  if (!liveUrl) {
    return res.status(400).json({ error: 'Enter the live https URL of your app, like https://your-app.vercel.app' });
  }
  const { supabase, error } = cleanSupabase(req.body);
  if (error) return res.status(400).json({ error });

  // The count check and the insert are one statement, so the cap holds in one query.
  // shortcut: two adds racing each other can both pass the count and go one over the cap.
  // Harmless at this size; a trigger or a per-user lock would make it exact.
  // The public Supabase key goes in supabase_anon_key (named before publishable keys existed).
  const { rows } = await pool.query(
    `insert into apps (user_id, repo_url, live_url, supabase_url, supabase_anon_key, supabase_tables)
     select $1, $2, $3, $4, $5, $6
     where (select count(*) from apps where user_id = $1) < $7
     returning ${APP_FIELDS}`,
    [req.userId, repoUrl, liveUrl, supabase?.url ?? null, supabase?.key ?? null, supabase?.tables ?? null, MAX_APPS],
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

// Across all accounts: at most this many scans at once. scanLimiter counts per account and sign-up
// is free, so without this a handful of scans could take all of Render's small CPU, and log-ins
// would wait. Every scan counts, with or without the repo tick.
// shortcut: in memory, so it holds for one server process. Count in the database if there are more.
const MAX_SCANS_IN_FLIGHT = 3;
let scansInFlight = 0;

// Answers 503 and returns true when every place is taken.
function refusedAsBusy(res) {
  if (scansInFlight < MAX_SCANS_IN_FLIGHT) return false;
  res.status(503).json({ error: 'LaunchCheck is busy. Try again in a minute.' });
  return true;
}

// POST /api/apps/:id/scans: the busy check, the per-account limit, then the scan (runScan, below).
// The busy check runs twice. Before scanLimiter, so a refused scan does not use up one of the
// user's 10. Again as the place is taken, because requests sent together on one connection can
// all pass the first check before any of them has taken a place. One refused there does use up
// one of the 10; browsers never send requests that way.
// The place is given back when the scan ends, however it ends, so every check must end: one that
// hangs keeps its place until the server restarts. It is not given back when the browser
// disconnects: the scan goes on, so closing the page must not make room for another.
appsRouter.post(
  '/:id/scans',
  (req, res, next) => {
    if (!refusedAsBusy(res)) next();
  },
  scanLimiter,
  async (req, res) => {
    if (refusedAsBusy(res)) return;
    scansInFlight++;
    try {
      await runScan(req, res);
    } finally {
      scansInFlight--;
    }
  },
);

// POST /api/apps/:id/scans  { confirm_repo }  ->  201 { scan, checks, findings }.
// Runs the security headers, secrets and Supabase checks side by side and saves the scan
// with all findings. checks says how each check ended: 'done', 'failed', 'not_run', or
// 'skipped' (Supabase only: the app has no Supabase project; not a failure).
// The secrets and Supabase checks read the user's repo and database, so they run only when
// the user ticked "I confirm this app is mine" (confirm_repo: true); the choice is stored on the scan.
// If a check fails or is not run, the other checks' findings are still saved, and the
// scan is saved as failed with every reason, so a missing check is never silent.
// shortcut: runs inside the request (each check at most 15 s, in parallel). If scans get
// slower, move them to a background job and poll.
async function runScan(req, res) {
  const { rows: apps } = await pool.query(
    `select repo_url, live_url, supabase_url, supabase_anon_key, supabase_tables
     from apps where id = $1 and user_id = $2`,
    [req.params.id, req.userId],
  );
  if (!apps[0]) return res.status(404).json({ error: 'App not found' });
  const { repo_url: repoUrl, live_url: liveUrl, supabase_url: supabaseUrl } = apps[0];
  // Only a real true counts; "true", 1 or a missing body do not.
  const repoConfirmed = req.body?.confirm_repo === true;

  // The scan row exists from the start, status 'running', so a crash mid-check leaves a trace.
  const { rows: scans } = await pool.query(
    'insert into scans (app_id, repo_confirmed) values ($1, $2) returning id',
    [req.params.id, repoConfirmed],
  );
  const scanId = scans[0].id;

  // Each check: its name, its run, and how its failure is told to the user.
  const notConfirmed = scanError('Secrets check not run: tick "I confirm this app is mine" to scan the repo.');
  const supabaseNotConfirmed = scanError(
    'Supabase check not run: tick "I confirm this app is mine" to check the Supabase tables.',
  );
  // Refused on purpose for lack of the tick: reported as 'not_run', not as an error.
  const refusals = new Set([notConfirmed, supabaseNotConfirmed]);
  const outcome = {};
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
  if (supabaseUrl) {
    checks.push({
      name: 'supabase',
      run: async () => {
        if (!repoConfirmed) throw supabaseNotConfirmed;
        return supabaseFindings({ url: supabaseUrl, key: apps[0].supabase_anon_key, tables: apps[0].supabase_tables });
      },
      reason: (err) => supabaseFailureReason(err, supabaseUrl),
    });
  } else {
    outcome.supabase = 'skipped';
  }
  const results = await Promise.allSettled(checks.map((check) => check.run()));

  const findings = [];
  const reasons = [];
  results.forEach((result, i) => {
    const { name, reason } = checks[i];
    if (result.status === 'fulfilled') {
      findings.push(...result.value);
      outcome[name] = 'done';
    } else if (refusals.has(result.reason)) {
      // Refused on purpose, not an error: no log line, just the reason for the user.
      reasons.push(result.reason.userMessage);
      outcome[name] = 'not_run';
    } else {
      // A check can fail part-way and still hand back what it found (the Supabase check
      // when one table name is wrong); those findings are saved with the reason.
      findings.push(...(result.reason?.findings ?? []));
      reasons.push(reason(result.reason));
      outcome[name] = 'failed';
      console.error(`Scan ${scanId}: ${name} check failed`, result.reason);
    }
  });
  const error = reasons.length ? reasons.join(' ') : null;
  // Null whenever a check failed or did not run, which is exactly when there is an error.
  const score = scanScore(findings, outcome);

  // Save all findings, the score and each check's outcome, and finish the scan, in one statement,
  // so it is all or nothing.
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
       update scans set status = $2, error = $3, score = $5, checks = $6, finished_at = now()
       where id = $1
       returning id, status, error, score, repo_confirmed, started_at, finished_at`,
      [scanId, error ? 'failed' : 'done', error, JSON.stringify(findings), score, JSON.stringify(outcome)],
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
  // The report routes below show such a scan as 'interrupted' (see SCAN_STATUS).
  res.status(201).json({ scan: done[0], checks: outcome, findings });
}

// POST /api/apps/:id/scans/:scanId/summary  ->  200 { summary }: { text, steps }, or null when
// there is none (no API key, the call failed, or another request is writing it right now).
// The page calls it after the scan has returned, so a scan never waits on the AI. It only ever
// writes the scan's three AI columns, so it cannot change the score or the findings.
// Someone else's scan gets the same 404 as a missing one, so ids cannot be probed.
// No rate limit of its own: at most one AI call per scan, and scans are limited above.
appsRouter.post('/:id/scans/:scanId/summary', async (req, res) => {
  const { rows: scans } = await pool.query(
    `select s.id, s.status, s.score, s.checks, s.ai_summary, s.ai_steps
     from scans s join apps a on a.id = s.app_id
     where s.id = $1 and a.id = $2 and a.user_id = $3`,
    [req.params.scanId, req.params.id, req.userId],
  );
  const scan = scans[0];
  if (!scan) return res.status(404).json({ error: 'Scan not found' });
  if (scan.ai_summary) return res.json({ summary: { text: scan.ai_summary, steps: scan.ai_steps } });
  // Checked before the claim below, so none of these uses up the scan's one call. No checks means
  // a scan from before card 7, or one whose results could not be saved: with no outcomes and no
  // findings, the AI could call it clean.
  if (!ai.client || scan.status === 'running' || !scan.checks) return res.json({ summary: null });
  const { rows: findings } = await pool.query(
    'select check_type, severity, title, details from findings where scan_id = $1',
    [scan.id],
  );

  // Claim the scan: of any number of requests at once, Postgres lets exactly one update the row.
  // Everyone else stops here, and so does any later try after a failed call.
  const { rowCount: claimed } = await pool.query(
    'update scans set ai_summary_started_at = now() where id = $1 and ai_summary_started_at is null',
    [scan.id],
  );
  if (!claimed) return res.json({ summary: null });

  const summary = await writeSummary(scan, findings);
  if (summary) {
    await pool.query('update scans set ai_summary = $2, ai_steps = $3 where id = $1', [
      scan.id,
      summary.text,
      summary.steps,
    ]);
  }
  res.json({ summary });
});

// The report (card 8): the two routes below reopen saved scans. Both only read.

// A scan's status as the report shows it. A scan still 'running' 5 minutes after it started was
// cut off by a server restart: each check stops at 15 seconds and they run side by side, so a live
// scan never gets near 5 minutes. Worked out when read, with Postgres's clock, so the list and the
// report always agree; the row itself is never changed.
const SCAN_STATUS = `case when s.status = 'running' and s.started_at < now() - interval '5 minutes'
       then 'interrupted' else s.status end as status`;

// GET /api/apps/:id/scans  ->  200 { scans }: the app's last MAX_HISTORY scans, newest first, each
// { id, status, score, started_at, finished_at }. No findings: the report route has those.
// Someone else's app gets the same 404 as a missing one, so ids cannot be probed.
appsRouter.get('/:id/scans', async (req, res) => {
  // Checked first, so another user's app is a 404, not an empty list.
  const { rowCount } = await pool.query('select 1 from apps where id = $1 and user_id = $2', [
    req.params.id,
    req.userId,
  ]);
  if (!rowCount) return res.status(404).json({ error: 'App not found' });
  const { rows } = await pool.query(
    `select s.id, ${SCAN_STATUS}, s.score, s.started_at, s.finished_at
     from scans s join apps a on a.id = s.app_id
     where a.id = $1 and a.user_id = $2
     order by s.started_at desc
     limit $3`,
    [req.params.id, req.userId, MAX_HISTORY],
  );
  res.json({ scans: rows });
});

// GET /api/apps/:id/scans/:scanId  ->  200 { scan, checks, findings, summary }: one saved scan in the
// shape POST /:id/scans returns, plus its stored AI summary ({ text, steps }, or null when there is
// none). It never calls the AI: when summary is null, the page asks the summary route above, which
// keeps the one-call-per-scan rule. checks is null on scans from before card 7.
// Someone else's scan, or a scan id under another app, gets the same 404 as a missing one.
appsRouter.get('/:id/scans/:scanId', async (req, res) => {
  // One query: the findings come from a subquery on the scan row that already passed the user check.
  // shortcut: findings have no position column, so they come back in Postgres's order (insert order
  // in practice, not by guarantee). The page sorts them by severity within each check.
  const { rows } = await pool.query(
    `select s.id, ${SCAN_STATUS}, s.error, s.score, s.repo_confirmed, s.started_at, s.finished_at,
       s.checks, s.ai_summary, s.ai_steps,
       coalesce((select json_agg(json_build_object('check_type', f.check_type, 'severity', f.severity,
                                                   'title', f.title, 'details', f.details))
                 from findings f where f.scan_id = s.id), '[]') as findings
     from scans s join apps a on a.id = s.app_id
     where s.id = $1 and a.id = $2 and a.user_id = $3`,
    [req.params.scanId, req.params.id, req.userId],
  );
  if (!rows[0]) return res.status(404).json({ error: 'Scan not found' });
  const { checks, findings, ai_summary: text, ai_steps: steps, ...scan } = rows[0];
  res.json({ scan, checks, findings, summary: text ? { text, steps } : null });
});
