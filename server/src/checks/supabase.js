import { scanError } from './headers.js';

// Check 3: Supabase public tables. For each table the user listed, ask the project's public
// REST API (PostgREST) for one row with the app's public key, read-only. That key ships in
// the app's front-end code, so a table that answers with a row is readable by anyone:
// a critical finding. Only the table name is stored. The row is never stored or logged,
// and only the first bytes of each answer are read.
// It runs only when the user confirmed the app is theirs (see the scan route in routes/apps.js).

// All tables are probed in parallel and must answer within this time.
const TOTAL_TIMEOUT_MS = 15_000;
// Enough of an answer to tell "[]" from "[{" or to read an error code; the rest is never read.
const MAX_READ_BYTES = 4096;
const USER_AGENT = 'LaunchCheck Supabase check (read-only)';

// A JWT: three base64url parts separated by dots.
const JWT = /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/;

// What kind of Supabase key this is:
// 'publishable' (sb_publishable_...) or 'anon' (a legacy JWT whose role is anon) are public keys;
// 'secret' (sb_secret_... or a service_role JWT) bypasses row-level security; null is not a key.
// Used when an app is added (routes/apps.js) and again before every check.
export function supabaseKeyKind(value) {
  if (typeof value !== 'string') return null;
  const key = value.trim();
  if (key.length > 1000) return null;
  if (key.startsWith('sb_secret_')) return 'secret';
  if (/^sb_publishable_[A-Za-z0-9_-]{10,}$/.test(key)) return 'publishable';
  if (!JWT.test(key)) return null;
  let role;
  try {
    role = JSON.parse(Buffer.from(key.split('.')[1], 'base64url').toString('utf8')).role;
  } catch {
    return null;
  }
  if (role === 'service_role') return 'secret';
  return role === 'anon' ? 'anon' : null;
}

// Read at most MAX_READ_BYTES of the body as text, then drop the rest of the answer.
async function readStart(res) {
  if (!res.body) return '';
  const reader = res.body.getReader();
  const chunks = [];
  let size = 0;
  try {
    while (size < MAX_READ_BYTES) {
      const { done, value } = await reader.read();
      if (done) break;
      chunks.push(value);
      size += value.length;
    }
  } finally {
    await reader.cancel().catch(() => {});
  }
  return Buffer.concat(chunks).subarray(0, MAX_READ_BYTES).toString('utf8');
}

// Ask for one row of one table. Returns 'readable' (a row came back), 'closed' (no row: RLS
// on, no access, or an empty table, which look the same) or 'missing' (not in the API).
// Anything else throws, with a reason the user can act on.
async function probeTable(url, key, kind, table, signal) {
  const headers = { apikey: key, accept: 'application/json', 'user-agent': USER_AGENT };
  // A legacy JWT key also goes in Authorization, as Supabase documents. A publishable key is
  // not a JWT and goes in apikey only (tested live on 2 Dec 2026).
  if (kind === 'anon') headers.authorization = `Bearer ${key}`;
  // redirect: 'error': the request goes to the project's own host and nowhere else.
  const res = await fetch(`${url}/rest/v1/${encodeURIComponent(table)}?select=*&limit=1`, {
    redirect: 'error',
    signal,
    headers,
  });
  const text = await readStart(res);
  if (res.ok) {
    if (/^\s*\[\s*\]/.test(text)) return 'closed';
    if (/^\s*\[\s*\{/.test(text)) return 'readable';
    throw scanError(`Supabase sent an unexpected answer for table ${table}`);
  }
  let code;
  try {
    code = JSON.parse(text).code;
  } catch {
    // Not JSON (a gateway error page): the status alone tells the reason below.
  }
  // 42501 is Postgres "permission denied": the public role has no access to the table.
  if (code === '42501') return 'closed';
  // PGRST205 (PostgREST 12 and later) and 42P01: the table is not in the API's schema.
  // A bare 404 without these codes is not PostgREST's answer, so it falls through to the
  // generic reason instead of blaming the table name.
  if (code === 'PGRST205' || code === '42P01') return 'missing';
  if (res.status === 401 || res.status === 403) {
    throw scanError("Supabase refused the key; check it is the project's publishable or anon key");
  }
  throw scanError(`Supabase answered HTTP ${res.status}${code ? ` (${code})` : ''} for table ${table}`);
}

// Probe every table and return the findings: one critical finding per readable table.
// url, key and tables come from the app row, already checked when the app was added.
// If any table fails (an error, a timeout, or not found), it throws a reason, and the findings
// for the tables that did answer ride along on the error (err.findings), so the scan route
// saves them: one slow or misnamed table never hides an open one.
export async function supabaseFindings({ url, key, tables }) {
  // Checked again here, so a secret key or another host can never be used, even one put in
  // the database by hand.
  const kind = supabaseKeyKind(key);
  if (kind !== 'publishable' && kind !== 'anon') throw scanError('the saved key is not a public Supabase key');
  if (!/^https:\/\/[a-z0-9]+\.supabase\.co$/.test(url)) throw scanError('the saved project URL is not a supabase.co address');

  const signal = AbortSignal.timeout(TOTAL_TIMEOUT_MS);
  const settled = await Promise.allSettled(tables.map((table) => probeTable(url, key, kind, table, signal)));
  // A rejected probe has no value, so it counts as neither readable nor missing here.
  const results = settled.map((s) => s.value);

  const findings = tables
    .filter((_table, i) => results[i] === 'readable')
    .map((table) => ({
      check_type: 'supabase',
      severity: 'critical',
      title: `Table ${table} is readable with the public key`,
      details: { table },
    }));
  // The first failure is the reason shown; any others share the same cause or are less useful.
  const failed = settled.find((s) => s.status === 'rejected');
  if (failed) {
    failed.reason.findings = findings;
    throw failed.reason;
  }
  const missing = tables.filter((_table, i) => results[i] === 'missing');
  if (missing.length) {
    const err = scanError(
      `${missing.length === 1 ? 'table' : 'tables'} ${missing.join(', ')} not found in the project's API (check the names)`,
    );
    err.findings = findings;
    throw err;
  }
  return findings;
}

// The failure reason stored on the scan and shown to the user, in the style of the other
// checks: known causes in plain words, anything else with its code.
export function supabaseFailureReason(err, url) {
  const host = new URL(url).hostname;
  const code = err.cause?.code ?? err.code;
  const why =
    err.userMessage ??
    (err.name === 'TimeoutError' || err.name === 'AbortError' || code === 'ABORT_ERR'
      ? `it took longer than ${TOTAL_TIMEOUT_MS / 1000} seconds`
      : null) ??
    (code === 'ENOTFOUND' ? `${host} was not found in DNS` : null) ??
    `the request failed (${code ?? err.cause?.message ?? err.name ?? 'unknown error'})`;
  return `Could not check the Supabase project ${host}: ${why}.`;
}
