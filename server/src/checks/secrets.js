import { Readable, Transform } from 'node:stream';
import { pipeline } from 'node:stream/promises';
import { createGunzip } from 'node:zlib';
import tar from 'tar-stream';
import { scanError } from './headers.js';

// Check 1: secrets in code. Download the app's public GitHub repo once, read-only, as a
// tarball through the GitHub API, and look through its text files for known key formats.
// It runs only when the user confirmed the repo is theirs (see the scan route in routes/apps.js).
// A found secret is stored masked (first 4 characters); the full value is never saved or logged.

// The whole check, API call and download included, must finish within this time.
const TOTAL_TIMEOUT_MS = 15_000;
// Caps against a huge repo or a "zip bomb": the download as it arrives (gzipped), the
// unpacked tar stream, and each single file. A file over the cap is skipped, not an error.
const MAX_DOWNLOAD_BYTES = 10 * 1024 * 1024;
// Measured on a laptop, 14 Dec 2026: 50 MB of ordinary code takes 1 to 1.5 seconds of CPU.
// The slowest crafted files found take about 8, or 0.25 per 1 MB file. Render's small instance
// is slower (not measured), and TOTAL_TIMEOUT_MS can only stop the scan between two files.
const MAX_UNPACKED_BYTES = 50 * 1024 * 1024;
const MAX_FILE_BYTES = 1024 * 1024;
// A repo full of matches would fill the database; the list stops here and says so.
const MAX_FINDINGS = 50;
// Below this many API calls left in the hour, the server log gets a warning.
const RATE_LIMIT_WARN_AT = 100;

// Known key formats. Each is specific enough to have few false alarms; generic
// "password = ..." rules are left out on purpose (too many false positives).
// Severity rules (card 6): a key that opens an account or data directly is critical, like
// an open Supabase table. Keys with a narrower reach stay high: a Google API key (often a
// browser key limited by referrer), a Slack webhook (post-only), a Stripe webhook secret
// (forges events, opens no data).
// Exported for the test that every pattern has a fake key and a known severity: a pattern
// without one would make the whole scan fail to save.
export const PATTERNS = [
  { id: 'aws-access-key', severity: 'critical', title: 'AWS access key ID in code', regex: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g },
  { id: 'github-token', severity: 'critical', title: 'GitHub token in code', regex: /\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,})\b/g },
  { id: 'stripe-live-key', severity: 'critical', title: 'Stripe live secret key in code', regex: /\b[sr]k_live_[A-Za-z0-9]{20,}\b/g },
  { id: 'anthropic-key', severity: 'critical', title: 'Anthropic API key in code', regex: /\bsk-ant-[A-Za-z0-9_-]{20,}/g },
  // New OpenAI keys (sk-proj-..., sk-svcacct-..., sk-admin-...) and the older 48-character sk-... form.
  { id: 'openai-key', severity: 'critical', title: 'OpenAI API key in code', regex: /\bsk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{40,}|\bsk-[A-Za-z0-9]{48}\b/g },
  { id: 'google-api-key', severity: 'high', title: 'Google API key in code', regex: /\bAIza[0-9A-Za-z_-]{35}/g },
  // Slack tokens start with a numeric team or user id: xoxb-123456-...
  { id: 'slack-token', severity: 'critical', title: 'Slack token in code', regex: /\bxox[baprs]-\d{6,}-[A-Za-z0-9-]{6,}/g },
  { id: 'slack-webhook', severity: 'high', title: 'Slack webhook URL in code', regex: /hooks\.slack\.com\/services\/T[A-Za-z0-9_/]{20,}/g },
  { id: 'stripe-webhook-secret', severity: 'high', title: 'Stripe webhook signing secret in code', regex: /\bwhsec_[A-Za-z0-9]{24,}/g },
  { id: 'supabase-secret-key', severity: 'critical', title: 'Supabase secret key in code', regex: /\bsb_secret_[A-Za-z0-9_-]{20,}/g },
  // A Supabase service_role key is a JWT whose payload says "role":"service_role". The anon
  // key has the same shape but is public by design, so only service_role counts.
  {
    id: 'supabase-service-role',
    severity: 'critical',
    title: 'Supabase service_role key in code',
    // The (?<!...) start keeps a crafted line fast: with \b, every "-eyJ" in one long line
    // started a new search to the end of that line. The 4096 limits are a second guard.
    // {"role":"service_role"} is eyJ plus 28 characters, so a shorter payload is never parsed.
    regex: /(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{1,4096}\.eyJ[A-Za-z0-9_-]{28,4096}\.[A-Za-z0-9_-]{1,4096}/g,
    keep: (jwt) => {
      try {
        return JSON.parse(Buffer.from(jwt.split('.')[1], 'base64url').toString('utf8')).role === 'service_role';
      } catch {
        return false;
      }
    },
  },
  // A Postgres URL that carries a user, a password and a host. A local database or a
  // ${PLACEHOLDER} / <placeholder> password is not a leak. Each part has a length limit, so
  // the many "postgres://" in a crafted line cannot each search to the end of it.
  {
    id: 'database-url',
    severity: 'critical',
    title: 'Database URL with a password in code',
    regex: /\bpostgres(?:ql)?:\/\/[^\s:/@'"`]{1,256}:[^\s@'"`]{1,256}@[^\s/:?'"`]{1,256}/g,
    keep: (url) => {
      const [, password, host] = /:\/\/[^:]+:([^@]+)@(.+)$/.exec(url);
      return !/^[$<{]/.test(password) && !/^(localhost|127\.0\.0\.1|db|postgres)$/i.test(host);
    },
  },
  // RSA, EC, OPENSSH, ENCRYPTED and plain PKCS#8 keys, and PGP private key blocks.
  { id: 'private-key', severity: 'critical', title: 'Private key in code', regex: /-----BEGIN (?:[A-Z]+ )*PRIVATE KEY(?: BLOCK)?-----/g },
];

// The shortest key any pattern can report: a postgres:// URL with a one-letter user, password
// and host. Shorter lines are skipped, so a file of a million line breaks stays fast. A new
// pattern with a shorter match must lower this.
const MIN_KEY_LENGTH = 16;

// Documentation samples (AWS's AKIAIOSFODNN7EXAMPLE, "sk_live_example...") are not real keys.
const SAMPLE = /example/i;

// Folders and files that are not the app's own code: installed packages, build output,
// lockfiles (full of hashes) and minified bundles.
const SKIP_DIRS = new Set(['node_modules', 'dist', 'build', 'vendor', '.next', 'coverage']);
const SKIP_FILES = new Set([
  'package-lock.json',
  'yarn.lock',
  'pnpm-lock.yaml',
  'bun.lockb',
  'composer.lock',
  'Gemfile.lock',
  'poetry.lock',
  'Cargo.lock',
]);

// True if the repo path should not be read. Exported for the tests.
export function skipPath(path) {
  const parts = path.split('/');
  const name = parts.at(-1);
  return (
    parts.slice(0, -1).some((dir) => SKIP_DIRS.has(dir)) ||
    SKIP_FILES.has(name) ||
    /\.min\.(js|css)$|\.map$/i.test(name)
  );
}

// .env and .env.local hold real settings; .env.example and friends are meant to be shared.
function isEnvFile(name) {
  return /^\.env(\..+)?$/i.test(name) && !/\.(example|sample|template|dist|defaults)$/i.test(name);
}

// Keep only the first 4 characters, so the report shows which key it is without revealing it.
export function mask(value) {
  return `${value.slice(0, 4)}…`;
}

// The findings in one file. Pure function, so it is tested without a network.
export function secretFindings(path, text) {
  const findings = [];
  const add = (pattern, severity, title, line, match) =>
    findings.push({ check_type: 'secrets', severity, title, details: { file: path, line, pattern, match } });

  // A committed .env is high: it often holds keys, but the file alone proves none.
  if (isEnvFile(path.split('/').at(-1))) {
    add('env-file', 'high', 'A .env file is committed to the repo', null, null);
  }
  const lines = text.split('\n');
  for (let i = 0; i < lines.length; i++) {
    if (lines[i].length < MIN_KEY_LENGTH) continue;
    for (const { id, severity, title, regex, keep } of PATTERNS) {
      for (const [match] of lines[i].matchAll(regex)) {
        if (!SAMPLE.test(match) && (!keep || keep(match))) add(id, severity, title, i + 1, mask(match));
      }
    }
  }
  return findings;
}

// Passes bytes through, failing with `reason` once more than `max` bytes went by.
function byteLimit(max, reason) {
  let seen = 0;
  return new Transform({
    transform(chunk, _encoding, done) {
      seen += chunk.length;
      done(seen > max ? scanError(reason) : null, chunk);
    },
  });
}

// Read a gzipped tarball stream (GitHub's format) and return the secrets findings.
// Each file is checked as it arrives and then dropped, so memory holds one file at a time.
// Exported so the tests can feed it a tarball built in memory.
export async function tarballFindings(gzipped, signal) {
  const extract = tar.extract();
  const unpacking = pipeline(
    gzipped,
    byteLimit(MAX_DOWNLOAD_BYTES, `the repo download is over ${MAX_DOWNLOAD_BYTES / 1024 / 1024} MB`),
    createGunzip(),
    byteLimit(MAX_UNPACKED_BYTES, `the repo is over ${MAX_UNPACKED_BYTES / 1024 / 1024} MB unpacked`),
    extract,
    { signal },
  );
  // If reading the entries fails first, the pipeline rejects too; this stops that second
  // rejection being reported as unhandled. The first error is the one thrown below.
  unpacking.catch(() => {});

  const findings = [];
  // Matches past MAX_FINDINGS are only counted, never kept, so a repo full of keys
  // cannot fill the server's memory.
  let total = 0;
  for await (const entry of extract) {
    // GitHub puts everything in one top-level folder (owner-repo-commit/); drop it.
    const path = entry.header.name.split('/').slice(1).join('/');
    if (entry.header.type !== 'file' || entry.header.size > MAX_FILE_BYTES || skipPath(path)) {
      entry.resume(); // skip the body without keeping it
      continue;
    }
    const chunks = [];
    for await (const chunk of entry) chunks.push(chunk);
    const text = Buffer.concat(chunks).toString('utf8');
    // A NUL byte means a binary file (an image, a font): nothing to read.
    if (text.includes('\0')) continue;
    const found = secretFindings(path, text);
    total += found.length;
    findings.push(...found.slice(0, MAX_FINDINGS - findings.length));
  }
  await unpacking;

  if (total > MAX_FINDINGS) {
    const more = total - MAX_FINDINGS;
    findings.push({
      check_type: 'secrets',
      severity: 'high',
      title: `${more} more possible secrets found; only the first ${MAX_FINDINGS} are listed`,
      details: { file: null, line: null, pattern: 'more', match: null },
    });
  }
  return findings;
}

const USER_AGENT = 'LaunchCheck secrets check (read-only)';

// Log a warning when the token's hourly allowance runs low, so it is seen before scans fail.
function watchRateLimit(headers) {
  const remaining = headers.get('x-ratelimit-remaining');
  if (remaining !== null && Number(remaining) < RATE_LIMIT_WARN_AT) {
    console.warn(`GitHub API: ${remaining} calls left this hour (secrets check)`);
  }
}

// Turn GitHub API errors into reasons the user can act on. Other statuses pass through.
function throwForApiError(res) {
  if (res.status === 404) throw scanError('the repo was not found or is private (LaunchCheck reads public repos only)');
  if ((res.status === 403 || res.status === 429) && res.headers.get('x-ratelimit-remaining') === '0') {
    const reset = new Date(Number(res.headers.get('x-ratelimit-reset')) * 1000);
    const at = Number.isNaN(reset.getTime()) ? 'later' : `after ${reset.toISOString().slice(11, 16)} UTC`;
    throw scanError(`the GitHub rate limit is reached; try again ${at}`);
  }
  if (res.status === 401) {
    console.error('Secrets check: GitHub refused GITHUB_TOKEN (401); it may be expired or revoked');
    throw scanError("GitHub refused the server's token");
  }
  if (res.status === 301) throw scanError('the repo was renamed or moved; remove the app and add it with its new URL');
}

// Download the repo through the GitHub API and return its secrets findings.
// repoUrl is already cleaned by cleanRepoUrl (routes/apps.js): https://github.com/<owner>/<repo>.
export async function repoSecretFindings(repoUrl) {
  // The token only raises the rate limit (60 to 5,000 calls an hour); it must have
  // public-repo read access only. No token means no check: never fall back to anonymous
  // calls, which share Render's IP with other apps and fail at random.
  const token = process.env.GITHUB_TOKEN;
  if (!token) {
    console.error('Secrets check: GITHUB_TOKEN is not set on the server');
    throw scanError('the server is missing its GitHub token');
  }
  const [, owner, repo] = new URL(repoUrl).pathname.split('/');
  const signal = AbortSignal.timeout(TOTAL_TIMEOUT_MS);

  // Both API calls go to api.github.com only. Redirects are never followed automatically,
  // so the token is never sent anywhere else.
  const base = `https://api.github.com/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}`;
  const callApi = async (url) => {
    const res = await fetch(url, {
      redirect: 'manual',
      signal,
      headers: {
        authorization: `Bearer ${token}`,
        accept: 'application/vnd.github+json',
        'x-github-api-version': '2022-11-28',
        'user-agent': USER_AGENT,
      },
    });
    watchRateLimit(res.headers);
    throwForApiError(res);
    return res;
  };

  // Step 1: the repo's details. Refuse anything not marked public, in code, so a token
  // that can read private repos (a classic token, a wrong setting) still cannot expose
  // the token owner's private repos to other users.
  const meta = await callApi(base);
  if (meta.status !== 200) {
    await meta.body?.cancel();
    throw scanError(`GitHub answered HTTP ${meta.status}`);
  }
  if ((await meta.json()).private !== false) {
    throw scanError('the repo is private (LaunchCheck reads public repos only)');
  }

  // Step 2: ask for the default branch's tarball. GitHub answers with a redirect to a
  // short-lived download link on codeload.github.com.
  const api = await callApi(`${base}/tarball`);
  // Only the status and headers are needed; free the connection.
  await api.body?.cancel();
  if (api.status !== 302 && api.status !== 307) throw scanError(`GitHub answered HTTP ${api.status}`);

  // Step 3: download from codeload.github.com only, without the token. Any other address
  // in the redirect is refused, so our server never fetches somewhere unexpected.
  let download;
  try {
    download = new URL(api.headers.get('location'));
  } catch {
    throw scanError('GitHub sent an invalid download address');
  }
  if (download.protocol !== 'https:' || download.hostname !== 'codeload.github.com' || download.port) {
    throw scanError('GitHub sent the download to an unexpected address');
  }
  const res = await fetch(download, { redirect: 'error', signal, headers: { 'user-agent': USER_AGENT } });
  if (!res.ok || !res.body) {
    await res.body?.cancel();
    throw scanError(`the repo download failed (HTTP ${res.status})`);
  }
  return tarballFindings(Readable.fromWeb(res.body), signal);
}

// The failure reason stored on the scan and shown to the user, in the style of
// scanFailureReason in headers.js: known causes in plain words, anything else with its code.
export function secretsFailureReason(err, repoUrl) {
  const repo = new URL(repoUrl).pathname.slice(1);
  const code = err.cause?.code ?? err.code;
  const why =
    err.userMessage ??
    (err.name === 'TimeoutError' || err.name === 'AbortError' || code === 'ABORT_ERR'
      ? `it took longer than ${TOTAL_TIMEOUT_MS / 1000} seconds`
      : null) ??
    (code === 'Z_DATA_ERROR' ? 'the download from GitHub was damaged' : null) ??
    `the request failed (${code ?? err.name ?? 'unknown error'})`;
  return `Could not read the GitHub repo ${repo}: ${why}.`;
}
