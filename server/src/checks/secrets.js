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
const MAX_UNPACKED_BYTES = 200 * 1024 * 1024;
const MAX_FILE_BYTES = 1024 * 1024;
// A repo full of matches would fill the database; the list stops here and says so.
const MAX_FINDINGS = 50;
// Below this many API calls left in the hour, the server log gets a warning.
const RATE_LIMIT_WARN_AT = 100;

// Known key formats. Each is specific enough to have few false alarms; generic
// "password = ..." rules are left out on purpose (too many false positives).
// Severities are a first pass; card 6 (severity rules and the score) may adjust them.
const PATTERNS = [
  { id: 'aws-access-key', title: 'AWS access key ID in code', regex: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g },
  { id: 'github-token', title: 'GitHub token in code', regex: /\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,})\b/g },
  { id: 'stripe-live-key', title: 'Stripe live secret key in code', regex: /\b[sr]k_live_[A-Za-z0-9]{20,}\b/g },
  { id: 'anthropic-key', title: 'Anthropic API key in code', regex: /\bsk-ant-[A-Za-z0-9_-]{20,}/g },
  // New OpenAI keys (sk-proj-..., sk-svcacct-..., sk-admin-...) and the older 48-character sk-... form.
  { id: 'openai-key', title: 'OpenAI API key in code', regex: /\bsk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{40,}|\bsk-[A-Za-z0-9]{48}\b/g },
  { id: 'google-api-key', title: 'Google API key in code', regex: /\bAIza[0-9A-Za-z_-]{35}/g },
  { id: 'slack-token', title: 'Slack token in code', regex: /\bxox[baprs]-[A-Za-z0-9-]{10,}/g },
  { id: 'private-key', title: 'Private key in code', regex: /-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----/g },
];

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
  return /^\.env(\..+)?$/i.test(name) && !/\.(example|sample|template)$/i.test(name);
}

// Keep only the first 4 characters, so the report shows which key it is without revealing it.
export function mask(value) {
  return `${value.slice(0, 4)}…`;
}

// The findings in one file. Pure function, so it is tested without a network.
export function secretFindings(path, text) {
  const findings = [];
  const add = (pattern, title, line, match) =>
    findings.push({ check_type: 'secrets', severity: 'high', title, details: { file: path, line, pattern, match } });

  if (isEnvFile(path.split('/').at(-1))) {
    add('env-file', 'A .env file is committed to the repo', null, null);
  }
  const lines = text.split('\n');
  for (let i = 0; i < lines.length; i++) {
    for (const { id, title, regex } of PATTERNS) {
      for (const [match] of lines[i].matchAll(regex)) {
        if (!SAMPLE.test(match)) add(id, title, i + 1, mask(match));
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

  // Step 1: ask the API for the default branch's tarball. It answers with a redirect to a
  // short-lived download link on codeload.github.com; it is not followed automatically, so
  // the token is never sent anywhere but api.github.com.
  const api = await fetch(
    `https://api.github.com/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/tarball`,
    {
      redirect: 'manual',
      signal,
      headers: {
        authorization: `Bearer ${token}`,
        accept: 'application/vnd.github+json',
        'x-github-api-version': '2022-11-28',
        'user-agent': USER_AGENT,
      },
    },
  );
  watchRateLimit(api.headers);
  // Only the status and headers are needed; free the connection.
  await api.body?.cancel();

  if (api.status === 404) throw scanError('the repo was not found or is private (LaunchCheck reads public repos only)');
  if ((api.status === 403 || api.status === 429) && api.headers.get('x-ratelimit-remaining') === '0') {
    const reset = new Date(Number(api.headers.get('x-ratelimit-reset')) * 1000);
    const at = Number.isNaN(reset.getTime()) ? 'later' : `after ${reset.toISOString().slice(11, 16)} UTC`;
    throw scanError(`the GitHub rate limit is reached; try again ${at}`);
  }
  if (api.status === 401) {
    console.error('Secrets check: GitHub refused GITHUB_TOKEN (401); it may be expired or revoked');
    throw scanError("GitHub refused the server's token");
  }
  if (api.status === 301) throw scanError('the repo was renamed or moved; remove the app and add it with its new URL');
  if (api.status !== 302 && api.status !== 307) throw scanError(`GitHub answered HTTP ${api.status}`);

  // Step 2: download from codeload.github.com only, without the token. Any other address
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
