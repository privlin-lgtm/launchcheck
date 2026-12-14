import { test } from 'node:test';
import assert from 'node:assert/strict';
import { Readable } from 'node:stream';
import { createGzip } from 'node:zlib';
import tar from 'tar-stream';
import {
  mask,
  PATTERNS,
  repoSecretFindings,
  secretFindings,
  secretsFailureReason,
  skipPath,
  tarballFindings,
} from '../src/checks/secrets.js';
import { scanError } from '../src/checks/headers.js';
import { SEVERITY_POINTS } from '../src/score.js';

// Check 1 (secrets in code): the key patterns, the skip rules, and the tarball reader.
// No test needs the network: tarballs are built in memory with tar-stream.
//
// Every fake key is glued together from pieces, so this file never holds a whole
// key-shaped string: GitHub's push protection does not block it, and scanning
// LaunchCheck's own repo stays clean.
const FAKE = {
  'aws-access-key': 'AKIA' + 'Q7RZK2LM' + 'N8PXW4TY',
  'github-token': 'ghp_' + 'a1B2'.repeat(9),
  'stripe-live-key': 'sk' + '_live_' + 'x9Y8'.repeat(6),
  'anthropic-key': 'sk-' + 'ant-' + 'api03-' + 'Zq7'.repeat(8),
  'openai-key': 'sk-' + 'proj-' + 'Ab3_'.repeat(12),
  'google-api-key': 'AI' + 'za' + 'Sy' + 'D4'.repeat(16) + 'x',
  'slack-token': 'xox' + 'b-' + '1234567890-abcdefghij',
  'slack-webhook': 'hooks.slack.com/' + 'services/' + 'T0123ABCD/B0123ABCD/' + 'Qw3'.repeat(8),
  'stripe-webhook-secret': 'wh' + 'sec_' + 'Lm4n'.repeat(7),
  'supabase-secret-key': 'sb_' + 'secret_' + 'Pz8'.repeat(9),
  // A JWT whose payload is {"role":"service_role"}, built at run time.
  'supabase-service-role': jwt({ role: 'service_role' }),
  'database-url': 'postgres' + 'ql://app:' + 'Xk92mPqT' + '@db.abcd.supabase.co',
  'private-key': '-----BEGIN ' + 'RSA PRIVATE KEY-----',
};

// header.payload.signature, base64url-encoded like a real JWT.
function jwt(payload) {
  const part = (obj) => Buffer.from(JSON.stringify(obj)).toString('base64url');
  return `${part({ alg: 'HS256', typ: 'JWT' })}.${part(payload)}.${'s1g'.repeat(10)}`;
}

// Card 6 severity rules: keys with a narrower reach stay high, every other key is critical.
const HIGH = new Set(['google-api-key', 'slack-webhook', 'stripe-webhook-secret']);

test('each key format is found, with its file, line, a masked value and its severity', () => {
  for (const [pattern, key] of Object.entries(FAKE)) {
    const findings = secretFindings('src/config.js', `// settings\nconst key = "${key}";\n`);
    assert.equal(findings.length, 1, pattern);
    assert.deepEqual(findings[0].details, { file: 'src/config.js', line: 2, pattern, match: mask(key) }, pattern);
    assert.equal(findings[0].check_type, 'secrets');
    assert.equal(findings[0].severity, HIGH.has(pattern) ? 'high' : 'critical', pattern);
  }
  // Spelled out, as the plan's done-when asks: an AWS key is critical, a Google API key is high.
  assert.equal(secretFindings('a.js', FAKE['aws-access-key'])[0].severity, 'critical');
  assert.equal(secretFindings('a.js', FAKE['google-api-key'])[0].severity, 'high');
});

test('every pattern has a fake key above and a severity the score knows', () => {
  // A new pattern without a severity would save a NULL severity and lose the whole scan.
  assert.deepEqual(PATTERNS.map((p) => p.id).sort(), Object.keys(FAKE).sort());
  for (const { id, severity } of PATTERNS) assert.ok(severity in SEVERITY_POINTS, id);
});

test('the stored value never keeps more than 4 characters of the key', () => {
  for (const key of Object.values(FAKE)) {
    const { match } = secretFindings('a.js', key)[0].details;
    assert.equal(match, `${key.slice(0, 4)}…`);
    assert.ok(!match.includes(key.slice(4, 8)), 'nothing past the first 4 characters');
  }
});

test('documentation samples and ordinary code give no findings', () => {
  const samples = [
    'AKIA' + 'IOSFODNN7' + 'EXAMPLE', // AWS's own documented sample key
    'sk' + '_live_' + 'Example' + '1234567890abcdef',
    'const skeleton = "sk-loading-spinner";',
    'const url = "https://github.com/you/your-app";',
    'password = process.env.DB_PASSWORD',
    'xox' + 'b-----------', // dashes only, not a Slack token
    jwt({ role: 'anon' }), // the Supabase anon key is public by design
    'postgres' + '://postgres:postgres@localhost:5432/app', // a local database
    'postgres' + 'ql://user:${DB_PASSWORD}@db.acme.org/app', // a placeholder password
  ];
  assert.deepEqual(secretFindings('src/app.js', samples.join('\n')), []);
});

// A running regex cannot be interrupted, so one crafted file could hold up the whole server.
// Each case is 1 MB, the largest file the check reads, with a real-looking key on the line
// after it to prove the scan still works.
const MB = 1024 * 1024;
const oneLine = (unit) => unit.repeat(Math.ceil(MB / unit.length)).slice(0, MB);
for (const [name, text, pattern, line] of [
  ['one line of "-eyJ" repeated', oneLine('-eyJ'), 'supabase-service-role', 2],
  ['one line of unfinished database URLs', oneLine('postgres' + '://a:'), 'database-url', 2],
  ['only line breaks', '\n'.repeat(MB), 'aws-access-key', MB + 2],
]) {
  test(`a crafted 1 MB file is scanned in under 500 ms: ${name}`, () => {
    const start = performance.now();
    const findings = secretFindings('src/app.js', `${text}\n${FAKE[pattern]}`);
    const ms = Math.round(performance.now() - start);
    assert.deepEqual(findings.map((f) => [f.details.pattern, f.details.line]), [[pattern, line]]);
    assert.ok(ms < 500, `took ${ms} ms`);
  });
}

test('the shortest possible key, 16 characters, is found alone on its line', () => {
  const key = 'postgres' + '://a:b@c';
  assert.equal(key.length, 16);
  const findings = secretFindings('src/app.js', `\n${key}\n`);
  assert.deepEqual(findings.map((f) => [f.details.pattern, f.details.line]), [['database-url', 2]]);
});

test('a committed .env file is a finding; .env.example and friends are not', () => {
  for (const path of ['.env', 'server/.env.local', '.env.production']) {
    const findings = secretFindings(path, 'PORT=3000\n');
    assert.deepEqual(findings.map((f) => f.details.pattern), ['env-file'], path);
    assert.equal(findings[0].severity, 'high', 'the file alone proves no key');
  }
  for (const path of ['.env.example', 'server/.env.sample', '.env.template', '.env.dist', '.env.defaults', 'docs/env.md']) {
    assert.deepEqual(secretFindings(path, 'PORT=3000\n'), [], path);
  }
});

test('installed packages, build output, lockfiles and minified files are skipped', () => {
  for (const path of ['node_modules/x/index.js', 'client/dist/app.js', 'package-lock.json', 'web/yarn.lock', 'a/b.min.js', 'app.js.map']) {
    assert.equal(skipPath(path), true, path);
  }
  for (const path of ['src/index.js', 'distance.js', 'build.sh', 'README.md']) {
    assert.equal(skipPath(path), false, path);
  }
});

// A gzipped tarball shaped like GitHub's: everything inside one owner-repo-commit/ folder.
function githubTarball(files) {
  const pack = tar.pack();
  for (const [name, content] of files) pack.entry({ name: `someone-their-app-abc1234/${name}` }, content);
  pack.finalize();
  return pack.pipe(createGzip());
}

test('the tarball reader drops the top folder, skips what it should, and reads the rest', async () => {
  const key = FAKE['aws-access-key'];
  // Over 100 characters with no slash to split on, so tar-stream stores it as a long (pax) name.
  const longName = `src/${'very-long-file-name-'.repeat(6)}.js`;
  const findings = await tarballFindings(
    githubTarball([
      ['src/config.js', `const a = 1;\nconst key = "${key}";\n`],
      [longName, key],
      ['node_modules/pkg/index.js', key],
      ['package-lock.json', key],
      ['logo.png', Buffer.concat([Buffer.from([0x89, 0x50, 0x00]), Buffer.from(key)])],
      ['.env', 'SECRET=1\n'],
      ['.env.example', 'SECRET=\n'],
      ['README.md', 'Nothing to see here.\n'],
    ]),
  );
  assert.deepEqual(
    findings.map((f) => [f.details.file, f.details.line, f.details.pattern]),
    [
      ['src/config.js', 2, 'aws-access-key'],
      [longName, 1, 'aws-access-key'],
      ['.env', null, 'env-file'],
    ],
  );
});

test('a repo with no secrets gives no findings', async () => {
  const findings = await tarballFindings(githubTarball([['src/index.js', 'console.log("hi");\n'], ['README.md', '# App\n']]));
  assert.deepEqual(findings, []);
});

test('more than 50 secrets are cut to 50 plus one line saying how many more', async () => {
  const many = Array.from({ length: 60 }, () => FAKE['github-token']).join('\n');
  const findings = await tarballFindings(githubTarball([['src/keys.js', many]]));
  assert.equal(findings.length, 51);
  assert.match(findings.at(-1).title, /^10 more possible secrets found/);
  assert.equal(findings.at(-1).severity, 'high');
});

test('PGP private key blocks count as private keys', () => {
  const findings = secretFindings('keys/me.asc', '-----BEGIN ' + 'PGP PRIVATE KEY BLOCK-----');
  assert.deepEqual(findings.map((f) => f.details.pattern), ['private-key']);
});

test('a repo over 50 MB unpacked is refused with a plain reason', async () => {
  // Zeros compress to almost nothing, so this is also the "zip bomb" case.
  const err = await tarballFindings(githubTarball([['big.bin', Buffer.alloc(51 * 1024 * 1024)]])).catch((e) => e);
  assert.match(secretsFailureReason(err, 'https://github.com/you/app'), /over 50 MB unpacked/);
});

test('a download that stalls is stopped by the timeout, not left hanging', async () => {
  const stalled = new Readable({ read() {} }); // never sends a byte
  const err = await tarballFindings(stalled, AbortSignal.timeout(50)).catch((e) => e);
  assert.match(secretsFailureReason(err, 'https://github.com/you/app'), /took longer than 15 seconds/);
});

test('a damaged download fails with a plain reason', async () => {
  const err = await tarballFindings(Readable.from([Buffer.from('this is not gzip')])).catch((e) => e);
  assert.ok(err instanceof Error);
  assert.equal(
    secretsFailureReason(err, 'https://github.com/you/app'),
    'Could not read the GitHub repo you/app: the download from GitHub was damaged.',
  );
});

test('failure reasons name the repo and say why', () => {
  const repo = 'https://github.com/you/app';
  assert.equal(secretsFailureReason(scanError('it is private'), repo), 'Could not read the GitHub repo you/app: it is private.');
  const timeout = new DOMException('The operation was aborted due to timeout', 'TimeoutError');
  assert.match(secretsFailureReason(timeout, repo), /took longer than 15 seconds/);
  const dns = Object.assign(new TypeError('fetch failed'), { cause: { code: 'ENOTFOUND' } });
  assert.match(secretsFailureReason(dns, repo), /request failed \(ENOTFOUND\)/);
});

test('without GITHUB_TOKEN the check refuses to run instead of calling GitHub anonymously', async () => {
  const saved = process.env.GITHUB_TOKEN;
  delete process.env.GITHUB_TOKEN;
  try {
    await assert.rejects(repoSecretFindings('https://github.com/you/app'), { userMessage: 'the server is missing its GitHub token' });
  } finally {
    if (saved !== undefined) process.env.GITHUB_TOKEN = saved;
  }
});
