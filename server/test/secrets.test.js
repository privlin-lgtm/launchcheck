import { test } from 'node:test';
import assert from 'node:assert/strict';
import { Readable } from 'node:stream';
import { createGzip } from 'node:zlib';
import tar from 'tar-stream';
import {
  mask,
  repoSecretFindings,
  secretFindings,
  secretsFailureReason,
  skipPath,
  tarballFindings,
} from '../src/checks/secrets.js';
import { scanError } from '../src/checks/headers.js';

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
  'private-key': '-----BEGIN ' + 'RSA PRIVATE KEY-----',
};

test('each key format is found, with its file, line and a masked value', () => {
  for (const [pattern, key] of Object.entries(FAKE)) {
    const findings = secretFindings('src/config.js', `// settings\nconst key = "${key}";\n`);
    assert.equal(findings.length, 1, pattern);
    assert.deepEqual(findings[0].details, { file: 'src/config.js', line: 2, pattern, match: mask(key) }, pattern);
    assert.equal(findings[0].check_type, 'secrets');
    assert.equal(findings[0].severity, 'high');
  }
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
  ];
  assert.deepEqual(secretFindings('src/app.js', samples.join('\n')), []);
});

test('a committed .env file is a finding; .env.example and friends are not', () => {
  for (const path of ['.env', 'server/.env.local', '.env.production']) {
    const findings = secretFindings(path, 'PORT=3000\n');
    assert.deepEqual(findings.map((f) => f.details.pattern), ['env-file'], path);
  }
  for (const path of ['.env.example', 'server/.env.sample', '.env.template', 'docs/env.md']) {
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
