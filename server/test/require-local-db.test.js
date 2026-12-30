import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const guard = fileURLToPath(new URL('../scripts/require-local-db.js', import.meta.url));

// Runs the guard the way npm test does. It never connects to anything.
function runGuard(databaseUrl, extraEnv = {}) {
  // Node leaves out a setting whose value is undefined.
  const env = { ...process.env, PGHOST: undefined, DATABASE_URL: databaseUrl, ...extraEnv };
  return spawnSync(process.execPath, [guard], { env, encoding: 'utf8' });
}

test('local databases are accepted', () => {
  for (const url of [
    'postgres://postgres@localhost:5432/launchcheck',
    'postgres://postgres@LOCALHOST/launchcheck',
    'postgres://postgres:pw@127.0.0.1/launchcheck',
    'postgres://postgres@[::1]:5432/launchcheck',
    'postgres://postgres@%2Fvar%2Frun%2Fpostgresql/launchcheck', // Unix socket
  ]) {
    const { status, stderr } = runGuard(url);
    assert.equal(status, 0, `${url}: ${stderr}`);
  }
});

test('any other database is refused before a test runs, without printing the password', () => {
  for (const [url, env] of [
    ['postgres://me:hunter2@ep-x.eu-central-1.aws.neon.tech/db?sslmode=require'],
    ['postgres://me:hunter2@localhost.evil.test/db'],
    ['postgres://me:hunter2@192.168.1.20/db'],
    // pg lets ?host= win over the host in the address, and PGHOST fill in a missing one.
    ['postgres://me:hunter2@localhost/db?host=ep-x.neon.tech'],
    ['postgres:///db', { PGHOST: 'ep-x.neon.tech' }],
    ['postgres://me:hunter2@bad host/db'],
    // An unencoded @ and / in the password: pg takes part of the password for the host.
    ['postgres://me:pa@hunter2/word@ep-x.neon.tech/db'],
    // On Windows, two leading slashes, forward or back, are a path to another computer.
    ['postgres://me:hunter2@localhost/db?host=%2F%2Fserver%2Fpipe'],
    ['postgres://me:hunter2@localhost/db?host=%2F%5Cserver%5Cpipe'],
  ]) {
    const { status, stderr } = runGuard(url, env);
    assert.equal(status, 1, url);
    assert.match(stderr, /local database/, url);
    assert.doesNotMatch(stderr, /hunter2/, url);
  }
});

test('with no DATABASE_URL the guard steps aside: pool.js already refuses to start', () => {
  assert.equal(runGuard(undefined).status, 0);
});
