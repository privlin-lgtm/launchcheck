import { test } from 'node:test';
import assert from 'node:assert/strict';
import { pool } from '../src/db/pool.js';

// pg emits 'error' on the pool when the database drops an idle connection. With no listener,
// Node throws it as an unhandled event and the whole server stops.
// Needs DATABASE_URL to be set, but never connects.
test('a lost idle connection is logged by its message only and does not throw', (t) => {
  const log = t.mock.method(console, 'error', () => {});
  const err = Object.assign(new Error('x'), { query: 'select secret', client: { password: 'secret' } });

  assert.doesNotThrow(() => pool.emit('error', err));

  assert.deepEqual(
    log.mock.calls.map((call) => call.arguments),
    [['Database: idle connection lost: x']],
  );
});
