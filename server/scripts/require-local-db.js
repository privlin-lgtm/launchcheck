// First step of npm test: stops the run unless DATABASE_URL is a local database.
// The tests write and delete rows, and server/.env can hold a hosted address.
import pg from 'pg';

const LOCAL_HOSTS = new Set(['localhost', '127.0.0.1', '::1']);

// Not set: src/db/pool.js already refuses, with its own message.
if (process.env.DATABASE_URL) {
  // Ask pg itself which host it would connect to. Reading the address by hand would miss
  // ?host=... in the query string and the PGHOST setting. This does not connect.
  let host = '';
  try {
    host = new pg.Client({ connectionString: process.env.DATABASE_URL }).host;
  } catch {
    // An address pg cannot read is refused below, like any other that is not local.
  }

  // One leading / is a Unix socket on this machine; two, forward or back, are a network path on Windows.
  const local = LOCAL_HOSTS.has(host.toLowerCase()) || /^\/(?![\/\\])/.test(host);
  if (!local) {
    // Never print the host or pg's error: a badly encoded password can end up in either.
    console.error(
      'npm test needs a local database, because it writes and deletes rows, and DATABASE_URL is not one.\n' +
        'Set it to a local one, for example postgres://postgres@localhost:5432/launchcheck',
    );
    process.exit(1);
  }
}
