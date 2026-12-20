// Postgres connection: checks DATABASE_URL at startup and exports the pool every query uses.
import pg from 'pg';

// Fail at startup, loudly, if the database is not configured.
// A missing value must never fall back to a default that silently points elsewhere.
if (!process.env.DATABASE_URL) {
  throw new Error('DATABASE_URL is not set. Copy .env.example to server/.env and fill it in.');
}

// One shared connection pool for the whole API. Every query goes through it.
// Neon needs TLS; its connection string carries sslmode=require, which pg reads.
export const pool = new pg.Pool({
  connectionString: process.env.DATABASE_URL,
  connectionTimeoutMillis: 10_000,
  query_timeout: 30_000, // migrations use this pool too, so one that needs longer fails the deploy
});

// Without this listener, the database dropping an idle connection crashes the server. The pool has
// already removed that connection. Message only: err.client holds the connection settings.
pool.on('error', (err) => console.error(`Database: idle connection lost: ${err.message}`));
