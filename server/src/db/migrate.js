import { readdir, readFile } from 'node:fs/promises';
import { pool } from './pool.js';

// Migration runner: applies every .sql file in migrations/ that has not run yet,
// in filename order (001_, 002_, ...). Run with: npm run migrate
//
// Applied files are recorded in schema_migrations, so running it twice is safe.
// Each file runs in its own transaction: it either applies fully or not at all.
// Never edit a file that has already run on a shared database; add a new file instead.
//
// shortcut: no lock against two runs at the same moment; fine while one person deploys.

const dir = new URL('./migrations/', import.meta.url);

await pool.query(`
  create table if not exists schema_migrations (
    name text primary key,
    applied_at timestamptz not null default now()
  )
`);

const { rows } = await pool.query('select name from schema_migrations');
const applied = new Set(rows.map((row) => row.name));
const files = (await readdir(dir)).filter((file) => file.endsWith('.sql')).sort();

for (const file of files) {
  if (applied.has(file)) continue;

  const sql = await readFile(new URL(file, dir), 'utf8');
  const client = await pool.connect();
  try {
    await client.query('begin');
    await client.query(sql);
    await client.query('insert into schema_migrations (name) values ($1)', [file]);
    await client.query('commit');
    console.log(`Applied ${file}`);
  } catch (err) {
    await client.query('rollback');
    console.error(`Migration ${file} failed and was rolled back.`);
    throw err;
  } finally {
    client.release();
  }
}

console.log('Migrations up to date.');
await pool.end();
