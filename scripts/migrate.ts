import { Pool } from 'pg';
import fs from 'fs';
import path from 'path';

const url = process.env.DATABASE_URL;
if (!url) { console.error('DATABASE_URL is required.'); process.exit(1); }
const pool = new Pool({ connectionString: url });

async function main() {
  await pool.query('CREATE TABLE IF NOT EXISTS schema_migrations (version TEXT PRIMARY KEY, applied_at TIMESTAMPTZ NOT NULL)');
  const dir = path.join(process.cwd(), 'migrations');
  const files = fs.readdirSync(dir).filter((f) => f.endsWith('.sql')).sort();
  for (const file of files) {
    const version = file;
    const existing = await pool.query('SELECT 1 FROM schema_migrations WHERE version = $1', [version]);
    if (existing.rowCount) { console.log(`Skip ${version}`); continue; }
    const sql = fs.readFileSync(path.join(dir, file), 'utf8');
    await pool.query('BEGIN');
    try {
      await pool.query(sql);
      await pool.query('INSERT INTO schema_migrations (version, applied_at) VALUES ($1, NOW())', [version]);
      await pool.query('COMMIT');
      console.log(`Applied ${version}`);
    } catch (err) {
      await pool.query('ROLLBACK');
      console.error(`Failed ${version}:`, err);
      process.exit(1);
    }
  }
  await pool.end();
}

main();
