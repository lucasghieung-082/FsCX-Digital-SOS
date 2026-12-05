import { Pool } from 'pg';
import fs from 'fs';
import path from 'path';

const url = process.env.DATABASE_URL;
if (!url) { console.error('DATABASE_URL is required.'); process.exit(1); }
if (!process.argv.includes('--confirm')) { console.error('Use --confirm to run import.'); process.exit(1); }

const filePath = path.join(process.cwd(), 'data', 'community-reports.json');
const pool = new Pool({ connectionString: url });

async function main() {
  if (!fs.existsSync(filePath)) { console.log('No source file. Nothing to import.'); await pool.end(); return; }
  const raw = fs.readFileSync(filePath, 'utf8');
  const list = JSON.parse(raw);
  if (!Array.isArray(list)) { console.error('Invalid source format.'); process.exit(1); }
  let imported = 0, skipped = 0, invalid = 0;
  await pool.query('BEGIN');
  try {
    for (const r of list) {
      if (!r?.id || !r?.value || !r?.description) { invalid++; continue; }
      const existing = await pool.query('SELECT 1 FROM community_reports WHERE id = $1', [r.id]);
      if (existing.rowCount) { skipped++; continue; }
      await pool.query('INSERT INTO community_reports (id,type,value,description,status,created_at) VALUES ($1,$2,$3,$4,$5,$6)', [r.id, r.type || 'other', r.value, r.description, r.status || 'pending', r.createdAt || new Date().toISOString()]);
      imported++;
    }
    await pool.query('COMMIT');
  } catch (err) {
    await pool.query('ROLLBACK');
    console.error('Import failed:', err);
    process.exit(1);
  }
  console.log(`Imported: ${imported}, skipped: ${skipped}, invalid: ${invalid}`);
  await pool.end();
}

main();
