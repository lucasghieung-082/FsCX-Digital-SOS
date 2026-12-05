import { Pool } from 'pg';
import type { ReportRecord, ReportStorage } from './reportStorage';

export class PostgresReportStorage implements ReportStorage {
  private pool: Pool;

  constructor(connectionString: string) {
    this.pool = new Pool({ connectionString, max: 5, connectionTimeoutMillis: 5000 });
  }

  async init() {
    await this.pool.query(`CREATE TABLE IF NOT EXISTS community_reports (
      id TEXT PRIMARY KEY,
      type TEXT NOT NULL,
      value TEXT NOT NULL,
      description TEXT NOT NULL,
      status TEXT NOT NULL,
      created_at TIMESTAMPTZ NOT NULL
    )`);
  }

  async list() {
    const res = await this.pool.query('SELECT id, type, value, description, status, created_at AS "createdAt" FROM community_reports ORDER BY created_at DESC');
    return res.rows as ReportRecord[];
  }

  async create(record: ReportRecord) {
    await this.pool.query(
      'INSERT INTO community_reports (id, type, value, description, status, created_at) VALUES ($1,$2,$3,$4,$5,$6)',
      [record.id, record.type, record.value, record.description, record.status, record.createdAt]
    );
  }
}
