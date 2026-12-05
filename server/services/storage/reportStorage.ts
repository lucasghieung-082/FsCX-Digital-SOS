export interface ReportRecord { id: string; type: string; value: string; description: string; status: string; createdAt: string; }

export interface ReportStorage {
  list(): Promise<ReportRecord[]>;
  create(record: ReportRecord): Promise<void>;
}

export class FileReportStorage implements ReportStorage {
  constructor(private filePath: string) {}
  async list() {
    try { return JSON.parse(require('fs').readFileSync(this.filePath, 'utf8')); } catch { return []; }
  }
  async create(record: ReportRecord) {
    const fs = require('fs');
    const path = require('path');
    fs.mkdirSync(path.dirname(this.filePath), { recursive: true });
    const list = await this.list();
    list.unshift(record);
    fs.writeFileSync(this.filePath, JSON.stringify(list, null, 2));
  }
}
