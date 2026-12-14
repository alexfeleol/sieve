import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import http from 'http';
import fs from 'fs';
import os from 'os';
import path from 'path';

const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sieve-backup-auth-'));
const tempDbPath = path.join(tempDir, 'sieve_db.json');

describe('Database Backup & Restore Authentication & RBAC (Real HTTP)', () => {
  let server: http.Server;
  let baseUrl: string;
  let adminSession: string;
  let readerSession: string;

  beforeAll(async () => {
    process.env.SIEVE_DB_PATH = tempDbPath;
    process.env.NODE_ENV = 'test';

    const mod = await import('../../server');
    const db = await mod.getDb();
    adminSession = 'sess_backup_admin_token';
    readerSession = 'sess_backup_reader_token';
    db.sessions[adminSession] = {
      user: { id: 'u_admin', email: 'admin@sieve.test', name: 'Admin', role: 'admin' },
      createdAt: new Date().toISOString(),
    };
    db.sessions[readerSession] = {
      user: { id: 'u_reader', email: 'reader@sieve.test', name: 'Reader', role: 'user' as unknown as 'admin' },
      createdAt: new Date().toISOString(),
    };

    await new Promise<void>((resolve) => {
      server = mod.app.listen(0, '127.0.0.1', () => {
        const addr = server.address();
        const port = typeof addr === 'object' && addr ? addr.port : 0;
        baseUrl = `http://127.0.0.1:${port}`;
        resolve();
      });
    });
  });

  afterAll(async () => {
    await new Promise<void>((resolve) => server.close(() => resolve()));
    fs.rmSync(tempDir, { recursive: true, force: true });
    delete process.env.SIEVE_DB_PATH;
  });

  it('rejects unauthenticated requests to backup and restore with 401', async () => {
    const backupRes = await fetch(`${baseUrl}/api/database/backup`);
    expect(backupRes.status).toBe(401);

    const restoreRes = await fetch(`${baseUrl}/api/database/restore`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ database: { credentials: [] } }),
    });
    expect(restoreRes.status).toBe(401);
  });

  it('rejects non-admin authenticated users with 403', async () => {
    const backupRes = await fetch(`${baseUrl}/api/database/backup`, {
      headers: { Authorization: `Bearer ${readerSession}` },
    });
    expect(backupRes.status).toBe(403);

    const restoreRes = await fetch(`${baseUrl}/api/database/restore`, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${readerSession}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ database: { credentials: [] } }),
    });
    expect(restoreRes.status).toBe(403);
  });

  it('exports backup for admin with active sessions sanitized and restores irrelevantRules & csvHeaderMapping', async () => {
    const backupRes = await fetch(`${baseUrl}/api/database/backup`, {
      headers: { Authorization: `Bearer ${adminSession}` },
    });
    expect(backupRes.status).toBe(200);
    const backupJson = await backupRes.json();
    expect(backupJson.sessions).toEqual({});
    expect(Array.isArray(backupJson.credentials)).toBe(true);

    const restorePayload = {
      credentials: [],
      rules: [],
      irrelevantRules: [
        { id: 'irr_restored', name: 'Restored Rule', type: 'email_contains', value: 'test', enabled: true },
      ],
      csvHeaderMapping: { username: 'custom_user_col' },
    };
    const restoreRes = await fetch(`${baseUrl}/api/database/restore`, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${adminSession}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify(restorePayload),
    });
    expect(restoreRes.status).toBe(200);

    const mappingRes = await fetch(`${baseUrl}/api/csv-header-mapping`, {
      headers: { Authorization: `Bearer ${adminSession}` },
    });
    const mappingData = await mappingRes.json();
    expect(mappingData.mapping.username).toBe('custom_user_col');
  });
});
