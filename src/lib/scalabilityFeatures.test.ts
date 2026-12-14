import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import http from 'http';
import fs from 'fs';
import os from 'os';
import path from 'path';
import type { AddressInfo } from 'net';
import { calculateDashboardStats } from './statsEngine';
import { calculateDashboardStatsAsync, terminateStatsWorker } from './statsWorkerClient';
import { buildDemoCredentials, DEMO_ORG_DOMAINS } from './demoDataset';
import { INITIAL_RULES } from './defaults';

describe('Scalability Features (Chunked Backup Restore & Async Stats Worker)', () => {
  let server: http.Server;
  let baseUrl = '';
  let adminToken = '';
  let tmpDir = '';

  beforeAll(async () => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sieve-scale-test-'));
    process.env.SIEVE_DB_PATH = path.join(tmpDir, 'sieve_db.json');

    const { app, resetDbCacheForTests, getDb, saveDb } = await import('../../server');
    resetDbCacheForTests();
    const db = await getDb();
    adminToken = 'test_chunked_restore_admin_token';
    db.sessions = {
      [adminToken]: {
        user: {
          id: 'master_admin_1',
          username: 'admin',
          name: 'Master Admin',
          email: 'admin@acme.corp',
          role: 'admin',
          isMaster: true,
        },
        createdAt: new Date().toISOString(),
      },
    };
    saveDb(db);

    await new Promise<void>((resolve) => {
      server = app.listen(0, '127.0.0.1', () => {
        const addr = server.address() as AddressInfo;
        baseUrl = `http://127.0.0.1:${addr.port}`;
        resolve();
      });
    });
  });

  afterAll(async () => {
    terminateStatsWorker();
    if (server) {
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
    const { resetDbCacheForTests } = await import('../../server');
    resetDbCacheForTests();
    if (tmpDir) {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('computes identical DashboardStats asynchronously via statsWorkerClient (with graceful fallback)', async () => {
    const enabledRules = INITIAL_RULES.map((r) => ({ ...r, enabled: true }));
    const demoCreds = buildDemoCredentials(enabledRules);

    const syncStats = calculateDashboardStats(demoCreds, enabledRules, DEMO_ORG_DOMAINS);
    const asyncStats = await calculateDashboardStatsAsync(demoCreds, enabledRules, DEMO_ORG_DOMAINS);

    expect(asyncStats).toEqual(syncStats);
  });

  it('restores credentials across multiple chunks via /api/database/restore/init, /chunk, and /commit', async () => {
    const headers = {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${adminToken}`,
    };
    const enabledRules = INITIAL_RULES.map((r) => ({ ...r, enabled: true }));
    const demoCreds = buildDemoCredentials(enabledRules);
    const chunk1 = demoCreds.slice(0, 10);
    const chunk2 = demoCreds.slice(10);

    // 1. Init session
    const initRes = await fetch(`${baseUrl}/api/database/restore/init`, {
      method: 'POST',
      headers,
      body: JSON.stringify({
        metadata: {
          organizationDomains: ['acme.corp'],
          rules: enabledRules,
        },
        totalChunks: 2,
      }),
    });
    expect(initRes.status).toBe(200);
    const initData = (await initRes.json()) as { success: boolean; restoreId: string };
    expect(initData.success).toBe(true);
    expect(initData.restoreId).toBeTruthy();

    // 2. Upload chunk 1 and chunk 2
    const c1Res = await fetch(`${baseUrl}/api/database/restore/chunk`, {
      method: 'POST',
      headers,
      body: JSON.stringify({ restoreId: initData.restoreId, chunkIndex: 0, credentials: chunk1 }),
    });
    expect(c1Res.status).toBe(200);
    expect(((await c1Res.json()) as { received: number }).received).toBe(chunk1.length);

    const c2Res = await fetch(`${baseUrl}/api/database/restore/chunk`, {
      method: 'POST',
      headers,
      body: JSON.stringify({ restoreId: initData.restoreId, chunkIndex: 1, credentials: chunk2 }),
    });
    expect(c2Res.status).toBe(200);
    expect(((await c2Res.json()) as { received: number }).received).toBe(demoCreds.length);

    // 3. Commit
    const commitRes = await fetch(`${baseUrl}/api/database/restore/commit`, {
      method: 'POST',
      headers,
      body: JSON.stringify({ restoreId: initData.restoreId }),
    });
    expect(commitRes.status).toBe(200);
    const commitData = (await commitRes.json()) as { success: boolean; credentialsCount: number };
    expect(commitData.success).toBe(true);
    expect(commitData.credentialsCount).toBe(demoCreds.length);

    // 4. Verify paginated GET /api/credentials returns expected page and total
    const page1Res = await fetch(`${baseUrl}/api/credentials?page=1&limit=5`, {
      headers: { Authorization: `Bearer ${adminToken}` },
    });
    expect(page1Res.status).toBe(200);
    const page1Data = (await page1Res.json()) as { credentials: unknown[]; total: number; page: number; limit: number };
    expect(page1Data.credentials.length).toBe(5);
    expect(page1Data.total).toBe(demoCreds.length);
    expect(page1Data.page).toBe(1);
    expect(page1Data.limit).toBe(5);
  });

  it('rejects private/SSRF webhook URLs during chunked restore init', async () => {
    const res = await fetch(`${baseUrl}/api/database/restore/init`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${adminToken}`,
      },
      body: JSON.stringify({
        metadata: {
          webhookConfig: { enabled: true, url: 'http://127.0.0.1:8080/ssrf' },
        },
      }),
    });
    expect(res.status).toBe(400);
  });
});
