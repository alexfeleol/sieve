import { describe, it, expect, beforeAll, afterAll, vi } from 'vitest';
import http from 'http';
import fs from 'fs';
import os from 'os';
import path from 'path';

const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sieve-auth-prot-'));
const tempDbPath = path.join(tempDir, 'sieve_db.json');

describe('API Route Authentication & Session Security (Real HTTP Integration)', () => {
  let server: http.Server;
  let baseUrl: string;
  let adminSession: string;
  let readerSession: string;

  beforeAll(async () => {
    process.env.SIEVE_DB_PATH = tempDbPath;
    process.env.NODE_ENV = 'test';

    const mod = await import('../../server');
    const db = await mod.getDb();
    adminSession = 'sess_admin_auth_prot_test_token';
    readerSession = 'sess_reader_auth_prot_test_token';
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

  it('rejects unauthenticated requests to all protected prefixes with 401', async () => {
    const protectedEndpoints = [
      '/api/credentials',
      '/api/rules',
      '/api/irrelevant-rules',
      '/api/tester/config',
      '/api/webhook/config',
      '/api/organization-domains',
      '/api/csv-header-mapping',
      '/api/database/backup',
      '/api/n8n/config',
      '/api/collector/config',
    ];

    for (const ep of protectedEndpoints) {
      const res = await fetch(`${baseUrl}${ep}`);
      expect(res.status, `Expected 401 on ${ep}`).toBe(401);
    }
  });

  it('allows unauthenticated access to /api/health', async () => {
    const res = await fetch(`${baseUrl}/api/health`);
    expect(res.status).toBe(200);
    const data = await res.json();
    expect(data.status).toBe('ok');
  });

  it('strictly rejects prototype keys, oversized tokens, whitespace tokens, and legacy local backdoors', async () => {
    const badTokens = [
      'toString',
      'valueOf',
      'constructor',
      '__proto__',
      'hasOwnProperty',
      'sieve_local_session',
      'a'.repeat(300),
      '    ',
    ];

    for (const token of badTokens) {
      const res = await fetch(`${baseUrl}/api/credentials`, {
        headers: { Authorization: `Bearer ${token}` },
      });
      expect(res.status, `Expected 401 for token ${token.slice(0, 20)}`).toBe(401);
    }
  });

  it('rejects expired sessions with 401', async () => {
    const mod = await import('../../server');
    const db = await mod.getDb();
    const expiredToken = 'sess_expired_test_token';
    db.sessions[expiredToken] = {
      user: { id: 'u_exp', email: 'exp@sieve.test', name: 'Expired', role: 'admin' },
      createdAt: new Date(Date.now() - 48 * 60 * 60 * 1000).toISOString(),
    };

    const res = await fetch(`${baseUrl}/api/credentials`, {
      headers: { Authorization: `Bearer ${expiredToken}` },
    });
    expect(res.status).toBe(401);
  });

  it('enforces admin RBAC (403 for non-admin user) on administrative endpoints', async () => {
    const adminChecks: Array<{ method: string; path: string; body?: unknown }> = [
      { method: 'GET', path: '/api/database/backup' },
      { method: 'POST', path: '/api/database/restore', body: { database: {} } },
      { method: 'POST', path: '/api/tester/config', body: { enabled: false } },
      { method: 'POST', path: '/api/tester/run-reset', body: { ids: ['cred_1'] } },
      { method: 'POST', path: '/api/rules/create', body: { name: 'R', description: '', type: 'min_length', value: '8' } },
      { method: 'POST', path: '/api/organization-domains', body: { domain: 'corp.com' } },
      { method: 'POST', path: '/api/n8n/config/update', body: { enabled: false } },
      { method: 'POST', path: '/api/n8n/export', body: { webhookUrl: 'https://93.184.216.34/hook' } },
      { method: 'POST', path: '/api/collector/config', body: { enabled: false } },
    ];

    for (const check of adminChecks) {
      const res = await fetch(`${baseUrl}${check.path}`, {
        method: check.method,
        headers: {
          Authorization: `Bearer ${readerSession}`,
          'Content-Type': 'application/json',
        },
        body: check.body ? JSON.stringify(check.body) : undefined,
      });
      expect(res.status, `Expected 403 for reader on ${check.method} ${check.path}`).toBe(403);
    }
  });

  it('binds stored n8nConfig.authToken exclusively to the saved webhookUrl on POST /api/n8n/export', async () => {
    const mod = await import('../../server');
    const db = await mod.getDb();
    const savedUrl = 'https://93.184.216.34/n8n-saved-webhook';
    const differentUrl = 'https://8.8.8.8/attacker-webhook';
    db.n8nConfig = {
      enabled: true,
      webhookUrl: savedUrl,
      fetchInterval: 6,
      authToken: 'secret-stored-n8n-token',
      lastRunStatus: 'never',
      lastRunMessage: '',
      lastRunAt: null,
    };

    const capturedCalls: Array<{ url: string; authorization: string | null }> = [];
    const originalFetch = globalThis.fetch;
    const fetchSpy = vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const urlStr = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
      if (urlStr === savedUrl || urlStr === differentUrl) {
        const hdrs = new Headers(init?.headers);
        capturedCalls.push({ url: urlStr, authorization: hdrs.get('authorization') });
        return new Response(JSON.stringify({ received: true }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      return originalFetch(input, init);
    });

    try {
      // 1. Masked placeholder against the saved webhookUrl resolves stored token
      const maskedSavedRes = await fetch(`${baseUrl}/api/n8n/export`, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${adminSession}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ webhookUrl: savedUrl, authToken: '••••••••' }),
      });
      expect(maskedSavedRes.status).toBe(200);
      expect(capturedCalls[0]).toEqual({
        url: savedUrl,
        authorization: 'Bearer secret-stored-n8n-token',
      });

      // 2. Different webhookUrl with omitted authToken sends NO Authorization header
      const omittedDifferentRes = await fetch(`${baseUrl}/api/n8n/export`, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${adminSession}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ webhookUrl: differentUrl }),
      });
      expect(omittedDifferentRes.status).toBe(200);
      expect(capturedCalls[1]).toEqual({
        url: differentUrl,
        authorization: null,
      });

      // 3. Different webhookUrl with masked authToken sends NO Authorization header
      const maskedDifferentRes = await fetch(`${baseUrl}/api/n8n/export`, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${adminSession}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ webhookUrl: differentUrl, authToken: '••••••••' }),
      });
      expect(maskedDifferentRes.status).toBe(200);
      expect(capturedCalls[2]).toEqual({
        url: differentUrl,
        authorization: null,
      });
    } finally {
      fetchSpy.mockRestore();
    }
  });

  it('fails closed on POST /api/integration/n8n/webhook when authToken is not configured or invalid', async () => {
    const mod = await import('../../server');
    const db = await mod.getDb();
    db.n8nConfig = {
      enabled: true,
      webhookUrl: '',
      fetchInterval: 6,
      authToken: '',
      lastRunStatus: 'never',
      lastRunMessage: '',
      lastRunAt: null,
    };

    const resNoConfig = await fetch(`${baseUrl}/api/integration/n8n/webhook`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify([{ email: 'a@b.com', password: '123' }]),
    });
    expect(resNoConfig.status).toBe(403);

    db.n8nConfig.authToken = 'super-secret-n8n-token';
    const resWrong = await fetch(`${baseUrl}/api/integration/n8n/webhook`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: 'Bearer wrong-token',
      },
      body: JSON.stringify([{ email: 'a@b.com', password: '123' }]),
    });
    expect(resWrong.status).toBe(401);

    const resRight = await fetch(`${baseUrl}/api/integration/n8n/webhook`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: 'Bearer super-secret-n8n-token',
      },
      body: JSON.stringify([{ email: 'n8n@corp.com', password: 'Password123!' }]),
    });
    expect(resRight.status).toBe(200);
  });

  it('allows authenticated admin access and verifies Login uses local setup and login without OAuth popups', async () => {
    const res = await fetch(`${baseUrl}/api/credentials`, {
      headers: { Authorization: `Bearer ${adminSession}` },
    });
    expect(res.status).toBe(200);

    const n8nConfigRes = await fetch(`${baseUrl}/api/n8n/config`, {
      headers: { Authorization: `Bearer ${adminSession}` },
    });
    expect(n8nConfigRes.status).toBe(200);
    const n8nConfigData = await n8nConfigRes.json();
    expect(n8nConfigData.success).toBe(true);
    expect(n8nConfigData.config).toBeDefined();
    expect(n8nConfigData.n8nConfig).toBeDefined();

    const loginCode = fs.readFileSync(path.join(process.cwd(), 'src/components/Login.tsx'), 'utf-8');
    expect(loginCode).toContain('/api/auth/setup');
    expect(loginCode).toContain('/api/auth/login');
    expect(loginCode).not.toContain('window.open(');
  });
});
