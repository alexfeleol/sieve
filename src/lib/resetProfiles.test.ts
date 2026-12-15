import fs from 'fs';
import http from 'http';
import os from 'os';
import path from 'path';
import type { AddressInfo } from 'net';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import type { DomainResetProfile } from '../types';
import {
  evaluateHttpResetSuccess,
  extractHostnameFromCredentialUrl,
  matchesDomainPattern,
  normalizeDomainPattern,
  parseDomainPatternsInput,
  renderSafeUrlTemplate,
  resolveDomainResetProfile,
} from './resetProfiles';
import { sanitizeResetConfigForStorage } from './offlineStorage';
import { INITIAL_RESET_API_CONFIG, cloneDefault } from './defaults';
import { pickAllowedResetConfig } from '../../server/routes/integrations';
import { SECRET_MASK_PLACEHOLDER, redactResetConfigSecrets } from '../../server/security';

describe('Domain Reset Profiles — Pure Helpers & Security', () => {
  it('extractHostnameFromCredentialUrl parses web URLs and rejects non-web schemes', () => {
    expect(extractHostnameFromCredentialUrl('https://ERP.Empresa.com.br:8443/login?next=/')).toBe(
      'erp.empresa.com.br'
    );
    expect(extractHostnameFromCredentialUrl('portal.corp.local/admin')).toBe('portal.corp.local');
    expect(extractHostnameFromCredentialUrl('android://hash@com.example.app/')).toBe('');
    expect(extractHostnameFromCredentialUrl('javascript:alert(1)')).toBe('');
    expect(extractHostnameFromCredentialUrl('file:///etc/passwd')).toBe('');
    expect(extractHostnameFromCredentialUrl('')).toBe('');
  });

  it('normalizeDomainPattern & parseDomainPatternsInput normalize valid domains and reject broad/malformed wildcards', () => {
    expect(normalizeDomainPattern('https://ERP.Empresa.com.br/login')).toBe('erp.empresa.com.br');
    expect(normalizeDomainPattern('*.Portal.Empresa.com.br')).toBe('*.portal.empresa.com.br');
    expect(normalizeDomainPattern('*.com')).toBe('');
    expect(normalizeDomainPattern('foo.*.empresa.com')).toBe('');
    expect(normalizeDomainPattern('ftp://files.empresa.com')).toBe('');

    expect(
      parseDomainPatternsInput('https://erp.empresa.com.br/a, *.portal.empresa.com.br; erp.empresa.com.br\n*.com')
    ).toEqual(['erp.empresa.com.br', '*.portal.empresa.com.br']);
  });

  it('matchesDomainPattern enforces strict subdomain boundaries', () => {
    expect(matchesDomainPattern('erp.empresa.com.br', 'erp.empresa.com.br')).toBe(true);
    expect(matchesDomainPattern('a.erp.empresa.com.br', 'erp.empresa.com.br')).toBe(false);
    expect(matchesDomainPattern('admin.portal.empresa.com.br', '*.portal.empresa.com.br')).toBe(true);
    expect(matchesDomainPattern('portal.empresa.com.br', '*.portal.empresa.com.br')).toBe(false);
    expect(matchesDomainPattern('fakeportal.empresa.com.br', '*.portal.empresa.com.br')).toBe(false);
  });

  it('resolveDomainResetProfile prefers exact match over wildcard and longer wildcard over shorter wildcard', () => {
    const profiles: DomainResetProfile[] = [
      {
        id: 'p_broad',
        name: 'Wildcard Geral',
        enabled: true,
        preset: 'webhook_orchestrator',
        domainPatterns: ['*.empresa.com.br'],
        url: 'https://n8n.corp.example/webhook/broad',
        method: 'POST',
        headers: {},
        bodyTemplate: '{}',
        successCondition: 'status_code',
        successValue: '200',
      },
      {
        id: 'p_sub',
        name: 'Subdomínio Portal',
        enabled: true,
        preset: 'custom_rest',
        domainPatterns: ['*.portal.empresa.com.br'],
        url: 'https://api.corp.example/portal-reset',
        method: 'PATCH',
        headers: {},
        bodyTemplate: '{}',
        successCondition: 'status_code',
        successValue: '200',
      },
      {
        id: 'p_exact',
        name: 'ERP Exato',
        enabled: true,
        preset: 'scim_2',
        domainPatterns: ['erp.portal.empresa.com.br'],
        url: 'https://erp.corp.example/scim/v2/Users/{{username}}',
        method: 'PATCH',
        headers: {},
        bodyTemplate: '{}',
        successCondition: 'status_code',
        successValue: '200,204',
      },
      {
        id: 'p_disabled',
        name: 'Desativado',
        enabled: false,
        preset: 'custom_rest',
        domainPatterns: ['legacy.empresa.com.br'],
        url: 'https://legacy.corp.example/reset',
        method: 'POST',
        headers: {},
        bodyTemplate: '{}',
        successCondition: 'status_code',
        successValue: '200',
      },
    ];

    expect(resolveDomainResetProfile('https://erp.portal.empresa.com.br/login', profiles)?.profile.id).toBe('p_exact');
    expect(resolveDomainResetProfile('https://v2.portal.empresa.com.br/login', profiles)?.profile.id).toBe('p_sub');
    expect(resolveDomainResetProfile('https://crm.empresa.com.br/login', profiles)?.profile.id).toBe('p_broad');
    // Disabled profile is skipped and falls through to broad wildcard
    expect(resolveDomainResetProfile('https://legacy.empresa.com.br/login', profiles)?.profile.id).toBe('p_broad');
    expect(resolveDomainResetProfile('https://other-site.example.org/login', profiles)).toBeNull();
  });

  it('renderSafeUrlTemplate encodes placeholders and blocks host/origin injection and path traversal', () => {
    const ok = renderSafeUrlTemplate(
      'https://erp.empresa.com.br/api/users/{{username}}/reset?email={{email}}',
      { username: 'joao.silva@corp', email: 'joao+1@empresa.com.br' }
    );
    expect(ok.error).toBeUndefined();
    expect(ok.url).toBe(
      'https://erp.empresa.com.br/api/users/joao.silva%40corp/reset?email=joao%2B1%40empresa.com.br'
    );

    const hostInjection = renderSafeUrlTemplate('https://{{domain}}/api/reset', {
      domain: '169.254.169.254',
    });
    expect(hostInjection.error).toBeTruthy();

    const traversal = renderSafeUrlTemplate('https://erp.empresa.com.br/api/users/{{username}}/reset', {
      username: '..',
    });
    expect(traversal.error).toBeTruthy();

    const encodedSlash = renderSafeUrlTemplate('https://erp.empresa.com.br/api/users/{{username}}/reset', {
      username: '../../admin',
    });
    expect(encodedSlash.error).toBeUndefined();
    expect(encodedSlash.url).toContain('..%2F..%2Fadmin');
    expect(new URL(encodedSlash.url).origin).toBe('https://erp.empresa.com.br');
  });

  it('evaluateHttpResetSuccess supports multi-status, 2xx, contains_string, nested JSON paths, and blocks prototype keys', () => {
    expect(evaluateHttpResetSuccess(202, '', 'status_code', '200,202,204')).toBe(true);
    expect(evaluateHttpResetSuccess(404, '', 'status_code', '200,202,204')).toBe(false);
    expect(evaluateHttpResetSuccess(201, '', 'status_code', '2xx')).toBe(true);
    expect(evaluateHttpResetSuccess(302, '', 'status_code', '2xx')).toBe(false);
    expect(evaluateHttpResetSuccess(200, '{"data":{"reset":true}}', 'json_property', 'data.reset=true')).toBe(true);
    expect(evaluateHttpResetSuccess(200, '{"data":{"reset":false}}', 'json_property', 'data.reset=true')).toBe(false);
    expect(evaluateHttpResetSuccess(200, '{}', 'json_property', 'constructor')).toBe(false);
    expect(evaluateHttpResetSuccess(200, '{}', 'json_property', '__proto__')).toBe(false);
  });

  it('redacts, preserves masked secrets per profile ID, and strips secrets before localStorage persistence', () => {
    const initial = cloneDefault(INITIAL_RESET_API_CONFIG);
    const saved = pickAllowedResetConfig(
      {
        enabled: true,
        method: 'PATCH',
        fallbackToDefaultOnNoDomainMatch: false,
        domainProfiles: [
          {
            id: 'erp_1',
            name: 'ERP Próprio',
            enabled: true,
            preset: 'scim_2',
            domainPatterns: ['https://erp.empresa.com.br/login'],
            url: 'https://erp.empresa.com.br/scim/v2/Users/{{username}}',
            method: 'PATCH',
            headers: {
              'Content-Type': 'application/scim+json',
              Authorization: 'Bearer super-secret-erp-token',
              'X-API-Key': 'key-12345',
            },
            bodyTemplate: '{"active":false}',
            successCondition: 'status_code',
            successValue: '200,204',
          },
        ],
      },
      initial
    );

    expect(saved.method).toBe('PATCH');
    expect(saved.fallbackToDefaultOnNoDomainMatch).toBe(false);
    expect(saved.domainProfiles?.[0].domainPatterns).toEqual(['erp.empresa.com.br']);

    // Server redaction masks sensitive headers inside domainProfiles
    const redacted = redactResetConfigSecrets(saved);
    expect(redacted.domainProfiles?.[0].headers.Authorization).toBe(SECRET_MASK_PLACEHOLDER);
    expect(redacted.domainProfiles?.[0].headers['X-API-Key']).toBe(SECRET_MASK_PLACEHOLDER);
    expect(redacted.domainProfiles?.[0].headers['Content-Type']).toBe('application/scim+json');

    // Re-saving masked placeholders preserves the real server-side tokens
    const updated = pickAllowedResetConfig(
      {
        ...redacted,
        domainProfiles: [
          {
            ...redacted.domainProfiles![0],
            name: 'ERP Próprio Atualizado',
          },
        ],
      },
      saved
    );
    expect(updated.domainProfiles?.[0].name).toBe('ERP Próprio Atualizado');
    expect(updated.domainProfiles?.[0].headers.Authorization).toBe('Bearer super-secret-erp-token');
    expect(updated.domainProfiles?.[0].headers['X-API-Key']).toBe('key-12345');

    // Browser localStorage sanitization strips sensitive headers from domainProfiles
    const forStorage = sanitizeResetConfigForStorage(saved);
    expect(forStorage.domainProfiles?.[0].headers.Authorization).toBe('');
    expect(forStorage.domainProfiles?.[0].headers['X-API-Key']).toBe('');
    expect(forStorage.domainProfiles?.[0].headers['Content-Type']).toBe('application/scim+json');
  });
});

describe('POST /api/tester/run-reset — Per-Domain Routing E2E', () => {
  let sieveServer: http.Server;
  let sieveBaseUrl = '';
  let mockWebAppServer: http.Server;
  let mockWebAppPort = 0;
  let sessionToken = '';
  let testTempDir = '';
  const receivedCalls: { method: string; url: string; auth: string; body: string }[] = [];
  const prevAllowPrivate = process.env.ALLOW_PRIVATE_NETWORK_TESTS;
  const prevDbPath = process.env.SIEVE_DB_PATH;

  beforeAll(async () => {
    process.env.ALLOW_PRIVATE_NETWORK_TESTS = 'true';
    testTempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sieve-reset-profiles-test-'));
    process.env.SIEVE_DB_PATH = path.join(testTempDir, 'sieve_db.json');

    // 1. Start a local mock standalone web system receiving PATCH/POST/OPTIONS resets
    mockWebAppServer = http.createServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on('data', (c) => chunks.push(c));
      req.on('end', () => {
        const body = Buffer.concat(chunks).toString('utf-8');
        receivedCalls.push({
          method: req.method || '',
          url: req.url || '',
          auth: String(req.headers['authorization'] || ''),
          body,
        });
        res.writeHead(204, { 'Content-Type': 'application/json' });
        res.end();
      });
    });
    await new Promise<void>((resolve) => {
      mockWebAppServer.listen(0, '127.0.0.1', () => {
        mockWebAppPort = (mockWebAppServer.address() as AddressInfo).port;
        resolve();
      });
    });

    // 2. Start Sieve Express app with isolated DB and admin session
    const { app, getDb, saveDb } = await import('../../server');
    const db = await getDb();
    sessionToken = 'sess_domain_reset_admin_token';
    db.sessions[sessionToken] = {
      user: {
        id: 'admin_user',
        email: 'auditor.admin@empresa.com.br',
        name: 'Auditor de Segurança',
        role: 'admin',
      },
      createdAt: new Date().toISOString(),
    };
    saveDb(db);

    await new Promise<void>((resolve) => {
      sieveServer = app.listen(0, '127.0.0.1', () => {
        const addr = sieveServer.address() as AddressInfo;
        sieveBaseUrl = `http://127.0.0.1:${addr.port}`;
        resolve();
      });
    });
  });

  afterAll(async () => {
    if (prevAllowPrivate === undefined) {
      delete process.env.ALLOW_PRIVATE_NETWORK_TESTS;
    } else {
      process.env.ALLOW_PRIVATE_NETWORK_TESTS = prevAllowPrivate;
    }
    await new Promise<void>((resolve) => mockWebAppServer.close(() => resolve()));
    await new Promise<void>((resolve) => sieveServer.close(() => resolve()));
    const { flushDb, resetDbCacheForTests } = await import('../../server/db');
    await flushDb();
    resetDbCacheForTests();
    if (testTempDir) {
      fs.rmSync(testTempDir, { recursive: true, force: true });
    }
    if (prevDbPath === undefined) {
      delete process.env.SIEVE_DB_PATH;
    } else {
      process.env.SIEVE_DB_PATH = prevDbPath;
    }
  });

  it('routes matching domain credential via PATCH profile, tests profile connectivity, and respects fallbackToDefaultOnNoDomainMatch=false', async () => {
    // Enable allowInternalNetwork in apiConfig so local test server is allowed under ALLOW_PRIVATE_NETWORK_TESTS=true
    const apiCfgRes = await fetch(`${sieveBaseUrl}/api/tester/config`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${sessionToken}`,
      },
      body: JSON.stringify({ allowInternalNetwork: true }),
    });
    expect(apiCfgRes.status).toBe(200);

    // Import two credentials: one for erp.empresa.com.br (matches profile), one for unknown.example.org (unmatched)
    const uploadRes = await fetch(`${sieveBaseUrl}/api/credentials/upload`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${sessionToken}`,
      },
      body: JSON.stringify({
        source: 'domain-routing-test',
        credentials: [
          {
            username: 'maria.erp',
            email: 'maria@empresa.com.br',
            password: 'LeakPassword123!',
            url: 'https://erp.empresa.com.br/login',
          },
          {
            username: 'joao.other',
            email: 'joao@other.example.org',
            password: 'LeakPassword456!',
            url: 'https://unknown.example.org/signin',
          },
        ],
      }),
    });
    expect(uploadRes.status).toBe(200);

    const listRes = await fetch(`${sieveBaseUrl}/api/credentials?limit=50`, {
      headers: { Authorization: `Bearer ${sessionToken}` },
    });
    const listData = (await listRes.json()) as { credentials: { id: string; username: string }[] };
    const erpCred = listData.credentials.find((c) => c.username === 'maria.erp');
    const otherCred = listData.credentials.find((c) => c.username === 'joao.other');
    expect(erpCred).toBeDefined();
    expect(otherCred).toBeDefined();

    const erpProfile = {
      id: 'erp_standalone',
      name: 'ERP Base Própria',
      enabled: true,
      preset: 'scim_2' as const,
      domainPatterns: ['erp.empresa.com.br'],
      url: `http://127.0.0.1:${mockWebAppPort}/scim/v2/Users/{{username}}`,
      method: 'PATCH' as const,
      headers: {
        'Content-Type': 'application/scim+json',
        Authorization: 'Bearer erp-secret-token',
      },
      bodyTemplate: '{"user":"{{username}}","domain":"{{domain}}","active":false}',
      successCondition: 'status_code' as const,
      successValue: '200,204',
    };

    // Configure Reset with a PATCH domain profile and fallback disabled
    const cfgRes = await fetch(`${sieveBaseUrl}/api/tester/reset-config`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${sessionToken}`,
      },
      body: JSON.stringify({
        enabled: true,
        providerType: 'custom_api',
        url: 'MOCK_PASSWORD_RESET_API',
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        bodyTemplate: '{}',
        successCondition: 'status_code',
        successValue: '200',
        fallbackToDefaultOnNoDomainMatch: false,
        domainProfiles: [erpProfile],
      }),
    });
    expect(cfgRes.status).toBe(200);
    const cfgData = (await cfgRes.json()) as { resetApiConfig: { domainProfiles: DomainResetProfile[] } };
    expect(cfgData.resetApiConfig.domainProfiles[0].headers.Authorization).toBe(SECRET_MASK_PLACEHOLDER);

    // Test direct connectivity probe for a single profile with masked header preserved
    const probeRes = await fetch(`${sieveBaseUrl}/api/tester/test-reset-connection`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${sessionToken}`,
      },
      body: JSON.stringify({
        testProfile: cfgData.resetApiConfig.domainProfiles[0],
      }),
    });
    expect(probeRes.status).toBe(200);
    const probeData = (await probeRes.json()) as { success: boolean; provider?: string };
    expect(probeData.success).toBe(true);
    expect(probeData.provider).toContain('ERP Base Própria');

    receivedCalls.length = 0;

    // Trigger reset for both credentials
    const runRes = await fetch(`${sieveBaseUrl}/api/tester/run-reset`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${sessionToken}`,
      },
      body: JSON.stringify({ ids: [erpCred!.id, otherCred!.id] }),
    });
    expect(runRes.status).toBe(200);
    const runData = (await runRes.json()) as {
      success: boolean;
      processed: number;
      successCount: number;
      routedByProfileCount: number;
      credentials: { id: string; isReset?: boolean; testResponse?: string }[];
    };

    expect(runData.success).toBe(true);
    expect(runData.processed).toBe(2);
    expect(runData.routedByProfileCount).toBe(1);
    expect(runData.successCount).toBe(1);

    // Verify real PATCH request arrived at our standalone mock system with expected headers & payload
    expect(receivedCalls).toHaveLength(1);
    expect(receivedCalls[0].method).toBe('PATCH');
    expect(receivedCalls[0].url).toBe('/scim/v2/Users/maria.erp');
    expect(receivedCalls[0].auth).toBe('Bearer erp-secret-token');
    expect(JSON.parse(receivedCalls[0].body)).toEqual({
      user: 'maria.erp',
      domain: 'erp.empresa.com.br',
      active: false,
    });

    // Matched credential is marked reset; unmatched credential was NOT falsely reset
    const erpResult = runData.credentials.find((c) => c.id === erpCred!.id);
    const otherResult = runData.credentials.find((c) => c.id === otherCred!.id);
    expect(erpResult?.isReset).toBe(true);
    expect(erpResult?.testResponse).toContain('ERP Base Própria');
    expect(otherResult?.isReset).toBeFalsy();
    expect(otherResult?.testResponse).toContain('unknown.example.org');
  });
});
