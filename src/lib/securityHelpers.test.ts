import { describe, it, expect, vi } from 'vitest';
import http from 'http';
import {
  renderSafeBodyTemplate,
  isSafeLdapUrl,
  hashLeakedPassword,
  escapeHtml,
  safeFetch,
} from '../../server/security';
import { isSafeRegexPattern } from './complianceEngine';

describe('Security Hardening Helpers', () => {
  describe('renderSafeBodyTemplate', () => {
    it('safely JSON-escapes quotes, backslashes, newlines, and preserves literal $& / $$ in passwords', () => {
      const template = '{"username":"{{username}}","password":"{{password}}","email":"{{email}}"}';
      const rendered = renderSafeBodyTemplate(template, {
        username: 'jdoe',
        password: 'P@$$w0rd"$&\\n123',
        email: 'jdoe@corp.com',
      });
      const parsed = JSON.parse(rendered);
      expect(parsed.username).toBe('jdoe');
      expect(parsed.password).toBe('P@$$w0rd"$&\\n123');
      expect(parsed.email).toBe('jdoe@corp.com');
    });
  });

  describe('isSafeRegexPattern (ReDoS Protection)', () => {
    it('allows normal password/filter patterns', () => {
      expect(isSafeRegexPattern('^[a-z0-9._%+-]+@corp\\.com$')).toBe(true);
      expect(isSafeRegexPattern('^(?=.*[A-Z])(?=.*\\d).{8,}$')).toBe(true);
    });

    it('rejects empty, oversized, invalid, nested-quantifier, and backreference patterns', () => {
      expect(isSafeRegexPattern('')).toBe(false);
      expect(isSafeRegexPattern('a'.repeat(300))).toBe(false);
      expect(isSafeRegexPattern('[invalid(')).toBe(false);
      expect(isSafeRegexPattern('(a+)+$')).toBe(false);
      expect(isSafeRegexPattern('([a-z]*)*$')).toBe(false);
      expect(isSafeRegexPattern('(a|aa)+$')).toBe(false);
      expect(isSafeRegexPattern('(a+)\\1')).toBe(false);
    });
  });

  describe('isSafeLdapUrl', () => {
    it('rejects non-LDAP protocols and private targets unless explicitly opted in', async () => {
      expect((await isSafeLdapUrl('http://dc.corp.com', false)).safe).toBe(false);
      expect((await isSafeLdapUrl('ldaps://127.0.0.1:636', false)).safe).toBe(false);
      expect((await isSafeLdapUrl('ldaps://10.0.0.5:636', false)).safe).toBe(false);
      // Still blocks private network when env ALLOW_PRIVATE_NETWORK_TESTS is not set
      const prev = process.env.ALLOW_PRIVATE_NETWORK_TESTS;
      try {
        delete process.env.ALLOW_PRIVATE_NETWORK_TESTS;
        expect((await isSafeLdapUrl('ldaps://10.0.0.5:636', true)).safe).toBe(false);
        process.env.ALLOW_PRIVATE_NETWORK_TESTS = 'true';
        expect((await isSafeLdapUrl('ldaps://10.0.0.5:636', true)).safe).toBe(true);
      } finally {
        if (prev === undefined) delete process.env.ALLOW_PRIVATE_NETWORK_TESTS;
        else process.env.ALLOW_PRIVATE_NETWORK_TESTS = prev;
      }
    });
  });

  describe('hashLeakedPassword & escapeHtml', () => {
    it('produces deterministic fast HMAC-SHA256 hashes without blocking', () => {
      const h1 = hashLeakedPassword('Secret123!');
      const h2 = hashLeakedPassword('Secret123!');
      const h3 = hashLeakedPassword('Different!');
      expect(h1).toBe(h2);
      expect(h1).not.toBe(h3);
      expect(h1).toMatch(/^sha256:[0-9a-f]{64}$/);
    });

    it('escapes HTML special characters against XSS', () => {
      expect(escapeHtml(`<script>alert("x&'y")</script>`)).toBe(
        '&lt;script&gt;alert(&quot;x&amp;&#39;y&quot;)&lt;/script&gt;'
      );
    });
  });

  describe('safeFetch redirect hardening', () => {
    const listenLocal = (handler: http.RequestListener): Promise<{ server: http.Server; url: string }> =>
      new Promise((resolve) => {
        const srv = http.createServer(handler);
        srv.listen(0, '127.0.0.1', () => {
          const addr = srv.address();
          const port = typeof addr === 'object' && addr ? addr.port : 0;
          resolve({ server: srv, url: `http://127.0.0.1:${port}` });
        });
      });

    it('strips sensitive headers on cross-origin 3xx redirects without mutating caller init', async () => {
      let receivedHeaders: http.IncomingHttpHeaders = {};
      const target = await listenLocal((req, res) => {
        receivedHeaders = req.headers;
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: true }));
      });
      const redirector = await listenLocal((_req, res) => {
        res.writeHead(307, { Location: `${target.url}/final` });
        res.end();
      });

      try {
        const callerHeaders: Record<string, string> = {
          Authorization: 'Bearer top-secret-token',
          Cookie: 'session=secret-cookie',
          'X-Api-Key': 'api-key-value',
          'X-Webhook-Token': 'wh-token-value',
          'X-Client-Secret': 'client-secret-value',
          'X-Auth-Custom': 'custom-auth-value',
          'X-Trace-Id': 'trace-12345',
        };
        const callerInit: RequestInit = {
          method: 'GET',
          headers: callerHeaders,
        };

        const res = await safeFetch(`${redirector.url}/start`, callerInit, { allowPrivate: true });
        expect(res.status).toBe(200);

        // Sensitive headers must NOT reach the cross-origin target
        expect(receivedHeaders['authorization']).toBeUndefined();
        expect(receivedHeaders['cookie']).toBeUndefined();
        expect(receivedHeaders['x-api-key']).toBeUndefined();
        expect(receivedHeaders['x-webhook-token']).toBeUndefined();
        expect(receivedHeaders['x-client-secret']).toBeUndefined();
        expect(receivedHeaders['x-auth-custom']).toBeUndefined();
        // Benign header is preserved
        expect(receivedHeaders['x-trace-id']).toBe('trace-12345');

        // Caller's original init/headers objects must remain untouched
        expect(callerHeaders.Authorization).toBe('Bearer top-secret-token');
        expect(callerHeaders['X-Api-Key']).toBe('api-key-value');
        expect(callerInit.method).toBe('GET');
      } finally {
        await new Promise<void>((resolve) => redirector.server.close(() => resolve()));
        await new Promise<void>((resolve) => target.server.close(() => resolve()));
      }
    });

    it('converts POST to GET and strips body, content-type, and content-length on 302 redirects', async () => {
      let finalMethod = '';
      let finalBody = '';
      let finalHeaders: http.IncomingHttpHeaders = {};

      const server = await listenLocal((req, res) => {
        if (req.url === '/post-start') {
          req.resume();
          res.writeHead(302, { Location: '/landed' });
          res.end();
          return;
        }
        finalMethod = req.method || '';
        finalHeaders = req.headers;
        const chunks: Buffer[] = [];
        req.on('data', (chunk: Buffer) => chunks.push(chunk));
        req.on('end', () => {
          finalBody = Buffer.concat(chunks).toString('utf-8');
          res.writeHead(200, { 'Content-Type': 'text/plain' });
          res.end('ok');
        });
      });

      try {
        const payload = JSON.stringify({ password: 'PlaintextPassword!' });
        const callerHeaders: Record<string, string> = {
          'Content-Type': 'application/json',
          'Content-Length': String(Buffer.byteLength(payload)),
        };
        const callerInit: RequestInit = {
          method: 'POST',
          headers: callerHeaders,
          body: payload,
        };

        const res = await safeFetch(`${server.url}/post-start`, callerInit, { allowPrivate: true });
        expect(res.status).toBe(200);
        expect(finalMethod).toBe('GET');
        expect(finalBody).toBe('');
        expect(finalHeaders['content-type']).toBeUndefined();
        expect(finalHeaders['content-length']).toBeUndefined();

        // Caller's original init/headers must not be mutated
        expect(callerInit.method).toBe('POST');
        expect(callerInit.body).toBe(payload);
        expect(callerHeaders['Content-Type']).toBe('application/json');
      } finally {
        await new Promise<void>((resolve) => server.server.close(() => resolve()));
      }
    });

    it('blocks HTTPS to HTTP protocol downgrade on 3xx redirects', async () => {
      const fetchSpy = vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce(
        new Response(null, {
          status: 302,
          headers: { Location: 'http://93.184.216.34/insecure-downgrade' },
        })
      );

      try {
        await expect(
          safeFetch('https://93.184.216.34/secure-start', {
            method: 'GET',
            headers: { Authorization: 'Bearer secret' },
          })
        ).rejects.toThrow(/downgrade|HTTPS/i);
        expect(fetchSpy).toHaveBeenCalledTimes(1);
      } finally {
        fetchSpy.mockRestore();
      }
    });
  });
});
