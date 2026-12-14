import express, { type NextFunction, type Response } from 'express';
import http from 'http';
import path from 'path';
import fs from 'fs';
import dotenv from 'dotenv';

dotenv.config();

import { INITIAL_API_COLLECTOR_CONFIG } from './src/lib/defaults';
import {
  preParseRules,
  evaluateCredential,
  preParseIrrelevantRules,
  getMatchedIrrelevantRules,
  belongsToOrganization,
  matchAliases,
  isSafeRegexPattern,
} from './src/lib/complianceEngine';
import { normalizeDate } from './src/lib/dateUtils';
import { normalizeContext } from './src/lib/normalizeContext';
import { isMasterAdmin } from './src/lib/adminAuth';

import {
  checkLoginRateLimit,
  escapeHtml,
  generateSecureSessionId,
  isPrivateIPv4,
  isPrivateIPv6,
  isSafeLdapUrl,
  isSafeUrl,
  registerFailedLoginAttempt,
  renderSafeBodyTemplate,
  resetFailedLoginAttempts,
  safeCompare,
  safeFetch,
} from './server/security';
import {
  SESSION_TTL_MS,
  flushDb,
  getCredentialsIdMap,
  getCredentialsMap,
  getDefaultOrgDomain,
  getDb,
  getUserCredentials,
  isOwnedByUser,
  pruneExpiredSessions,
  resetDbCacheForTests,
  saveDb,
  writeDbToDiskAtomic,
} from './server/db';
import {
  escapeLdapFilter,
  resetLdapCredential,
  testConnectionLive,
  verifyAzureAdCredential,
  verifyLdapCredential,
  verifySsoCredential,
} from './server/identityProviders';
import {
  mergeOrInsertCredential,
  parseN8NPayload,
  performPullFromGenericApi,
  performPullFromN8N,
  recalculateComplianceRules,
  recalculateIrrelevantRules,
} from './server/ingestion';
import type { AuthenticatedRequest } from './server/types';
import {
  PROTECTED_API_PREFIXES,
  isRequestSecure,
  requireAuth,
} from './server/middleware/auth';
import { authRouter } from './server/routes/auth';
import { credentialsRouter } from './server/routes/credentials';
import { rulesRouter } from './server/routes/rules';
import { integrationsRouter } from './server/routes/integrations';
import { backupRouter } from './server/routes/backup';

// Re-export core functions to preserve full compatibility with tests and external consumers
export {
  INITIAL_API_COLLECTOR_CONFIG,
  PROTECTED_API_PREFIXES,
  SESSION_TTL_MS,
  belongsToOrganization,
  checkLoginRateLimit,
  escapeHtml,
  escapeLdapFilter,
  evaluateCredential,
  flushDb,
  generateSecureSessionId,
  getCredentialsIdMap,
  getCredentialsMap,
  getDb,
  getDefaultOrgDomain,
  getMatchedIrrelevantRules,
  getUserCredentials,
  isMasterAdmin,
  isOwnedByUser,
  isPrivateIPv4,
  isPrivateIPv6,
  isSafeLdapUrl,
  isSafeRegexPattern,
  isSafeUrl,
  matchAliases,
  mergeOrInsertCredential,
  normalizeContext,
  normalizeDate,
  parseN8NPayload,
  performPullFromGenericApi,
  performPullFromN8N,
  preParseIrrelevantRules,
  preParseRules,
  recalculateComplianceRules,
  recalculateIrrelevantRules,
  registerFailedLoginAttempt,
  renderSafeBodyTemplate,
  resetDbCacheForTests,
  resetFailedLoginAttempts,
  resetLdapCredential,
  safeCompare,
  safeFetch,
  saveDb,
  testConnectionLive,
  verifyAzureAdCredential,
  verifyLdapCredential,
  verifySsoCredential,
  writeDbToDiskAtomic,
};

export const app = express();
app.disable('x-powered-by');

if (process.env.TRUST_PROXY === 'true' || process.env.TRUST_PROXY === '1') {
  app.set('trust proxy', 1);
}

const PORT = Number(process.env.PORT) || 3000;

// Security headers middleware
app.use((req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  if (req.path.startsWith('/api')) {
    res.setHeader('X-Frame-Options', 'DENY');
    res.setHeader('Content-Security-Policy', "default-src 'none'; frame-ancestors 'none'");
  }
  res.setHeader('X-XSS-Protection', '1; mode=block');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  if (isRequestSecure(req)) {
    res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
  }
  next();
});

// Tight default body limit (1mb globally); 50mb reserved exclusively for authenticated bulk upload & restore
const largeJsonParser = express.json({ limit: '50mb' });
const defaultJsonParser = express.json({ limit: '1mb' });
const defaultUrlEncodedParser = express.urlencoded({ limit: '1mb', extended: true });

app.use((req, res, next) => {
  if (
    req.path === '/api/credentials/upload' ||
    req.path === '/api/database/restore' ||
    req.path.startsWith('/api/database/restore/')
  ) {
    return largeJsonParser(req, res, next);
  }
  return defaultJsonParser(req, res, next);
});
app.use(defaultUrlEncodedParser);

// Systematic defense-in-depth authentication check for sensitive API prefixes
app.use(async (req: AuthenticatedRequest, res: Response, next: NextFunction) => {
  const pathLower = (req.path || '').toLowerCase();
  const isProtected = PROTECTED_API_PREFIXES.some(
    (prefix) => pathLower === prefix || pathLower.startsWith(prefix + '/')
  );
  if (isProtected) {
    return requireAuth(req, res, next);
  }
  next();
});

// Mount modular API route groups
app.use(authRouter);
app.use(credentialsRouter);
app.use(rulesRouter);
app.use(integrationsRouter);
app.use(backupRouter);

// ----------------------------------------------------------------------------
// SERVER BOOTSTRAP, BACKGROUND SCHEDULER & GRACEFUL SHUTDOWN
// ----------------------------------------------------------------------------

let isSchedulerRunning = false;

function startBackgroundScheduler(): NodeJS.Timeout {
  const timer = setInterval(async () => {
    if (isSchedulerRunning) return;
    isSchedulerRunning = true;
    try {
      const db = await getDb();

      // Periodically prune expired sessions
      if (pruneExpiredSessions(db) > 0) {
        saveDb(db);
      }

      // 1. n8n scheduled pull
      const config = db.n8nConfig;
      if (config && config.enabled && config.webhookUrl) {
        const intervalMs = Math.max(1, Number(config.fetchInterval) || 6) * 60 * 60 * 1000;
        const lastRunMs = config.lastRunAt ? new Date(config.lastRunAt).getTime() : 0;
        if (Date.now() - lastRunMs >= intervalMs) {
          console.log('[n8n Scheduler] Executing scheduled credential pull from n8n...');
          try {
            await performPullFromN8N(db);
          } catch (err: unknown) {
            const msg = err instanceof Error ? err.message : String(err);
            console.error('[n8n Scheduler] Scheduled sync failed:', msg);
            config.lastRunStatus = 'error';
            config.lastRunMessage = `Erro no agendamento automático: ${msg}`;
            config.lastRunAt = new Date().toISOString();
            saveDb(db);
          }
        }
      }

      // 2. Generic API collector scheduled pull
      const colConfig = db.apiCollectorConfig;
      if (colConfig && colConfig.enabled && colConfig.url) {
        const intervalMs = Math.max(1, Number(colConfig.intervalMinutes) || 60) * 60 * 1000;
        const lastRunMs = colConfig.lastRunAt ? new Date(colConfig.lastRunAt).getTime() : 0;
        if (Date.now() - lastRunMs >= intervalMs) {
          console.log(`[API Collector] Executing scheduled credential pull from ${colConfig.url}...`);
          try {
            await performPullFromGenericApi(db);
          } catch (err: unknown) {
            const msg = err instanceof Error ? err.message : String(err);
            console.error('[API Collector] Scheduled sync failed:', msg);
            colConfig.lastRunStatus = 'error';
            colConfig.lastRunMessage = `Erro na coleta automática: ${msg}`;
            colConfig.lastRunAt = new Date().toISOString();
            saveDb(db);
          }
        }
      }
    } catch (e) {
      console.error('[Background Scheduler] Error running periodic task check:', e);
    } finally {
      isSchedulerRunning = false;
    }
  }, 10 * 60 * 1000);

  if (typeof timer.unref === 'function') {
    timer.unref();
  }
  return timer;
}

const BLOCKED_STATIC_PREFIXES = ['/data/', '/server/', '/src/', '/scripts/', '/.git', '/.env', '/.jules'];
const BLOCKED_STATIC_FILES = new Set([
  '/server.ts',
  '/server.js',
  '/package.json',
  '/package-lock.json',
  '/tsconfig.json',
  '/vite.config.ts',
]);

async function startServer() {
  const httpServer = http.createServer(app);

  if (process.env.NODE_ENV !== 'production') {
    const { createServer: createViteServer } = await import('vite');
    const hmrDisabled = process.env.DISABLE_HMR === 'true';
    const vite = await createViteServer({
      server: {
        middlewareMode: true,
        hmr: hmrDisabled ? false : { server: httpServer },
      },
      plugins: hmrDisabled
        ? [
            {
              name: 'disable-hmr-client-connect',
              transform(code, id) {
                if (id.includes('vite/dist/client/client.mjs')) {
                  return code.replace(
                    'transport.connect(createHMRHandler(handleMessage));',
                    '/* HMR WebSocket connection disabled via DISABLE_HMR=true */'
                  );
                }
              },
            },
          ]
        : [],
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distPath = path.join(process.cwd(), 'dist');
    const indexHtmlPath = path.join(distPath, 'index.html');

    app.use((req, res, next) => {
      const lower = (req.path || '').toLowerCase();
      if (
        BLOCKED_STATIC_FILES.has(lower) ||
        BLOCKED_STATIC_PREFIXES.some((prefix) => lower === prefix || lower.startsWith(prefix)) ||
        lower.endsWith('.ts') ||
        lower.endsWith('.env')
      ) {
        return res.status(403).send('Forbidden');
      }
      next();
    });

    app.use(express.static(distPath));

    app.get('*', async (_req, res) => {
      try {
        await fs.promises.access(indexHtmlPath);
        res.sendFile(indexHtmlPath);
      } catch {
        res.status(404).send('Production build not found. Run npm run build first.');
      }
    });
  }

  const schedulerTimer = startBackgroundScheduler();

  const HOST = (process.env.HOST || '127.0.0.1').trim() || '127.0.0.1';
  const server = httpServer.listen(PORT, HOST, () => {
    console.log(`Server running on http://${HOST}:${PORT}`);
  });

  const gracefulShutdown = async (signal: string) => {
    console.log(`[Sieve] Received ${signal}. Flushing database and closing server...`);
    clearInterval(schedulerTimer);
    server.close();
    try {
      await flushDb();
    } catch (err) {
      console.error('[Sieve] Error flushing DB on shutdown:', err);
    }
    process.exit(0);
  };

  process.on('SIGTERM', () => {
    void gracefulShutdown('SIGTERM');
  });
  process.on('SIGINT', () => {
    void gracefulShutdown('SIGINT');
  });
}

if (!process.env.VITEST) {
  void startServer();
}
