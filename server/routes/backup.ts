import { Router, type Request, type Response } from 'express';
import type { ComplianceRule, Credential, IrrelevantRule, User } from '../../src/types';
import {
  INITIAL_API_CONFIG,
  INITIAL_CSV_HEADER_MAPPING,
  INITIAL_RESET_API_CONFIG,
  cloneDefault,
} from '../../src/lib/defaults';
import { isSafeRegexPattern, preParseIrrelevantRules } from '../../src/lib/complianceEngine';
import { isMasterAdmin } from '../../src/lib/adminAuth';
import { isSafeUrl } from '../security';
import {
  getDb,
  invalidateCredentialsCaches,
  saveDb,
} from '../db';
import { recalculateComplianceRules, recalculateIrrelevantRules } from '../ingestion';
import type { AuthenticatedRequest, StoredUser } from '../types';
import { requireAdmin, requireAuth } from '../middleware/auth';
import { pickAllowedApiConfig, pickAllowedResetConfig } from './integrations';

export const backupRouter = Router();
const router = backupRouter;

// ----------------------------------------------------------------------------
// ORGANIZATION DOMAINS & CSV HEADER MAPPING
// ----------------------------------------------------------------------------

router.get('/api/organization-domains', requireAuth, async (_req: AuthenticatedRequest, res: Response) => {
  const db = await getDb();
  res.json({ domains: db.organizationDomains || [] });
});

router.post('/api/organization-domains', requireAuth, requireAdmin, async (req: AuthenticatedRequest, res: Response) => {
  const { domain } = (req.body || {}) as { domain?: unknown };
  if (!domain || typeof domain !== 'string' || !domain.trim()) {
    return res.status(400).json({ error: 'Domínio inválido.' });
  }

  let cleanDomain = domain.trim().toLowerCase();
  cleanDomain = cleanDomain.replace(/^https?:\/\//, '').replace(/\/.*$/, '').trim();

  const domainRegex = /^([a-z0-9]+(-[a-z0-9]+)*\.)+[a-z0-9]{2,}$/i;
  if (!cleanDomain || !domainRegex.test(cleanDomain)) {
    return res.status(400).json({ error: 'Formato de domínio inválido (ex: empresa.com.br ou corp.local).' });
  }

  const db = await getDb();
  if (!db.organizationDomains) db.organizationDomains = [];
  if (!db.organizationDomains.includes(cleanDomain)) {
    db.organizationDomains.push(cleanDomain);
    saveDb(db);
  }
  res.json({ success: true, domains: db.organizationDomains });
});

router.post(
  '/api/organization-domains/delete',
  requireAuth,
  requireAdmin,
  async (req: AuthenticatedRequest, res: Response) => {
    const { domain } = (req.body || {}) as { domain?: unknown };
    if (!domain || typeof domain !== 'string') {
      return res.status(400).json({ error: 'Domínio não fornecido.' });
    }
    const db = await getDb();
    if (!db.organizationDomains) db.organizationDomains = [];
    const cleanDomain = domain.trim().toLowerCase();
    db.organizationDomains = db.organizationDomains.filter((d) => d !== cleanDomain);
    saveDb(db);
    res.json({ success: true, domains: db.organizationDomains });
  }
);

router.get('/api/csv-header-mapping', requireAuth, async (_req: AuthenticatedRequest, res: Response) => {
  const db = await getDb();
  res.json({ success: true, mapping: db.csvHeaderMapping || cloneDefault(INITIAL_CSV_HEADER_MAPPING) });
});

router.post('/api/csv-header-mapping', requireAuth, requireAdmin, async (req: AuthenticatedRequest, res: Response) => {
  const body = (req.body || {}) as Record<string, unknown>;
  const mapping = (body.mapping && typeof body.mapping === 'object' ? body.mapping : body) as Record<string, unknown>;
  if (!mapping || typeof mapping !== 'object' || Object.keys(mapping).length === 0) {
    return res.status(400).json({ error: 'Mapeamento inválido.' });
  }
  const db = await getDb();
  const base = db.csvHeaderMapping || cloneDefault(INITIAL_CSV_HEADER_MAPPING);
  const updated: Record<string, string> = {};
  for (const key of Object.keys(INITIAL_CSV_HEADER_MAPPING)) {
    const val = mapping[key];
    updated[key] = val !== undefined ? String(val).trim() : base[key] || INITIAL_CSV_HEADER_MAPPING[key];
  }
  db.csvHeaderMapping = updated;
  saveDb(db);
  res.json({ success: true, mapping: db.csvHeaderMapping });
});


// ----------------------------------------------------------------------------
// DATABASE BACKUP & RESTORE (Admin Only — Single-Shot & Chunked Streaming)
// ----------------------------------------------------------------------------

interface ChunkedRestoreSession {
  id: string;
  userId: string;
  createdAt: number;
  metadata: Record<string, unknown>;
  credentials: Credential[];
  expectedChunks?: number;
}

const CHUNKED_RESTORE_TTL_MS = 10 * 60 * 1000; // 10 minutes
const MAX_ACTIVE_RESTORE_SESSIONS = 10;
const activeRestoreSessions = new Map<string, ChunkedRestoreSession>();

function pruneExpiredRestoreSessions(now: number = Date.now()): void {
  for (const [id, session] of activeRestoreSessions.entries()) {
    if (now - session.createdAt > CHUNKED_RESTORE_TTL_MS) {
      activeRestoreSessions.delete(id);
    }
  }
}

async function validateRestoredUrls(importedDb: Record<string, unknown>): Promise<string | null> {
  const checkOptionalUrl = async (cfg: unknown, field: string, label: string): Promise<string | null> => {
    if (cfg && typeof cfg === 'object') {
      const record = cfg as Record<string, unknown>;
      const raw = typeof record[field] === 'string' ? record[field].trim() : '';
      if (raw && record.enabled !== false) {
        const check = await isSafeUrl(raw);
        if (!check.safe) {
          return `Backup rejeitado (${label}): ${check.error}`;
        }
      }
    }
    return null;
  };

  const urlErrors = await Promise.all([
    checkOptionalUrl(importedDb.webhookConfig, 'url', 'webhookConfig'),
    checkOptionalUrl(importedDb.n8nConfig, 'webhookUrl', 'n8nConfig'),
    checkOptionalUrl(importedDb.apiCollectorConfig, 'url', 'apiCollectorConfig'),
  ]);
  return urlErrors.find(Boolean) || null;
}

function applyRestoredDatabase(
  db: Awaited<ReturnType<typeof getDb>>,
  importedDb: Record<string, unknown>,
  credentials: Credential[],
  sessionUser: User | undefined
): void {
  const existingPwdMap = new Map<string, string>();
  if (db.credentials) {
    db.credentials.forEach((c) => {
      if (c.id && c.password && !c.password.includes('Masked') && !c.password.includes('🕵️')) {
        existingPwdMap.set(c.id, c.password);
      }
    });
  }

  db.credentials = credentials.map((c) => {
    if (c.password && (c.password.includes('Masked') || c.password.includes('🕵️'))) {
      const existing = existingPwdMap.get(c.id);
      return { ...c, password: existing || '' };
    }
    return c;
  });

  if (Array.isArray(importedDb.rules)) {
    db.rules = (importedDb.rules as ComplianceRule[]).filter(
      (r) => r.type !== 'regex_match' || !r.value || isSafeRegexPattern(r.value)
    );
  }
  if (Array.isArray(importedDb.irrelevantRules)) {
    const safeIrr = (importedDb.irrelevantRules as IrrelevantRule[]).filter(
      (r) => r.type !== 'regex_match' || !r.value || isSafeRegexPattern(r.value)
    );
    db.irrelevantRules = preParseIrrelevantRules(safeIrr);
  }
  if (importedDb.csvHeaderMapping && typeof importedDb.csvHeaderMapping === 'object') {
    db.csvHeaderMapping = {
      ...cloneDefault(INITIAL_CSV_HEADER_MAPPING),
      ...(importedDb.csvHeaderMapping as Record<string, string>),
    };
  }
  if (importedDb.apiConfig && typeof importedDb.apiConfig === 'object') {
    db.apiConfig = pickAllowedApiConfig(
      importedDb.apiConfig as Record<string, unknown>,
      cloneDefault(INITIAL_API_CONFIG)
    );
  }
  if (importedDb.resetApiConfig && typeof importedDb.resetApiConfig === 'object') {
    db.resetApiConfig = pickAllowedResetConfig(
      importedDb.resetApiConfig as Record<string, unknown>,
      cloneDefault(INITIAL_RESET_API_CONFIG)
    );
  }
  if (importedDb.webhookConfig && typeof importedDb.webhookConfig === 'object') {
    db.webhookConfig = importedDb.webhookConfig as typeof db.webhookConfig;
  }
  if (Array.isArray(importedDb.organizationDomains)) {
    db.organizationDomains = importedDb.organizationDomains.map((d) => String(d));
  }
  if (Array.isArray(importedDb.sampleLegitBase)) {
    db.sampleLegitBase = importedDb.sampleLegitBase as typeof db.sampleLegitBase;
  }
  if (importedDb.n8nConfig && typeof importedDb.n8nConfig === 'object') {
    db.n8nConfig = importedDb.n8nConfig as typeof db.n8nConfig;
  }
  // Only the Master Admin may overwrite db.users during a restore
  if (Array.isArray(importedDb.users) && isMasterAdmin(sessionUser)) {
    db.users = importedDb.users as StoredUser[];
  }

  invalidateCredentialsCaches();
  saveDb(db);
}

router.get('/api/database/backup', requireAuth, requireAdmin, async (_req: AuthenticatedRequest, res: Response) => {
  try {
    const db = await getDb();
    const sanitizedDb = {
      ...db,
      sessions: {},
    };
    res.setHeader('Content-Disposition', 'attachment; filename=sieve_db_backup.json');
    res.setHeader('Content-Type', 'application/json');
    res.json(sanitizedDb);
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : String(err);
    res.status(500).json({ error: 'Falha ao gerar backup: ' + msg });
  }
});

router.post('/api/database/restore', requireAuth, requireAdmin, async (req: AuthenticatedRequest, res: Response) => {
  try {
    const importedDb = req.body as Record<string, unknown> | null;
    if (!importedDb || typeof importedDb !== 'object') {
      return res.status(400).json({ error: 'O conteúdo para restauração deve ser um objeto JSON válido.' });
    }

    if (!importedDb.credentials || !Array.isArray(importedDb.credentials)) {
      return res.status(400).json({ error: "Arquivo inválido ou incompleto. Falta a lista 'credentials'." });
    }

    const firstUrlErr = await validateRestoredUrls(importedDb);
    if (firstUrlErr) {
      return res.status(400).json({ error: firstUrlErr });
    }

    const db = await getDb();
    applyRestoredDatabase(db, importedDb, importedDb.credentials as Credential[], req.session?.user);
    res.json({ success: true, message: 'Backup restaurado com sucesso no Sieve!' });
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : String(err);
    res.status(500).json({ error: 'Falha ao processar restauração: ' + msg });
  }
});

router.post('/api/database/restore/init', requireAuth, requireAdmin, async (req: AuthenticatedRequest, res: Response) => {
  try {
    pruneExpiredRestoreSessions();
    if (activeRestoreSessions.size >= MAX_ACTIVE_RESTORE_SESSIONS) {
      return res.status(429).json({ error: 'Muitas restaurações em andamento. Tente novamente em instantes.' });
    }

    const body = req.body as Record<string, unknown> | null;
    if (!body || typeof body !== 'object') {
      return res.status(400).json({ error: 'Metadados de restauração inválidos.' });
    }

    const metadata = (body.metadata && typeof body.metadata === 'object' ? body.metadata : body) as Record<
      string,
      unknown
    >;
    const firstUrlErr = await validateRestoredUrls(metadata);
    if (firstUrlErr) {
      return res.status(400).json({ error: firstUrlErr });
    }

    const restoreId = `rst_${Date.now()}_${Math.random().toString(36).slice(2, 10)}`;
    const userId = req.session?.user?.id || 'admin';
    activeRestoreSessions.set(restoreId, {
      id: restoreId,
      userId,
      createdAt: Date.now(),
      metadata,
      credentials: [],
      expectedChunks: typeof body.totalChunks === 'number' ? body.totalChunks : undefined,
    });

    res.json({ success: true, restoreId });
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : String(err);
    res.status(500).json({ error: 'Falha ao iniciar restauração em lotes: ' + msg });
  }
});

router.post('/api/database/restore/chunk', requireAuth, requireAdmin, async (req: AuthenticatedRequest, res: Response) => {
  try {
    pruneExpiredRestoreSessions();
    const { restoreId, credentials } = (req.body || {}) as {
      restoreId?: unknown;
      credentials?: unknown;
    };

    if (typeof restoreId !== 'string' || !restoreId) {
      return res.status(400).json({ error: 'restoreId inválido.' });
    }
    const session = activeRestoreSessions.get(restoreId);
    const userId = req.session?.user?.id || 'admin';
    if (!session || session.userId !== userId) {
      return res.status(404).json({ error: 'Sessão de restauração não encontrada ou expirada.' });
    }
    if (!Array.isArray(credentials)) {
      return res.status(400).json({ error: 'Lote de credenciais inválido.' });
    }

    for (let i = 0; i < credentials.length; i++) {
      session.credentials.push(credentials[i] as Credential);
    }

    res.json({ success: true, received: session.credentials.length });
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : String(err);
    res.status(500).json({ error: 'Falha ao processar lote de restauração: ' + msg });
  }
});

router.post('/api/database/restore/commit', requireAuth, requireAdmin, async (req: AuthenticatedRequest, res: Response) => {
  try {
    pruneExpiredRestoreSessions();
    const { restoreId } = (req.body || {}) as { restoreId?: unknown };

    if (typeof restoreId !== 'string' || !restoreId) {
      return res.status(400).json({ error: 'restoreId inválido.' });
    }
    const session = activeRestoreSessions.get(restoreId);
    const userId = req.session?.user?.id || 'admin';
    if (!session || session.userId !== userId) {
      return res.status(404).json({ error: 'Sessão de restauração não encontrada ou expirada.' });
    }

    const db = await getDb();
    applyRestoredDatabase(db, session.metadata, session.credentials, req.session?.user);
    activeRestoreSessions.delete(restoreId);

    res.json({
      success: true,
      message: 'Backup restaurado com sucesso no Sieve!',
      credentialsCount: db.credentials.length,
    });
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : String(err);
    res.status(500).json({ error: 'Falha ao concluir restauração em lotes: ' + msg });
  }
});


// ----------------------------------------------------------------------------
// HEALTH & UNIFIED DASHBOARD STATS
// ----------------------------------------------------------------------------

router.get('/api/health', async (_req: Request, res: Response) => {
  res.json({ status: 'ok', system: 'Sieve', timestamp: new Date().toISOString() });
});

