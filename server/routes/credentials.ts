import { Router, type Response } from 'express';
import type { Credential } from '../../src/types';
import {
  belongsToOrganization,
  preParseIrrelevantRules,
  preParseRules,
} from '../../src/lib/complianceEngine';
import { normalizeDate } from '../../src/lib/dateUtils';
import { normalizeContext } from '../../src/lib/normalizeContext';
import {
  hashLeakedPassword,
  safeCompare,
  sanitizeCredentialForResponse,
} from '../security';
import {
  getCredentialsIdMap,
  getCredentialsMap,
  getDb,
  getDefaultOrgDomain,
  getUserCredentials,
  invalidateCredentialsCaches,
  isOwnedByUser,
  saveDb,
} from '../db';
import { mergeOrInsertCredential } from '../ingestion';
import type { AuthenticatedRequest, CredentialInputRow } from '../types';
import { isAdminUser, requireAuth } from '../middleware/auth';

export const credentialsRouter = Router();
const router = credentialsRouter;

// ----------------------------------------------------------------------------
// CREDENTIAL AUDITING CONTROLLERS
// ----------------------------------------------------------------------------

router.get('/api/credentials', requireAuth, async (req: AuthenticatedRequest, res: Response) => {
  const db = await getDb();
  const sessionUser = req.session?.user;
  const currentEmail = (sessionUser?.email || '').toLowerCase().trim();
  const currentUserId = sessionUser?.id || '';

  const userCredentials = getUserCredentials(db, currentEmail, currentUserId);

  const search = String(req.query.search || '').toLowerCase();
  const source = String(req.query.source || '');
  const status = String(req.query.status || '');
  const compliance = String(req.query.compliance || '');
  const hasSearch = search.length > 0;

  // Prototype-safe Map for password frequency counting
  const pwdFreq = new Map<string, number>();
  const list: Credential[] = [];

  for (let i = 0; i < userCredentials.length; i++) {
    const c = userCredentials[i];

    const pwd = (c.password || '').trim();
    if (pwd) {
      pwdFreq.set(pwd, (pwdFreq.get(pwd) ?? 0) + 1);
    }

    if (source && c.source !== source) continue;
    if (status && c.testStatus !== status) continue;
    if (compliance && c.complianceStatus !== compliance) continue;

    if (hasSearch) {
      const uMatch = String(c.username || '').toLowerCase().includes(search);
      const eMatch = String(c.email || '').toLowerCase().includes(search);
      const urlMatch = String(c.url || '').toLowerCase().includes(search);
      if (!uMatch && !eMatch && !urlMatch) continue;
    }

    list.push(c);
  }

  const total = list.length;
  const pageParam = req.query.page !== undefined ? Number(req.query.page) : undefined;
  const limitParam = req.query.limit !== undefined ? Number(req.query.limit) : undefined;
  let slicedList = list;
  let page = 1;
  let limit = total;

  if (
    pageParam !== undefined &&
    limitParam !== undefined &&
    Number.isFinite(pageParam) &&
    Number.isFinite(limitParam) &&
    pageParam >= 1 &&
    limitParam >= 1
  ) {
    page = Math.floor(pageParam);
    limit = Math.min(2000, Math.floor(limitParam));
    const start = (page - 1) * limit;
    slicedList = list.slice(start, start + limit);
  }

  const domains = db.organizationDomains || [];
  const normalizedDomains = domains.map((d) => d.trim().toLowerCase()).filter(Boolean);

  const cleanList = slicedList.map((c) => {
    const trimmedPwd = (c.password || '').trim();
    const isLegacyUnsaltedSha256 =
      typeof c.passwordHash === 'string' && /^[a-f0-9]{64}$/i.test(c.passwordHash);
    let pwdHash = c.passwordHash || '';
    if ((!pwdHash || isLegacyUnsaltedSha256) && trimmedPwd) {
      pwdHash = hashLeakedPassword(trimmedPwd);
      c.passwordHash = pwdHash;
    }
    return {
      ...sanitizeCredentialForResponse(c, {
        passwordCount: trimmedPwd ? pwdFreq.get(trimmedPwd) ?? 0 : 0,
        isCorporate: belongsToOrganization(c, normalizedDomains),
      }),
      passwordHash: pwdHash,
    };
  });

  res.json({
    credentials: cleanList,
    organizationDomains: domains,
    total,
    page,
    limit,
    pagination: { total, page, limit },
  });
});

async function handleSearchPasswords(req: AuthenticatedRequest, res: Response, queryText: string) {
  const db = await getDb();
  const sessionUser = req.session?.user;
  const currentEmail = (sessionUser?.email || '').toLowerCase().trim();
  const currentUserId = sessionUser?.id || '';
  const q = queryText.toLowerCase().trim();

  if (!q) {
    return res.json({ ids: [] });
  }

  const userCredentials = getUserCredentials(db, currentEmail, currentUserId);
  const matchingIds: string[] = [];
  for (let i = 0; i < userCredentials.length; i++) {
    const c = userCredentials[i];
    if (c.password && String(c.password).toLowerCase().includes(q)) {
      matchingIds.push(c.id);
    }
  }

  res.json({ ids: matchingIds });
}

// Preferred POST route keeps searched passwords out of URLs / proxy logs
router.post('/api/credentials/search-passwords', requireAuth, (req: AuthenticatedRequest, res: Response) => {
  const q = typeof req.body?.q === 'string' ? req.body.q : '';
  return handleSearchPasswords(req, res, q);
});

// Legacy GET alias retained for backward compatibility
router.get('/api/credentials/search-passwords', requireAuth, (req: AuthenticatedRequest, res: Response) => {
  const q = typeof req.query.q === 'string' ? req.query.q : '';
  return handleSearchPasswords(req, res, q);
});

router.post('/api/credentials/reveal', requireAuth, async (req: AuthenticatedRequest, res: Response) => {
  const { id } = (req.body || {}) as { id?: string };
  if (!id) {
    return res.status(400).json({ error: 'ID da credencial não informado.' });
  }
  const db = await getDb();
  const sessionUser = req.session?.user;
  const currentEmail = (sessionUser?.email || '').toLowerCase().trim();
  const currentUserId = sessionUser?.id || '';

  const credMap = getCredentialsIdMap(db);
  const credIndex = credMap.get(id);
  if (credIndex === undefined) {
    return res.status(404).json({ error: 'Credencial não encontrada.' });
  }
  const cred = db.credentials[credIndex];
  if (!isOwnedByUser(cred, currentEmail, currentUserId)) {
    return res.status(403).json({ error: 'Acesso negado a esta credencial.' });
  }
  res.json({ password: cred.password || '' });
});

router.post('/api/credentials/reveal-all', requireAuth, async (req: AuthenticatedRequest, res: Response) => {
  const { ids } = (req.body || {}) as { ids?: unknown };
  if (!Array.isArray(ids)) {
    return res.status(400).json({ error: 'Lista de IDs inválida.' });
  }
  const db = await getDb();
  const sessionUser = req.session?.user;
  const currentEmail = (sessionUser?.email || '').toLowerCase().trim();
  const currentUserId = sessionUser?.id || '';

  const credMap = getCredentialsIdMap(db);
  const passwords: Record<string, string> = {};
  for (const id of ids) {
    if (typeof id !== 'string') continue;
    const credIndex = credMap.get(id);
    if (credIndex !== undefined) {
      const cred = db.credentials[credIndex];
      if (isOwnedByUser(cred, currentEmail, currentUserId)) {
        passwords[id] = cred.password || '';
      }
    }
  }
  res.json({ passwords });
});

router.post('/api/credentials/delete-many', requireAuth, async (req: AuthenticatedRequest, res: Response) => {
  const { ids } = (req.body || {}) as { ids?: unknown };
  if (!Array.isArray(ids)) {
    return res.status(400).json({ error: 'Nenhum ID fornecido' });
  }
  const db = await getDb();
  const sessionUser = req.session?.user;
  const currentEmail = (sessionUser?.email || '').toLowerCase().trim();
  const currentUserId = sessionUser?.id || '';
  const allowUnowned = isAdminUser(sessionUser);

  const idsSet = new Set(ids.filter((x): x is string => typeof x === 'string'));
  const initialCount = db.credentials.length;
  db.credentials = db.credentials.filter((c) => {
    if (!idsSet.has(c.id)) return true;
    if (!isOwnedByUser(c, currentEmail, currentUserId, { allowUnowned })) return true;
    return false;
  });
  const deletedCount = initialCount - db.credentials.length;
  invalidateCredentialsCaches();
  saveDb(db);
  res.json({ success: true, count: deletedCount, deletedCount });
});

router.post('/api/credentials/clear-all', requireAuth, async (req: AuthenticatedRequest, res: Response) => {
  const db = await getDb();
  const sessionUser = req.session?.user;
  const currentEmail = (sessionUser?.email || '').toLowerCase().trim();
  const currentUserId = sessionUser?.id || '';
  // Non-admins only clear credentials explicitly owned by them, preserving global/collector-ingested data
  const allowUnowned = isAdminUser(sessionUser);

  db.credentials = db.credentials.filter(
    (c) => !isOwnedByUser(c, currentEmail, currentUserId, { allowUnowned })
  );
  invalidateCredentialsCaches();
  saveDb(db);
  res.json({ success: true });
});

router.patch('/api/credentials/:id', requireAuth, async (req: AuthenticatedRequest, res: Response) => {
  const { id } = req.params;
  const { internal, ctiNote } = (req.body || {}) as { internal?: unknown; ctiNote?: unknown };
  const db = await getDb();
  const sessionUser = req.session?.user;
  const currentEmail = (sessionUser?.email || '').toLowerCase().trim();
  const currentUserId = sessionUser?.id || '';

  const credMap = getCredentialsIdMap(db);
  const credIndex = credMap.get(id);
  if (credIndex === undefined) {
    return res.status(404).json({ error: 'Credencial não encontrada' });
  }
  const cred = db.credentials[credIndex];
  if (!isOwnedByUser(cred, currentEmail, currentUserId)) {
    return res.status(403).json({ error: 'Acesso negado a esta credencial.' });
  }
  if (internal !== undefined) {
    cred.internal = normalizeContext(internal);
  }
  if (ctiNote !== undefined) {
    cred.ctiNote = String(ctiNote || '').trim();
  }
  saveDb(db);
  // Never leak plaintext password in PATCH response
  res.json({ success: true, credential: sanitizeCredentialForResponse(cred) });
});

router.post('/api/credentials/update-context-batch', requireAuth, async (req: AuthenticatedRequest, res: Response) => {
  const { ids, internal, context } = (req.body || {}) as { ids?: unknown; internal?: unknown; context?: unknown };
  if (!Array.isArray(ids)) {
    return res.status(400).json({ error: 'Lista de IDs inválida.' });
  }
  const db = await getDb();
  const sessionUser = req.session?.user;
  const currentEmail = (sessionUser?.email || '').toLowerCase().trim();
  const currentUserId = sessionUser?.id || '';
  const allowUnowned = isAdminUser(sessionUser);

  const normalizedInternal = normalizeContext(context !== undefined ? context : internal);
  const idSet = new Set(ids.filter((x): x is string => typeof x === 'string'));
  let updatedCount = 0;

  db.credentials.forEach((c) => {
    if (idSet.has(c.id) && isOwnedByUser(c, currentEmail, currentUserId, { allowUnowned })) {
      c.internal = normalizedInternal;
      updatedCount++;
    }
  });

  if (updatedCount > 0) {
    saveDb(db);
  }
  res.json({ success: true, updatedCount, context: normalizedInternal });
});

router.post('/api/credentials/upload', requireAuth, async (req: AuthenticatedRequest, res: Response) => {
  const body = (req.body || {}) as { rows?: unknown; credentials?: unknown };
  const credentials = Array.isArray(body.rows) ? body.rows : body.credentials;
  if (!Array.isArray(credentials)) {
    return res.status(400).json({ error: 'Formato inválido. Esperado array de credenciais.' });
  }

  const db = await getDb();
  const sessionUser = req.session?.user;
  const currentEmail = (sessionUser?.email || '').toLowerCase().trim();
  const currentUserId = sessionUser?.id || '';

  const now = new Date().toISOString();
  let added = 0;
  let updated = 0;

  const credentialsMap = getCredentialsMap(db);
  const parsedRules = preParseRules(db.rules);
  const parsedIrrRules = preParseIrrelevantRules(db.irrelevantRules);

  for (const row of credentials as CredentialInputRow[]) {
    if (!row || typeof row !== 'object') continue;
    const { isNew } = mergeOrInsertCredential(
      db,
      row,
      parsedRules,
      parsedIrrRules,
      credentialsMap,
      'Importação Manual',
      '',
      now,
      currentUserId,
      currentEmail
    );
    if (isNew) added++;
    else updated++;
  }

  saveDb(db);
  res.json({ success: true, added, updated, total: db.credentials.length });
});

