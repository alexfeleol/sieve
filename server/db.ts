import crypto from 'crypto';
import fs from 'fs';
import path from 'path';
import type { Credential } from '../src/types';
import {
  INITIAL_API_COLLECTOR_CONFIG,
  INITIAL_API_CONFIG,
  INITIAL_CSV_HEADER_MAPPING,
  INITIAL_IRRELEVANT_RULES,
  INITIAL_N8N_CONFIG,
  INITIAL_RESET_API_CONFIG,
  INITIAL_RULES,
  INITIAL_WEBHOOK_CONFIG,
  cloneDefault,
} from '../src/lib/defaults';
import { getMatchedIrrelevantRules, preParseIrrelevantRules } from '../src/lib/complianceEngine';
import { hashLeakedPassword } from './security';
import type { DatabaseSchema, SessionRecord } from './types';

export const SESSION_TTL_MS = Number(process.env.SESSION_TTL_MS) || 24 * 60 * 60 * 1000; // 24 hours
const SAVE_DEBOUNCE_MS = 200;

function resolveDbPaths() {
  const customPath = (process.env.SIEVE_DB_PATH || '').trim();
  if (customPath) {
    const resolved = path.resolve(customPath);
    return {
      dbDir: path.dirname(resolved),
      dbPath: resolved,
      bakPath: `${resolved}.bak`,
    };
  }
  const dbDir = path.join(process.cwd(), 'data');
  return {
    dbDir,
    dbPath: path.join(dbDir, 'sieve_db.json'),
    bakPath: path.join(dbDir, 'sieve_db.json.bak'),
  };
}

export function getDefaultOrgDomain(): string {
  const raw = (process.env.DEFAULT_ORG_DOMAIN || '').toLowerCase().trim();
  return raw.replace(/^https?:\/\//, '').replace(/\/.*$/, '').trim();
}

let cachedDb: DatabaseSchema | null = null;
let dbLoadPromise: Promise<DatabaseSchema> | null = null;

let cachedCredentialsMap: Map<string, number> | null = null;
let cachedCredentialsArrayRef: Credential[] | null = null;

let cachedCredentialsIdMap: Map<string, number> | null = null;
let cachedCredentialsIdArrayRef: Credential[] | null = null;

export function invalidateCredentialsIdMap(): void {
  cachedCredentialsIdMap = null;
  cachedCredentialsIdArrayRef = null;
}

export function invalidateCredentialsCaches(): void {
  cachedCredentialsMap = null;
  cachedCredentialsArrayRef = null;
  invalidateCredentialsIdMap();
}

export function resetDbCacheForTests(): void {
  if (saveDebounceTimer) {
    clearTimeout(saveDebounceTimer);
    saveDebounceTimer = null;
  }
  pendingSerializedDb = null;
  cachedDb = null;
  dbLoadPromise = null;
  invalidateCredentialsCaches();
}

export function isOwnedByUser(
  cred: Partial<Credential> | null | undefined,
  currentEmail: string,
  currentUserId: string,
  options?: { allowUnowned?: boolean }
): boolean {
  if (!cred) return false;
  const targetEmail = (currentEmail || '').toLowerCase().trim();
  const targetId = currentUserId || '';

  if (cred.ownerEmail) {
    return cred.ownerEmail.toLowerCase().trim() === targetEmail;
  }
  if (cred.ownerId && targetId) {
    return cred.ownerId === targetId;
  }
  // Unowned/org-ingested credentials are readable across users,
  // but destructive operations can pass `allowUnowned: false` for non-admins.
  return options?.allowUnowned !== false;
}

export function getUserCredentials(
  db: DatabaseSchema | null | undefined,
  currentEmail: string,
  currentUserId: string
): Credential[] {
  if (!db || !Array.isArray(db.credentials)) return [];
  return db.credentials.filter((c) => isOwnedByUser(c, currentEmail, currentUserId));
}

export function getCredentialsMap(db: { credentials?: Partial<Credential>[] }): Map<string, number> {
  if (cachedCredentialsMap && cachedCredentialsArrayRef === db.credentials) {
    return cachedCredentialsMap;
  }
  const map = new Map<string, number>();
  if (Array.isArray(db.credentials)) {
    db.credentials.forEach((c, index) => {
      const ownerPrefix = (c.ownerEmail || c.ownerId || '').toLowerCase().trim();
      const prefixStr = ownerPrefix ? `${ownerPrefix}|` : '';
      const emailLower = String(c.email || '').toLowerCase();
      const userLower = String(c.username || '').toLowerCase();
      const urlLower = String(c.url || '').toLowerCase();
      const exactKey = `${prefixStr}${emailLower}|${userLower}|${urlLower}|${String(c.password || '')}`;
      const identityKey = `${prefixStr}${emailLower}|${userLower}|${urlLower}`;
      map.set(exactKey, index);
      if (!map.has(identityKey)) {
        map.set(identityKey, index);
      }
    });
  }
  cachedCredentialsMap = map;
  cachedCredentialsArrayRef = (db.credentials as Credential[] | undefined) || null;
  return map;
}

export function getCredentialsIdMap(db: { credentials?: Partial<Credential>[] }): Map<string, number> {
  const currentLen = Array.isArray(db.credentials) ? db.credentials.length : 0;
  if (
    cachedCredentialsIdMap &&
    cachedCredentialsIdArrayRef === db.credentials &&
    cachedCredentialsIdMap.size === currentLen
  ) {
    return cachedCredentialsIdMap;
  }
  const map = new Map<string, number>();
  if (Array.isArray(db.credentials)) {
    db.credentials.forEach((c, index) => {
      if (c && c.id) {
        map.set(c.id, index);
      }
    });
  }
  cachedCredentialsIdMap = map;
  cachedCredentialsIdArrayRef = (db.credentials as Credential[] | undefined) || null;
  return map;
}

/**
 * Checks whether a session has expired based on SESSION_TTL_MS.
 */
export function isSessionExpired(session: SessionRecord | null | undefined, now: number = Date.now()): boolean {
  if (!session || !session.createdAt) return true;
  const createdMs = Date.parse(session.createdAt);
  if (Number.isNaN(createdMs)) return true;
  return now - createdMs > SESSION_TTL_MS;
}

/**
 * Removes expired sessions from db.sessions and returns how many were pruned.
 */
export function pruneExpiredSessions(db: DatabaseSchema, now: number = Date.now()): number {
  if (!db.sessions || typeof db.sessions !== 'object') return 0;
  let pruned = 0;
  for (const token of Object.keys(db.sessions)) {
    if (isSessionExpired(db.sessions[token], now)) {
      delete db.sessions[token];
      pruned++;
    }
  }
  return pruned;
}

// ----------------------------------------------------------------------------
// ATOMIC CRASH-SAFE DATABASE PERSISTENCE LAYER
// ----------------------------------------------------------------------------

let isWritingDb = false;
let pendingSerializedDb: string | null = null;
let saveDebounceTimer: ReturnType<typeof setTimeout> | null = null;
let activeWritePromise: Promise<void> | null = null;

export async function writeDbToDiskAtomic(
  dataToWrite: DatabaseSchema | Record<string, unknown> | string
): Promise<void> {
  const { dbDir, dbPath, bakPath } = resolveDbPaths();
  // Compact JSON serialization reduces disk I/O & CPU by 30-50% over pretty-printed JSON
  const jsonString = typeof dataToWrite === 'string' ? dataToWrite : JSON.stringify(dataToWrite);
  const tempPath = path.join(
    dbDir,
    `sieve_db.tmp.${process.pid}.${Date.now()}.${crypto.randomBytes(4).toString('hex')}`
  );

  try {
    await fs.promises.mkdir(dbDir, { recursive: true, mode: 0o700 });
    await fs.promises.writeFile(tempPath, jsonString, { encoding: 'utf-8', mode: 0o600 });

    try {
      const fileExists = await fs.promises
        .access(dbPath)
        .then(() => true)
        .catch(() => false);
      if (fileExists) {
        await fs.promises.copyFile(dbPath, bakPath);
        await fs.promises.chmod(bakPath, 0o600).catch(() => {});
      }
    } catch {
      // Non-fatal backup copy
    }

    await fs.promises.rename(tempPath, dbPath);
    await fs.promises.chmod(dbPath, 0o600).catch(() => {});
  } catch (err) {
    try {
      const tempExists = await fs.promises
        .access(tempPath)
        .then(() => true)
        .catch(() => false);
      if (tempExists) {
        await fs.promises.unlink(tempPath);
      }
    } catch {
      // ignore cleanup error
    }
    throw err;
  }
}

async function processSaveQueue(): Promise<void> {
  if (isWritingDb) return;
  if (!pendingSerializedDb) return;
  if (process.env.VITEST && !process.env.SIEVE_DB_PATH) {
    pendingSerializedDb = null;
    return;
  }

  isWritingDb = true;
  const snapshot = pendingSerializedDb;
  pendingSerializedDb = null;

  const writeOp = (async () => {
    try {
      await writeDbToDiskAtomic(snapshot);
    } catch (err) {
      console.error('Critical error saving database to disk:', err);
    } finally {
      isWritingDb = false;
      activeWritePromise = null;
      if (pendingSerializedDb) {
        setImmediate(() => {
          void processSaveQueue();
        });
      }
    }
  })();

  activeWritePromise = writeOp;
  await writeOp;
}

export function saveDb(dbData: DatabaseSchema | Partial<DatabaseSchema>): void {
  cachedDb = dbData as DatabaseSchema;
  // Always invalidate credential maps if array ref changed, and always invalidate ID map on write mutations
  if (cachedCredentialsMap && cachedCredentialsArrayRef !== dbData.credentials) {
    cachedCredentialsMap = null;
    cachedCredentialsArrayRef = null;
  }
  if (cachedCredentialsIdMap) {
    invalidateCredentialsIdMap();
  }

  if (process.env.VITEST && !process.env.SIEVE_DB_PATH) {
    return;
  }

  // Snapshot immediately so concurrent in-memory mutations don't tear serialization
  pendingSerializedDb = JSON.stringify(dbData);

  if (saveDebounceTimer) {
    clearTimeout(saveDebounceTimer);
  }
  saveDebounceTimer = setTimeout(() => {
    saveDebounceTimer = null;
    void processSaveQueue();
  }, SAVE_DEBOUNCE_MS);
  if (typeof saveDebounceTimer.unref === 'function') {
    saveDebounceTimer.unref();
  }
}

/**
 * Flushes any pending debounced database writes immediately (used on SIGTERM/SIGINT).
 */
export async function flushDb(): Promise<void> {
  if (saveDebounceTimer) {
    clearTimeout(saveDebounceTimer);
    saveDebounceTimer = null;
  }
  if (activeWritePromise) {
    await activeWritePromise;
  }
  while (pendingSerializedDb) {
    await processSaveQueue();
  }
}

function createDefaultDb(): DatabaseSchema {
  const defDomain = getDefaultOrgDomain();
  return {
    credentials: [],
    rules: cloneDefault(INITIAL_RULES),
    irrelevantRules: cloneDefault(INITIAL_IRRELEVANT_RULES),
    apiConfig: cloneDefault(INITIAL_API_CONFIG),
    webhookConfig: cloneDefault(INITIAL_WEBHOOK_CONFIG),
    resetApiConfig: cloneDefault(INITIAL_RESET_API_CONFIG),
    n8nConfig: cloneDefault(INITIAL_N8N_CONFIG),
    apiCollectorConfig: cloneDefault(INITIAL_API_COLLECTOR_CONFIG),
    csvHeaderMapping: cloneDefault(INITIAL_CSV_HEADER_MAPPING),
    organizationDomains: defDomain ? [defDomain] : [],
    sessions: {},
    sampleLegitBase: [],
    users: [],
  };
}

async function loadDbFromDisk(): Promise<DatabaseSchema> {
  const { dbDir, dbPath, bakPath } = resolveDbPaths();
  await fs.promises.mkdir(dbDir, { recursive: true });

  const fileExists = await fs.promises
    .access(dbPath)
    .then(() => true)
    .catch(() => false);
  const bakExists = await fs.promises
    .access(bakPath)
    .then(() => true)
    .catch(() => false);

  if (!fileExists && !bakExists) {
    const defaultDb = createDefaultDb();
    if (!process.env.VITEST || process.env.SIEVE_DB_PATH) {
      try {
        await writeDbToDiskAtomic(defaultDb);
      } catch (err) {
        console.error('Error writing default db during initialization', err);
      }
    }
    cachedDb = defaultDb;
    return defaultDb;
  }

  let db: DatabaseSchema | null = null;

  if (fileExists) {
    try {
      const data = await fs.promises.readFile(dbPath, 'utf-8');
      if (data && data.trim().length > 0) {
        db = JSON.parse(data) as DatabaseSchema;
      }
    } catch (err) {
      console.warn('Primary DB file read error, trying backup recovery...', err);
      db = null;
    }
  }

  if (!db && bakExists) {
    try {
      const bakData = await fs.promises.readFile(bakPath, 'utf-8');
      if (bakData && bakData.trim().length > 0) {
        db = JSON.parse(bakData) as DatabaseSchema;
        console.log('Successfully recovered database from backup file sieve_db.json.bak!');
        await writeDbToDiskAtomic(db);
      }
    } catch (bakErr) {
      console.error('Backup file also unreadable:', bakErr);
      db = null;
    }
  }

  if (!db) {
    console.error('Both primary DB and backup unreadable, initializing clean default DB...');
    const defaultDb = createDefaultDb();
    try {
      await writeDbToDiskAtomic(defaultDb);
    } catch (werr) {
      console.error('Error writing default db after fallback', werr);
    }
    cachedDb = defaultDb;
    return defaultDb;
  }

  // Migrate and ensure all expected fields exist (always cloning defaults!)
  let dirty = false;
  if (!db.rules || !Array.isArray(db.rules) || db.rules.length === 0) {
    db.rules = cloneDefault(INITIAL_RULES).map((r) => ({ ...r, enabled: false }));
    dirty = true;
  }
  if (!db.organizationDomains || !Array.isArray(db.organizationDomains)) {
    const def = getDefaultOrgDomain();
    db.organizationDomains = def ? [def] : [];
    dirty = true;
  }
  if (!db.apiConfig) {
    db.apiConfig = cloneDefault(INITIAL_API_CONFIG);
    dirty = true;
  } else {
    if (db.apiConfig.url === 'MOCK_INTERNAL_TESTER') {
      db.apiConfig.url = '';
      dirty = true;
    }
    if (db.apiConfig.enabled === undefined) {
      db.apiConfig.enabled = false;
      dirty = true;
    }
  }
  if (!db.resetApiConfig) {
    db.resetApiConfig = cloneDefault(INITIAL_RESET_API_CONFIG);
    dirty = true;
  } else if (db.resetApiConfig.url === 'MOCK_PASSWORD_RESET_API') {
    db.resetApiConfig.url = '';
    dirty = true;
  }
  if (!db.sampleLegitBase) {
    db.sampleLegitBase = [];
    dirty = true;
  }
  if (!db.n8nConfig) {
    db.n8nConfig = cloneDefault(INITIAL_N8N_CONFIG);
    dirty = true;
  }
  if (!db.apiCollectorConfig) {
    db.apiCollectorConfig = cloneDefault(INITIAL_API_COLLECTOR_CONFIG);
    dirty = true;
  } else if (
    db.apiCollectorConfig.url &&
    (db.apiCollectorConfig.url.includes('example.com') || db.apiCollectorConfig.url.includes('example.org'))
  ) {
    db.apiCollectorConfig.enabled = false;
    dirty = true;
  }
  if (!db.csvHeaderMapping) {
    db.csvHeaderMapping = cloneDefault(INITIAL_CSV_HEADER_MAPPING);
    dirty = true;
  }
  if (!db.irrelevantRules) {
    db.irrelevantRules = cloneDefault(INITIAL_IRRELEVANT_RULES);
    dirty = true;
  }
  if (!db.sessions || typeof db.sessions !== 'object') {
    db.sessions = {};
    dirty = true;
  } else {
    if (pruneExpiredSessions(db) > 0) {
      dirty = true;
    }
  }

  if (!db.users || !Array.isArray(db.users)) {
    db.users = [];
    dirty = true;
  }

  if (db.credentials && Array.isArray(db.credentials)) {
    const parsedIrrRules = preParseIrrelevantRules(db.irrelevantRules);
    db.credentials.forEach((c) => {
      const matched = getMatchedIrrelevantRules(c, parsedIrrRules);
      const irr = matched.length > 0;
      if (c.isIrrelevant !== irr || JSON.stringify(c.matchedRules || []) !== JSON.stringify(matched)) {
        c.isIrrelevant = irr;
        c.matchedRules = matched;
        dirty = true;
      }

      // Compute fast non-blocking fingerprint if missing (never block startup with bcrypt.hashSync!)
      if (c.password && !c.passwordHash) {
        c.passwordHash = hashLeakedPassword(c.password.trim());
        dirty = true;
      }
    });
  }

  if (dirty && (!process.env.VITEST || process.env.SIEVE_DB_PATH)) {
    try {
      await writeDbToDiskAtomic(db);
    } catch (err) {
      console.error('Error writing updated db structure', err);
    }
  }

  cachedDb = db;
  return db;
}

/**
 * Returns the cached DB singleton, coalescing concurrent cold-start calls
 * onto a single in-flight load promise to prevent startup races.
 */
export async function getDb(): Promise<DatabaseSchema> {
  if (cachedDb) {
    return cachedDb;
  }
  if (!dbLoadPromise) {
    dbLoadPromise = loadDbFromDisk().finally(() => {
      dbLoadPromise = null;
    });
  }
  return dbLoadPromise;
}
