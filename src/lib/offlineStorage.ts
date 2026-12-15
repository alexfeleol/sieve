import {
  Credential,
  ComplianceRule,
  IrrelevantRule,
  ApiTesterConfig,
  ResetApiConfig,
  WebhookConfig,
  DashboardStats,
  User,
} from '../types';
import {
  belongsToOrganization,
  preParseRules,
  evaluateCredential,
} from './complianceEngine';
import {
  INITIAL_API_CONFIG,
  INITIAL_CSV_HEADER_MAPPING,
  INITIAL_IRRELEVANT_RULES,
  INITIAL_RESET_API_CONFIG,
  INITIAL_RULES,
  INITIAL_WEBHOOK_CONFIG,
  cloneDefault,
} from './defaults';
import { calculateDashboardStats } from './statsEngine';
import {
  saveCredentialsToIdb,
  loadCredentialsFromIdb,
  clearCredentialsInIdb,
  deleteIdbDatabase,
  isIndexedDBAvailable,
} from './idbStorage';

export { saveCredentialsToIdb, loadCredentialsFromIdb, clearCredentialsInIdb, deleteIdbDatabase };

export const DEFAULT_OFFLINE_USER: User = {
  id: 'local_admin',
  username: 'admin',
  name: 'Administrador',
  role: 'admin',
  isMaster: true,
};

export const INITIAL_OFFLINE_RULES: ComplianceRule[] = INITIAL_RULES;
export const INITIAL_OFFLINE_IRRELEVANT_RULES: IrrelevantRule[] = INITIAL_IRRELEVANT_RULES;
export const INITIAL_OFFLINE_API_CONFIG: ApiTesterConfig = INITIAL_API_CONFIG;
export const INITIAL_OFFLINE_WEBHOOK_CONFIG: WebhookConfig = INITIAL_WEBHOOK_CONFIG;
export const INITIAL_OFFLINE_RESET_API_CONFIG: ResetApiConfig = INITIAL_RESET_API_CONFIG;
export const INITIAL_OFFLINE_ORG_DOMAINS: string[] = [];

// ----------------------------------------------------------------------------
// RULE EVALUATION & STATS HELPERS (OFFLINE ENGINE)
// ----------------------------------------------------------------------------

export const belongsToOrg = belongsToOrganization;
export const preParseRulesOffline = preParseRules;
export const evaluateCredentialOffline = evaluateCredential;

export function calculateStatsOffline(
  credentials: Credential[],
  rules: ComplianceRule[],
  domains: string[]
): DashboardStats {
  return calculateDashboardStats(credentials, rules, domains);
}

// ----------------------------------------------------------------------------
// LOCAL STORAGE PERSISTENCE ADAPTERS
// ----------------------------------------------------------------------------

const KEYS = {
  CREDENTIALS: 'sieve_credentials',
  RULES: 'sieve_rules',
  IRRELEVANT_RULES: 'sieve_irrelevant_rules',
  API_CONFIG: 'sieve_api_config',
  RESET_API_CONFIG: 'sieve_reset_api_config',
  WEBHOOK_CONFIG: 'sieve_webhook_config',
  ORG_DOMAINS: 'sieve_org_domains',
  STATS: 'sieve_stats',
  USER: 'sieve_user',
  SESSION_ID: 'sieve_sess_id',
  N8N_CONFIG: 'sieve_n8n_config',
  CSV_HEADER_MAPPING: 'sieve_csv_header_mapping',
};

const LOCAL_STORAGE_CREDENTIAL_THRESHOLD = 500;
let idbSaveTimer: ReturnType<typeof setTimeout> | null = null;

function safeGet<T>(key: string, fallback: T): T {
  try {
    const raw = localStorage.getItem(key);
    if (!raw) return fallback;
    return JSON.parse(raw) as T;
  } catch {
    return fallback;
  }
}

function safeSet<T>(key: string, value: T): void {
  try {
    localStorage.setItem(key, JSON.stringify(value));
  } catch (err) {
    console.warn(`[OfflineStorage] Failed to save key "${key}":`, err);
  }
}

function stripSensitiveHeaders(headers?: Record<string, string>): Record<string, string> {
  if (!headers || typeof headers !== 'object') return {};
  const cleaned: Record<string, string> = {};
  for (const [k, v] of Object.entries(headers)) {
    const lower = k.toLowerCase();
    if (
      lower.includes('authorization') ||
      lower.includes('token') ||
      lower.includes('secret') ||
      lower.includes('api-key') ||
      lower.includes('apikey')
    ) {
      cleaned[k] = '';
    } else {
      cleaned[k] = v;
    }
  }
  return cleaned;
}

/**
 * Strips secrets from ApiTesterConfig before writing to browser localStorage.
 */
export function sanitizeApiConfigForStorage(config: ApiTesterConfig): ApiTesterConfig {
  return {
    ...config,
    ldapBindPassword: '',
    azureClientSecret: '',
    ssoClientSecret: '',
    headers: stripSensitiveHeaders(config.headers),
  };
}

export function sanitizeResetConfigForStorage(config: ResetApiConfig): ResetApiConfig {
  return {
    ...config,
    headers: stripSensitiveHeaders(config.headers),
    domainProfiles: Array.isArray(config.domainProfiles)
      ? config.domainProfiles.map((profile) => ({
          ...profile,
          headers: stripSensitiveHeaders(profile.headers),
        }))
      : [],
  };
}

export function sanitizeWebhookConfigForStorage(config: WebhookConfig): WebhookConfig {
  return {
    ...config,
    secretToken: undefined,
  };
}

export function loadOfflineCredentials(): Credential[] {
  return safeGet<Credential[]>(KEYS.CREDENTIALS, []);
}

/**
 * Loads credentials from persistent IndexedDB first (which bypasses 5MB localStorage limits),
 * falling back to localStorage if IndexedDB is not populated.
 */
export async function loadOfflineCredentialsAsync(): Promise<Credential[]> {
  try {
    const idbCreds = await loadCredentialsFromIdb();
    if (idbCreds && Array.isArray(idbCreds) && idbCreds.length > 0) {
      return idbCreds;
    }
  } catch (err) {
    console.warn('[OfflineStorage] Error reading credentials from IndexedDB:', err);
  }
  return loadOfflineCredentials();
}

export function saveOfflineCredentials(credentials: Credential[]): void {
  if (idbSaveTimer) {
    clearTimeout(idbSaveTimer);
    idbSaveTimer = null;
  }

  if (credentials.length === 0) {
    try {
      localStorage.removeItem(KEYS.CREDENTIALS);
    } catch {
      // ignore
    }
    clearCredentialsInIdb().catch(() => {});
    return;
  }

  const hasIdb = isIndexedDBAvailable();

  // Avoid blocking the UI thread with massive JSON.stringify into 5MB localStorage when dataset is large and IDB is available
  if (!hasIdb || credentials.length <= LOCAL_STORAGE_CREDENTIAL_THRESHOLD) {
    safeSet(KEYS.CREDENTIALS, credentials);
  } else {
    try {
      localStorage.removeItem(KEYS.CREDENTIALS);
    } catch {
      // ignore
    }
  }

  // Persist asynchronously to IndexedDB (handles large datasets without UI stutter)
  if (hasIdb) {
    idbSaveTimer = setTimeout(() => {
      idbSaveTimer = null;
      saveCredentialsToIdb(credentials).catch((err) => {
        console.warn('[OfflineStorage] Error saving to IndexedDB:', err);
      });
    }, 50);
  }
}

/**
 * Persists credentials to localStorage and awaits IndexedDB write immediately
 * without debounce. Use when the caller reads back from IndexedDB right after
 * (e.g. local backup restore in Static Browser Mode).
 */
export async function saveOfflineCredentialsAsync(credentials: Credential[]): Promise<void> {
  if (idbSaveTimer) {
    clearTimeout(idbSaveTimer);
    idbSaveTimer = null;
  }

  if (credentials.length === 0) {
    try {
      localStorage.removeItem(KEYS.CREDENTIALS);
    } catch {
      // ignore
    }
    try {
      await clearCredentialsInIdb();
    } catch (err) {
      console.warn('[OfflineStorage] Error clearing IndexedDB:', err);
    }
    return;
  }

  const hasIdb = isIndexedDBAvailable();

  if (!hasIdb || credentials.length <= LOCAL_STORAGE_CREDENTIAL_THRESHOLD) {
    safeSet(KEYS.CREDENTIALS, credentials);
  } else {
    try {
      localStorage.removeItem(KEYS.CREDENTIALS);
    } catch {
      // ignore
    }
  }

  if (hasIdb) {
    try {
      await saveCredentialsToIdb(credentials);
    } catch (err) {
      console.warn('[OfflineStorage] Error saving to IndexedDB:', err);
    }
  }
}

/**
 * Completely wipes all Sieve data from localStorage, sessionStorage, and IndexedDB
 * (preserving only UI theme preference unless `includeTheme` is true).
 */
export async function clearAllLocalSieveData(includeTheme: boolean = false): Promise<void> {
  if (idbSaveTimer) {
    clearTimeout(idbSaveTimer);
    idbSaveTimer = null;
  }

  const savedTheme = !includeTheme
    ? (() => {
        try {
          return localStorage.getItem('sieve_theme');
        } catch {
          return null;
        }
      })()
    : null;

  try {
    for (const key of Object.values(KEYS)) {
      localStorage.removeItem(key);
    }
    // Remove any remaining sieve_* keys
    const keysToRemove: string[] = [];
    for (let i = 0; i < localStorage.length; i++) {
      const k = localStorage.key(i);
      if (k && k.startsWith('sieve_')) {
        keysToRemove.push(k);
      }
    }
    for (const k of keysToRemove) {
      localStorage.removeItem(k);
    }
    if (savedTheme) {
      localStorage.setItem('sieve_theme', savedTheme);
    }
  } catch {
    // ignore
  }

  try {
    sessionStorage.clear();
  } catch {
    // ignore
  }

  await deleteIdbDatabase();
}

export function loadOfflineRules(): ComplianceRule[] {
  const stored = safeGet<ComplianceRule[]>(KEYS.RULES, cloneDefault(INITIAL_OFFLINE_RULES));
  if (Array.isArray(stored) && stored.length > 0) {
    return stored;
  }
  return INITIAL_OFFLINE_RULES.map((r) => ({ ...r, enabled: false }));
}

export function saveOfflineRules(rules: ComplianceRule[]): void {
  safeSet(KEYS.RULES, rules);
}

export function loadOfflineIrrelevantRules(): IrrelevantRule[] {
  return safeGet<IrrelevantRule[]>(KEYS.IRRELEVANT_RULES, cloneDefault(INITIAL_OFFLINE_IRRELEVANT_RULES));
}

export function saveOfflineIrrelevantRules(rules: IrrelevantRule[]): void {
  safeSet(KEYS.IRRELEVANT_RULES, rules);
}

export function loadOfflineApiConfig(): ApiTesterConfig {
  const cfg = safeGet<ApiTesterConfig>(KEYS.API_CONFIG, cloneDefault(INITIAL_OFFLINE_API_CONFIG));
  if (cfg) {
    if (cfg.url === 'MOCK_INTERNAL_TESTER') {
      cfg.url = '';
    }
    if (cfg.enabled === undefined) {
      cfg.enabled = false;
    }
  }
  return cfg;
}

export function saveOfflineApiConfig(config: ApiTesterConfig): void {
  safeSet(KEYS.API_CONFIG, sanitizeApiConfigForStorage(config));
}

export function loadOfflineResetApiConfig(): ResetApiConfig {
  const cfg = safeGet<ResetApiConfig>(KEYS.RESET_API_CONFIG, cloneDefault(INITIAL_OFFLINE_RESET_API_CONFIG));
  if (cfg) {
    if (cfg.url === 'MOCK_PASSWORD_RESET_API') {
      cfg.url = '';
    }
    if (cfg.enabled === undefined) {
      cfg.enabled = false;
    }
  }
  return cfg;
}

export function saveOfflineResetApiConfig(config: ResetApiConfig): void {
  safeSet(KEYS.RESET_API_CONFIG, sanitizeResetConfigForStorage(config));
}

export function loadOfflineWebhookConfig(): WebhookConfig {
  return safeGet<WebhookConfig>(KEYS.WEBHOOK_CONFIG, cloneDefault(INITIAL_OFFLINE_WEBHOOK_CONFIG));
}

export function saveOfflineWebhookConfig(config: WebhookConfig): void {
  safeSet(KEYS.WEBHOOK_CONFIG, sanitizeWebhookConfigForStorage(config));
}

export function loadOfflineOrgDomains(): string[] {
  const stored = safeGet<string[]>(KEYS.ORG_DOMAINS, INITIAL_OFFLINE_ORG_DOMAINS);
  if (Array.isArray(stored)) {
    return stored.filter((d) => d && typeof d === 'string' && d.trim().length > 0);
  }
  return [];
}

export function saveOfflineOrgDomains(domains: string[]): void {
  const cleaned = (domains || []).filter((d) => d && typeof d === 'string' && d.trim().length > 0);
  safeSet(KEYS.ORG_DOMAINS, cleaned);
}

export function loadOfflineCsvHeaderMapping(): Record<string, string> {
  const stored = safeGet<Record<string, string>>(KEYS.CSV_HEADER_MAPPING, {});
  return {
    ...INITIAL_CSV_HEADER_MAPPING,
    ...(stored && typeof stored === 'object' ? stored : {}),
  };
}

export function saveOfflineCsvHeaderMapping(mapping: Record<string, string>): void {
  safeSet(KEYS.CSV_HEADER_MAPPING, {
    ...INITIAL_CSV_HEADER_MAPPING,
    ...(mapping && typeof mapping === 'object' ? mapping : {}),
  });
}

export function loadOfflineStats(): DashboardStats | null {
  return safeGet<DashboardStats | null>(KEYS.STATS, null);
}

export function saveOfflineStats(stats: DashboardStats): void {
  safeSet(KEYS.STATS, stats);
}

export function loadOfflineUser(): User {
  return safeGet<User>(KEYS.USER, DEFAULT_OFFLINE_USER);
}

export function saveOfflineUser(user: User): void {
  safeSet(KEYS.USER, user);
}

export interface LocalBackupSnapshot {
  credentials: Credential[];
  rules: ComplianceRule[];
  irrelevantRules: IrrelevantRule[];
  organizationDomains: string[];
  csvHeaderMapping: Record<string, string>;
  sessions: Record<string, never>;
}

/**
 * Builds a complete browser-local snapshot for encrypted AES-256-GCM export
 * when running in Static Browser Mode (no backend server).
 */
export async function buildLocalBackupSnapshot(): Promise<LocalBackupSnapshot> {
  const credentials = await loadOfflineCredentialsAsync();
  return {
    credentials,
    rules: loadOfflineRules(),
    irrelevantRules: loadOfflineIrrelevantRules(),
    organizationDomains: loadOfflineOrgDomains(),
    csvHeaderMapping: loadOfflineCsvHeaderMapping(),
    sessions: {},
  };
}

/**
 * Restores a validated backup payload directly into browser IndexedDB and localStorage
 * when running in Static Browser Mode.
 */
export async function restoreLocalBackupSnapshot(payload: Record<string, unknown>): Promise<LocalBackupSnapshot> {
  const rawCredentials = Array.isArray(payload.credentials) ? (payload.credentials as Credential[]) : [];
  const rawRules = Array.isArray(payload.rules) && payload.rules.length > 0
    ? (payload.rules as ComplianceRule[])
    : loadOfflineRules();
  const rawIrrelevant = Array.isArray(payload.irrelevantRules)
    ? (payload.irrelevantRules as IrrelevantRule[])
    : loadOfflineIrrelevantRules();
  const rawDomains = Array.isArray(payload.organizationDomains)
    ? payload.organizationDomains.filter((d): d is string => typeof d === 'string' && d.trim().length > 0)
    : loadOfflineOrgDomains();
  const rawMapping =
    payload.csvHeaderMapping && typeof payload.csvHeaderMapping === 'object' && !Array.isArray(payload.csvHeaderMapping)
      ? (payload.csvHeaderMapping as Record<string, string>)
      : loadOfflineCsvHeaderMapping();

  const evaluatedCredentials = rawCredentials.map((cred) => {
    const { complianceStatus, failedRules } = evaluateCredentialOffline(cred, rawRules);
    return { ...cred, complianceStatus, failedRules };
  });

  saveOfflineRules(rawRules);
  saveOfflineIrrelevantRules(rawIrrelevant);
  saveOfflineOrgDomains(rawDomains);
  saveOfflineCsvHeaderMapping(rawMapping);
  await saveOfflineCredentialsAsync(evaluatedCredentials);
  const stats = calculateStatsOffline(evaluatedCredentials, rawRules, rawDomains);
  saveOfflineStats(stats);

  return {
    credentials: evaluatedCredentials,
    rules: rawRules,
    irrelevantRules: rawIrrelevant,
    organizationDomains: rawDomains,
    csvHeaderMapping: rawMapping,
    sessions: {},
  };
}
