import { Router, type Request, type Response } from 'express';
import type {
  ApiTesterConfig,
  Credential,
  DomainResetProfile,
  HttpResetMethod,
  ResetApiConfig,
  ResetProfilePreset,
} from '../../src/types';
import {
  INITIAL_API_COLLECTOR_CONFIG,
  INITIAL_API_CONFIG,
  INITIAL_N8N_CONFIG,
  INITIAL_RESET_API_CONFIG,
  INITIAL_WEBHOOK_CONFIG,
  cloneDefault,
} from '../../src/lib/defaults';
import {
  HTTP_RESET_METHODS,
  evaluateHttpResetSuccess,
  extractHostnameFromCredentialUrl,
  parseDomainPatternsInput,
  renderSafeUrlTemplate,
  resolveDomainResetProfile,
} from '../../src/lib/resetProfiles';
import {
  belongsToOrganization,
  preParseIrrelevantRules,
  preParseRules,
} from '../../src/lib/complianceEngine';
import { calculateDashboardStats } from '../../src/lib/statsEngine';
import {
  SECRET_MASK_PLACEHOLDER,
  isSafeLdapUrl,
  isSafeUrl,
  isServerPrivateNetworkAllowed,
  mergePreservingMaskedHeaders,
  pLimit,
  redactApiConfigSecrets,
  redactN8nConfigSecrets,
  redactResetConfigSecrets,
  redactWebhookConfigSecrets,
  renderSafeBodyTemplate,
  safeCompare,
  safeFetch,
  sanitizeCredentialForResponse,
} from '../security';
import {
  getCredentialsIdMap,
  getCredentialsMap,
  getDb,
  getDefaultOrgDomain,
  getUserCredentials,
  isOwnedByUser,
  saveDb,
} from '../db';
import {
  resetLdapCredential,
  testConnectionLive,
  verifyAzureAdCredential,
  verifyLdapCredential,
  verifySsoCredential,
} from '../identityProviders';
import {
  mergeOrInsertCredential,
  parseN8NPayload,
  performPullFromGenericApi,
  performPullFromN8N,
} from '../ingestion';
import type { AuthenticatedRequest } from '../types';
import { requireAdmin, requireAuth } from '../middleware/auth';

export const integrationsRouter = Router();
const router = integrationsRouter;

// ----------------------------------------------------------------------------
// ENTERPRISE IDENTITY PROVIDERS, WEBHOOK, ORG DOMAINS & CSV CONFIG CONTROLLERS
// ----------------------------------------------------------------------------

export function pickAllowedApiConfig(
  incoming: Record<string, unknown>,
  current: ApiTesterConfig
): ApiTesterConfig {
  const resolveSecret = (rawVal: unknown, existing: string | undefined): string => {
    if (rawVal === undefined) return existing || '';
    const str = String(rawVal);
    if (str === SECRET_MASK_PLACEHOLDER) return existing || '';
    return str;
  };

  const validProviders = ['active_directory', 'ldap', 'sso', 'custom_api'] as const;
  const providerType =
    typeof incoming.providerType === 'string' &&
    (validProviders as readonly string[]).includes(incoming.providerType)
      ? (incoming.providerType as ApiTesterConfig['providerType'])
      : current.providerType;

  return {
    enabled: incoming.enabled !== undefined ? Boolean(incoming.enabled) : current.enabled ?? false,
    providerType,
    ldapUrl: incoming.ldapUrl !== undefined ? String(incoming.ldapUrl) : current.ldapUrl,
    ldapBaseDn: incoming.ldapBaseDn !== undefined ? String(incoming.ldapBaseDn) : current.ldapBaseDn,
    ldapBindDn: incoming.ldapBindDn !== undefined ? String(incoming.ldapBindDn) : current.ldapBindDn,
    ldapBindPassword: resolveSecret(incoming.ldapBindPassword, current.ldapBindPassword),
    ldapUserFilter:
      incoming.ldapUserFilter !== undefined ? String(incoming.ldapUserFilter) : current.ldapUserFilter,
    ldapTlsRejectUnauthorized:
      incoming.ldapTlsRejectUnauthorized !== undefined
        ? Boolean(incoming.ldapTlsRejectUnauthorized)
        : current.ldapTlsRejectUnauthorized ?? true,
    allowInternalNetwork:
      incoming.allowInternalNetwork !== undefined
        ? Boolean(incoming.allowInternalNetwork) && isServerPrivateNetworkAllowed()
        : Boolean(current.allowInternalNetwork) && isServerPrivateNetworkAllowed(),
    azureTenantId:
      incoming.azureTenantId !== undefined ? String(incoming.azureTenantId) : current.azureTenantId,
    azureClientId:
      incoming.azureClientId !== undefined ? String(incoming.azureClientId) : current.azureClientId,
    azureClientSecret: resolveSecret(incoming.azureClientSecret, current.azureClientSecret),
    azureAuthMode:
      incoming.azureAuthMode === 'graph_search' || incoming.azureAuthMode === 'ropc'
        ? incoming.azureAuthMode
        : current.azureAuthMode,
    ssoType:
      incoming.ssoType === 'okta' || incoming.ssoType === 'keycloak' || incoming.ssoType === 'generic_oidc'
        ? incoming.ssoType
        : current.ssoType,
    ssoTokenUrl: incoming.ssoTokenUrl !== undefined ? String(incoming.ssoTokenUrl) : current.ssoTokenUrl,
    ssoClientId: incoming.ssoClientId !== undefined ? String(incoming.ssoClientId) : current.ssoClientId,
    ssoClientSecret: resolveSecret(incoming.ssoClientSecret, current.ssoClientSecret),
    ssoScope: incoming.ssoScope !== undefined ? String(incoming.ssoScope) : current.ssoScope,
    url: incoming.url !== undefined ? String(incoming.url) : current.url || '',
    method: incoming.method === 'GET' ? 'GET' : 'POST',
    headers: mergePreservingMaskedHeaders(
      incoming.headers as Record<string, string> | undefined,
      current.headers
    ),
    bodyTemplate:
      incoming.bodyTemplate !== undefined ? String(incoming.bodyTemplate) : current.bodyTemplate,
    successCondition:
      incoming.successCondition === 'contains_string' ||
      incoming.successCondition === 'json_property' ||
      incoming.successCondition === 'status_code'
        ? incoming.successCondition
        : current.successCondition || 'status_code',
    successValue:
      incoming.successValue !== undefined ? String(incoming.successValue) : current.successValue,
  };
}

const VALID_RESET_PRESETS: readonly ResetProfilePreset[] = [
  'custom_rest',
  'forgot_password',
  'scim_2',
  'webhook_orchestrator',
] as const;

const MAX_DOMAIN_RESET_PROFILES = 100;
const MAX_PATTERNS_PER_PROFILE = 30;

function normalizeHttpResetMethod(raw: unknown, fallback: HttpResetMethod = 'POST'): HttpResetMethod {
  const upper = typeof raw === 'string' ? raw.trim().toUpperCase() : '';
  return (HTTP_RESET_METHODS as readonly string[]).includes(upper)
    ? (upper as HttpResetMethod)
    : fallback;
}

function sanitizeDomainResetProfile(
  rawProfile: unknown,
  existingById: Map<string, DomainResetProfile>,
  index: number
): DomainResetProfile | null {
  if (!rawProfile || typeof rawProfile !== 'object') return null;
  const incoming = rawProfile as Record<string, unknown>;

  const rawId = typeof incoming.id === 'string' ? incoming.id.trim() : '';
  const safeId = rawId
    ? rawId.replace(/[^a-zA-Z0-9_-]/g, '').slice(0, 64)
    : `profile_${Date.now()}_${index}`;
  const id = safeId || `profile_${Date.now()}_${index}`;

  const existing = existingById.get(id);
  const name = String(incoming.name ?? existing?.name ?? `Sistema Web ${index + 1}`)
    .trim()
    .slice(0, 120);

  const rawPreset = typeof incoming.preset === 'string' ? incoming.preset.trim() : '';
  const preset: ResetProfilePreset = (VALID_RESET_PRESETS as readonly string[]).includes(rawPreset)
    ? (rawPreset as ResetProfilePreset)
    : existing?.preset || 'custom_rest';

  const domainPatterns = parseDomainPatternsInput(
    Array.isArray(incoming.domainPatterns)
      ? incoming.domainPatterns.map((p) => String(p))
      : typeof incoming.domainPatterns === 'string'
        ? incoming.domainPatterns
        : existing?.domainPatterns || []
  ).slice(0, MAX_PATTERNS_PER_PROFILE);

  const url = String(incoming.url ?? existing?.url ?? '').trim().slice(0, 2000);
  const method = normalizeHttpResetMethod(incoming.method, existing?.method || 'POST');
  const headers = mergePreservingMaskedHeaders(
    incoming.headers as Record<string, string> | undefined,
    existing?.headers
  );
  const bodyTemplate = String(incoming.bodyTemplate ?? existing?.bodyTemplate ?? '').slice(0, 16000);
  const successCondition =
    incoming.successCondition === 'contains_string' ||
    incoming.successCondition === 'json_property' ||
    incoming.successCondition === 'status_code'
      ? incoming.successCondition
      : existing?.successCondition || 'status_code';
  const successValue = String(incoming.successValue ?? existing?.successValue ?? '200,202,204')
    .trim()
    .slice(0, 250);
  const enabled = incoming.enabled !== undefined ? Boolean(incoming.enabled) : existing?.enabled ?? true;
  const notes =
    incoming.notes !== undefined
      ? String(incoming.notes).trim().slice(0, 500)
      : existing?.notes;

  return {
    id,
    name: name || `Sistema Web ${index + 1}`,
    enabled,
    preset,
    domainPatterns,
    url,
    method,
    headers,
    bodyTemplate,
    successCondition,
    successValue: successValue || '200',
    ...(notes ? { notes } : {}),
  };
}

export function pickAllowedResetConfig(
  incoming: Record<string, unknown>,
  current: ResetApiConfig
): ResetApiConfig {
  const validProviders = ['active_directory', 'ldap', 'azure_ad', 'custom_api'] as const;
  const providerType =
    typeof incoming.providerType === 'string' &&
    (validProviders as readonly string[]).includes(incoming.providerType)
      ? (incoming.providerType as ResetApiConfig['providerType'])
      : current.providerType;

  const existingProfiles = Array.isArray(current.domainProfiles) ? current.domainProfiles : [];
  const existingById = new Map<string, DomainResetProfile>();
  for (const p of existingProfiles) {
    if (p && p.id) existingById.set(p.id, p);
  }

  let domainProfiles: DomainResetProfile[] = existingProfiles;
  if (Array.isArray(incoming.domainProfiles)) {
    const seenIds = new Set<string>();
    const sanitized: DomainResetProfile[] = [];
    for (let i = 0; i < Math.min(incoming.domainProfiles.length, MAX_DOMAIN_RESET_PROFILES); i++) {
      const profile = sanitizeDomainResetProfile(incoming.domainProfiles[i], existingById, i);
      if (profile && !seenIds.has(profile.id)) {
        seenIds.add(profile.id);
        sanitized.push(profile);
      }
    }
    domainProfiles = sanitized;
  }

  return {
    providerType,
    ldapResetMode:
      incoming.ldapResetMode === 'userAccountControl_disable' ||
      incoming.ldapResetMode === 'pwdLastSet_zero' ||
      incoming.ldapResetMode === 'modify_password'
        ? incoming.ldapResetMode
        : current.ldapResetMode,
    azureResetMode:
      incoming.azureResetMode === 'force_password_change' ||
      incoming.azureResetMode === 'disable_account' ||
      incoming.azureResetMode === 'revoke_sessions'
        ? incoming.azureResetMode
        : current.azureResetMode,
    url: incoming.url !== undefined ? String(incoming.url) : current.url || '',
    method: normalizeHttpResetMethod(incoming.method, current.method || 'POST'),
    headers: mergePreservingMaskedHeaders(
      incoming.headers as Record<string, string> | undefined,
      current.headers
    ),
    bodyTemplate:
      incoming.bodyTemplate !== undefined ? String(incoming.bodyTemplate) : current.bodyTemplate,
    successCondition:
      incoming.successCondition === 'contains_string' ||
      incoming.successCondition === 'json_property' ||
      incoming.successCondition === 'status_code'
        ? incoming.successCondition
        : current.successCondition || 'status_code',
    successValue:
      incoming.successValue !== undefined ? String(incoming.successValue) : current.successValue || '200',
    enabled: incoming.enabled !== undefined ? Boolean(incoming.enabled) : current.enabled ?? false,
    domainProfiles,
    fallbackToDefaultOnNoDomainMatch:
      incoming.fallbackToDefaultOnNoDomainMatch !== undefined
        ? Boolean(incoming.fallbackToDefaultOnNoDomainMatch)
        : current.fallbackToDefaultOnNoDomainMatch ?? true,
  };
}

router.get('/api/tester/config', requireAuth, requireAdmin, async (_req: AuthenticatedRequest, res: Response) => {
  const db = await getDb();
  res.json({ apiConfig: redactApiConfigSecrets(db.apiConfig || cloneDefault(INITIAL_API_CONFIG)) });
});

router.post('/api/tester/config', requireAuth, requireAdmin, async (req: AuthenticatedRequest, res: Response) => {
  const db = await getDb();
  const current = db.apiConfig || cloneDefault(INITIAL_API_CONFIG);
  db.apiConfig = pickAllowedApiConfig((req.body || {}) as Record<string, unknown>, current);
  saveDb(db);
  res.json({ success: true, apiConfig: redactApiConfigSecrets(db.apiConfig) });
});

router.post('/api/tester/test-connection', requireAuth, requireAdmin, async (req: AuthenticatedRequest, res: Response) => {
  const db = await getDb();
  const current = db.apiConfig || cloneDefault(INITIAL_API_CONFIG);
  const sanitizedConfig = pickAllowedApiConfig((req.body || {}) as Record<string, unknown>, current);
  const result = await testConnectionLive(sanitizedConfig);
  res.json(result);
});

router.get('/api/webhook/config', requireAuth, requireAdmin, async (_req: AuthenticatedRequest, res: Response) => {
  const db = await getDb();
  res.json({ webhookConfig: redactWebhookConfigSecrets(db.webhookConfig || cloneDefault(INITIAL_WEBHOOK_CONFIG)) });
});

router.post('/api/webhook/config', requireAuth, requireAdmin, async (req: AuthenticatedRequest, res: Response) => {
  const { url, enabled, alertOnValid, alertOnNonCompliant, secretToken } = (req.body || {}) as Record<string, unknown>;
  const db = await getDb();

  const isEnabled = enabled !== undefined ? Boolean(enabled) : false;
  const trimmedUrl = String(url || '').trim();

  if (isEnabled && trimmedUrl) {
    const urlCheck = await isSafeUrl(trimmedUrl);
    if (!urlCheck.safe) {
      return res.status(400).json({ error: `URL de Webhook inválida ou insegura: ${urlCheck.error}` });
    }
  }

  const existingSecret = db.webhookConfig?.secretToken;
  const resolvedSecret =
    secretToken === undefined
      ? existingSecret
      : String(secretToken) === SECRET_MASK_PLACEHOLDER
        ? existingSecret
        : String(secretToken).trim() || undefined;

  db.webhookConfig = {
    url: trimmedUrl,
    enabled: isEnabled,
    alertOnValid: alertOnValid !== undefined ? Boolean(alertOnValid) : true,
    alertOnNonCompliant: alertOnNonCompliant !== undefined ? Boolean(alertOnNonCompliant) : false,
    ...(resolvedSecret ? { secretToken: resolvedSecret } : {}),
  };

  saveDb(db);
  res.json({ success: true, webhookConfig: redactWebhookConfigSecrets(db.webhookConfig) });
});

router.get('/api/tester/reset-config', requireAuth, requireAdmin, async (_req: AuthenticatedRequest, res: Response) => {
  const db = await getDb();
  res.json({ resetApiConfig: redactResetConfigSecrets(db.resetApiConfig || cloneDefault(INITIAL_RESET_API_CONFIG)) });
});

router.post('/api/tester/reset-config', requireAuth, requireAdmin, async (req: AuthenticatedRequest, res: Response) => {
  const db = await getDb();
  const current = db.resetApiConfig || cloneDefault(INITIAL_RESET_API_CONFIG);
  db.resetApiConfig = pickAllowedResetConfig((req.body || {}) as Record<string, unknown>, current);
  saveDb(db);
  res.json({ success: true, resetApiConfig: redactResetConfigSecrets(db.resetApiConfig) });
});

router.post(
  '/api/tester/test-reset-connection',
  requireAuth,
  requireAdmin,
  async (req: AuthenticatedRequest, res: Response) => {
    const db = await getDb();
    const baseApi = db.apiConfig || cloneDefault(INITIAL_API_CONFIG);
    const currentReset = db.resetApiConfig || cloneDefault(INITIAL_RESET_API_CONFIG);
    const body = (req.body || {}) as Record<string, unknown>;
    const allowPrivate = Boolean(baseApi.allowInternalNetwork) && isServerPrivateNetworkAllowed();

    // Allow testing a specific DomainResetProfile directly (inline draft or saved by ID)
    if (body.testProfile && typeof body.testProfile === 'object') {
      const existingById = new Map<string, DomainResetProfile>();
      for (const p of currentReset.domainProfiles || []) {
        if (p && p.id) existingById.set(p.id, p);
      }
      const profile = sanitizeDomainResetProfile(body.testProfile, existingById, 0);
      if (!profile || !profile.url) {
        return res.json({
          success: false,
          provider: 'Perfil de Sistema Web',
          latencyMs: 0,
          message: 'URL do endpoint de reset do perfil não informada.',
        });
      }

      const rendered = renderSafeUrlTemplate(profile.url, {
        username: 'sieve_connectivity_probe',
        email: 'probe@empresa.example',
        domain: profile.domainPatterns[0]?.replace(/^\*\./, '') || 'sistema.example',
        url: 'https://sistema.example/login',
        source: 'sieve_probe',
        credentialId: 'probe_0',
      });
      if (rendered.error) {
        return res.json({
          success: false,
          provider: `Perfil: ${profile.name}`,
          latencyMs: 0,
          message: rendered.error,
        });
      }

      const result = await testConnectionLive({
        ...baseApi,
        providerType: 'custom_api',
        url: rendered.url,
        method: 'POST',
        headers: profile.headers,
        allowInternalNetwork: allowPrivate,
      });
      return res.json({
        ...result,
        provider: `Perfil Web: ${profile.name}`,
      });
    }

    const mergedReset = pickAllowedResetConfig(body, currentReset);
    let targetUrl = mergedReset.url || baseApi.url;
    if (mergedReset.providerType === 'custom_api' && targetUrl && targetUrl.includes('{{')) {
      const rendered = renderSafeUrlTemplate(targetUrl, {
        username: 'sieve_connectivity_probe',
        email: 'probe@empresa.example',
        domain: 'sistema.example',
        url: 'https://sistema.example/login',
        source: 'sieve_probe',
        credentialId: 'probe_0',
      });
      if (rendered.error) {
        return res.json({
          success: false,
          provider: 'API de Reset IAM',
          latencyMs: 0,
          message: rendered.error,
        });
      }
      targetUrl = rendered.url;
    }

    const effectiveConfig: Partial<ApiTesterConfig> = {
      ...baseApi,
      url: targetUrl,
      method: mergedReset.method === 'GET' ? 'GET' : 'POST',
      headers: mergedReset.headers,
      providerType:
        mergedReset.providerType === 'azure_ad' ? 'active_directory' : mergedReset.providerType || baseApi.providerType,
      allowInternalNetwork: allowPrivate,
    };
    const result = await testConnectionLive(effectiveConfig);
    res.json(result);
  }
);


// ----------------------------------------------------------------------------
// N8N & GENERIC API COLLECTOR CONTROLLERS
// ----------------------------------------------------------------------------

router.get('/api/n8n/config', requireAuth, requireAdmin, async (_req: AuthenticatedRequest, res: Response) => {
  const db = await getDb();
  const redacted = redactN8nConfigSecrets(db.n8nConfig || cloneDefault(INITIAL_N8N_CONFIG));
  res.json({ success: true, config: redacted, n8nConfig: redacted });
});

router.post('/api/n8n/config/update', requireAuth, requireAdmin, async (req: AuthenticatedRequest, res: Response) => {
  const { enabled, webhookUrl, fetchInterval, authToken } = (req.body || {}) as Record<string, unknown>;
  const db = await getDb();
  if (!db.n8nConfig) db.n8nConfig = cloneDefault(INITIAL_N8N_CONFIG);

  const isEnabled = enabled !== undefined ? Boolean(enabled) : db.n8nConfig.enabled;
  const trimmedUrl = webhookUrl !== undefined ? String(webhookUrl).trim() : db.n8nConfig.webhookUrl;

  if (isEnabled && trimmedUrl) {
    const urlCheck = await isSafeUrl(trimmedUrl);
    if (!urlCheck.safe) {
      return res.status(400).json({ error: `URL de Webhook do n8n inválida ou insegura: ${urlCheck.error}` });
    }
  }

  if (fetchInterval !== undefined) {
    const parsedInterval = Number(fetchInterval);
    if (!Number.isFinite(parsedInterval) || parsedInterval < 1 || parsedInterval > 720) {
      return res.status(400).json({ error: 'Intervalo de busca do n8n deve estar entre 1 e 720 horas.' });
    }
    db.n8nConfig.fetchInterval = parsedInterval;
  }

  db.n8nConfig.enabled = isEnabled;
  db.n8nConfig.webhookUrl = trimmedUrl;
  if (authToken !== undefined && String(authToken) !== SECRET_MASK_PLACEHOLDER) {
    db.n8nConfig.authToken = String(authToken).trim();
  }

  saveDb(db);
  res.json({ success: true, n8nConfig: redactN8nConfigSecrets(db.n8nConfig) });
});

router.post('/api/n8n/sync', requireAuth, requireAdmin, async (_req: AuthenticatedRequest, res: Response) => {
  const db = await getDb();
  if (!db.n8nConfig) db.n8nConfig = cloneDefault(INITIAL_N8N_CONFIG);
  try {
    const stats = await performPullFromN8N(db);
    res.json({ success: true, stats, message: 'Sincronização com n8n concluída com sucesso!' });
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : String(err);
    db.n8nConfig.lastRunStatus = 'error';
    db.n8nConfig.lastRunMessage = `Erro na busca: ${msg}`;
    db.n8nConfig.lastRunAt = new Date().toISOString();
    saveDb(db);
    res.status(500).json({ error: 'Falha ao sincronizar com n8n: ' + msg });
  }
});

// Inbound push receiver URL endpoint for n8n Webhook node (FAIL-CLOSED!)
router.post('/api/integration/n8n/webhook', async (req: Request, res: Response) => {
  const db = await getDb();
  const n8nConfig = db.n8nConfig;

  if (!n8nConfig || !n8nConfig.enabled || !n8nConfig.authToken || !n8nConfig.authToken.trim()) {
    return res.status(403).json({
      error:
        'Webhook de entrada do n8n está desabilitado ou sem token de autenticação configurado.',
    });
  }

  const expectedToken = n8nConfig.authToken.trim();
  const rawAuth = String(req.headers['authorization'] || '').trim();
  const bearerToken = rawAuth.startsWith('Bearer ') ? rawAuth.substring(7).trim() : rawAuth;
  const customHeaderToken = String(req.headers['x-webhook-token'] || '').trim();

  if (!safeCompare(bearerToken, expectedToken) && !safeCompare(customHeaderToken, expectedToken)) {
    return res.status(401).json({
      error: 'Acesso não autorizado: token de webhook do n8n inválido ou ausente.',
    });
  }

  let text: string;
  if (typeof req.body === 'string') {
    text = req.body;
  } else if (typeof req.body === 'object' && req.body !== null) {
    text = JSON.stringify(req.body);
  } else {
    return res.status(400).json({ error: 'Payload inválido ou vazio.' });
  }

  try {
    const rows = parseN8NPayload(text, db);
    if (rows.length === 0) {
      return res.json({
        success: true,
        message: 'Enviado com sucesso, porém nenhum registro legível foi extraído.',
      });
    }

    const now = new Date().toISOString();
    let added = 0;
    let updated = 0;

    const credentialsMap = getCredentialsMap(db);
    const parsedRules = preParseRules(db.rules);
    const parsedIrrRules = preParseIrrelevantRules(db.irrelevantRules);

    for (const row of rows) {
      if (!row.username && !row.email) continue;
      const { isNew } = mergeOrInsertCredential(
        db,
        row,
        parsedRules,
        parsedIrrRules,
        credentialsMap,
        'Webhook n8n',
        'n8n-webhook-push',
        now
      );
      if (isNew) added++;
      else updated++;
    }

    n8nConfig.lastRunStatus = 'success';
    n8nConfig.lastRunMessage = `Push recebido via Webhook: ${added} inseridas, ${updated} atualizadas.`;
    n8nConfig.lastRunAt = now;
    saveDb(db);

    res.json({ success: true, added, updated, totalProcessed: rows.length });
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : String(err);
    res.status(500).json({ error: 'Erro ao processar payload do n8n: ' + msg });
  }
});

function buildN8nExportPayload(credentials: Credential[], domains: string[]) {
  const exportedAt = new Date().toISOString();
  return credentials.map((c) => ({
    json: {
      id: c.id,
      username: c.username || '',
      email: c.email || '',
      password: c.password || '',
      url: c.url || '',
      source: c.source || '',
      complianceStatus: c.complianceStatus || 'untested',
      failedRules: c.failedRules || [],
      testStatus: c.testStatus || 'untested',
      isCorporate: belongsToOrganization(c, domains),
      internal: c.internal || 'external',
      breachDate: c.breachDate || '',
      cpf: c.cpf || '',
      name: c.name || '',
      phone: c.phone || '',
      stealerFamily: c.stealerFamily || '',
      hostname: c.hostname || '',
      exportedAt,
    },
  }));
}

router.post('/api/n8n/export', requireAuth, requireAdmin, async (req: AuthenticatedRequest, res: Response) => {
  const db = await getDb();
  const sessionUser = req.session?.user;
  const currentEmail = (sessionUser?.email || '').toLowerCase().trim();
  const currentUserId = sessionUser?.id || '';

  const { webhookUrl, authToken, filter, selectedIds } = (req.body || {}) as Record<string, unknown>;
  const config = db.n8nConfig || cloneDefault(INITIAL_N8N_CONFIG);
  const savedWebhookUrl = (config.webhookUrl || '').trim();
  const targetUrl = String(webhookUrl || savedWebhookUrl).trim();

  if (!targetUrl) {
    return res.status(400).json({ error: 'URL de Webhook do n8n não fornecida nem configurada.' });
  }

  const urlCheck = await isSafeUrl(targetUrl);
  if (!urlCheck.safe) {
    return res.status(400).json({ error: `URL do Webhook do n8n inválida ou insegura: ${urlCheck.error}` });
  }

  const domains = (db.organizationDomains || []).map((d) => d.trim().toLowerCase()).filter(Boolean);
  let credentials = getUserCredentials(db, currentEmail, currentUserId);

  if (Array.isArray(selectedIds) && selectedIds.length > 0) {
    const idSet = new Set(selectedIds.filter((x): x is string => typeof x === 'string'));
    credentials = credentials.filter((c) => idSet.has(c.id));
  } else if (filter === 'corporate') {
    credentials = credentials.filter((c) => belongsToOrganization(c, domains));
  } else if (filter === 'non_compliant') {
    credentials = credentials.filter((c) => c.complianceStatus === 'non_compliant');
  }

  const n8nPayload = buildN8nExportPayload(credentials, domains);
  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
    Accept: 'application/json, text/plain, */*',
    'User-Agent': 'Sieve-CTI-Exporter/1.0',
  };

  const isSavedWebhookTarget = Boolean(savedWebhookUrl) && targetUrl === savedWebhookUrl;
  const providedAuthToken = typeof authToken === 'string' ? authToken.trim() : '';
  const resolvedToken =
    authToken === undefined || providedAuthToken === SECRET_MASK_PLACEHOLDER
      ? isSavedWebhookTarget
        ? (config.authToken || '').trim()
        : ''
      : providedAuthToken;

  if (resolvedToken && resolvedToken !== SECRET_MASK_PLACEHOLDER) {
    headers['Authorization'] =
      resolvedToken.toLowerCase().startsWith('bearer ') || resolvedToken.toLowerCase().startsWith('basic ')
        ? resolvedToken
        : `Bearer ${resolvedToken}`;
  }

  try {
    const response = await safeFetch(
      targetUrl,
      { method: 'POST', headers, body: JSON.stringify(n8nPayload) },
      { timeoutMs: 15000 }
    );

    const responseText = await response.text();
    if (!response.ok) {
      return res.status(502).json({
        error: `O n8n respondeu com erro HTTP ${response.status}`,
        details: responseText.slice(0, 500),
      });
    }

    res.json({
      success: true,
      count: n8nPayload.length,
      status: response.status,
      message: `Exportadas ${n8nPayload.length} credenciais com sucesso para o n8n!`,
    });
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : String(err);
    res.status(500).json({ error: `Falha na conexão com webhook do n8n: ${msg}` });
  }
});

router.get('/api/n8n/export-json', requireAuth, async (req: AuthenticatedRequest, res: Response) => {
  const db = await getDb();
  const sessionUser = req.session?.user;
  const currentEmail = (sessionUser?.email || '').toLowerCase().trim();
  const currentUserId = sessionUser?.id || '';

  const filter = typeof req.query.filter === 'string' ? req.query.filter : '';
  const domains = (db.organizationDomains || []).map((d) => d.trim().toLowerCase()).filter(Boolean);
  let credentials = getUserCredentials(db, currentEmail, currentUserId);

  if (filter === 'corporate') {
    credentials = credentials.filter((c) => belongsToOrganization(c, domains));
  } else if (filter === 'non_compliant') {
    credentials = credentials.filter((c) => c.complianceStatus === 'non_compliant');
  }

  const n8nPayload = buildN8nExportPayload(credentials, domains);
  res.setHeader(
    'Content-Disposition',
    `attachment; filename=sieve_n8n_export_${new Date().toISOString().split('T')[0]}.json`
  );
  res.setHeader('Content-Type', 'application/json');
  res.json(n8nPayload);
});

router.get('/api/collector/config', requireAuth, requireAdmin, async (_req: AuthenticatedRequest, res: Response) => {
  const db = await getDb();
  res.json({ success: true, config: db.apiCollectorConfig || cloneDefault(INITIAL_API_COLLECTOR_CONFIG) });
});

router.post('/api/collector/config', requireAuth, requireAdmin, async (req: AuthenticatedRequest, res: Response) => {
  const { enabled, url, method, headers, bodyTemplate, jsonPath, intervalMinutes } = (req.body || {}) as Record<
    string,
    unknown
  >;
  const db = await getDb();
  if (!db.apiCollectorConfig) db.apiCollectorConfig = cloneDefault(INITIAL_API_COLLECTOR_CONFIG);

  const isEnabled = enabled !== undefined ? Boolean(enabled) : db.apiCollectorConfig.enabled;
  const trimmedUrl = url !== undefined ? String(url).trim() : db.apiCollectorConfig.url;

  if (isEnabled && trimmedUrl) {
    const urlCheck = await isSafeUrl(trimmedUrl);
    if (!urlCheck.safe) {
      return res.status(400).json({ error: `URL do endpoint de coleta inválida ou bloqueada: ${urlCheck.error}` });
    }
  }

  if (intervalMinutes !== undefined) {
    const parsedMinutes = Number(intervalMinutes);
    if (!Number.isFinite(parsedMinutes) || parsedMinutes < 1 || parsedMinutes > 43200) {
      return res.status(400).json({ error: 'Intervalo do coletor deve estar entre 1 e 43200 minutos.' });
    }
    db.apiCollectorConfig.intervalMinutes = Math.floor(parsedMinutes);
  }

  db.apiCollectorConfig.enabled = isEnabled;
  db.apiCollectorConfig.url = trimmedUrl;
  db.apiCollectorConfig.method = method === 'POST' ? 'POST' : 'GET';
  db.apiCollectorConfig.headers = headers !== undefined ? String(headers) : db.apiCollectorConfig.headers;
  db.apiCollectorConfig.bodyTemplate =
    bodyTemplate !== undefined ? String(bodyTemplate) : db.apiCollectorConfig.bodyTemplate;
  db.apiCollectorConfig.jsonPath = jsonPath !== undefined ? String(jsonPath).trim() : db.apiCollectorConfig.jsonPath;

  saveDb(db);
  res.json({ success: true, config: db.apiCollectorConfig });
});

router.post('/api/collector/sync', requireAuth, requireAdmin, async (_req: AuthenticatedRequest, res: Response) => {
  const db = await getDb();
  if (!db.apiCollectorConfig) db.apiCollectorConfig = cloneDefault(INITIAL_API_COLLECTOR_CONFIG);
  try {
    const stats = await performPullFromGenericApi(db);
    res.json({ success: true, stats, message: 'Download de credenciais via API executado com sucesso!' });
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : String(err);
    db.apiCollectorConfig.lastRunStatus = 'error';
    db.apiCollectorConfig.lastRunMessage = `Falha na coleta de credenciais: ${msg}`;
    db.apiCollectorConfig.lastRunAt = new Date().toISOString();
    saveDb(db);
    res.status(500).json({ error: 'Falha na comunicação com a API: ' + msg });
  }
});


// ----------------------------------------------------------------------------
// WEBHOOK TEST & LIVE CREDENTIAL TESTING / RESET CONTROLLERS
// ----------------------------------------------------------------------------

router.post('/api/webhook/test', requireAuth, requireAdmin, async (req: AuthenticatedRequest, res: Response) => {
  const { url } = (req.body || {}) as { url?: unknown };
  if (!url || typeof url !== 'string') {
    return res.status(400).json({ error: 'URL de Webhook não fornecida.' });
  }

  const urlCheck = await isSafeUrl(url);
  if (!urlCheck.safe) {
    return res.status(400).json({ error: `URL de Webhook inválida ou insegura: ${urlCheck.error}` });
  }

  const payload = {
    content: '📢 **[Sieve - Teste de Integração]** Seu webhook foi configurado e testado com sucesso!',
    embeds: [
      {
        title: 'Sieve Webhook Audit',
        description:
          'Este é um disparo de validação para as notificações em tempo real de credenciais ativas nos logs de vazamento.',
        color: 3447003,
        fields: [
          { name: 'Versão do Sistema', value: 'Sieve v1.0 Enterprise', inline: true },
          { name: 'Status do Teste', value: 'SUCESSO (Válido)', inline: true },
        ],
        timestamp: new Date().toISOString(),
      },
    ],
  };

  try {
    const response = await safeFetch(
      url,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
      },
      { timeoutMs: 8000 }
    );

    if (response.ok) {
      await response.body?.cancel().catch(() => {});
      res.json({ success: true });
    } else {
      res.status(400).json({ error: `O webhook retornou status ${response.status}: ${await response.text()}` });
    }
  } catch (error: unknown) {
    const msg = error instanceof Error ? error.message : String(error);
    res.status(500).json({ error: `Erro de conexão: ${msg}` });
  }
});

async function triggerWebhookAlert(credential: Credential, reason: string): Promise<void> {
  const db = await getDb();
  if (!db.webhookConfig.enabled || !db.webhookConfig.url) return;

  const urlCheck = await isSafeUrl(db.webhookConfig.url);
  if (!urlCheck.safe) {
    console.error(`SSRF Prevention: Bloqueado disparo de webhook para URL insegura: ${db.webhookConfig.url}`);
    return;
  }

  const failedList = Array.isArray(credential.failedRules) ? credential.failedRules : [];
  const alertPayload = {
    content: '🚨 **[Sieve Alert] Credencial VAZADA e ATIVA Detectada!**',
    embeds: [
      {
        title: 'Alerta Sieve - Identidade Operacional Comprometida',
        description:
          'Durante a varredura automática, uma credencial de log de stealer/combolist foi testada com sucesso e está **ATIVA** nos sistemas corporativos.',
        color: 16259084,
        fields: [
          {
            name: 'Identificação',
            value: `📧 \`${credential.email || 'Não informado'}\`\n👤 \`${credential.username || 'Não informado'}\``,
            inline: false,
          },
          {
            name: 'Origem & Link do Vazamento',
            value: `📁 Fonte: **${credential.source}**\n🔗 Dominio/URL: _${credential.url || 'N/A'}_`,
            inline: false,
          },
          {
            name: 'Conformidade',
            value: `${credential.complianceStatus === 'compliant' ? '✅ Em Conformidade do Padrão' : '❌ Não-Complacente'}\n${failedList.length > 0 ? `Regras Violadas: ${failedList.join(', ')}` : 'Nenhum problema nos padrões corporativos.'}`,
            inline: false,
          },
          {
            name: 'Resultado da API',
            value: `\`${reason}\``,
            inline: true,
          },
        ],
        timestamp: new Date().toISOString(),
        footer: { text: 'Sieve Leak Security Analytics Engine' },
      },
    ],
  };

  try {
    const res = await safeFetch(
      db.webhookConfig.url,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(alertPayload),
      },
      { timeoutMs: 8000 }
    );
    await res.body?.cancel().catch(() => {});
  } catch (err) {
    console.error('Failed to send webhook alert:', err);
  }
}

function findCredentialById(db: { credentials: Credential[] }, id: string): Credential | undefined {
  const map = getCredentialsIdMap(db);
  const idx = map.get(id);
  if (idx !== undefined && db.credentials[idx]?.id === id) {
    return db.credentials[idx];
  }
  return db.credentials.find((c) => c.id === id);
}

router.post('/api/tester/run', requireAuth, async (req: AuthenticatedRequest, res: Response) => {
  const { ids } = (req.body || {}) as { ids?: unknown };
  if (!Array.isArray(ids)) {
    return res.status(400).json({ error: 'Nenhum id selecionado para teste' });
  }

  const db = await getDb();
  const sessionUser = req.session?.user;
  const currentEmail = (sessionUser?.email || '').toLowerCase().trim();
  const currentUserId = sessionUser?.id || '';

  const tester = db.apiConfig || cloneDefault(INITIAL_API_CONFIG);
  if (tester.enabled === false) {
    return res.status(400).json({
      error:
        "O módulo de Conexão Corporativa de Autenticação (Seção 1) está inativado. Ative-o na aba 'AD / LDAP / SSO' para testar as credenciais em produção.",
    });
  }

  let processed = 0;
  let validsCount = 0;
  const limit = pLimit(50);

  const sampleBase = db.sampleLegitBase || [];
  const legitByEmail = new Map<string, (typeof sampleBase)[number]>();
  const legitByUser = new Map<string, (typeof sampleBase)[number]>();
  for (const b of sampleBase) {
    const bEmail = (b.email || '').toLowerCase().trim();
    const bUser = (b.username || '').toLowerCase().trim();
    if (bEmail) {
      legitByEmail.set(bEmail, b);
      const prefix = bEmail.split('@')[0];
      if (prefix) legitByUser.set(prefix, b);
    }
    if (bUser) legitByUser.set(bUser, b);
  }

  const providerType =
    tester.providerType ||
    (tester.ldapUrl ? 'ldap' : tester.azureTenantId ? 'active_directory' : 'custom_api');

  const allowPrivate = Boolean(tester.allowInternalNetwork) && isServerPrivateNetworkAllowed();
  let urlSafe = true;
  let ssrfError = '';
  if (providerType === 'custom_api' && tester.url) {
    const urlCheck = await isSafeUrl(tester.url, allowPrivate);
    if (!urlCheck.safe) {
      urlSafe = false;
      ssrfError = `SSRF Prevention: URL de Teste de Credencial insegura: ${urlCheck.error}`;
    }
  }

  await Promise.all(
    ids.map((rawId) =>
      limit(async () => {
        if (typeof rawId !== 'string') return;
        const initialCred = findCredentialById(db, rawId);
        if (!initialCred || !isOwnedByUser(initialCred, currentEmail, currentUserId)) return;

        // Snapshot inputs before async network call
        const snapUsername = initialCred.username || '';
        const snapEmail = initialCred.email || '';
        const snapPassword = initialCred.password || '';
        const snapUrl = initialCred.url || '';
        const snapSource = initialCred.source || '';
        processed++;

        // 1. Legitimate employee base match
        if (sampleBase.length > 0) {
          const credEmail = snapEmail.toLowerCase().trim();
          const credUser = snapUsername.toLowerCase().trim();
          const credPrefix = credEmail ? credEmail.split('@')[0] : '';

          const matched =
            (credEmail && legitByEmail.get(credEmail)) ||
            (credUser && legitByUser.get(credUser)) ||
            (credPrefix && legitByUser.get(credPrefix)) ||
            null;

          if (matched && matched.password && matched.password === snapPassword) {
            const target = findCredentialById(db, rawId);
            if (!target) return;
            target.testStatus = 'valid';
            target.testedAt = new Date().toISOString();
            target.testResponse = JSON.stringify(
              {
                status: 'active_compromised',
                valid: true,
                code: 'REAL_ACCOUNT_COMPROMISED',
                message:
                  'CONTA REAL COMPROMETIDA: Credencial ativa localizada na Base Corporativa com senha idêntica ao vazamento',
              },
              null,
              2
            );
            validsCount++;
            await triggerWebhookAlert(
              target,
              'Conta corporativa real confirmada comprometida (Validação via Base Real)'
            );
            return;
          }
        }

        // 2. LDAP / Active Directory
        if (providerType === 'ldap' || (providerType === 'active_directory' && tester.ldapUrl)) {
          const ldapRes = await verifyLdapCredential(tester, snapUsername, snapEmail, snapPassword);
          const target = findCredentialById(db, rawId);
          if (!target) return;
          target.testStatus = ldapRes.status;
          target.testedAt = new Date().toISOString();
          target.testResponse = JSON.stringify(
            {
              provider: 'Active Directory / LDAP',
              status: ldapRes.status,
              message: ldapRes.message,
              details: ldapRes.details,
              timestamp: new Date().toISOString(),
            },
            null,
            2
          );
          if (ldapRes.status === 'valid') {
            validsCount++;
            await triggerWebhookAlert(target, `Validado no Active Directory / LDAP (${ldapRes.message})`);
          }
          return;
        }

        // 3. Microsoft Entra ID
        if (providerType === 'active_directory' && (tester.azureTenantId || tester.azureClientId)) {
          const azureRes = await verifyAzureAdCredential(tester, snapUsername, snapEmail, snapPassword);
          const target = findCredentialById(db, rawId);
          if (!target) return;
          target.testStatus = azureRes.status;
          target.testedAt = new Date().toISOString();
          target.testResponse = JSON.stringify(
            {
              provider: 'Microsoft Entra ID (Azure AD)',
              status: azureRes.status,
              message: azureRes.message,
              details: azureRes.details,
              timestamp: new Date().toISOString(),
            },
            null,
            2
          );
          if (azureRes.status === 'valid') {
            validsCount++;
            await triggerWebhookAlert(target, `Validado no Microsoft Entra ID (${azureRes.message})`);
          }
          return;
        }

        // 4. SSO / OIDC
        if (providerType === 'sso') {
          const ssoRes = await verifySsoCredential(tester, snapUsername, snapEmail, snapPassword);
          const target = findCredentialById(db, rawId);
          if (!target) return;
          target.testStatus = ssoRes.status;
          target.testedAt = new Date().toISOString();
          target.testResponse = JSON.stringify(
            {
              provider: 'SSO / Identity Provider',
              status: ssoRes.status,
              message: ssoRes.message,
              details: ssoRes.details,
              timestamp: new Date().toISOString(),
            },
            null,
            2
          );
          if (ssoRes.status === 'valid') {
            validsCount++;
            await triggerWebhookAlert(target, `Validado via Provedor SSO (${ssoRes.message})`);
          }
          return;
        }

        // 5. Custom Corporate API
        if (tester.url) {
          if (!urlSafe) {
            const target = findCredentialById(db, rawId);
            if (!target) return;
            target.testStatus = 'error';
            target.testedAt = new Date().toISOString();
            target.testResponse = ssrfError;
            return;
          }

          try {
            const formattedHeaders: Record<string, string> = { ...tester.headers };
            const contentType = Object.entries(formattedHeaders)
              .find(([k]) => k.toLowerCase() === 'content-type')?.[1]
              ?.toLowerCase();
            const isJson = !contentType || contentType.includes('json');

            const bodyToSend = renderSafeBodyTemplate(
              tester.bodyTemplate || '',
              {
                username: snapUsername,
                email: snapEmail,
                password: snapPassword,
                url: snapUrl,
                source: snapSource,
              },
              isJson
            );

            const testResponse = await safeFetch(
              tester.url,
              {
                method: tester.method,
                headers: formattedHeaders,
                body: tester.method === 'POST' ? bodyToSend : undefined,
              },
              { allowPrivate, timeoutMs: 6000 }
            );

            const responseText = await testResponse.text();
            let isSuccess = false;

            if (tester.successCondition === 'status_code') {
              isSuccess = String(testResponse.status) === (tester.successValue || '200').trim();
            } else if (tester.successCondition === 'contains_string') {
              isSuccess = responseText.includes(tester.successValue.trim());
            } else if (tester.successCondition === 'json_property') {
              try {
                const parsed = JSON.parse(responseText) as Record<string, unknown>;
                const parts = tester.successValue.split('=');
                if (parts.length === 2) {
                  const prop = parts[0].trim();
                  const val = parts[1].trim();
                  isSuccess = Object.prototype.hasOwnProperty.call(parsed, prop) && String(parsed[prop]) === val;
                } else {
                  const prop = tester.successValue.trim();
                  isSuccess = Object.prototype.hasOwnProperty.call(parsed, prop) && Boolean(parsed[prop]);
                }
              } catch {
                isSuccess = false;
              }
            }

            const target = findCredentialById(db, rawId);
            if (!target) return;
            const calculatedStatus = isSuccess ? 'valid' : 'invalid';
            target.testStatus = calculatedStatus;
            target.testedAt = new Date().toISOString();
            target.testResponse = `Status Code: ${testResponse.status}\n\nResponse Content:\n${responseText.substring(0, 1000)}`;

            if (calculatedStatus === 'valid') {
              validsCount++;
              await triggerWebhookAlert(
                target,
                `Validado via Endpoint API de Produção (Success Match: ${tester.successValue})`
              );
            }
          } catch (err: unknown) {
            const target = findCredentialById(db, rawId);
            if (!target) return;
            const msg = err instanceof Error ? err.message : String(err);
            target.testStatus = 'error';
            target.testedAt = new Date().toISOString();
            target.testResponse = `Conexão falhou ao testar API do Sieve:\n${msg}`;
          }
          return;
        }

        // 6. No provider configured
        const target = findCredentialById(db, rawId);
        if (!target) return;
        target.testStatus = 'untested';
        target.testedAt = new Date().toISOString();
        target.testResponse =
          'Nenhum sistema corporativo (Active Directory, LDAP, SSO ou API de IAM) foi configurado para validação em produção.';
      })
    )
  );

  saveDb(db);
  res.json({ success: true, processed, validsCount });
});

interface HttpResetTarget {
  label: string;
  url: string;
  method: HttpResetMethod;
  headers: Record<string, string>;
  bodyTemplate: string;
  successCondition: 'status_code' | 'contains_string' | 'json_property';
  successValue: string;
}

async function executeHttpResetCall(
  targetConfig: HttpResetTarget,
  cred: {
    id: string;
    username: string;
    email: string;
    url: string;
    source: string;
  },
  allowPrivate: boolean
): Promise<{ success: boolean; message: string }> {
  const domain = extractHostnameFromCredentialUrl(cred.url);
  const templateValues: Record<string, string> = {
    username: cred.username,
    email: cred.email,
    url: cred.url,
    domain,
    source: cred.source,
    credentialId: cred.id,
    requestedAt: new Date().toISOString(),
  };

  const renderedUrl = renderSafeUrlTemplate(targetConfig.url, templateValues);
  if (renderedUrl.error || !renderedUrl.url) {
    return {
      success: false,
      message: `[${targetConfig.label}] ${renderedUrl.error || 'URL de endpoint inválida.'}`,
    };
  }

  const urlCheck = await isSafeUrl(renderedUrl.url, allowPrivate);
  if (!urlCheck.safe) {
    return {
      success: false,
      message: `[${targetConfig.label}] SSRF Prevention: URL de Reset de Senha insegura: ${urlCheck.error}`,
    };
  }

  try {
    const formattedHeaders: Record<string, string> = { ...targetConfig.headers };
    const contentType = Object.entries(formattedHeaders)
      .find(([k]) => k.toLowerCase() === 'content-type')?.[1]
      ?.toLowerCase();
    const isJson = !contentType || contentType.includes('json');

    const method = targetConfig.method || 'POST';
    const hasBody = method === 'POST' || method === 'PUT' || method === 'PATCH';
    const bodyToSend = hasBody
      ? renderSafeBodyTemplate(targetConfig.bodyTemplate || '', templateValues, isJson)
      : undefined;

    const resetResponse = await safeFetch(
      renderedUrl.url,
      {
        method,
        headers: formattedHeaders,
        body: bodyToSend,
      },
      { allowPrivate, timeoutMs: 8000 }
    );

    const responseText = await resetResponse.text();
    const isSuccess = evaluateHttpResetSuccess(
      resetResponse.status,
      responseText,
      targetConfig.successCondition,
      targetConfig.successValue
    );

    if (isSuccess) {
      return {
        success: true,
        message: `[${targetConfig.label}] Reset de Senha EFETUADO (${method} HTTP ${resetResponse.status}):\n${responseText.substring(0, 1000)}`,
      };
    }

    return {
      success: false,
      message: `[${targetConfig.label}] Reset de Senha RECUSADO (${method} HTTP ${resetResponse.status}):\n${responseText.substring(0, 1000)}`,
    };
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : String(err);
    return {
      success: false,
      message: `[${targetConfig.label}] Erro na chamada de Reset de Senha: ${msg}`,
    };
  }
}

router.post('/api/tester/run-reset', requireAuth, requireAdmin, async (req: AuthenticatedRequest, res: Response) => {
  const { ids, profileId } = (req.body || {}) as { ids?: unknown; profileId?: unknown };
  if (!Array.isArray(ids)) {
    return res.status(400).json({ error: 'Nenhum id selecionado para reset' });
  }

  const db = await getDb();
  const sessionUser = req.session?.user;
  const currentEmail = (sessionUser?.email || '').toLowerCase().trim();
  const currentUserId = sessionUser?.id || '';

  const resetConfig = db.resetApiConfig || cloneDefault(INITIAL_RESET_API_CONFIG);
  if (resetConfig.enabled === false) {
    return res.status(400).json({
      error:
        "O módulo de Reset de Senha / Bloqueio Automático está inativado. Ative-o na aba 'AD / LDAP / SSO' para executar resets em produção.",
    });
  }
  const apiConfig = db.apiConfig || cloneDefault(INITIAL_API_CONFIG);
  const allowPrivate = Boolean(apiConfig.allowInternalNetwork) && isServerPrivateNetworkAllowed();
  const domainProfiles = Array.isArray(resetConfig.domainProfiles) ? resetConfig.domainProfiles : [];
  const fallbackToDefault = resetConfig.fallbackToDefaultOnNoDomainMatch !== false;

  let explicitProfile: DomainResetProfile | undefined;
  if (typeof profileId === 'string' && profileId.trim()) {
    explicitProfile = domainProfiles.find((p) => p.id === profileId.trim() && p.enabled);
    if (!explicitProfile) {
      return res.status(400).json({
        error: 'O perfil de sistema web selecionado não foi encontrado ou está desativado.',
      });
    }
  }

  let processed = 0;
  let successCount = 0;
  let routedByProfileCount = 0;
  const touchedIds = new Set<string>();
  const limit = pLimit(50);

  const buildSanitizedResetResponse = () => {
    const affected = Array.from(touchedIds)
      .map((id) => findCredentialById(db, id))
      .filter((c): c is Credential => Boolean(c) && isOwnedByUser(c, currentEmail, currentUserId))
      .map((c) => sanitizeCredentialForResponse(c));
    return { success: true, processed, successCount, routedByProfileCount, credentials: affected };
  };

  const resetProvider =
    resetConfig.providerType || (resetConfig.ldapResetMode ? 'active_directory' : 'custom_api');

  const mergedLdapConfig = {
    ldapUrl: resetConfig.url?.startsWith('ldap') ? resetConfig.url : apiConfig.ldapUrl,
    ldapBaseDn: apiConfig.ldapBaseDn,
    ldapBindDn: apiConfig.ldapBindDn,
    ldapBindPassword: apiConfig.ldapBindPassword,
    ldapUserFilter: apiConfig.ldapUserFilter,
    ldapResetMode: resetConfig.ldapResetMode || 'pwdLastSet_zero',
    ldapTlsRejectUnauthorized: apiConfig.ldapTlsRejectUnauthorized,
    allowInternalNetwork: apiConfig.allowInternalNetwork,
  };
  const canUseLdapDefault =
    (resetProvider === 'ldap' || resetProvider === 'active_directory') &&
    Boolean(mergedLdapConfig.ldapUrl && mergedLdapConfig.ldapBindDn);

  await Promise.all(
    ids.map((rawId) =>
      limit(async () => {
        if (typeof rawId !== 'string') return;
        const cred = findCredentialById(db, rawId);
        if (!cred || !isOwnedByUser(cred, currentEmail, currentUserId)) return;

        const snapCred = {
          id: cred.id,
          username: cred.username || '',
          email: cred.email || '',
          url: cred.url || '',
          source: cred.source || '',
        };
        processed++;
        touchedIds.add(cred.id);

        // 1. Check explicit profile override or automatic per-domain profile routing
        const matched = explicitProfile
          ? {
              profile: explicitProfile,
              matchedPattern: explicitProfile.domainPatterns[0] || 'manual',
              hostname: extractHostnameFromCredentialUrl(snapCred.url),
            }
          : resolveDomainResetProfile(snapCred.url, domainProfiles);

        if (matched) {
          routedByProfileCount++;
          const outcome = await executeHttpResetCall(
            {
              label: `Perfil Web: ${matched.profile.name} (${matched.matchedPattern})`,
              url: matched.profile.url,
              method: matched.profile.method,
              headers: matched.profile.headers,
              bodyTemplate: matched.profile.bodyTemplate,
              successCondition: matched.profile.successCondition,
              successValue: matched.profile.successValue,
            },
            snapCred,
            allowPrivate
          );
          const target = findCredentialById(db, rawId);
          if (!target) return;
          if (outcome.success) {
            target.isReset = true;
            target.resetAt = new Date().toISOString();
            target.testStatus = 'invalid';
            target.testedAt = new Date().toISOString();
            target.testResponse = outcome.message;
            successCount++;
          } else {
            target.testResponse = outcome.message;
          }
          return;
        }

        // 2. If domain routing did not match and fallback to default provider is disabled, fail closed clearly
        if (!fallbackToDefault) {
          const target = findCredentialById(db, rawId);
          if (!target) return;
          const detectedHost = extractHostnameFromCredentialUrl(snapCred.url);
          target.testResponse = detectedHost
            ? `Nenhum perfil de sistema web cadastrado corresponde ao domínio "${detectedHost}" e o fallback para o provedor padrão está desativado.`
            : 'Credencial sem domínio web identificável na URL e o fallback para o provedor padrão está desativado.';
          return;
        }

        // 3. Legacy simulation mode (used by automated tests)
        if (resetConfig.url === 'MOCK_PASSWORD_RESET_API') {
          const target = findCredentialById(db, rawId);
          if (!target) return;
          target.isReset = true;
          target.resetAt = new Date().toISOString();
          target.testStatus = 'invalid';
          target.testedAt = new Date().toISOString();
          target.testResponse = JSON.stringify({
            status: 'success',
            reset: true,
            message: 'Senha resetada no modo de teste automatizado. Credencial inativada.',
          });
          successCount++;
          return;
        }

        // 4. Default LDAP / Active Directory Reset
        if (canUseLdapDefault) {
          const resetResult = await resetLdapCredential(mergedLdapConfig, snapCred.username, snapCred.email);
          const target = findCredentialById(db, rawId);
          if (!target) return;

          if (resetResult.success) {
            target.isReset = true;
            target.resetAt = new Date().toISOString();
            target.testStatus = 'invalid';
            target.testedAt = new Date().toISOString();
            target.testResponse = resetResult.message;
            successCount++;
          } else {
            target.testResponse = resetResult.message;
          }
          return;
        }

        // 5. Default HTTP / IAM Reset Endpoint
        if (!resetConfig.url) {
          const target = findCredentialById(db, rawId);
          if (!target) return;
          target.testResponse =
            'Nenhum endpoint de reset de senha (Perfil Web por Domínio, AD/LDAP ou API IAM) foi configurado.';
          return;
        }

        const outcome = await executeHttpResetCall(
          {
            label: 'Provedor Padrão (API IAM)',
            url: resetConfig.url,
            method: resetConfig.method || 'POST',
            headers: resetConfig.headers || {},
            bodyTemplate: resetConfig.bodyTemplate || '',
            successCondition: resetConfig.successCondition || 'status_code',
            successValue: resetConfig.successValue || '200',
          },
          snapCred,
          allowPrivate
        );
        const target = findCredentialById(db, rawId);
        if (!target) return;
        if (outcome.success) {
          target.isReset = true;
          target.resetAt = new Date().toISOString();
          target.testStatus = 'invalid';
          target.testedAt = new Date().toISOString();
          target.testResponse = outcome.message;
          successCount++;
        } else {
          target.testResponse = outcome.message;
        }
      })
    )
  );

  saveDb(db);
  return res.json(buildSanitizedResetResponse());
});


router.get('/api/tester/stats', requireAuth, async (req: AuthenticatedRequest, res: Response) => {
  const sessionUser = req.session?.user;
  const currentEmail = (sessionUser?.email || '').toLowerCase().trim();
  const currentUserId = sessionUser?.id || '';

  try {
    const db = await getDb();
    const credentials = getUserCredentials(db, currentEmail, currentUserId);
    const stats = calculateDashboardStats(credentials, db.rules || [], db.organizationDomains || []);
    res.json({ stats });
  } catch (err: unknown) {
    console.error('Error computing /api/tester/stats:', err);
    try {
      const db = await getDb();
      const userCreds = getUserCredentials(db, currentEmail, currentUserId);
      const totalCount = userCreds.length;
      const validCount = userCreds.filter((c) => c.testStatus === 'valid').length;
      const invalidCount = userCreds.filter((c) => c.testStatus === 'invalid').length;
      const untestedCount = userCreds.filter((c) => !c.testStatus || c.testStatus === 'untested').length;
      const errorCount = userCreds.filter((c) => c.testStatus === 'error').length;
      const compliantCount = userCreds.filter((c) => c.complianceStatus === 'compliant').length;
      const nonCompliantCount = userCreds.filter((c) => c.complianceStatus === 'non_compliant').length;

      res.json({
        stats: {
          totalCount,
          untestedCount,
          validCount,
          invalidCount,
          errorCount,
          compliantCount,
          nonCompliantCount,
          sources: [],
          brokenRules: [],
          topUser: 'Nenhum',
          topUserCount: 0,
          topPassword: 'Nenhuma',
          topPasswordCount: 0,
          topDomain: 'Nenhum',
          topDomainCount: 0,
          topSystem: 'Nenhum',
          topSystemCount: 0,
          corporateCount: 0,
          topColaboradores: [],
          topClientes: [],
          topFontes: [],
          topUrls: [],
          topDomains: [],
          topPasswords: [],
          topDates: [],
          topMeses: [],
          topMonthName: 'Nenhum',
          topMonthCount: 0,
          topYearName: 'Nenhum',
          topYearCount: 0,
          internalCount: 0,
          externalCount: totalCount,
          newestFirstSeenUser: { user: 'Nenhum', date: 'Nenhum' },
          oldestLastSeenUser: { user: 'Nenhum', date: 'Nenhum' },
          monthlyTimeline: [],
          stealerFamilyCount: 0,
          topStealers: [],
          resetCount: 0,
          resetRate: '0',
          ctiNotesCount: 0,
          ctiCoverageRate: '0',
          piiExposedCount: 0,
          piiExposureRate: '0',
          distinctEndpointsCount: 0,
          topEndpoints: [],
          uniqueUsersCount: 0,
        },
      });
    } catch {
      res.status(500).json({ error: 'Erro interno ao calcular estatísticas.' });
    }
  }
});

