import React, { useState, useEffect, useRef, useCallback } from 'react';
import {
  ApiTesterConfig,
  ResetApiConfig,
  AuthProviderType,
  ResetProviderType,
  DomainResetProfile,
  HttpResetMethod,
} from '../types';
import { HeadersEditor, HeaderRow } from './HeadersEditor';
import { DomainResetProfilesPanel } from './DomainResetProfilesPanel';
import {
  Globe2, CheckCircle2, ShieldAlert, Cpu, Activity, KeyRound,
  Layers, RefreshCw, Clock, Copy, Check, AlertCircle, Loader2,
  Server, ShieldCheck, Eye, EyeOff, Cloud, Database, Wifi,
  Download, Send, CloudDownload, ExternalLink
} from 'lucide-react';
import { isStaticMode, STATIC_MODE_REPO_URL } from '../lib/runtimeMode';

interface TesterSetupProps {
  apiConfig: ApiTesterConfig;
  onUpdateApiConfig: (config: ApiTesterConfig) => void;
  resetApiConfig: ResetApiConfig | null;
  onUpdateResetApiConfig: (config: ResetApiConfig) => void;
  sessionId?: string | null;
  onReloadCredentials?: () => void;
}

const DEFAULT_HEADERS: HeaderRow[] = [
  { key: 'Content-Type', value: 'application/json' },
  { key: 'Authorization', value: '' },
];

function recordToHeaderRows(record?: Record<string, string>): HeaderRow[] {
  const entries = Object.entries(record || {});
  if (entries.length === 0) return DEFAULT_HEADERS.map((h) => ({ ...h }));
  return entries.map(([key, value]) => ({ key, value: String(value ?? '') }));
}

function headerRowsToRecord(rows: HeaderRow[]): Record<string, string> {
  const out: Record<string, string> = {};
  for (const row of rows) {
    const k = row.key.trim();
    if (k) {
      out[k] = row.value.trim();
    }
  }
  return out;
}

export default function TesterSetup({
  apiConfig,
  onUpdateApiConfig,
  resetApiConfig,
  onUpdateResetApiConfig,
  sessionId,
  onReloadCredentials
}: TesterSetupProps) {
  const timersRef = useRef<Set<ReturnType<typeof setTimeout>>>(new Set());

  const scheduleTimeout = useCallback((fn: () => void, ms: number) => {
    const id = setTimeout(() => {
      timersRef.current.delete(id);
      fn();
    }, ms);
    timersRef.current.add(id);
    return id;
  }, []);

  useEffect(() => {
    const timers = timersRef.current;
    return () => {
      timers.forEach((id) => clearTimeout(id));
      timers.clear();
    };
  }, []);

  // --- 1. Provider Mode Selection ---
  const [providerType, setProviderType] = useState<AuthProviderType>('active_directory');

  // --- Active Directory / LDAP Fields ---
  const [ldapUrl, setLdapUrl] = useState('ldaps://ad.empresa.com:636');
  const [ldapBaseDn, setLdapBaseDn] = useState('dc=corp,dc=empresa,dc=com');
  const [ldapBindDn, setLdapBindDn] = useState('cn=svc-sieve,ou=ServiceAccounts,dc=corp,dc=empresa,dc=com');
  const [ldapBindPassword, setLdapBindPassword] = useState('');
  const [showLdapPassword, setShowLdapPassword] = useState(false);
  const [ldapUserFilter, setLdapUserFilter] = useState('(|(sAMAccountName={{username}})(mail={{email}})(userPrincipalName={{email}}))');
  const [ldapTlsRejectUnauthorized, setLdapTlsRejectUnauthorized] = useState(true);
  const [allowInternalNetwork, setAllowInternalNetwork] = useState(false);

  // --- Microsoft Entra ID (Azure AD) Fields ---
  const [azureTenantId, setAzureTenantId] = useState('');
  const [azureClientId, setAzureClientId] = useState('');
  const [azureClientSecret, setAzureClientSecret] = useState('');
  const [showAzureSecret, setShowAzureSecret] = useState(false);
  const [azureAuthMode, setAzureAuthMode] = useState<'ropc' | 'graph_search'>('ropc');

  // --- SSO (Okta, Keycloak, OIDC) Fields ---
  const [ssoType, setSsoType] = useState<'generic_oidc' | 'okta' | 'keycloak'>('generic_oidc');
  const [ssoTokenUrl, setSsoTokenUrl] = useState('');
  const [ssoClientId, setSsoClientId] = useState('');
  const [ssoClientSecret, setSsoClientSecret] = useState('');
  const [showSsoSecret, setShowSsoSecret] = useState(false);
  const [ssoScope, setSsoScope] = useState('openid profile email');

  // --- Custom API Gateway Fields ---
  const [testUrl, setTestUrl] = useState('');
  const [testMethod, setTestMethod] = useState<'GET' | 'POST'>('POST');
  const [testTemplate, setTestTemplate] = useState('{\n  "username": "{{username}}",\n  "password": "{{password}}"\n}');
  const [successCondition, setSuccessCondition] = useState<'status_code' | 'contains_string' | 'json_property'>('status_code');
  const [successValue, setSuccessValue] = useState('200');
  const [apiHeaders, setApiHeaders] = useState<HeaderRow[]>(() => DEFAULT_HEADERS.map((h) => ({ ...h })));
  const [apiEnabled, setApiEnabled] = useState(false);
  const [apiSaveStatus, setApiSaveStatus] = useState('');

  // --- Live Connection Test States ---
  const [isTestingConn, setIsTestingConn] = useState(false);
  const [connTestResult, setConnTestResult] = useState<{
    success: boolean;
    provider?: string;
    latencyMs?: number;
    message: string;
    details?: unknown;
  } | null>(null);

  // --- 2. Password Reset Engine States ---
  const [resetProviderType, setResetProviderType] = useState<ResetProviderType>('active_directory');
  const [ldapResetMode, setLdapResetMode] = useState<'pwdLastSet_zero' | 'userAccountControl_disable' | 'modify_password'>('pwdLastSet_zero');
  const [resetUrl, setResetUrl] = useState('');
  const [resetMethod, setResetMethod] = useState<HttpResetMethod>('POST');
  const [resetTemplate, setResetTemplate] = useState('{\n  "identity": "{{username}}",\n  "forcePasswordReset": true\n}');
  const [resetSuccessCondition, setResetSuccessCondition] = useState<'status_code' | 'contains_string' | 'json_property'>('status_code');
  const [resetSuccessValue, setResetSuccessValue] = useState('200');
  const [resetHeaders, setResetHeaders] = useState<HeaderRow[]>(() => DEFAULT_HEADERS.map((h) => ({ ...h })));
  const [resetEnabled, setResetEnabled] = useState(false);
  const [domainProfiles, setDomainProfiles] = useState<DomainResetProfile[]>([]);
  const [fallbackToDefaultOnNoDomainMatch, setFallbackToDefaultOnNoDomainMatch] = useState(true);
  const [resetSaveStatus, setResetSaveStatus] = useState('');
  const [isTestingResetConn, setIsTestingResetConn] = useState(false);
  const [resetTestResult, setResetTestResult] = useState<{
    success: boolean;
    message: string;
    latencyMs?: number;
  } | null>(null);

  // --- 3. N8N Integration States ---
  const [n8nWebhookUrl, setN8nWebhookUrl] = useState('');
  const [n8nEnabled, setN8nEnabled] = useState(false);
  const [n8nFetchInterval, setN8nFetchInterval] = useState<number>(6);
  const [n8nAuthToken, setN8nAuthToken] = useState('');
  const [n8nLastRunStatus, setN8nLastRunStatus] = useState<'success' | 'error' | 'never'>('never');
  const [n8nLastRunMessage, setN8nLastRunMessage] = useState('');
  const [n8nLastRunAt, setN8nLastRunAt] = useState<string | null>(null);
  const [n8nSaveStatus, setN8nSaveStatus] = useState('');
  const [n8nSyncLoading, setN8nSyncLoading] = useState(false);
  const [n8nSyncStatus, setN8nSyncStatus] = useState('');
  const [copied, setCopied] = useState(false);
  const [n8nExportFilter, setN8nExportFilter] = useState<'all' | 'corporate' | 'non_compliant'>('corporate');
  const [n8nExportLoading, setN8nExportLoading] = useState(false);
  const [n8nExportStatus, setN8nExportStatus] = useState<{ success: boolean; message: string } | null>(null);

  // --- 4. Generic API Collector (Dynamic Credential Download) States ---
  const [collectorUrl, setCollectorUrl] = useState('');
  const [collectorMethod, setCollectorMethod] = useState<'GET' | 'POST'>('GET');
  const [collectorHeaders, setCollectorHeaders] = useState('{\n  "Accept": "application/json"\n}');
  const [collectorBodyTemplate, setCollectorBodyTemplate] = useState('');
  const [collectorJsonPath, setCollectorJsonPath] = useState('');
  const [collectorInterval, setCollectorInterval] = useState(60);
  const [collectorEnabled, setCollectorEnabled] = useState(false);
  const [collectorLastRunStatus, setCollectorLastRunStatus] = useState<'never' | 'success' | 'error'>('never');
  const [collectorLastRunMessage, setCollectorLastRunMessage] = useState('');
  const [collectorLastRunAt, setCollectorLastRunAt] = useState<string | null>(null);
  const [collectorSaveStatus, setCollectorSaveStatus] = useState('');
  const [isSavingCollector, setIsSavingCollector] = useState(false);
  const [isSyncingCollector, setIsSyncingCollector] = useState(false);
  const [collectorSyncResult, setCollectorSyncResult] = useState<{ success: boolean; message: string } | null>(null);

  // --- Sync Initial apiConfig ---
  useEffect(() => {
    if (apiConfig) {
      if (apiConfig.providerType) {
        setProviderType(apiConfig.providerType);
      } else if (apiConfig.ldapUrl) {
        setProviderType('ldap');
      } else if (apiConfig.azureTenantId || apiConfig.azureClientId) {
        setProviderType('active_directory');
      } else if (apiConfig.ssoTokenUrl) {
        setProviderType('sso');
      } else {
        setProviderType('active_directory');
      }

      setLdapUrl(apiConfig.ldapUrl || 'ldaps://ad.empresa.com:636');
      setLdapBaseDn(apiConfig.ldapBaseDn || 'dc=corp,dc=empresa,dc=com');
      setLdapBindDn(apiConfig.ldapBindDn || '');
      setLdapBindPassword(apiConfig.ldapBindPassword || '');
      setLdapUserFilter(apiConfig.ldapUserFilter || '(|(sAMAccountName={{username}})(mail={{email}})(userPrincipalName={{email}}))');
      setLdapTlsRejectUnauthorized(apiConfig.ldapTlsRejectUnauthorized !== false);
      setAllowInternalNetwork(Boolean(apiConfig.allowInternalNetwork));

      setAzureTenantId(apiConfig.azureTenantId || '');
      setAzureClientId(apiConfig.azureClientId || '');
      setAzureClientSecret(apiConfig.azureClientSecret || '');
      setAzureAuthMode(apiConfig.azureAuthMode || 'ropc');

      setSsoType(apiConfig.ssoType || 'generic_oidc');
      setSsoTokenUrl(apiConfig.ssoTokenUrl || '');
      setSsoClientId(apiConfig.ssoClientId || '');
      setSsoClientSecret(apiConfig.ssoClientSecret || '');
      setSsoScope(apiConfig.ssoScope || 'openid profile email');

      setTestUrl(apiConfig.url || '');
      setTestMethod(apiConfig.method || 'POST');
      setTestTemplate(apiConfig.bodyTemplate || '{\n  "username": "{{username}}",\n  "password": "{{password}}"\n}');
      setSuccessCondition(apiConfig.successCondition || 'status_code');
      setSuccessValue(apiConfig.successValue || '200');
      setApiHeaders(recordToHeaderRows(apiConfig.headers));
      setApiEnabled(Boolean(apiConfig.enabled));
    }
  }, [apiConfig]);

  // --- Sync Initial resetApiConfig ---
  useEffect(() => {
    if (resetApiConfig) {
      setResetProviderType(resetApiConfig.providerType || 'active_directory');
      setLdapResetMode(resetApiConfig.ldapResetMode || 'pwdLastSet_zero');
      setResetUrl(resetApiConfig.url || '');
      setResetMethod(resetApiConfig.method || 'POST');
      setResetTemplate(resetApiConfig.bodyTemplate || '{\n  "identity": "{{username}}",\n  "forcePasswordReset": true\n}');
      setResetSuccessCondition(resetApiConfig.successCondition || 'status_code');
      setResetSuccessValue(resetApiConfig.successValue || '200');
      setResetEnabled(Boolean(resetApiConfig.enabled));
      setResetHeaders(recordToHeaderRows(resetApiConfig.headers));
      setDomainProfiles(Array.isArray(resetApiConfig.domainProfiles) ? resetApiConfig.domainProfiles : []);
      setFallbackToDefaultOnNoDomainMatch(resetApiConfig.fallbackToDefaultOnNoDomainMatch !== false);
    }
  }, [resetApiConfig]);

  // --- Fetch N8N Config ---
  const fetchN8nConfig = useCallback(async (signal?: AbortSignal) => {
    try {
      const headersObj: Record<string, string> = {};
      if (sessionId) {
        headersObj['Authorization'] = `Bearer ${sessionId}`;
      }
      const res = await fetch('/api/n8n/config', { headers: headersObj, signal });
      if (res.ok) {
        const data = await res.json().catch(() => null);
        const cfg = data?.config ?? data?.n8nConfig;
        if (cfg) {
          setN8nWebhookUrl(cfg.webhookUrl || '');
          setN8nEnabled(Boolean(cfg.enabled));
          setN8nFetchInterval(cfg.fetchInterval || 6);
          setN8nAuthToken(cfg.authToken || '');
          setN8nLastRunStatus(cfg.lastRunStatus || 'never');
          setN8nLastRunMessage(cfg.lastRunMessage || '');
          setN8nLastRunAt(cfg.lastRunAt || null);
        }
      }
    } catch (e: unknown) {
      if (e instanceof DOMException && e.name === 'AbortError') return;
      console.error('Error fetching n8n config:', e);
    }
  }, [sessionId]);

  const fetchCollectorConfig = useCallback(async (signal?: AbortSignal) => {
    try {
      const headersObj: Record<string, string> = {};
      if (sessionId) {
        headersObj['Authorization'] = `Bearer ${sessionId}`;
      }
      const res = await fetch('/api/collector/config', { headers: headersObj, signal });
      if (res.ok) {
        const data = await res.json().catch(() => null);
        if (data?.success && data.config) {
          const cfg = data.config;
          setCollectorUrl(cfg.url || '');
          setCollectorMethod(cfg.method || 'GET');
          setCollectorHeaders(cfg.headers || '{\n  "Accept": "application/json"\n}');
          setCollectorBodyTemplate(cfg.bodyTemplate || '');
          setCollectorJsonPath(cfg.jsonPath || '');
          setCollectorInterval(cfg.intervalMinutes || 60);
          setCollectorEnabled(Boolean(cfg.enabled));
          setCollectorLastRunStatus(cfg.lastRunStatus || 'never');
          setCollectorLastRunMessage(cfg.lastRunMessage || '');
          setCollectorLastRunAt(cfg.lastRunAt || null);
        }
      }
    } catch (e: unknown) {
      if (e instanceof DOMException && e.name === 'AbortError') return;
      console.error('Error fetching collector config:', e);
    }
  }, [sessionId]);

  const staticMode = isStaticMode();

  useEffect(() => {
    if (staticMode) return;
    const controller = new AbortController();
    fetchN8nConfig(controller.signal);
    fetchCollectorConfig(controller.signal);
    return () => controller.abort();
  }, [fetchN8nConfig, fetchCollectorConfig, staticMode]);

  const handleSaveCollectorConfig = async () => {
    setIsSavingCollector(true);
    setCollectorSaveStatus('');
    try {
      const headersObj: Record<string, string> = {
        'Content-Type': 'application/json'
      };
      if (sessionId) {
        headersObj['Authorization'] = `Bearer ${sessionId}`;
      }
      const res = await fetch('/api/collector/config', {
        method: 'POST',
        headers: headersObj,
        body: JSON.stringify({
          enabled: collectorEnabled,
          url: collectorUrl.trim(),
          method: collectorMethod,
          headers: collectorHeaders,
          bodyTemplate: collectorBodyTemplate,
          jsonPath: collectorJsonPath.trim(),
          intervalMinutes: Number(collectorInterval)
        })
      });
      if (res.ok) {
        setCollectorSaveStatus('Configuração da API de coleta salva com sucesso!');
        scheduleTimeout(() => setCollectorSaveStatus(''), 4000);
      } else {
        const err = await res.json().catch(() => null);
        setCollectorSaveStatus(err?.error || `Erro ao salvar configuração da API (HTTP ${res.status}).`);
      }
    } catch {
      setCollectorSaveStatus('Falha de conexão ao salvar configuração.');
    } finally {
      setIsSavingCollector(false);
    }
  };

  const handleTriggerCollectorSync = async () => {
    setIsSyncingCollector(true);
    setCollectorSyncResult(null);
    try {
      const headersObj: Record<string, string> = {
        'Content-Type': 'application/json'
      };
      if (sessionId) {
        headersObj['Authorization'] = `Bearer ${sessionId}`;
      }
      // Save current parameters first so the test uses current field values
      const saveRes = await fetch('/api/collector/config', {
        method: 'POST',
        headers: headersObj,
        body: JSON.stringify({
          enabled: collectorEnabled,
          url: collectorUrl.trim(),
          method: collectorMethod,
          headers: collectorHeaders,
          bodyTemplate: collectorBodyTemplate,
          jsonPath: collectorJsonPath.trim(),
          intervalMinutes: Number(collectorInterval)
        })
      });
      if (!saveRes.ok) {
        const saveErr = await saveRes.json().catch(() => null);
        throw new Error(saveErr?.error || `Falha ao salvar configuração antes da coleta (HTTP ${saveRes.status})`);
      }

      const res = await fetch('/api/collector/sync', {
        method: 'POST',
        headers: headersObj
      });
      const data = await res.json().catch(() => null);
      if (res.ok && data?.success) {
        setCollectorLastRunStatus('success');
        const countInfo = data.stats
          ? `${data.stats.added} novas credenciais baixadas, ${data.stats.updated} atualizadas (total processado: ${data.stats.count}).`
          : (data.message || 'Credenciais baixadas com sucesso.');
        setCollectorLastRunMessage(countInfo);
        setCollectorLastRunAt(new Date().toISOString());
        setCollectorSyncResult({ success: true, message: `Download concluído com sucesso: ${countInfo}` });
        if (onReloadCredentials) {
          onReloadCredentials();
        }
      } else {
        setCollectorLastRunStatus('error');
        const errMsg = data?.error || `Falha ao baixar credenciais via API (HTTP ${res.status}).`;
        setCollectorLastRunMessage(errMsg);
        setCollectorSyncResult({ success: false, message: errMsg });
      }
    } catch (err: unknown) {
      const errMsg = err instanceof Error ? err.message : String(err);
      setCollectorLastRunStatus('error');
      setCollectorSyncResult({ success: false, message: `Erro ao conectar à API: ${errMsg}` });
    } finally {
      setIsSyncingCollector(false);
    }
  };

  // --- Handlers: Save Configurations ---
  const buildApiConfigPayload = (enabledFlag: boolean): ApiTesterConfig => ({
    providerType,
    ldapUrl: ldapUrl.trim(),
    ldapBaseDn: ldapBaseDn.trim(),
    ldapBindDn: ldapBindDn.trim(),
    ldapBindPassword,
    ldapUserFilter: ldapUserFilter.trim(),
    ldapTlsRejectUnauthorized,
    allowInternalNetwork,
    azureTenantId: azureTenantId.trim(),
    azureClientId: azureClientId.trim(),
    azureClientSecret: azureClientSecret.trim(),
    azureAuthMode,
    ssoType,
    ssoTokenUrl: ssoTokenUrl.trim(),
    ssoClientId: ssoClientId.trim(),
    ssoClientSecret: ssoClientSecret.trim(),
    ssoScope: ssoScope.trim(),
    url: testUrl.trim(),
    method: testMethod,
    headers: headerRowsToRecord(apiHeaders),
    bodyTemplate: testTemplate,
    successCondition,
    successValue: successValue.trim(),
    enabled: enabledFlag,
  });

  const handleSaveApiTester = (e: React.FormEvent) => {
    e.preventDefault();
    setApiSaveStatus('');
    onUpdateApiConfig(buildApiConfigPayload(apiEnabled));
    setApiSaveStatus('Configurações de Produção Salvas com Sucesso!');
    scheduleTimeout(() => setApiSaveStatus(''), 4000);
  };

  const handleToggleApiEnabled = (checked: boolean) => {
    setApiEnabled(checked);
    onUpdateApiConfig(buildApiConfigPayload(checked));
    setApiSaveStatus(checked ? 'Validação Corporativa Ativada' : 'Validação Corporativa Inativada');
    scheduleTimeout(() => setApiSaveStatus(''), 4000);
  };

  const handleToggleResetEnabled = (checked: boolean) => {
    setResetEnabled(checked);
  };

  const handleTestConnection = async () => {
    setIsTestingConn(true);
    setConnTestResult(null);

    const payload = {
      providerType,
      ldapUrl: ldapUrl.trim(),
      ldapBaseDn: ldapBaseDn.trim(),
      ldapBindDn: ldapBindDn.trim(),
      ldapBindPassword,
      ldapUserFilter: ldapUserFilter.trim(),
      ldapTlsRejectUnauthorized,
      allowInternalNetwork,
      azureTenantId: azureTenantId.trim(),
      azureClientId: azureClientId.trim(),
      azureClientSecret: azureClientSecret.trim(),
      ssoType,
      ssoTokenUrl: ssoTokenUrl.trim(),
      ssoClientId: ssoClientId.trim(),
      ssoClientSecret: ssoClientSecret.trim(),
      url: testUrl.trim(),
      method: testMethod,
      headers: headerRowsToRecord(apiHeaders),
    };

    try {
      const headers: Record<string, string> = { 'Content-Type': 'application/json' };
      if (sessionId) headers['Authorization'] = `Bearer ${sessionId}`;

      const res = await fetch('/api/tester/test-connection', {
        method: 'POST',
        headers,
        body: JSON.stringify(payload),
      });

      const data = await res.json().catch(() => null);
      if (data && typeof data.success === 'boolean') {
        setConnTestResult(data);
      } else {
        setConnTestResult({
          success: false,
          message: `Resposta inválida do servidor (HTTP ${res.status}).`,
        });
      }
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : String(err);
      setConnTestResult({
        success: false,
        message: `Falha na requisição local: ${msg}`,
      });
    } finally {
      setIsTestingConn(false);
    }
  };

  const handleSaveResetApi = (e: React.FormEvent) => {
    e.preventDefault();
    setResetSaveStatus('');

    const newResetConfig: ResetApiConfig = {
      providerType: resetProviderType,
      ldapResetMode,
      url: resetUrl.trim(),
      method: resetMethod,
      headers: headerRowsToRecord(resetHeaders),
      bodyTemplate: resetTemplate,
      successCondition: resetSuccessCondition,
      successValue: resetSuccessValue.trim(),
      enabled: resetEnabled,
      domainProfiles,
      fallbackToDefaultOnNoDomainMatch,
    };

    onUpdateResetApiConfig(newResetConfig);
    setResetSaveStatus('Configuração do Mecanismo de Reset Salva com Sucesso!');
    scheduleTimeout(() => setResetSaveStatus(''), 4000);
  };

  const handleTestResetConnection = async () => {
    setIsTestingResetConn(true);
    setResetTestResult(null);

    const payload = {
      providerType: resetProviderType,
      ldapUrl: ldapUrl.trim(),
      ldapBaseDn: ldapBaseDn.trim(),
      ldapBindDn: ldapBindDn.trim(),
      ldapBindPassword,
      ldapResetMode,
      url: resetUrl.trim(),
      method: resetMethod,
      headers: headerRowsToRecord(resetHeaders),
      allowInternalNetwork,
    };

    try {
      const headers: Record<string, string> = { 'Content-Type': 'application/json' };
      if (sessionId) headers['Authorization'] = `Bearer ${sessionId}`;

      const res = await fetch('/api/tester/test-reset-connection', {
        method: 'POST',
        headers,
        body: JSON.stringify(payload),
      });

      const data = await res.json().catch(() => null);
      if (data && typeof data.success === 'boolean') {
        setResetTestResult(data);
      } else {
        setResetTestResult({
          success: false,
          message: `Resposta inválida do servidor (HTTP ${res.status}).`,
        });
      }
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : String(err);
      setResetTestResult({
        success: false,
        message: `Falha na requisição de diagnóstico: ${msg}`,
      });
    } finally {
      setIsTestingResetConn(false);
    }
  };

  const handleSaveN8nConfig = async (e: React.FormEvent) => {
    e.preventDefault();
    setN8nSaveStatus('');

    try {
      const headersObj: Record<string, string> = {
        'Content-Type': 'application/json',
      };
      if (sessionId) headersObj['Authorization'] = `Bearer ${sessionId}`;

      const res = await fetch('/api/n8n/config/update', {
        method: 'POST',
        headers: headersObj,
        body: JSON.stringify({
          enabled: n8nEnabled,
          webhookUrl: n8nWebhookUrl.trim(),
          fetchInterval: Number(n8nFetchInterval),
          authToken: n8nAuthToken.trim(),
        }),
      });

      if (res.ok) {
        setN8nSaveStatus('Configurações de Integração do n8n Salvas com Sucesso!');
        fetchN8nConfig();
        scheduleTimeout(() => setN8nSaveStatus(''), 4000);
      } else {
        const err = await res.json().catch(() => null);
        setN8nSaveStatus(err?.error || `Erro ao salvar as configurações (HTTP ${res.status}).`);
      }
    } catch (err) {
      console.error(err);
      setN8nSaveStatus('Erro na requisição para o servidor.');
    }
  };

  const handleSyncN8nNow = async () => {
    setN8nSyncLoading(true);
    setN8nSyncStatus('');

    try {
      const headersObj: Record<string, string> = {};
      if (sessionId) headersObj['Authorization'] = `Bearer ${sessionId}`;

      const res = await fetch('/api/n8n/sync', {
        method: 'POST',
        headers: headersObj,
      });

      const data = await res.json().catch(() => null);
      if (res.ok && data?.success) {
        setN8nSyncStatus(`Sincronização concluída! Novas: ${data.stats?.added ?? 0}. Atualizadas: ${data.stats?.updated ?? 0}.`);
        fetchN8nConfig();
        onReloadCredentials?.();
      } else {
        setN8nSyncStatus(`Erro de Sincronização: ${data?.error || 'n8n indisponível'}`);
      }
    } catch (err: unknown) {
      const errorMessage = err instanceof Error ? err.message : String(err);
      setN8nSyncStatus(`Erro de rede: ${errorMessage}`);
    } finally {
      setN8nSyncLoading(false);
      scheduleTimeout(() => setN8nSyncStatus(''), 8000);
    }
  };

  const handleCopyEndpoint = async () => {
    const protocol = window.location.protocol;
    const host = window.location.host;
    const endpoint = `${protocol}//${host}/api/integration/n8n/webhook`;
    try {
      if (navigator.clipboard?.writeText) {
        await navigator.clipboard.writeText(endpoint);
      }
      setCopied(true);
      scheduleTimeout(() => setCopied(false), 2000);
    } catch {
      setN8nSyncStatus(`Copie manualmente: ${endpoint}`);
    }
  };

  const handleExportToN8N = async () => {
    setN8nExportLoading(true);
    setN8nExportStatus(null);
    try {
      const headersObj: Record<string, string> = {
        'Content-Type': 'application/json'
      };
      if (sessionId) {
        headersObj['Authorization'] = `Bearer ${sessionId}`;
      }
      const res = await fetch('/api/n8n/export', {
        method: 'POST',
        headers: headersObj,
        body: JSON.stringify({
          webhookUrl: n8nWebhookUrl.trim(),
          authToken: n8nAuthToken.trim(),
          filter: n8nExportFilter
        })
      });
      const data = await res.json().catch(() => null);
      if (res.ok && data?.success) {
        setN8nExportStatus({
          success: true,
          message: data.message || `Exportadas ${data.count} credenciais com sucesso para o webhook do n8n!`
        });
      } else {
        setN8nExportStatus({
          success: false,
          message: data?.error || `Falha ao disparar exportação para o n8n (HTTP ${res.status})`
        });
      }
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : String(err);
      setN8nExportStatus({
        success: false,
        message: `Erro de conexão com o servidor Sieve: ${msg}`
      });
    } finally {
      setN8nExportLoading(false);
    }
  };

  const handleDownloadN8NJson = async () => {
    setN8nExportStatus(null);
    try {
      const headersObj: Record<string, string> = {};
      if (sessionId) {
        headersObj['Authorization'] = `Bearer ${sessionId}`;
      }
      const res = await fetch(`/api/n8n/export-json?filter=${encodeURIComponent(n8nExportFilter)}`, {
        headers: headersObj,
      });
      if (!res.ok) {
        const err = await res.json().catch(() => null);
        setN8nExportStatus({
          success: false,
          message: err?.error || `Falha ao baixar JSON do n8n (HTTP ${res.status}).`,
        });
        return;
      }
      const blob = await res.blob();
      const objectUrl = URL.createObjectURL(blob);
      const link = document.createElement('a');
      link.href = objectUrl;
      link.download = `sieve_n8n_export_${new Date().toISOString().split('T')[0]}.json`;
      document.body.appendChild(link);
      link.click();
      document.body.removeChild(link);
      URL.revokeObjectURL(objectUrl);
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : String(err);
      setN8nExportStatus({
        success: false,
        message: `Erro ao baixar exportação JSON: ${msg}`,
      });
    }
  };

  if (staticMode) {
    return (
      <div className="max-w-3xl mx-auto animate-fadeIn font-sans">
        <div className="bg-white dark:bg-[#0E0E11] border border-zinc-200 dark:border-zinc-800 rounded-xl p-6 sm:p-8 shadow-xl space-y-6">
          <div className="flex items-start gap-4 border-b border-zinc-200 dark:border-zinc-800/80 pb-5">
            <div className="w-11 h-11 rounded-xl bg-cyan-50 dark:bg-cyan-950/40 border border-cyan-200 dark:border-cyan-800/60 flex items-center justify-center shrink-0">
              <Server className="w-5 h-5 text-cyan-600 dark:text-cyan-400" />
            </div>
            <div className="space-y-1">
              <div className="text-[10px] font-mono uppercase tracking-widest font-bold text-cyan-700 dark:text-cyan-400">
                Modo Navegador Local (Sem Backend)
              </div>
              <h2 className="text-lg font-extrabold text-zinc-900 dark:text-zinc-100">
                Integrações Ativas Requerem Execução Self-Hosted
              </h2>
              <p className="text-xs text-zinc-600 dark:text-zinc-400 leading-relaxed">
                Nesta versão hospedada estática, todos os seus dados permanecem exclusivamente no seu navegador (IndexedDB / localStorage) sem nenhum servidor intermediário. Por segurança e limitações do navegador (TCP/CORS), as integrações de rede ativa ficam disponíveis apenas ao rodar o Sieve localmente via Node.js ou Docker.
              </p>
            </div>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4 text-xs">
            <div className="bg-zinc-50 dark:bg-[#121216] border border-zinc-200 dark:border-zinc-800/60 rounded-lg p-4 space-y-2">
              <div className="font-mono text-[10px] uppercase tracking-wider font-bold text-emerald-700 dark:text-emerald-400">
                Disponível Aqui no Navegador
              </div>
              <ul className="space-y-1.5 text-zinc-700 dark:text-zinc-300 leading-relaxed">
                <li>• Importação de CSV/JSON e deduplicação local</li>
                <li>• Dashboard Executivo, filtros e Briefing em PDF</li>
                <li>• Políticas de conformidade e regras de irrelevância</li>
                <li>• Exportação CSV segura e backup cifrado AES-256-GCM</li>
              </ul>
            </div>

            <div className="bg-zinc-50 dark:bg-[#121216] border border-zinc-200 dark:border-zinc-800/60 rounded-lg p-4 space-y-2">
              <div className="font-mono text-[10px] uppercase tracking-wider font-bold text-amber-700 dark:text-amber-400">
                Exclusivo da Versão Self-Hosted
              </div>
              <ul className="space-y-1.5 text-zinc-700 dark:text-zinc-300 leading-relaxed">
                <li>• Validação ativa em Active Directory / LDAPS / Entra ID / OIDC</li>
                <li>• Reset remoto de senha no diretório corporativo</li>
                <li>• Integração bidirecional n8n (Pull / Push / Export)</li>
                <li>• Coletor agendado de feeds CTI e alertas via Webhook</li>
              </ul>
            </div>
          </div>

          <div className="bg-zinc-50 dark:bg-[#08080A] border border-zinc-200 dark:border-zinc-800 rounded-lg p-4 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
            <div className="space-y-1">
              <span className="text-[10px] font-mono uppercase tracking-wider font-bold text-zinc-500 dark:text-zinc-400 block">
                Suba sua própria instância em segundos
              </span>
              <code className="text-xs font-mono text-zinc-900 dark:text-cyan-300 block">
                git clone {STATIC_MODE_REPO_URL}.git && cd sieve && docker compose up -d
              </code>
            </div>
            <a
              href={STATIC_MODE_REPO_URL}
              target="_blank"
              rel="noopener noreferrer"
              className="inline-flex items-center justify-center gap-1.5 px-4 py-2 rounded-lg bg-cyan-600 hover:bg-cyan-700 dark:bg-cyan-500/20 dark:hover:bg-cyan-500/30 border border-cyan-700/20 dark:border-cyan-500/40 text-white dark:text-cyan-200 text-xs font-mono font-bold uppercase tracking-wider shrink-0 transition"
            >
              <span>Ver no GitHub</span>
              <ExternalLink className="w-3.5 h-3.5" />
            </a>
          </div>
        </div>
      </div>
    );
  }

  return (
    <div className="grid grid-cols-1 lg:grid-cols-3 gap-6 animate-fadeIn font-sans">
      
      {/* LEFT: MAIN CONFIGURATION PANELS (2/3 width) */}
      <div className="lg:col-span-2 space-y-8">
        
        {/* SECTION 1: CREDENTIAL VERIFICATION ENGINE (ACTIVE DIRECTORY / LDAP / SSO / API) */}
        <div className="bg-[#0E0E11] border border-zinc-800/80 rounded-xl p-6 space-y-6 shadow-xl">
          <div className="border-b border-zinc-800/60 pb-4">
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2 text-cyan-400 font-mono text-[10px] uppercase tracking-wider font-bold mb-1">
                <Cpu className="w-3.5 h-3.5" />
                <span>Painel de Integração de Credenciais &bull; Ambiente de Produção</span>
              </div>
              <div className="flex items-center gap-2">
                <span className="text-[10px] font-mono font-bold text-zinc-400">ATIVAR VALIDAÇÃO CORPORATIVA:</span>
                <input
                  type="checkbox"
                  checked={apiEnabled}
                  onChange={(e) => handleToggleApiEnabled(e.target.checked)}
                  className="rounded border-zinc-800 bg-[#0A0A0B] text-cyan-500 focus:ring-cyan-500 w-4 h-4 cursor-pointer"
                />
              </div>
            </div>
            <h2 className="text-base font-extrabold text-white tracking-wide flex items-center gap-2.5">
              <Globe2 className="w-5 h-5 text-cyan-500" />
              1. Conexão Corporativa de Autenticação (Active Directory, LDAP & SSO)
            </h2>
            <p className="text-xs text-zinc-400 mt-1.5 leading-relaxed font-sans">
              Integração corporativa direta e em tempo real. O Sieve valida as identidades vazadas confrontando-as com o seu diretório corporativo (Active Directory Domain Services, OpenLDAP, Microsoft Entra ID ou Provedores de SSO), identificando contas que continuam operacionais na intranet ou nuvem corporativa.
            </p>
          </div>

          {!apiEnabled && (
            <div className="p-3.5 bg-zinc-900/80 border border-zinc-700/80 text-zinc-300 rounded-lg text-xs font-mono flex items-center gap-2.5 animate-fadeIn">
              <AlertCircle className="w-4 h-4 text-amber-400 shrink-0" />
              <span>Módulo de Conexão Corporativa Inativo. Ative a caixa acima para habilitar consultas em tempo real ao Active Directory, LDAP, SSO ou API Gateway.</span>
            </div>
          )}

          {/* Provider Selection Tabs */}
          <div className={`space-y-2 transition-opacity duration-300 ${apiEnabled ? 'opacity-100' : 'opacity-35 pointer-events-none'}`}>
            <label className="text-[10px] text-zinc-400 uppercase font-black tracking-widest block font-mono">
              Selecione o Provedor de Identidade Corporativo:
            </label>
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-2.5">
              <button
                type="button"
                onClick={() => setProviderType('active_directory')}
                className={`flex flex-col items-center justify-center p-3 rounded-lg border text-center transition-all cursor-pointer ${
                  providerType === 'active_directory'
                    ? 'bg-cyan-950/30 border-cyan-500 text-cyan-300 ring-1 ring-cyan-500/50'
                    : 'bg-[#0A0A0B] border-zinc-800 text-zinc-400 hover:border-zinc-700 hover:text-zinc-200'
                }`}
              >
                <Server className="w-4 h-4 mb-1.5 text-cyan-400" />
                <span className="font-bold text-xs">Active Directory</span>
                <span className="text-[9px] text-zinc-500 mt-0.5">Windows AD / Entra ID</span>
              </button>

              <button
                type="button"
                onClick={() => setProviderType('ldap')}
                className={`flex flex-col items-center justify-center p-3 rounded-lg border text-center transition-all cursor-pointer ${
                  providerType === 'ldap'
                    ? 'bg-cyan-950/30 border-cyan-500 text-cyan-300 ring-1 ring-cyan-500/50'
                    : 'bg-[#0A0A0B] border-zinc-800 text-zinc-400 hover:border-zinc-700 hover:text-zinc-200'
                }`}
              >
                <Database className="w-4 h-4 mb-1.5 text-cyan-400" />
                <span className="font-bold text-xs">LDAP / LDAPS</span>
                <span className="text-[9px] text-zinc-500 mt-0.5">OpenLDAP, FreeIPA</span>
              </button>

              <button
                type="button"
                onClick={() => setProviderType('sso')}
                className={`flex flex-col items-center justify-center p-3 rounded-lg border text-center transition-all cursor-pointer ${
                  providerType === 'sso'
                    ? 'bg-cyan-950/30 border-cyan-500 text-cyan-300 ring-1 ring-cyan-500/50'
                    : 'bg-[#0A0A0B] border-zinc-800 text-zinc-400 hover:border-zinc-700 hover:text-zinc-200'
                }`}
              >
                <Cloud className="w-4 h-4 mb-1.5 text-cyan-400" />
                <span className="font-bold text-xs">SSO / IdP</span>
                <span className="text-[9px] text-zinc-500 mt-0.5">Okta, Keycloak, OIDC</span>
              </button>

              <button
                type="button"
                onClick={() => setProviderType('custom_api')}
                className={`flex flex-col items-center justify-center p-3 rounded-lg border text-center transition-all cursor-pointer ${
                  providerType === 'custom_api'
                    ? 'bg-cyan-950/30 border-cyan-500 text-cyan-300 ring-1 ring-cyan-500/50'
                    : 'bg-[#0A0A0B] border-zinc-800 text-zinc-400 hover:border-zinc-700 hover:text-zinc-200'
                }`}
              >
                <Globe2 className="w-4 h-4 mb-1.5 text-cyan-400" />
                <span className="font-bold text-xs">API Gateway</span>
                <span className="text-[9px] text-zinc-500 mt-0.5">REST / Webhook Auth</span>
              </button>
            </div>
          </div>

          {apiSaveStatus && (
            <div className="p-3.5 bg-emerald-950/20 border border-emerald-900/40 text-emerald-400 rounded-lg text-xs font-mono flex items-center gap-2 animate-fadeIn">
              <CheckCircle2 className="w-4 h-4 shrink-0" />
              <span>{apiSaveStatus}</span>
            </div>
          )}

          {/* Connection Test Diagnostic Banner */}
          {connTestResult && (
            <div className={`p-4 rounded-lg border text-xs font-mono animate-fadeIn ${
              connTestResult.success
                ? 'bg-emerald-950/30 border-emerald-800/80 text-emerald-300'
                : 'bg-red-950/30 border-red-800/80 text-red-300'
            }`}>
              <div className="flex items-center justify-between mb-1">
                <span className="font-bold flex items-center gap-1.5">
                  {connTestResult.success ? (
                    <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
                  ) : (
                    <ShieldAlert className="w-4 h-4 text-red-400 shrink-0" />
                  )}
                  {connTestResult.success ? 'Conexão Estabelecida com Sucesso!' : 'Falha na Conexão com o Provedor'}
                </span>
                {connTestResult.latencyMs !== undefined && (
                  <span className="text-[10px] bg-black/40 px-2 py-0.5 rounded text-zinc-300">
                    Latência: {connTestResult.latencyMs} ms
                  </span>
                )}
              </div>
              <p className="mt-1 leading-relaxed">{connTestResult.message}</p>
            </div>
          )}

          <form onSubmit={handleSaveApiTester} className="space-y-5 text-xs font-mono">
            <div className={`space-y-5 transition-opacity duration-300 ${apiEnabled ? 'opacity-100' : 'opacity-35 pointer-events-none'}`}>
            {/* TAB CONTENT A: ACTIVE DIRECTORY (On-Premises ou Azure AD / Entra ID) */}
            {providerType === 'active_directory' && (
              <div className="space-y-4 bg-[#08080A] p-4 rounded-xl border border-zinc-800">
                <div className="flex items-center justify-between pb-2 border-b border-zinc-800/60">
                  <span className="text-xs font-bold text-white flex items-center gap-2">
                    <Server className="w-4 h-4 text-cyan-400" />
                    Parâmetros do Active Directory (AD DS / Microsoft Entra ID)
                  </span>
                  <div className="flex items-center gap-2 text-[10.5px]">
                    <span className="text-zinc-400 font-sans">Tipo:</span>
                    <button
                      type="button"
                      onClick={() => setAzureAuthMode('ropc')}
                      className={`px-2 py-1 rounded text-[10px] cursor-pointer font-bold ${
                        azureAuthMode === 'ropc' ? 'bg-cyan-900/40 text-cyan-300 border border-cyan-700' : 'text-zinc-500 hover:text-zinc-300'
                      }`}
                    >
                      Entra ID (Nuvem)
                    </button>
                    <button
                      type="button"
                      onClick={() => setAzureAuthMode('graph_search')}
                      className={`px-2 py-1 rounded text-[10px] cursor-pointer font-bold ${
                        azureAuthMode === 'graph_search' ? 'bg-cyan-900/40 text-cyan-300 border border-cyan-700' : 'text-zinc-500 hover:text-zinc-300'
                      }`}
                    >
                      AD DS (LDAPS On-Premises)
                    </button>
                  </div>
                </div>

                {azureAuthMode === 'ropc' ? (
                  // Microsoft Entra ID Cloud Form
                  <div className="space-y-3.5">
                    <p className="text-[11px] text-zinc-400 font-sans leading-normal">
                      Conecta-se à API de Autenticação do Microsoft Entra ID / Office 365 para verificar a autenticidade das credenciais de usuários da sua organização.
                    </p>

                    <div className="space-y-1">
                      <label className="text-[10px] text-zinc-400 uppercase font-bold tracking-wider block">
                        Tenant ID (ID do Locatário Microsoft ou Domínio .onmicrosoft.com)
                      </label>
                      <input
                        type="text"
                        placeholder="Ex: 00000000-0000-0000-0000-000000000000 ou suaempresa.onmicrosoft.com"
                        value={azureTenantId}
                        onChange={(e) => setAzureTenantId(e.target.value)}
                        className="w-full bg-[#0A0A0B] border border-zinc-800 rounded-lg px-3.5 py-2 text-xs text-zinc-200 focus:outline-none focus:border-cyan-500"
                      />
                    </div>

                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-3.5">
                      <div className="space-y-1">
                        <label className="text-[10px] text-zinc-400 uppercase font-bold tracking-wider block">
                          Client ID (Application ID registrado no Entra ID)
                        </label>
                        <input
                          type="text"
                          placeholder="Ex: 11111111-1111-1111-1111-111111111111"
                          value={azureClientId}
                          onChange={(e) => setAzureClientId(e.target.value)}
                          className="w-full bg-[#0A0A0B] border border-zinc-800 rounded-lg px-3.5 py-2 text-xs text-zinc-200 focus:outline-none focus:border-cyan-500"
                        />
                      </div>

                      <div className="space-y-1">
                        <label className="text-[10px] text-zinc-400 uppercase font-bold tracking-wider block">
                          Client Secret (Segredo do Aplicativo - Opcional se cliente público)
                        </label>
                        <div className="relative flex">
                          <input
                            type={showAzureSecret ? 'text' : 'password'}
                            placeholder="Segredo do app"
                            value={azureClientSecret}
                            onChange={(e) => setAzureClientSecret(e.target.value)}
                            className="w-full bg-[#0A0A0B] border border-zinc-800 rounded-lg px-3.5 py-2 pr-9 text-xs text-zinc-200 focus:outline-none focus:border-cyan-500"
                          />
                          <button
                            type="button"
                            onClick={() => setShowAzureSecret(!showAzureSecret)}
                            className="absolute right-2.5 top-2.5 text-zinc-500 hover:text-zinc-300 cursor-pointer"
                          >
                            {showAzureSecret ? <EyeOff className="w-3.5 h-3.5" /> : <Eye className="w-3.5 h-3.5" />}
                          </button>
                        </div>
                      </div>
                    </div>
                  </div>
                ) : (
                  // Active Directory Domain Services On-Premises via LDAPS
                  <div className="space-y-3.5">
                    <p className="text-[11px] text-zinc-400 font-sans leading-normal">
                      Conecta-se ao Controlador de Domínio (Domain Controller) do Windows Server Active Directory utilizando LDAPS seguro na porta 636 ou 389.
                    </p>

                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-3.5">
                      <div className="space-y-1">
                        <label className="text-[10px] text-zinc-400 uppercase font-bold tracking-wider block">
                          Host / URI do Controlador de Domínio (LDAPS / LDAP)
                        </label>
                        <input
                          type="text"
                          placeholder="ldaps://dc01.corp.empresa.com:636"
                          value={ldapUrl}
                          onChange={(e) => setLdapUrl(e.target.value)}
                          className="w-full bg-[#0A0A0B] border border-zinc-800 rounded-lg px-3.5 py-2 text-xs text-zinc-200 focus:outline-none focus:border-cyan-500"
                        />
                      </div>

                      <div className="space-y-1">
                        <label className="text-[10px] text-zinc-400 uppercase font-bold tracking-wider block">
                          Base DN de Busca
                        </label>
                        <input
                          type="text"
                          placeholder="DC=corp,DC=empresa,DC=com"
                          value={ldapBaseDn}
                          onChange={(e) => setLdapBaseDn(e.target.value)}
                          className="w-full bg-[#0A0A0B] border border-zinc-800 rounded-lg px-3.5 py-2 text-xs text-zinc-200 focus:outline-none focus:border-cyan-500"
                        />
                      </div>
                    </div>

                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-3.5">
                      <div className="space-y-1">
                        <label className="text-[10px] text-zinc-400 uppercase font-bold tracking-wider block">
                          Conta de Serviço (Bind DN ou UPN)
                        </label>
                        <input
                          type="text"
                          placeholder="CN=svc-sieve,OU=Services,DC=corp,DC=empresa,DC=com"
                          value={ldapBindDn}
                          onChange={(e) => setLdapBindDn(e.target.value)}
                          className="w-full bg-[#0A0A0B] border border-zinc-800 rounded-lg px-3.5 py-2 text-xs text-zinc-200 focus:outline-none focus:border-cyan-500"
                        />
                      </div>

                      <div className="space-y-1">
                        <label className="text-[10px] text-zinc-400 uppercase font-bold tracking-wider block">
                          Senha da Conta de Serviço
                        </label>
                        <div className="relative flex">
                          <input
                            type={showLdapPassword ? 'text' : 'password'}
                            placeholder="Senha segura de serviço"
                            value={ldapBindPassword}
                            onChange={(e) => setLdapBindPassword(e.target.value)}
                            className="w-full bg-[#0A0A0B] border border-zinc-800 rounded-lg px-3.5 py-2 pr-9 text-xs text-zinc-200 focus:outline-none focus:border-cyan-500"
                          />
                          <button
                            type="button"
                            onClick={() => setShowLdapPassword(!showLdapPassword)}
                            aria-label={showLdapPassword ? 'Ocultar senha LDAP' : 'Exibir senha LDAP'}
                            className="absolute right-2.5 top-2.5 text-zinc-500 hover:text-zinc-300 cursor-pointer"
                          >
                            {showLdapPassword ? <EyeOff className="w-3.5 h-3.5" /> : <Eye className="w-3.5 h-3.5" />}
                          </button>
                        </div>
                      </div>
                    </div>

                    <div className="space-y-1">
                      <label className="text-[10px] text-zinc-400 uppercase font-bold tracking-wider block">
                        Filtro de Localização de Usuário (User Filter)
                      </label>
                      <input
                        type="text"
                        placeholder="(|(sAMAccountName={{username}})(mail={{email}})(userPrincipalName={{email}}))"
                        value={ldapUserFilter}
                        onChange={(e) => setLdapUserFilter(e.target.value)}
                        className="w-full bg-[#0A0A0B] border border-zinc-800 rounded-lg px-3.5 py-2 text-xs text-zinc-200 focus:outline-none focus:border-cyan-500"
                      />
                    </div>
                  </div>
                )}
              </div>
            )}

            {/* TAB CONTENT B: DIRECT LDAP / LDAPS */}
            {providerType === 'ldap' && (
              <div className="space-y-4 bg-[#08080A] p-4 rounded-xl border border-zinc-800">
                <div className="flex items-center gap-2 pb-2 border-b border-zinc-800/60 text-xs font-bold text-white">
                  <Database className="w-4 h-4 text-cyan-400" />
                  <span>Configuração de Conexão LDAP / LDAPS (OpenLDAP, FreeIPA, 389 Directory)</span>
                </div>

                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3.5">
                  <div className="space-y-1">
                    <label className="text-[10px] text-zinc-400 uppercase font-bold tracking-wider block">
                      URL de Conexão LDAP / LDAPS
                    </label>
                    <input
                      type="text"
                      placeholder="ldaps://ldap.suaempresa.com:636 ou ldap://10.0.0.5:389"
                      value={ldapUrl}
                      onChange={(e) => setLdapUrl(e.target.value)}
                      className="w-full bg-[#0A0A0B] border border-zinc-800 rounded-lg px-3.5 py-2 text-xs text-zinc-200 focus:outline-none focus:border-cyan-500"
                    />
                  </div>

                  <div className="space-y-1">
                    <label className="text-[10px] text-zinc-400 uppercase font-bold tracking-wider block">
                      Base DN de Busca (Search Base)
                    </label>
                    <input
                      type="text"
                      placeholder="ou=users,dc=empresa,dc=com"
                      value={ldapBaseDn}
                      onChange={(e) => setLdapBaseDn(e.target.value)}
                      className="w-full bg-[#0A0A0B] border border-zinc-800 rounded-lg px-3.5 py-2 text-xs text-zinc-200 focus:outline-none focus:border-cyan-500"
                    />
                  </div>
                </div>

                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3.5">
                  <div className="space-y-1">
                    <label className="text-[10px] text-zinc-400 uppercase font-bold tracking-wider block">
                      Bind DN do Administrador / Service Account
                    </label>
                    <input
                      type="text"
                      placeholder="cn=admin,dc=empresa,dc=com"
                      value={ldapBindDn}
                      onChange={(e) => setLdapBindDn(e.target.value)}
                      className="w-full bg-[#0A0A0B] border border-zinc-800 rounded-lg px-3.5 py-2 text-xs text-zinc-200 focus:outline-none focus:border-cyan-500"
                    />
                  </div>

                  <div className="space-y-1">
                    <label className="text-[10px] text-zinc-400 uppercase font-bold tracking-wider block">
                      Senha do Bind
                    </label>
                    <div className="relative flex">
                      <input
                        type={showLdapPassword ? 'text' : 'password'}
                        placeholder="Senha do bind"
                        value={ldapBindPassword}
                        onChange={(e) => setLdapBindPassword(e.target.value)}
                        className="w-full bg-[#0A0A0B] border border-zinc-800 rounded-lg px-3.5 py-2 pr-9 text-xs text-zinc-200 focus:outline-none focus:border-cyan-500"
                      />
                      <button
                        type="button"
                        onClick={() => setShowLdapPassword(!showLdapPassword)}
                        className="absolute right-2.5 top-2.5 text-zinc-500 hover:text-zinc-300 cursor-pointer"
                      >
                        {showLdapPassword ? <EyeOff className="w-3.5 h-3.5" /> : <Eye className="w-3.5 h-3.5" />}
                      </button>
                    </div>
                  </div>
                </div>

                <div className="space-y-1">
                  <label className="text-[10px] text-zinc-400 uppercase font-bold tracking-wider block">
                    Filtro de Consulta de Usuários
                  </label>
                  <input
                    type="text"
                    placeholder="(&(objectClass=inetOrgPerson)(|(uid={{username}})(mail={{email}})))"
                    value={ldapUserFilter}
                    onChange={(e) => setLdapUserFilter(e.target.value)}
                    className="w-full bg-[#0A0A0B] border border-zinc-800 rounded-lg px-3.5 py-2 text-xs text-zinc-200 focus:outline-none focus:border-cyan-500"
                  />
                </div>
              </div>
            )}

            {/* TAB CONTENT C: SSO / IDENTITY PROVIDER (Okta, Keycloak, OIDC) */}
            {providerType === 'sso' && (
              <div className="space-y-4 bg-[#08080A] p-4 rounded-xl border border-zinc-800">
                <div className="flex items-center justify-between pb-2 border-b border-zinc-800/60">
                  <span className="text-xs font-bold text-white flex items-center gap-2">
                    <Cloud className="w-4 h-4 text-cyan-400" />
                    Parâmetros do Provedor SSO / OIDC
                  </span>
                  <select
                    value={ssoType}
                    onChange={(e) => setSsoType(e.target.value as 'generic_oidc' | 'okta' | 'keycloak')}
                    className="bg-[#0A0A0B] border border-zinc-800 rounded px-2.5 py-1 text-xs text-cyan-400 focus:outline-none cursor-pointer"
                  >
                    <option value="generic_oidc">OIDC Genérico (Token Endpoint)</option>
                    <option value="okta">Okta Authn API</option>
                    <option value="keycloak">Keycloak Direct Grant</option>
                  </select>
                </div>

                <div className="space-y-1">
                  <label className="text-[10px] text-zinc-400 uppercase font-bold tracking-wider block">
                    Endpoint de Autenticação / Token URL
                  </label>
                  <input
                    type="text"
                    placeholder={
                      ssoType === 'okta'
                        ? 'https://suaempresa.okta.com/api/v1/authn'
                        : 'https://auth.suaempresa.com/realms/corp/protocol/openid-connect/token'
                    }
                    value={ssoTokenUrl}
                    onChange={(e) => setSsoTokenUrl(e.target.value)}
                    className="w-full bg-[#0A0A0B] border border-zinc-800 rounded-lg px-3.5 py-2 text-xs text-zinc-200 focus:outline-none focus:border-cyan-500"
                  />
                </div>

                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3.5">
                  <div className="space-y-1">
                    <label className="text-[10px] text-zinc-400 uppercase font-bold tracking-wider block">
                      Client ID do Aplicativo SSO
                    </label>
                    <input
                      type="text"
                      placeholder="Ex: sieve-auditor-client"
                      value={ssoClientId}
                      onChange={(e) => setSsoClientId(e.target.value)}
                      className="w-full bg-[#0A0A0B] border border-zinc-800 rounded-lg px-3.5 py-2 text-xs text-zinc-200 focus:outline-none focus:border-cyan-500"
                    />
                  </div>

                  <div className="space-y-1">
                    <label className="text-[10px] text-zinc-400 uppercase font-bold tracking-wider block">
                      Client Secret (Opcional se cliente público)
                    </label>
                    <div className="relative flex">
                      <input
                        type={showSsoSecret ? 'text' : 'password'}
                        placeholder="Secret do cliente SSO"
                        value={ssoClientSecret}
                        onChange={(e) => setSsoClientSecret(e.target.value)}
                        className="w-full bg-[#0A0A0B] border border-zinc-800 rounded-lg px-3.5 py-2 pr-9 text-xs text-zinc-200 focus:outline-none focus:border-cyan-500"
                      />
                      <button
                        type="button"
                        onClick={() => setShowSsoSecret(!showSsoSecret)}
                        aria-label={showSsoSecret ? 'Ocultar segredo SSO' : 'Exibir segredo SSO'}
                        className="absolute right-2.5 top-2.5 text-zinc-500 hover:text-zinc-300 cursor-pointer"
                      >
                        {showSsoSecret ? <EyeOff className="w-3.5 h-3.5" /> : <Eye className="w-3.5 h-3.5" />}
                      </button>
                    </div>
                  </div>
                </div>

                <div className="space-y-1">
                  <label className="text-[10px] text-zinc-400 uppercase font-bold tracking-wider block">
                    Escopos OIDC (Scopes)
                  </label>
                  <input
                    type="text"
                    placeholder="openid profile email"
                    value={ssoScope}
                    onChange={(e) => setSsoScope(e.target.value)}
                    className="w-full bg-[#0A0A0B] border border-zinc-800 rounded-lg px-3.5 py-2 text-xs text-zinc-200 focus:outline-none focus:border-cyan-500"
                  />
                </div>
              </div>
            )}

            {/* TAB CONTENT D: CUSTOM REST API GATEWAY */}
            {providerType === 'custom_api' && (
              <div className="space-y-4 bg-[#08080A] p-4 rounded-xl border border-zinc-800">
                <div className="flex items-center gap-2 pb-2 border-b border-zinc-800/60 text-xs font-bold text-white">
                  <Globe2 className="w-4 h-4 text-cyan-400" />
                  <span>Configuração de API REST Corporativa Customizada</span>
                </div>

                <div className="space-y-1">
                  <label className="text-[10px] text-zinc-400 uppercase font-bold tracking-wider block">
                    URI de Destino / Endpoint URL (Produção)
                  </label>
                  <input
                    type="text"
                    placeholder="Ex: https://autenticacao.empresa.com.br/api/v1/auth"
                    value={testUrl}
                    onChange={(e) => setTestUrl(e.target.value)}
                    className="w-full bg-[#0A0A0B] border border-zinc-800 rounded-lg px-3.5 py-2 text-xs text-zinc-200 focus:outline-none focus:border-cyan-500"
                  />
                </div>

                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3.5">
                  <div className="space-y-1">
                    <label className="text-[10px] text-zinc-400 uppercase font-bold tracking-wider block">Método HTTP</label>
                    <select
                      value={testMethod}
                      onChange={(e) => setTestMethod(e.target.value as 'GET' | 'POST')}
                      className="w-full bg-[#0A0A0B] border border-zinc-800 rounded-lg px-3 py-2 text-xs text-zinc-300 focus:outline-none focus:border-cyan-500 cursor-pointer"
                    >
                      <option value="POST">POST (Envio de Payload / Recomendado)</option>
                      <option value="GET">GET (Consulta de Parâmetros)</option>
                    </select>
                  </div>

                  <div className="space-y-1">
                    <label className="text-[10px] text-zinc-400 uppercase font-bold tracking-wider block">Condição de Confirmação</label>
                    <select
                      value={successCondition}
                      onChange={(e) => setSuccessCondition(e.target.value as 'status_code' | 'contains_string' | 'json_property')}
                      className="w-full bg-[#0A0A0B] border border-zinc-800 rounded-lg px-3 py-2 text-xs text-zinc-300 focus:outline-none focus:border-cyan-500 cursor-pointer"
                    >
                      <option value="status_code">Código HTTP do Servidor (ex: 200)</option>
                      <option value="contains_string">Resposta do corpo contém string exata</option>
                      <option value="json_property">Campo lógico do JSON (ex: active=true)</option>
                    </select>
                  </div>
                </div>

                <div className="space-y-1">
                  <label className="text-[10px] text-zinc-400 uppercase font-bold tracking-wider block">Valor Esperado para Sucesso</label>
                  <input
                    type="text"
                    placeholder={
                      successCondition === 'status_code' ? '200' :
                      successCondition === 'contains_string' ? 'success: true' : 'active=true'
                    }
                    value={successValue}
                    onChange={(e) => setSuccessValue(e.target.value)}
                    className="w-full bg-[#0A0A0B] border border-zinc-800 rounded-lg px-3.5 py-2 text-xs text-zinc-200 focus:outline-none focus:border-cyan-500"
                  />
                </div>

                {/* Headers */}
                <HeadersEditor
                  headers={apiHeaders}
                  onChange={setApiHeaders}
                  title="Cabeçalhos HTTP (Headers Adicionais)"
                />

                {/* Body Template */}
                <div className="space-y-1">
                  <div className="flex items-center justify-between">
                    <label className="text-[10px] text-zinc-400 uppercase font-bold tracking-wider block">
                      Template do Payload JSON
                    </label>
                    <span className="text-[9px] text-zinc-500 font-sans">Tokens: {"{{username}}"}, {"{{password}}"}, {"{{email}}"}</span>
                  </div>
                  <textarea
                    rows={3}
                    value={testTemplate}
                    onChange={(e) => setTestTemplate(e.target.value)}
                    disabled={testMethod === 'GET'}
                    className="w-full bg-[#0A0A0B] border border-zinc-800 rounded-lg p-2.5 text-zinc-100 font-mono text-xs focus:outline-none focus:border-cyan-500 disabled:opacity-30"
                  />
                </div>
              </div>
            )}

            {/* Network Security Options for Intranet & TLS */}
            <div className="flex flex-wrap items-center justify-between gap-4 p-3 bg-[#08080A] rounded-lg border border-zinc-800 text-[11px] font-sans">
              <label className="flex items-center gap-2 cursor-pointer text-zinc-300">
                <input
                  type="checkbox"
                  checked={allowInternalNetwork}
                  onChange={(e) => setAllowInternalNetwork(e.target.checked)}
                  className="rounded border-zinc-700 bg-[#0A0A0B] text-cyan-500 focus:ring-cyan-500 w-3.5 h-3.5"
                />
                <span>Permitir acesso à Intranet / IPs de Rede Privada (10.x, 192.168.x, 172.16.x)</span>
              </label>

              <label className="flex items-center gap-2 cursor-pointer text-zinc-300">
                <input
                  type="checkbox"
                  checked={ldapTlsRejectUnauthorized}
                  onChange={(e) => setLdapTlsRejectUnauthorized(e.target.checked)}
                  className="rounded border-zinc-700 bg-[#0A0A0B] text-cyan-500 focus:ring-cyan-500 w-3.5 h-3.5"
                />
                <span>Exigir Certificado TLS Estrito (Desmarcar para CA interna corporativa)</span>
              </label>
            </div>
            </div>

            {/* Action Buttons: Test Connection & Save */}
            <div className="pt-2 flex flex-wrap items-center justify-between gap-3 border-t border-zinc-800/60">
              <button
                type="button"
                onClick={handleTestConnection}
                disabled={!apiEnabled || isTestingConn}
                className="bg-zinc-900 hover:bg-zinc-800 border border-zinc-700 hover:border-cyan-500 text-cyan-400 font-bold px-4 py-2.5 rounded-lg cursor-pointer transition uppercase text-[11px] tracking-wider flex items-center gap-2 disabled:opacity-50"
              >
                {isTestingConn ? (
                  <>
                    <Loader2 className="w-3.5 h-3.5 animate-spin" />
                    <span>Verificando Conectividade...</span>
                  </>
                ) : (
                  <>
                    <Wifi className="w-3.5 h-3.5" />
                    <span>Testar Conexão com o Provedor</span>
                  </>
                )}
              </button>

              <button
                type="submit"
                className="bg-cyan-950/40 hover:bg-cyan-900/50 border border-cyan-800 hover:border-cyan-400 text-cyan-300 font-bold px-6 py-2.5 rounded-lg cursor-pointer transition uppercase text-[11px] tracking-wider shadow-lg"
              >
                Salvar Configurações de Conexão
              </button>
            </div>
          </form>
        </div>

        {/* SECTION 2: PASSWORD RESET & ACCOUNT LOCKOUT ENGINE */}
        <div className="bg-[#0E0E11] border border-zinc-800/80 rounded-xl p-6 space-y-6 shadow-xl">
          <div className="border-b border-zinc-800/60 pb-4">
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2 text-amber-500 font-mono text-[10px] uppercase tracking-wider font-bold mb-1">
                <KeyRound className="w-3.5 h-3.5" />
                <span>Mecanismo de Resposta a Incidentes</span>
              </div>
              <div className="flex items-center gap-2">
                <span className="text-[10px] font-mono font-bold text-zinc-400">ATIVAR RESET REMOTO:</span>
                <input
                  type="checkbox"
                  checked={resetEnabled}
                  onChange={(e) => handleToggleResetEnabled(e.target.checked)}
                  className="rounded border-zinc-800 bg-[#0A0A0B] text-amber-500 focus:ring-amber-500 w-4 h-4 cursor-pointer"
                />
              </div>
            </div>
            <h2 className="text-base font-extrabold text-white tracking-wide flex items-center gap-2.5">
              <KeyRound className="w-5 h-5 text-amber-500" />
              2. Reset Forçado e Invalidação de Contas Comprometidas (AD / LDAP / IAM / Sistemas Web)
            </h2>
            <p className="text-xs text-zinc-400 mt-1.5 leading-relaxed font-sans">
              Permite que os operadores de segurança acionem imediatamente a invalidação ou troca compulsória de senhas no Active Directory, diretório LDAP, barramento IAM corporativo ou sistemas web com base própria (via perfis por domínio com API REST, SCIM 2.0 ou webhooks de orquestração).
            </p>
          </div>

          {!resetEnabled && (
            <div className="p-3.5 bg-zinc-900/80 border border-zinc-700/80 text-zinc-300 rounded-lg text-xs font-mono flex items-center gap-2.5 animate-fadeIn">
              <AlertCircle className="w-4 h-4 text-amber-400 shrink-0" />
              <span>Mecanismo de Reset Forçado Inativo. Ative a caixa acima para habilitar o comando de reset remoto de senhas na tabela de credenciais.</span>
            </div>
          )}

          {resetSaveStatus && (
            <div className="p-3.5 bg-emerald-950/20 border border-emerald-900/40 text-emerald-400 rounded-lg text-xs font-mono flex items-center gap-2 animate-fadeIn">
              <CheckCircle2 className="w-4 h-4 shrink-0" />
              <span>{resetSaveStatus}</span>
            </div>
          )}

          {resetTestResult && (
            <div className={`p-4 rounded-lg border text-xs font-mono animate-fadeIn ${
              resetTestResult.success
                ? 'bg-emerald-950/30 border-emerald-800/80 text-emerald-300'
                : 'bg-red-950/30 border-red-800/80 text-red-300'
            }`}>
              <div className="flex items-center justify-between mb-1">
                <span className="font-bold flex items-center gap-1.5">
                  {resetTestResult.success ? (
                    <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
                  ) : (
                    <ShieldAlert className="w-4 h-4 text-red-400 shrink-0" />
                  )}
                  {resetTestResult.success ? 'Conexão de Reset Operacional!' : 'Falha no Teste de Reset'}
                </span>
                {resetTestResult.latencyMs !== undefined && (
                  <span className="text-[10px] bg-black/40 px-2 py-0.5 rounded text-zinc-300">
                    {resetTestResult.latencyMs} ms
                  </span>
                )}
              </div>
              <p className="mt-1 leading-relaxed">{resetTestResult.message}</p>
            </div>
          )}

          <form onSubmit={handleSaveResetApi} className="space-y-5 text-xs font-mono">
            <div className={`space-y-5 transition-opacity duration-300 ${resetEnabled ? 'opacity-100' : 'opacity-35 pointer-events-none'}`}>
            <div className="space-y-2">
              <label className="text-[10px] text-zinc-400 uppercase font-black tracking-widest block font-mono">
                Mecanismo de Execução de Reset:
              </label>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <button
                  type="button"
                  onClick={() => setResetProviderType('active_directory')}
                  className={`flex items-start gap-3 p-3 rounded-lg border text-left transition cursor-pointer ${
                    resetProviderType === 'active_directory' || resetProviderType === 'ldap'
                      ? 'bg-amber-950/30 border-amber-600/80 text-amber-200 ring-1 ring-amber-600/50'
                      : 'bg-[#0A0A0B] border-zinc-800 text-zinc-400 hover:border-zinc-700'
                  }`}
                >
                  <Server className="w-4 h-4 mt-0.5 text-amber-400 shrink-0" />
                  <div>
                    <span className="font-bold text-xs block">Active Directory / LDAP Direto</span>
                    <span className="text-[10px] text-zinc-500 block font-sans">Altera os atributos pwdLastSet ou userAccountControl via conexão LDAP segura.</span>
                  </div>
                </button>

                <button
                  type="button"
                  onClick={() => setResetProviderType('custom_api')}
                  className={`flex items-start gap-3 p-3 rounded-lg border text-left transition cursor-pointer ${
                    resetProviderType === 'custom_api'
                      ? 'bg-amber-950/30 border-amber-600/80 text-amber-200 ring-1 ring-amber-600/50'
                      : 'bg-[#0A0A0B] border-zinc-800 text-zinc-400 hover:border-zinc-700'
                  }`}
                >
                  <Globe2 className="w-4 h-4 mt-0.5 text-amber-400 shrink-0" />
                  <div>
                    <span className="font-bold text-xs block">API REST / Barramento IAM</span>
                    <span className="text-[10px] text-zinc-500 block font-sans">Dispara requisição HTTP autenticada para o seu endpoint corporativo de IAM.</span>
                  </div>
                </button>
              </div>
            </div>

            {(resetProviderType === 'active_directory' || resetProviderType === 'ldap') ? (
              <div className="space-y-3 bg-[#08080A] p-4 rounded-xl border border-zinc-800">
                <div className="space-y-1.5">
                  <label className="text-[10px] text-zinc-400 uppercase font-bold tracking-wider block">
                    Ação Executada no Active Directory / LDAP:
                  </label>
                  <select
                    value={ldapResetMode}
                    onChange={(e) => setLdapResetMode(e.target.value as 'pwdLastSet_zero' | 'userAccountControl_disable' | 'modify_password')}
                    className="w-full bg-[#0A0A0B] border border-zinc-800 rounded-lg px-3 py-2 text-xs text-amber-300 focus:outline-none focus:border-amber-500 cursor-pointer"
                  >
                    <option value="pwdLastSet_zero">
                      Forçar Troca de Senha no Próximo Logon (pwdLastSet = 0) - Recomendado AD
                    </option>
                    <option value="userAccountControl_disable">
                      Bloquear/Desabilitar Conta Imediatamente (userAccountControl |= 2)
                    </option>
                  </select>
                </div>
                <p className="text-[10.5px] text-zinc-400 font-sans leading-relaxed">
                  Esta operação utiliza as credenciais da Conta de Serviço administrativa configurada no Painel de Conexão do Active Directory / LDAP para aplicar a alteração no objeto do usuário.
                </p>
              </div>
            ) : (
              <div className="space-y-4 bg-[#08080A] p-4 rounded-xl border border-zinc-800">
                <div className="space-y-1">
                  <label className="text-[10px] text-zinc-400 uppercase font-bold tracking-wider block">
                    URI de Destino / Endpoint URL (Reset IAM)
                  </label>
                  <input
                    type="text"
                    placeholder="Ex: https://iam.empresa.com.br/api/v1/password-reset"
                    value={resetUrl}
                    onChange={(e) => setResetUrl(e.target.value)}
                    className="w-full bg-[#0A0A0B] border border-zinc-800 rounded-lg px-3.5 py-2 text-xs text-zinc-200 focus:outline-none focus:border-amber-500"
                  />
                </div>

                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3.5">
                  <div className="space-y-1">
                    <label className="text-[10px] text-zinc-400 uppercase font-bold tracking-wider block">Método HTTP</label>
                    <select
                      value={resetMethod}
                      onChange={(e) => setResetMethod(e.target.value as HttpResetMethod)}
                      className="w-full bg-[#0A0A0B] border border-zinc-800 rounded-lg px-3 py-2 text-xs text-zinc-300 focus:outline-none focus:border-amber-500 cursor-pointer"
                    >
                      <option value="POST">POST (Envio de Payload / Recomendado)</option>
                      <option value="PUT">PUT (Atualização Completa / REST)</option>
                      <option value="PATCH">PATCH (Atualização Parcial / SCIM 2.0)</option>
                      <option value="GET">GET (Consulta por Query String)</option>
                    </select>
                  </div>

                  <div className="space-y-1">
                    <label className="text-[10px] text-zinc-400 uppercase font-bold tracking-wider block">Condição de Confirmação</label>
                    <select
                      value={resetSuccessCondition}
                      onChange={(e) => setResetSuccessCondition(e.target.value as 'status_code' | 'contains_string' | 'json_property')}
                      className="w-full bg-[#0A0A0B] border border-zinc-800 rounded-lg px-3 py-2 text-xs text-zinc-300 focus:outline-none focus:border-amber-500 cursor-pointer"
                    >
                      <option value="status_code">Código HTTP do Servidor (ex: 200 ou 200,202,204)</option>
                      <option value="contains_string">Resposta do corpo contém string</option>
                      <option value="json_property">Campo lógico do JSON (ex: success=true)</option>
                    </select>
                  </div>
                </div>

                <div className="space-y-1">
                  <label className="text-[10px] text-zinc-400 uppercase font-bold tracking-wider block">Valor Esperado para Sucesso do Reset</label>
                  <input
                    type="text"
                    placeholder="200 ou 200,202,204 ou 2xx"
                    value={resetSuccessValue}
                    onChange={(e) => setResetSuccessValue(e.target.value)}
                    className="w-full bg-[#0A0A0B] border border-zinc-800 rounded-lg px-3.5 py-2 text-xs text-zinc-200 focus:outline-none focus:border-amber-500"
                  />
                </div>

                <HeadersEditor
                  headers={resetHeaders}
                  onChange={setResetHeaders}
                  title="Cabeçalhos HTTP (Reset Headers)"
                />

                <div className="space-y-1">
                  <div className="flex items-center justify-between">
                    <label className="text-[10px] text-zinc-400 uppercase font-bold tracking-wider block">Template do Payload JSON (Reset)</label>
                    <span className="text-[9px] text-zinc-500 font-sans">Tokens: {"{{username}}"}, {"{{email}}"}, {"{{domain}}"}, {"{{url}}"}, {"{{source}}"}</span>
                  </div>
                  <textarea
                    rows={3}
                    value={resetTemplate}
                    onChange={(e) => setResetTemplate(e.target.value)}
                    disabled={resetMethod === 'GET'}
                    className="w-full bg-[#0A0A0B] border border-zinc-800 rounded-lg p-2.5 text-zinc-100 font-mono text-xs focus:outline-none focus:border-amber-500 disabled:opacity-30"
                  />
                </div>
              </div>
            )}

            {/* Per-Domain Profiles for Standalone Web Systems (Non-SSO) */}
            <DomainResetProfilesPanel
              profiles={domainProfiles}
              onChangeProfiles={setDomainProfiles}
              fallbackToDefault={fallbackToDefaultOnNoDomainMatch}
              onChangeFallbackToDefault={setFallbackToDefaultOnNoDomainMatch}
              disabled={!resetEnabled}
              sessionId={sessionId}
            />
            </div>

            <div className="pt-2 flex flex-wrap items-center justify-between gap-3 border-t border-zinc-800/60">
              <button
                type="button"
                onClick={handleTestResetConnection}
                disabled={!resetEnabled || isTestingResetConn}
                className="bg-zinc-900 hover:bg-zinc-800 border border-zinc-700 hover:border-amber-500 text-amber-400 font-bold px-4 py-2.5 rounded-lg cursor-pointer transition uppercase text-[11px] tracking-wider flex items-center gap-2 disabled:opacity-50"
              >
                {isTestingResetConn ? (
                  <>
                    <Loader2 className="w-3.5 h-3.5 animate-spin" />
                    <span>Testando Conexão de Reset...</span>
                  </>
                ) : (
                  <>
                    <KeyRound className="w-3.5 h-3.5" />
                    <span>Testar Conexão de Reset</span>
                  </>
                )}
              </button>

              <button
                type="submit"
                className="bg-amber-950/40 hover:bg-amber-900/50 border border-amber-800 hover:border-amber-400 text-amber-300 font-bold px-6 py-2.5 rounded-lg cursor-pointer transition uppercase text-[11px] tracking-wider shadow-lg"
              >
                Salvar Configurações de Reset
              </button>
            </div>
          </form>
        </div>

        {/* SECTION 3: N8N AUTOMATED INTEGRATION */}
        <div className="bg-[#0E0E11] border border-zinc-800/80 rounded-xl p-6 space-y-6 shadow-xl">
          <div className="border-b border-zinc-800/60 pb-4">
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2 text-emerald-400 font-mono text-[10px] uppercase tracking-wider font-bold mb-1">
                <Layers className="w-3.5 h-3.5 text-emerald-400" />
                <span>Integração Automatizada e Fluxos</span>
              </div>
              <div className="flex items-center gap-2">
                <span className="text-[10px] font-mono font-bold text-zinc-400">ATIVAR SINCRONIZADOR N8N:</span>
                <input
                  type="checkbox"
                  checked={n8nEnabled}
                  onChange={(e) => setN8nEnabled(e.target.checked)}
                  className="rounded border-zinc-800 bg-[#0A0A0B] text-emerald-500 focus:ring-emerald-500 w-4 h-4 cursor-pointer"
                />
              </div>
            </div>
            <h2 className="text-base font-extrabold text-white tracking-wide flex items-center gap-2.5">
              <Layers className="w-5 h-5 text-emerald-500" />
              3. Integração com Automações n8n (Importador Dinâmico de Credenciais Vazadas)
            </h2>
            <p className="text-xs text-zinc-400 mt-1.5 leading-relaxed font-sans">
              Evite o upload manual de arquivos CSV. O n8n importa combolists e logs de stealer de forma ativa (Sieve realizando buscas agendadas) ou passiva (Webhook do Sieve recebendo dados do crawler n8n).
            </p>
          </div>

          {!n8nEnabled && (
            <div className="p-3.5 bg-zinc-900/80 border border-zinc-700/80 text-zinc-300 rounded-lg text-xs font-mono flex items-center gap-2.5 animate-fadeIn">
              <AlertCircle className="w-4 h-4 text-emerald-400 shrink-0" />
              <span>Sincronizador n8n Inativo. Ative a caixa acima para habilitar o agendamento de importações ou o recebimento de push webhooks.</span>
            </div>
          )}

          <div className="grid grid-cols-1 md:grid-cols-2 gap-6 font-sans">
            {/* Outbound Pull */}
            <form onSubmit={handleSaveN8nConfig} className="space-y-4 text-xs font-mono border-r border-zinc-800 pr-0 md:pr-6">
              <div className="text-[11px] font-bold text-zinc-300 font-sans border-b border-zinc-800/60 pb-1 flex items-center gap-1.5">
                <Clock className="w-3.5 h-3.5 text-emerald-400" />
                <span>Modelo Ativo: Busca Agendada do Sieve no n8n (Pull)</span>
              </div>
              
              {n8nSaveStatus && (
                <div role="status" className="p-3 bg-emerald-950/20 border border-emerald-900/40 text-emerald-400 rounded-lg text-xs font-sans animate-fadeIn">
                  {n8nSaveStatus}
                </div>
              )}

              <div className={`space-y-4 transition-opacity duration-300 ${n8nEnabled ? 'opacity-100' : 'opacity-35 pointer-events-none'}`}>
                <div className="space-y-1.5">
                  <label className="text-[10px] text-zinc-500 uppercase font-bold tracking-widest block font-sans">
                    URL de Gatilho / Webhook do n8n
                  </label>
                  <input
                    type="text"
                    placeholder="Ex: https://n8n.suaempresa.com/webhook/leaked-list"
                    value={n8nWebhookUrl}
                    onChange={(e) => setN8nWebhookUrl(e.target.value)}
                    disabled={!n8nEnabled}
                    className="w-full bg-[#0A0A0B] border border-zinc-800 rounded-lg px-3.5 py-2 text-xs text-zinc-200 focus:outline-none focus:border-emerald-500"
                  />
                </div>

                <div className="grid grid-cols-2 gap-3">
                  <div className="space-y-1.5">
                    <label className="text-[10px] text-zinc-500 uppercase font-bold tracking-widest block font-sans">
                      Periodicidade
                    </label>
                    <select
                      value={n8nFetchInterval}
                      onChange={(e) => setN8nFetchInterval(Number(e.target.value))}
                      disabled={!n8nEnabled}
                      className="w-full bg-[#0A0A0B] border border-zinc-800 rounded-lg px-2.5 py-2 text-xs text-zinc-300 focus:outline-none focus:border-emerald-500 cursor-pointer"
                    >
                      <option value={1}>A cada 1 hora</option>
                      <option value={6}>A cada 6 horas (Recomendado)</option>
                      <option value={12}>A cada 12 horas</option>
                      <option value={24}>Diário (A cada 24 horas)</option>
                    </select>
                  </div>

                  <div className="space-y-1.5">
                    <label className="text-[10px] text-zinc-500 uppercase font-bold tracking-widest block font-sans">
                      Token de Autenticação
                    </label>
                    <input
                      type="password"
                      placeholder="Bearer token n8n"
                      value={n8nAuthToken}
                      onChange={(e) => setN8nAuthToken(e.target.value)}
                      disabled={!n8nEnabled}
                      className="w-full bg-[#0A0A0B] border border-zinc-800 rounded-lg px-3 py-2 text-xs text-zinc-200 focus:outline-none focus:border-emerald-500"
                    />
                  </div>
                </div>
              </div>

              <div className="pt-2 flex justify-between items-center gap-3">
                <button
                  type="submit"
                  className="bg-emerald-950/20 hover:bg-emerald-900/30 border border-emerald-800/60 hover:border-emerald-500 text-emerald-400 font-bold px-4 py-2 rounded-lg cursor-pointer transition uppercase text-[10px] tracking-wider"
                >
                  Salvar Agendamento
                </button>

                <button
                  type="button"
                  onClick={handleSyncN8nNow}
                  disabled={!n8nEnabled || n8nSyncLoading || !n8nWebhookUrl}
                  className="bg-zinc-900 hover:bg-zinc-800 border border-zinc-800 text-zinc-300 font-bold px-4 py-2 rounded-lg cursor-pointer transition uppercase text-[10px] tracking-wider flex items-center gap-1.5 disabled:opacity-40"
                >
                  {n8nSyncLoading ? (
                    <RefreshCw className="w-3.5 h-3.5 animate-spin text-emerald-400" />
                  ) : (
                    <RefreshCw className="w-3.5 h-3.5 text-emerald-400" />
                  )}
                  Buscar Agora
                </button>
              </div>

              {/* Status display */}
              <div className="bg-[#08080A] border border-zinc-800 p-3 rounded-lg text-[11px] space-y-1 font-sans">
                <span className="text-[10px] uppercase font-bold text-zinc-500 block">Status do Sincronizador Ativo:</span>
                <div className="flex items-center gap-2">
                  <span className={`w-2 h-2 rounded-full ${
                    n8nLastRunStatus === 'success' ? 'bg-emerald-500 animate-pulse' :
                    n8nLastRunStatus === 'error' ? 'bg-red-500' : 'bg-zinc-600'
                  }`} />
                  <span className="font-mono text-xs font-bold text-zinc-300">
                    {n8nLastRunStatus === 'success' ? 'Sucesso' :
                     n8nLastRunStatus === 'error' ? 'Falha na Execução' : 'Nunca Executado'}
                  </span>
                  {n8nLastRunAt && (
                    <span className="text-[10px] text-zinc-500 ml-auto font-mono">
                      {new Date(n8nLastRunAt).toLocaleString('pt-BR')}
                    </span>
                  )}
                </div>
                {n8nLastRunMessage && (
                  <p className="text-[10.5px] text-zinc-400 leading-snug break-words border-t border-zinc-900 pt-1.5 mt-1.5 font-sans">
                    {n8nLastRunMessage}
                  </p>
                )}
                {n8nSyncStatus && (
                  <p className="text-[10.5px] text-cyan-400 leading-snug break-words border-t border-zinc-900 pt-1.5 mt-1.5 font-mono">
                    {n8nSyncStatus}
                  </p>
                )}
              </div>
            </form>

            {/* Inbound Push */}
            <div className="space-y-4 text-xs font-sans flex flex-col justify-between">
              <div className="space-y-4">
                <div className="text-[11px] font-bold text-zinc-300 border-b border-zinc-800/60 pb-1 flex items-center gap-1.5">
                  <Layers className="w-3.5 h-3.5 text-emerald-400" />
                  <span>Modelo Passivo: n8n enviando dados ao Sieve (Push)</span>
                </div>

                <p className="text-xs text-zinc-400 leading-relaxed">
                  Configure o nó de webhook ou requisição HTTP do n8n para enviar vazamentos diretamente ao Sieve. As credenciais recebidas são processadas instantaneamente pelo motor de conformidade e disponibilizadas para auditoria.
                </p>

                <div className="space-y-1.5 font-mono text-xs">
                  <label className="text-[10px] text-zinc-500 uppercase font-bold tracking-widest block font-sans">
                    Endereço Webhook Ativo no Sieve
                  </label>
                  <div className="flex relative">
                    <input
                      type="text"
                      readOnly
                      value={`${window.location.protocol}//${window.location.host}/api/integration/n8n/webhook`}
                      className="w-full bg-[#0A0A0B] border border-zinc-800 rounded-l-lg px-3 py-2 text-[11px] text-emerald-400 font-mono select-all focus:outline-none"
                    />
                    <button
                      type="button"
                      onClick={handleCopyEndpoint}
                      className="bg-[#141418] border-y border-r border-zinc-800 hover:bg-zinc-800 text-zinc-300 font-bold px-3 py-2 rounded-r-lg font-sans text-[11px] shrink-0 cursor-pointer transition flex items-center gap-1"
                    >
                      {copied ? (
                        <>
                          <Check className="w-3.5 h-3.5 text-emerald-400" />
                          <span>Copiado!</span>
                        </>
                      ) : (
                        <>
                          <Copy className="w-3.5 h-3.5 text-zinc-400" />
                          <span>Copiar</span>
                        </>
                      )}
                    </button>
                  </div>
                </div>

                <div className="bg-[#08080A] border border-zinc-800 p-3 rounded-lg text-[10.5px] space-y-1.5">
                  <span className="text-[10px] font-bold uppercase tracking-wider text-zinc-400 block font-mono">
                    Formatos Aceitos (JSON Array ou CSV delimitado):
                  </span>
                  <pre className="text-zinc-500 font-mono text-[9.5px] bg-[#010102] p-2 rounded select-all border border-zinc-900 leading-snug">
{`[
  {
    "email": "colaborador@suaempresa.com",
    "password": "Senha_Vazada",
    "source": "RedLine_Stealer_Logs"
  }
]`}
                  </pre>
                </div>
              </div>

              <div className="text-[10.5px] border-t border-zinc-800/60 pt-3 flex gap-2 text-zinc-500 leading-snug">
                <AlertCircle className="w-4 h-4 text-cyan-500 shrink-0 mt-0.5" />
                <p>Nenhuma credencial enviada ou recebida é mantida em fila externa. O banco de dados Sieve é atualizado e as rotinas de conformidade são executadas localmente.</p>
              </div>
            </div>
          </div>

          {/* Outbound Exporter for n8n */}
          <div className="border-t border-zinc-800/80 pt-6 mt-6 space-y-4">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 border-b border-zinc-800/60 pb-3">
              <div>
                <h3 className="text-xs font-bold text-white uppercase tracking-wider font-mono flex items-center gap-2">
                  <Download className="w-4 h-4 text-emerald-400" />
                  Modelo Exportador: Disparo Ativo de Dados do Sieve para o n8n
                </h3>
                <p className="text-[11px] text-zinc-400 mt-1 font-sans leading-normal">
                  Exporte o acervo de credenciais processadas pelo Sieve diretamente para automações de resposta a incidentes no n8n (formato nativo n8n items).
                </p>
              </div>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-3 gap-4 items-end">
              <div className="space-y-1.5 md:col-span-1">
                <label className="text-[10px] text-zinc-500 uppercase font-bold tracking-widest block font-sans">
                  Filtro de Exportação
                </label>
                <select
                  value={n8nExportFilter}
                  onChange={(e) => setN8nExportFilter(e.target.value as 'all' | 'corporate' | 'non_compliant')}
                  className="w-full bg-[#0A0A0B] border border-zinc-800 rounded-lg px-3 py-2 text-xs text-zinc-200 focus:outline-none focus:border-emerald-500 cursor-pointer font-mono"
                >
                  <option value="corporate">Apenas Corporativas (Identidades & Domínios Legítimos)</option>
                  <option value="non_compliant">Apenas Inconformes / Críticas (Políticas Violadas)</option>
                  <option value="all">Todas as Credenciais Vazadas</option>
                </select>
              </div>

              <div className="flex flex-wrap gap-3 md:col-span-2">
                <button
                  type="button"
                  onClick={handleExportToN8N}
                  disabled={n8nExportLoading || !n8nWebhookUrl}
                  className="bg-emerald-600 hover:bg-emerald-500 disabled:bg-emerald-950/20 disabled:border-emerald-900/40 disabled:text-emerald-800 text-black font-bold px-4 py-2 rounded-lg cursor-pointer transition uppercase text-[10px] font-mono tracking-wider flex items-center gap-2 shadow-md"
                  title={!n8nWebhookUrl ? "Configure a URL do Webhook do n8n acima" : "Disparar exportação para o Webhook do n8n"}
                >
                  {n8nExportLoading ? (
                    <RefreshCw className="w-3.5 h-3.5 animate-spin text-black" />
                  ) : (
                    <Send className="w-3.5 h-3.5 text-black" />
                  )}
                  <span>Disparar Webhook para n8n</span>
                </button>

                <button
                  type="button"
                  onClick={handleDownloadN8NJson}
                  className="bg-[#141418] hover:bg-zinc-800 border border-zinc-800 text-zinc-200 font-bold px-4 py-2 rounded-lg cursor-pointer transition uppercase text-[10px] font-mono tracking-wider flex items-center gap-2"
                >
                  <Download className="w-3.5 h-3.5 text-emerald-400" />
                  <span>Baixar JSON no Formato n8n</span>
                </button>
              </div>
            </div>

            {n8nExportStatus && (
              <div className={`p-3 rounded-lg border text-xs font-mono animate-fadeIn flex items-center gap-2 ${
                n8nExportStatus.success 
                  ? 'bg-emerald-950/20 border-emerald-900/50 text-emerald-300' 
                  : 'bg-red-950/20 border-red-900/50 text-red-300'
              }`}>
                {n8nExportStatus.success ? <CheckCircle2 className="w-4 h-4 shrink-0 text-emerald-400" /> : <AlertCircle className="w-4 h-4 shrink-0 text-red-400" />}
                <span>{n8nExportStatus.message}</span>
              </div>
            )}
          </div>
        </div>

        {/* ==================================================================== */}
        {/* 4. GENERIC EXTERNAL API INGESTION / DYNAMIC CREDENTIAL DOWNLOAD     */}
        {/* ==================================================================== */}
        <div className="bg-[#0E0E11] border border-zinc-800/80 rounded-xl p-6 space-y-6 shadow-xl">
          <div className="border-b border-zinc-800/60 pb-4">
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2 text-cyan-400 font-mono text-[10px] uppercase tracking-wider font-bold mb-1">
                <CloudDownload className="w-3.5 h-3.5 text-cyan-400" />
                <span>Coleta Contínua e Ingestão de Ameaças • Download Automático</span>
              </div>
              <div className="flex items-center gap-2">
                <span className="text-[10px] font-mono font-bold text-zinc-400 uppercase">ATIVAR COLETA POR API:</span>
                <input
                  type="checkbox"
                  checked={collectorEnabled}
                  onChange={(e) => setCollectorEnabled(e.target.checked)}
                  className="rounded border-zinc-800 bg-[#0A0A0B] text-cyan-500 focus:ring-cyan-500 w-4 h-4 cursor-pointer"
                />
              </div>
            </div>
            <h2 className="text-base font-extrabold text-white tracking-wide flex items-center gap-2.5">
              <CloudDownload className="w-5 h-5 text-cyan-500" />
              4. Coleta Automática via API Externa (Download Dinâmico de Credenciais)
            </h2>
            <p className="text-xs text-zinc-400 mt-1.5 leading-relaxed font-sans">
              Configure uma integração genérica com API REST para que o Sieve possa se comunicar e baixar automaticamente credenciais vazadas ou feeds de CTI diretamente para o banco de dados.
            </p>
          </div>

          {!collectorEnabled && (
            <div className="p-3.5 bg-zinc-900/80 border border-zinc-700/80 text-zinc-300 rounded-lg text-xs font-mono flex items-center gap-2.5 animate-fadeIn">
              <AlertCircle className="w-4 h-4 text-cyan-400 shrink-0" />
              <span>Módulo de Coleta Automática por API Inativo. Ative a caixa acima para habilitar o download programado e a sincronização em tempo real de credenciais via API.</span>
            </div>
          )}

          <div className="space-y-4">
            <div className={`space-y-4 transition-opacity duration-300 ${collectorEnabled ? 'opacity-100' : 'opacity-35 pointer-events-none'}`}>
              {/* URL Endpoint and Method */}
              <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
                <div className="md:col-span-3 space-y-1.5">
                  <label className="text-[11px] font-mono text-zinc-400 block uppercase font-bold">
                    Endpoint URL da API (Download / Coleta)
                  </label>
                  <input
                    type="text"
                    value={collectorUrl}
                    onChange={(e) => setCollectorUrl(e.target.value)}
                    placeholder="https://api.threat-intelligence.com/v1/credentials/feed"
                    className="w-full bg-[#0A0A0B] border border-zinc-800 focus:border-cyan-500 rounded-lg p-2.5 text-xs text-zinc-200 placeholder-zinc-600 focus:outline-none font-mono transition"
                  />
                </div>

                <div className="space-y-1.5">
                  <label className="text-[11px] font-mono text-zinc-400 block uppercase font-bold">
                    Método HTTP
                  </label>
                  <select
                    value={collectorMethod}
                    onChange={(e) => setCollectorMethod(e.target.value as 'GET' | 'POST')}
                    className="w-full bg-[#0A0A0B] border border-zinc-800 focus:border-cyan-500 rounded-lg p-2.5 text-xs text-zinc-200 focus:outline-none font-mono transition"
                  >
                    <option value="GET">GET (Padrão)</option>
                    <option value="POST">POST</option>
                  </select>
                </div>
              </div>

              {/* Interval and JSON Path */}
              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                <div className="space-y-1.5">
                  <label className="text-[11px] font-mono text-zinc-400 block uppercase font-bold">
                    Intervalo de Download Automático
                  </label>
                  <select
                    value={collectorInterval}
                    onChange={(e) => setCollectorInterval(Number(e.target.value))}
                    className="w-full bg-[#0A0A0B] border border-zinc-800 focus:border-cyan-500 rounded-lg p-2.5 text-xs text-zinc-200 focus:outline-none font-mono transition"
                  >
                    <option value={15}>A cada 15 minutos</option>
                    <option value={30}>A cada 30 minutos</option>
                    <option value={60}>A cada 1 hora</option>
                    <option value={180}>A cada 3 horas</option>
                    <option value={360}>A cada 6 horas</option>
                    <option value={720}>A cada 12 horas</option>
                    <option value={1440}>A cada 24 horas (Diário)</option>
                  </select>
                  <p className="text-[10px] text-zinc-500 font-mono">
                    Frequência com que o worker do Sieve consulta a API externa em segundo plano.
                  </p>
                </div>

                <div className="space-y-1.5">
                  <label className="text-[11px] font-mono text-zinc-400 block uppercase font-bold">
                    Caminho do Array no JSON (JSON Path)
                  </label>
                  <input
                    type="text"
                    value={collectorJsonPath}
                    onChange={(e) => setCollectorJsonPath(e.target.value)}
                    placeholder="ex: data.credentials ou items ou results (opcional)"
                    className="w-full bg-[#0A0A0B] border border-zinc-800 focus:border-cyan-500 rounded-lg p-2.5 text-xs text-zinc-200 placeholder-zinc-600 focus:outline-none font-mono transition"
                  />
                  <p className="text-[10px] text-zinc-500 font-mono">
                    Deixe vazio para detecção automática ou se a resposta for um array direto.
                  </p>
                </div>
              </div>

              {/* Custom Headers */}
              <div className="space-y-1.5">
                <label className="text-[11px] font-mono text-zinc-400 block uppercase font-bold">
                  Cabeçalhos HTTP Personalizados (JSON)
                </label>
                <textarea
                  value={collectorHeaders}
                  onChange={(e) => setCollectorHeaders(e.target.value)}
                  rows={3}
                  placeholder='{\n  "Authorization": "Bearer SEU_TOKEN_AQUI",\n  "X-Api-Key": "CHAVE_SECRETA"\n}'
                  className="w-full bg-[#0A0A0B] border border-zinc-800 focus:border-cyan-500 rounded-lg p-2.5 text-xs text-zinc-200 placeholder-zinc-600 focus:outline-none font-mono transition resize-y"
                />
                <p className="text-[10px] text-zinc-500 font-mono">
                  Autentique suas chamadas incluindo tokens Bearer, chaves X-Api-Key ou parâmetros de cabeçalho.
                </p>
              </div>

              {/* Optional Body for POST */}
              {collectorMethod === 'POST' && (
                <div className="space-y-1.5">
                  <label className="text-[11px] font-mono text-zinc-400 block uppercase font-bold">
                    Corpo da Requisição POST (Payload JSON)
                  </label>
                  <textarea
                    value={collectorBodyTemplate}
                    onChange={(e) => setCollectorBodyTemplate(e.target.value)}
                    rows={3}
                    placeholder='{\n  "query": "leaks",\n  "limit": 500\n}'
                    className="w-full bg-[#0A0A0B] border border-zinc-800 focus:border-cyan-500 rounded-lg p-2.5 text-xs text-zinc-200 placeholder-zinc-600 focus:outline-none font-mono transition resize-y"
                  />
                </div>
              )}
            </div>

            {/* Status and Diagnostics */}
            <div className="bg-[#0A0A0B] border border-zinc-800/80 rounded-lg p-4 space-y-2">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="text-[10.5px] font-mono text-zinc-400 uppercase font-bold flex items-center gap-1.5">
                  <Activity className="w-3.5 h-3.5 text-cyan-400" />
                  Status da Última Coleta Automática:
                </span>
                <span className={`text-[10.5px] font-mono px-2 py-0.5 rounded font-bold uppercase ${
                  collectorLastRunStatus === 'success' 
                    ? 'bg-emerald-950/40 text-emerald-400 border border-emerald-800'
                    : collectorLastRunStatus === 'error'
                    ? 'bg-rose-950/40 text-rose-400 border border-rose-800'
                    : 'bg-zinc-800 text-zinc-400'
                }`}>
                  {collectorLastRunStatus === 'success' ? 'Sucesso' : collectorLastRunStatus === 'error' ? 'Erro' : 'Aguardando Execução'}
                </span>
              </div>

              {collectorLastRunAt && (
                <p className="text-[11px] font-mono text-zinc-500">
                  Última execução: <span className="text-zinc-300">{new Date(collectorLastRunAt).toLocaleString('pt-BR')}</span>
                </p>
              )}

              {collectorLastRunMessage && (
                <p className={`text-xs font-mono ${collectorLastRunStatus === 'error' ? 'text-rose-400' : 'text-zinc-300'}`}>
                  {collectorLastRunMessage}
                </p>
              )}
            </div>

            {/* Execution / Save feedback */}
            {collectorSaveStatus && (
              <div className="p-3 bg-cyan-950/20 border border-cyan-800 text-cyan-300 rounded-lg text-xs font-mono animate-fadeIn flex items-center gap-2">
                <CheckCircle2 className="w-4 h-4 shrink-0 text-cyan-400" />
                <span>{collectorSaveStatus}</span>
              </div>
            )}

            {collectorSyncResult && (
              <div className={`p-3 rounded-lg border text-xs font-mono animate-fadeIn flex items-center gap-2 ${
                collectorSyncResult.success
                  ? 'bg-emerald-950/20 border-emerald-900/50 text-emerald-300'
                  : 'bg-rose-950/20 border-rose-900/50 text-rose-300'
              }`}>
                {collectorSyncResult.success ? (
                  <CheckCircle2 className="w-4 h-4 shrink-0 text-emerald-400" />
                ) : (
                  <AlertCircle className="w-4 h-4 shrink-0 text-rose-400" />
                )}
                <span>{collectorSyncResult.message}</span>
              </div>
            )}

            {/* Action Buttons */}
            <div className="pt-2 flex flex-wrap items-center justify-between gap-3 border-t border-zinc-800/60">
              <button
                type="button"
                onClick={handleTriggerCollectorSync}
                disabled={!collectorEnabled || isSyncingCollector || !collectorUrl.trim()}
                className="bg-zinc-900 hover:bg-zinc-800 border border-zinc-700 hover:border-cyan-500 text-cyan-400 font-bold px-4 py-2.5 rounded-lg cursor-pointer transition uppercase text-[11px] tracking-wider flex items-center gap-2 disabled:opacity-50"
                title={!collectorUrl.trim() ? "Insira a URL da API acima para testar" : "Disparar download imediato de credenciais"}
              >
                {isSyncingCollector ? (
                  <>
                    <Loader2 className="w-3.5 h-3.5 animate-spin text-cyan-400" />
                    <span>Conectando e Baixando...</span>
                  </>
                ) : (
                  <>
                    <CloudDownload className="w-3.5 h-3.5 text-cyan-400" />
                    <span>Testar Conexão e Baixar Agora</span>
                  </>
                )}
              </button>

              <button
                type="button"
                onClick={handleSaveCollectorConfig}
                disabled={isSavingCollector}
                className="bg-cyan-950/40 hover:bg-cyan-900/50 border border-cyan-800 hover:border-cyan-400 text-cyan-300 font-bold px-6 py-2.5 rounded-lg cursor-pointer transition uppercase text-[11px] tracking-wider shadow-lg disabled:opacity-50"
              >
                {isSavingCollector ? 'Salvando...' : 'Salvar Configurações da API'}
              </button>
            </div>
          </div>
        </div>

      </div>

      {/* RIGHT: ARCHITECTURE & PRODUCTION SECURITY GUIDE (1/3 width) */}
      <div className="bg-[#0E0E11] border border-zinc-800/80 rounded-xl p-6 flex flex-col justify-between space-y-6 lg:col-span-1 shadow-xl">
        <div className="space-y-6">
          <div className="border-b border-zinc-800/60 pb-3">
            <span className="text-[10px] font-mono text-cyan-400 uppercase tracking-widest font-bold block mb-1">
              Topologia de Produção
            </span>
            <h3 className="text-xs font-mono uppercase tracking-widest font-bold text-zinc-200 flex items-center gap-2">
              <ShieldCheck className="w-5 h-5 text-cyan-400" />
              Guia de Integrações Corporativas
            </h3>
          </div>

          <div className="space-y-4 text-xs text-zinc-400 leading-relaxed font-sans">
            <div className="space-y-1.5 p-3.5 bg-[#0A0A0B] border border-cyan-950/40 rounded-lg">
              <p className="font-bold text-cyan-400 flex items-center gap-1.5 text-xs">
                <Server className="w-4 h-4 text-cyan-500 shrink-0" />
                Active Directory & LDAPS (Porta 636)
              </p>
              <p className="text-[11px] leading-relaxed text-zinc-400">
                Para conexão com o Windows Server Active Directory ou OpenLDAP em produção, recomenda-se utilizar <span className="text-cyan-300 font-mono">ldaps://</span> com criptografia TLS sobre a porta 636. Caso a corporação use CA própria interna, desmarque a exigência estrita de CA pública.
              </p>
            </div>

            <div className="space-y-1.5 p-3.5 bg-[#0A0A0B] border border-sky-950/30 rounded-lg">
              <p className="font-bold text-sky-400 flex items-center gap-1.5 text-xs">
                <Cloud className="w-4 h-4 text-sky-500 shrink-0" />
                Microsoft Entra ID (Azure AD)
              </p>
              <p className="text-[11px] leading-relaxed text-zinc-400">
                Utiliza o fluxo padrão OAuth 2.0 da Microsoft para verificar se a credencial corporativa do Office 365 / Entra ID permanece com a mesma senha ativa. Detecta contas ativas mesmo sob exigência de MFA.
              </p>
            </div>

            <div className="space-y-1.5 p-3.5 bg-[#0A0A0B] border border-amber-950/30 rounded-lg">
              <p className="font-bold text-amber-500 flex items-center gap-1.5 text-xs">
                <KeyRound className="w-4 h-4 text-amber-500 shrink-0" />
                Reset Forçado de Senha
              </p>
              <p className="text-[11px] leading-relaxed text-zinc-400">
                Ao identificar uma credencial ativa, o operador pode disparar o reset em lote. No Active Directory, o Sieve grava <span className="text-amber-400 font-mono">pwdLastSet = 0</span>, obrigando a alteração imediata da senha no próximo logon do colaborador.
              </p>
            </div>

            <div className="space-y-1.5 p-3.5 bg-[#0A0A0B] border border-cyan-950/40 rounded-lg">
              <p className="font-bold text-cyan-400 flex items-center gap-1.5 text-xs">
                <CloudDownload className="w-4 h-4 text-cyan-400 shrink-0" />
                Download Dinâmico via API Externa
              </p>
              <p className="text-[11px] leading-relaxed text-zinc-400">
                Conecte feeds de CTI, repositórios de threat intel ou microsserviços via REST. O Sieve suporta respostas JSON (com extração por JSON Path ou array raiz) e arquivos CSV delimitados, populando credenciais, hashes, notas CTI e metadados de stealers com normalização em tempo real.
              </p>
            </div>
          </div>

          <div className="p-4 bg-[#0A0A0B] border border-zinc-800 rounded-lg text-[10.5px] font-mono text-zinc-400 leading-relaxed space-y-1.5">
            <span className="text-[9px] font-bold text-amber-400 uppercase block tracking-wider">
              Princípio do Menor Privilégio:
            </span>
            <p>
              A conta de serviço (Bind DN) necessita apenas de permissão de leitura sobre o escopo de usuários para validação. Para efetuar resets, adicione o direito de <span className="text-zinc-200">Reset Password</span> na OU desejada.
            </p>
          </div>
        </div>

        <div className="bg-[#141418] border border-zinc-800 rounded-lg p-3.5 text-[11px] text-zinc-400 font-mono text-center flex items-center justify-center gap-2">
          <ShieldCheck className="w-4 h-4 text-emerald-400 shrink-0" />
          <span>Comunicação segura com TLS ponta a ponta e auditoria local.</span>
        </div>
      </div>

    </div>
  );
}
