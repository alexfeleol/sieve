import { useState, useEffect, useMemo, useRef, lazy, Suspense } from 'react';
import { 
  Shield, Key, ClipboardList, Zap, Settings, Loader2,
  Server, RefreshCw, Radio, LogOut, User as UserIcon, AlertCircle, X,
  HardDrive, Database, Trash2
} from 'lucide-react';
import { motion, AnimatePresence } from 'motion/react';
import { Credential, ComplianceRule, ApiTesterConfig, ResetApiConfig, WebhookConfig, User, DashboardStats, IrrelevantRule } from './types';

import { ErrorBoundary } from './components/ErrorBoundary';
import Login from './components/Login';

const Dashboard = lazy(() => import('./components/Dashboard'));
const CredentialsTable = lazy(() => import('./components/CredentialsTable'));
const RulesConfig = lazy(() => import('./components/RulesConfig'));
const TesterSetup = lazy(() => import('./components/TesterSetup'));
const SettingsPage = lazy(() => import('./components/SettingsPage'));
const UserProfile = lazy(() => import('./components/UserProfile'));

import {
  INITIAL_OFFLINE_RULES,
  loadOfflineCredentials,
  loadOfflineCredentialsAsync,
  saveOfflineCredentials,
  clearCredentialsInIdb,
  clearAllLocalSieveData,
  loadOfflineRules,
  saveOfflineRules,
  loadOfflineIrrelevantRules,
  saveOfflineIrrelevantRules,
  loadOfflineApiConfig,
  saveOfflineApiConfig,
  loadOfflineResetApiConfig,
  saveOfflineResetApiConfig,
  loadOfflineWebhookConfig,
  saveOfflineWebhookConfig,
  loadOfflineOrgDomains,
  saveOfflineOrgDomains,
  loadOfflineStats,
  saveOfflineStats,
  saveOfflineUser,
  calculateStatsOffline,
  evaluateCredentialOffline
} from './lib/offlineStorage';
import { normalizeDate } from './lib/dateUtils';
import { isStaticMode, STATIC_LOCAL_USER } from './lib/runtimeMode';
import { buildDemoCredentials, DEMO_ORG_DOMAINS } from './lib/demoDataset';
import { calculateDashboardStatsAsync } from './lib/statsWorkerClient';

const SERVER_PAGE_SIZE = 2000;

export default function App() {
  // Theme State
  const [theme, setTheme] = useState<'dark' | 'light'>(() => {
    return (localStorage.getItem('sieve_theme') as 'dark' | 'light') || 'dark';
  });

  useEffect(() => {
    const root = window.document.documentElement;
    if (theme === 'light') {
      root.classList.add('theme-light');
      root.classList.remove('dark');
    } else {
      root.classList.remove('theme-light');
      root.classList.add('dark');
    }
    localStorage.setItem('sieve_theme', theme);
  }, [theme]);

  const staticMode = isStaticMode();

  const [activeTab, setActiveTab] = useState<string>('dashboard');
  const [sessionId, setSessionId] = useState<string>(() => {
    if (staticMode) return '';
    try {
      return localStorage.getItem('sieve_sess_id') || '';
    } catch {
      return '';
    }
  });
  
  // Authenticated administrator profile state (in static mode, boots directly into isolated browser session)
  const [currentUser, setCurrentUser] = useState<User | null>(() => (staticMode ? STATIC_LOCAL_USER : null));

  const [authChecking, setAuthChecking] = useState<boolean>(() => !staticMode);
  const [showStaticBanner, setShowStaticBanner] = useState<boolean>(true);

  // Core audit dataset states - Initialized once from Local Storage without duplicate JSON parses
  const [credentials, setCredentials] = useState<Credential[]>(() => loadOfflineCredentials());
  const [organizationDomains, setOrganizationDomains] = useState<string[]>(() => loadOfflineOrgDomains());
  const [rules, setRules] = useState<ComplianceRule[]>(() => loadOfflineRules());
  const [irrelevantRules, setIrrelevantRules] = useState<IrrelevantRule[]>(() => loadOfflineIrrelevantRules());
  const [apiConfig, setApiConfig] = useState<ApiTesterConfig>(() => loadOfflineApiConfig());
  const [resetApiConfig, setResetApiConfig] = useState<ResetApiConfig>(() => loadOfflineResetApiConfig());
  const [webhookConfig, setWebhookConfig] = useState<WebhookConfig>(() => loadOfflineWebhookConfig());
  const [stats, setStats] = useState<DashboardStats>(() => {
    const s = loadOfflineStats();
    if (s) return s;
    return calculateStatsOffline(credentials, rules, organizationDomains);
  });

  // Server-side pagination state for large self-hosted datasets (> SERVER_PAGE_SIZE)
  const [serverPagination, setServerPagination] = useState<{
    total: number;
    page: number;
    limit: number;
    loading: boolean;
  }>({ total: 0, page: 1, limit: SERVER_PAGE_SIZE, loading: false });

  // Status triggers
  const [isSyncing, setIsSyncing] = useState<boolean>(false);
  const [isTesting, setIsTesting] = useState<boolean>(false);
  const [testProgress, setTestProgress] = useState<{current: number; total: number} | null>(null);
  const [actionNotice, setActionNotice] = useState<{ type: 'error' | 'warning'; message: string } | null>(null);
  const syncControllerRef = useRef<AbortController | null>(null);
  const serverPageControllerRef = useRef<AbortController | null>(null);
  const statsCalcSeqRef = useRef<number>(0);

  // Offloads stats computation to a Web Worker in Static Browser Mode to avoid blocking the UI thread
  const computeAndSaveStats = (
    creds: Credential[],
    activeRules: ComplianceRule[],
    activeDomains: string[]
  ) => {
    const seq = ++statsCalcSeqRef.current;
    if (staticMode) {
      void calculateDashboardStatsAsync(creds, activeRules, activeDomains).then((computed) => {
        if (seq !== statsCalcSeqRef.current) return;
        setStats(computed);
        saveOfflineStats(computed);
      });
      return;
    }
    const computed = calculateStatsOffline(creds, activeRules, activeDomains);
    setStats(computed);
    saveOfflineStats(computed);
  };

  // ----------------------------------------------------------------------------
  // PERSISTENCE & INITIALIZATION HANDLER
  // ----------------------------------------------------------------------------
  useEffect(() => {
    let isCancelled = false;

    // Watchdog timer: authChecking terminates within 6500ms max (matches 6s fetch timeout)
    const watchdog = setTimeout(() => {
      if (!isCancelled) {
        setAuthChecking(false);
      }
    }, 6500);

    // Strip any accidental legacy ?session= query param from URL without trusting it
    try {
      const params = new URLSearchParams(window.location.search);
      if (params.has('session')) {
        params.delete('session');
        const nextUrl = params.toString()
          ? `${window.location.pathname}?${params.toString()}`
          : window.location.pathname;
        window.history.replaceState({}, document.title, nextUrl);
      }
    } catch {
      // Ignore URL history errors in restricted frames
    }

    // Asynchronously hydrate cached dataset from IndexedDB if memory state is empty
    loadOfflineCredentialsAsync().then((cached) => {
      if (isCancelled || !Array.isArray(cached) || cached.length === 0) return;
      if (credentials.length === 0) {
        setCredentials(cached);
        const calculatedStats = calculateStatsOffline(cached, rules, organizationDomains);
        setStats(calculatedStats);
        saveOfflineStats(calculatedStats);
      }
    });

    if (staticMode) {
      clearTimeout(watchdog);
      setAuthChecking(false);
      return () => {
        isCancelled = true;
        clearTimeout(watchdog);
      };
    }

    const tokenToVerify = localStorage.getItem('sieve_sess_id') || '';

    const abortCtrl = new AbortController();
    const fetchTimer = setTimeout(() => abortCtrl.abort(), 6000);

    // Verify session authenticity with backend (HttpOnly cookie or Bearer token; fail closed)
    fetch('/api/auth/me', {
      credentials: 'include',
      headers: tokenToVerify ? { Authorization: `Bearer ${tokenToVerify}` } : undefined,
      signal: abortCtrl.signal
    })
      .then(async (res) => {
        clearTimeout(fetchTimer);
        if (isCancelled) return;

        if (res.ok) {
          const data = await res.json().catch(() => null);
          if (data && data.user) {
            setCurrentUser(data.user);
            setSessionId(tokenToVerify);
            if (tokenToVerify) {
              localStorage.setItem('sieve_sess_id', tokenToVerify);
            }
            localStorage.setItem('sieve_user', JSON.stringify(data.user));
            loadApplicationState(tokenToVerify);
          } else {
            localStorage.removeItem('sieve_sess_id');
            localStorage.removeItem('sieve_user');
            setSessionId('');
            setCurrentUser(null);
          }
        } else {
          localStorage.removeItem('sieve_sess_id');
          localStorage.removeItem('sieve_user');
          setSessionId('');
          setCurrentUser(null);
        }
      })
      .catch(() => {
        if (isCancelled) return;
        // Fail closed: do not trust unverified localStorage profile when backend verification fails
        localStorage.removeItem('sieve_sess_id');
        localStorage.removeItem('sieve_user');
        setSessionId('');
        setCurrentUser(null);
      })
      .finally(() => {
        clearTimeout(watchdog);
        clearTimeout(fetchTimer);
        if (!isCancelled) {
          setAuthChecking(false);
        }
      });

    return () => {
      isCancelled = true;
      clearTimeout(watchdog);
      clearTimeout(fetchTimer);
      abortCtrl.abort();
      syncControllerRef.current?.abort();
    };
  }, []);

  const handleLoginSuccess = (newSessionId: string, user: User) => {
    setSessionId(newSessionId);
    setCurrentUser(user);
    setActionNotice(null);
    if (newSessionId) {
      localStorage.setItem('sieve_sess_id', newSessionId);
    } else {
      localStorage.removeItem('sieve_sess_id');
    }
    localStorage.setItem('sieve_user', JSON.stringify(user));
    loadApplicationState(newSessionId);
  };

  const handleLogout = async () => {
    if (staticMode) {
      await clearAllLocalSieveData(false);
      const resetRules = INITIAL_OFFLINE_RULES.map(r => ({ ...r, enabled: false }));
      setCredentials([]);
      setOrganizationDomains([]);
      setRules(resetRules);
      setIrrelevantRules([]);
      const emptyStats = calculateStatsOffline([], resetRules, []);
      setStats(emptyStats);
      setActionNotice(null);
      return;
    }

    try {
      await fetch('/api/auth/logout', {
        method: 'POST',
        credentials: 'include',
        headers: sessionId ? { Authorization: `Bearer ${sessionId}` } : undefined
      });
    } catch {
      // Ignore network errors on logout
    } finally {
      syncControllerRef.current?.abort();
      await clearAllLocalSieveData(false);
      setCredentials([]);
      setSessionId('');
      setCurrentUser(null);
      setActionNotice(null);
    }
  };

  const handleLoadDemoData = () => {
    const hasEnabledRule = rules.some((r) => r.enabled);
    const demoRules = hasEnabledRule
      ? rules
      : (rules.length > 0 ? rules : INITIAL_OFFLINE_RULES).map((r) => ({ ...r, enabled: true }));
    const demoCreds = buildDemoCredentials(demoRules);
    const mergedDomains = Array.from(new Set([...organizationDomains, ...DEMO_ORG_DOMAINS]));

    if (!hasEnabledRule) {
      setRules(demoRules);
      saveOfflineRules(demoRules);
    }
    setCredentials(demoCreds);
    saveOfflineCredentials(demoCreds);
    setOrganizationDomains(mergedDomains);
    saveOfflineOrgDomains(mergedDomains);

    computeAndSaveStats(demoCreds, demoRules, mergedDomains);
    setActionNotice(null);
  };

  const handleServerQueryChange = async (params: {
    page: number;
    limit: number;
    search: string;
    source: string;
    status: string;
    compliance: string;
  }) => {
    if (staticMode) return;
    serverPageControllerRef.current?.abort();
    const controller = new AbortController();
    serverPageControllerRef.current = controller;
    setServerPagination((prev) => ({ ...prev, loading: true }));

    try {
      const effectiveToken = sessionId || localStorage.getItem('sieve_sess_id') || '';
      const qs = new URLSearchParams();
      qs.set('page', String(Math.max(1, params.page)));
      qs.set('limit', String(Math.min(SERVER_PAGE_SIZE, Math.max(1, params.limit))));
      if (params.search.trim()) qs.set('search', params.search.trim());
      if (params.source) qs.set('source', params.source);
      if (params.status) qs.set('status', params.status);
      if (params.compliance) qs.set('compliance', params.compliance);

      const res = await fetch(`/api/credentials?${qs.toString()}`, {
        headers: effectiveToken ? { Authorization: `Bearer ${effectiveToken}` } : {},
        signal: controller.signal,
      });
      if (!res.ok || controller.signal.aborted) return;
      const d = await res.json().catch(() => null);
      if (d && Array.isArray(d.credentials)) {
        setCredentials(d.credentials);
        const nextTotal = typeof d.total === 'number' ? d.total : d.credentials.length;
        const nextPage = typeof d.page === 'number' ? d.page : params.page;
        const nextLimit = typeof d.limit === 'number' ? d.limit : params.limit;
        setServerPagination({ total: nextTotal, page: nextPage, limit: nextLimit, loading: false });
      }
    } catch {
      // Ignore aborted or transient fetch errors
    } finally {
      if (!controller.signal.aborted) {
        setServerPagination((prev) => ({ ...prev, loading: false }));
      }
    }
  };

  // ----------------------------------------------------------------------------
  // CENTRAL DATA-SYNC DRIVER (Local Storage First with Optional API Synchronization)
  // ----------------------------------------------------------------------------
  const loadApplicationState = async (token = sessionId, force = false) => {
    if (staticMode) {
      const localCreds = await loadOfflineCredentialsAsync();
      const localRules = loadOfflineRules();
      const localIrr = loadOfflineIrrelevantRules();
      const localDomains = loadOfflineOrgDomains();
      setCredentials(localCreds);
      setRules(localRules);
      setIrrelevantRules(localIrr);
      setOrganizationDomains(localDomains);
      computeAndSaveStats(localCreds, localRules, localDomains);
      return;
    }

    if (isSyncing && !force) return;
    setIsSyncing(true);

    // Watchdog timer to ensure syncing never hangs indefinitely
    const watchdogTimer = setTimeout(() => {
      setIsSyncing(false);
    }, 8500);

    try {
      const headers: Record<string, string> = {};
      if (token) {
        headers['Authorization'] = `Bearer ${token}`;
      }

      syncControllerRef.current?.abort();
      const controller = new AbortController();
      syncControllerRef.current = controller;
      const abortTimer = setTimeout(() => controller.abort(), 8000);

      const fetchWithTimeout = (url: string) =>
        fetch(url, { headers, signal: controller.signal }).catch(() => null);

      const [credsRes, rulesRes, apiRes, webRes, statsRes, resetRes, irrelevantRes] = await Promise.all([
        fetchWithTimeout(`/api/credentials?page=1&limit=${SERVER_PAGE_SIZE}`),
        fetchWithTimeout('/api/rules'),
        fetchWithTimeout('/api/tester/config'),
        fetchWithTimeout('/api/webhook/config'),
        fetchWithTimeout('/api/tester/stats'),
        fetchWithTimeout('/api/tester/reset-config'),
        fetchWithTimeout('/api/irrelevant-rules')
      ]);

      clearTimeout(abortTimer);
      if (controller.signal.aborted) return;

      let currentCreds = credentials;
      const cachedLocalCreds = (currentCreds && currentCreds.length > 0)
        ? currentCreds
        : await loadOfflineCredentialsAsync();

      let currentRules = rules;
      let currentDomains = organizationDomains;

      if (credsRes && credsRes.ok) {
        const d = await credsRes.json().catch(() => null);
        if (d && Array.isArray(d.credentials)) {
          currentCreds = d.credentials;
          setCredentials(currentCreds);
          saveOfflineCredentials(currentCreds);
          const serverTotal = typeof d.total === 'number' ? d.total : currentCreds.length;
          const serverPage = typeof d.page === 'number' ? d.page : 1;
          const serverLimit = typeof d.limit === 'number' ? d.limit : SERVER_PAGE_SIZE;
          setServerPagination({
            total: serverTotal,
            page: serverPage,
            limit: serverLimit,
            loading: false,
          });
        }
        if (d && Array.isArray(d.organizationDomains)) {
          currentDomains = d.organizationDomains.filter(Boolean);
          setOrganizationDomains(currentDomains);
          saveOfflineOrgDomains(currentDomains);
        }
      } else if (cachedLocalCreds.length > 0) {
        currentCreds = cachedLocalCreds;
        setCredentials(currentCreds);
        saveOfflineCredentials(currentCreds);
      }

      if (rulesRes && rulesRes.ok) {
        const d = await rulesRes.json().catch(() => null);
        if (d && Array.isArray(d.rules)) {
          const loadedRules = (d.rules.length > 0)
            ? d.rules
            : INITIAL_OFFLINE_RULES.map(r => ({ ...r, enabled: false }));
          currentRules = loadedRules;
          setRules(currentRules);
          saveOfflineRules(currentRules);
        }
      }

      if (irrelevantRes && irrelevantRes.ok) {
        const d = await irrelevantRes.json().catch(() => null);
        if (d && Array.isArray(d.irrelevantRules)) {
          setIrrelevantRules(d.irrelevantRules);
          saveOfflineIrrelevantRules(d.irrelevantRules);
        }
      }

      if (apiRes && apiRes.ok) {
        const d = await apiRes.json().catch(() => null);
        if (d && d.apiConfig) {
          const cfg = { ...d.apiConfig };
          if (cfg.url === "MOCK_INTERNAL_TESTER") cfg.url = "";
          if (cfg.enabled === undefined) cfg.enabled = false;
          setApiConfig(cfg);
          saveOfflineApiConfig(cfg);
        }
      }

      if (resetRes && resetRes.ok) {
        const d = await resetRes.json().catch(() => null);
        if (d && d.resetApiConfig) {
          const rcfg = { ...d.resetApiConfig };
          if (rcfg.url === "MOCK_PASSWORD_RESET_API") rcfg.url = "";
          setResetApiConfig(rcfg);
          saveOfflineResetApiConfig(rcfg);
        }
      }

      if (webRes && webRes.ok) {
        const d = await webRes.json().catch(() => null);
        if (d && d.webhookConfig) {
          setWebhookConfig(d.webhookConfig);
          saveOfflineWebhookConfig(d.webhookConfig);
        }
      }

      if (statsRes && statsRes.ok) {
        const d = await statsRes.json().catch(() => null);
        if (d && d.stats && typeof d.stats.totalCount === 'number' && (d.stats.totalCount > 0 || currentCreds.length === 0)) {
          setStats(d.stats);
          saveOfflineStats(d.stats);
        } else {
          const computed = calculateStatsOffline(currentCreds, currentRules, currentDomains);
          setStats(computed);
          saveOfflineStats(computed);
        }
      } else {
        const computed = calculateStatsOffline(currentCreds, currentRules, currentDomains);
        setStats(computed);
        saveOfflineStats(computed);
      }
    } catch (e) {
      console.error('Core appstate fetch failure:', e);
      alert('Falha ao sincronizar o estado da aplicação.');
      const computed = calculateStatsOffline(credentials, rules, organizationDomains);
      setStats(computed);
      saveOfflineStats(computed);
    } finally {
      clearTimeout(watchdogTimer);
      setIsSyncing(false);
    }
  };

  // Guarantee stats is always synchronized whenever credentials exist
  useEffect(() => {
    if (credentials.length > 0 && (!stats || stats.totalCount === 0 || stats.totalCount < credentials.length)) {
      const computed = calculateStatsOffline(credentials, rules, organizationDomains);
      setStats(computed);
      saveOfflineStats(computed);
    }
  }, [credentials.length, rules, organizationDomains]);

  // ----------------------------------------------------------------------------
  // CREDENTIAL MODIFICATION PIPELINES (LOCAL STORAGE FIRST)
  // ----------------------------------------------------------------------------
  
  const handleUploadSuccess = async (rows: Credential[]) => {
    setIsSyncing(true);
    try {
      const now = new Date().toISOString();
      const newItems: Credential[] = rows.map((r, idx) => {
        const randomBytes = new Uint8Array(4);
        window.crypto.getRandomValues(randomBytes);
        const randomHex = Array.from(randomBytes, b => b.toString(16).padStart(2, '0')).join('');
        const id = r.id || `cred_${Date.now()}_${idx}_${randomHex}`;
        const { complianceStatus, failedRules } = evaluateCredentialOffline(r, rules);
        const legacyRecord = r as unknown as Record<string, unknown>;
        const rawDate = String(r.breachDate || legacyRecord.breach_date || legacyRecord.data_vazamento || legacyRecord.date || '');
        const normalizedBreachDate = rawDate ? (normalizeDate(rawDate) || rawDate) : now.split('T')[0];
        const rawPass = r.password !== undefined && r.password !== null ? String(r.password).trim() : '';
        return {
          ...r,
          id,
          username: r.username || '',
          email: r.email || '',
          password: rawPass,
          url: r.url || '',
          source: r.source || 'Upload Manual',
          uploadedAt: r.uploadedAt || now,
          complianceStatus,
          failedRules,
          testStatus: r.testStatus || 'untested',
          testedAt: r.testedAt || null,
          testResponse: r.testResponse || null,
          internal: r.internal || 'internal',
          cpf: r.cpf || '',
          breachDate: normalizedBreachDate
        } as Credential;
      });

      const updated = [...credentials, ...newItems];
      setCredentials(updated);
      saveOfflineCredentials(updated);
      const newStats = calculateStatsOffline(updated, rules, organizationDomains);
      setStats(newStats);
      saveOfflineStats(newStats);

      if (staticMode) {
        setActionNotice(null);
        return;
      }

      try {
        const effectiveToken = sessionId || localStorage.getItem('sieve_sess_id') || '';
        const res = await fetch('/api/credentials/upload', {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            ...(effectiveToken ? { Authorization: `Bearer ${effectiveToken}` } : {})
          },
          body: JSON.stringify({ rows: newItems })
        });
        if (res.ok) {
          setActionNotice(null);
          await loadApplicationState(effectiveToken, true);
        } else {
          const err = await res.json().catch(() => null);
          setActionNotice({
            type: 'warning',
            message: err?.error || `Upload salvo apenas localmente (servidor retornou HTTP ${res.status}).`,
          });
        }
      } catch (uploadErr) {
        console.warn('[Upload] Server offline/unreachable, credentials retained in persistent local cache:', uploadErr);
        setActionNotice({
          type: 'warning',
          message: 'Servidor indisponível durante o upload. As credenciais foram mantidas no cache local.',
        });
      }
    } catch (e) {
      console.error('Upload sync error:', e);
      alert('Falha ao processar upload de credenciais.');
    } finally {
      setIsSyncing(false);
    }
  };

  const handleDeleteMany = async (ids: string[]) => {
    const idSet = new Set(ids);
    const updated = credentials.filter(c => !idSet.has(c.id));
    setCredentials(updated);
    saveOfflineCredentials(updated);
    const newStats = calculateStatsOffline(updated, rules, organizationDomains);
    setStats(newStats);
    saveOfflineStats(newStats);

    if (staticMode) return;

    try {
      const effectiveToken = sessionId || localStorage.getItem('sieve_sess_id') || '';
      const res = await fetch('/api/credentials/delete-many', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          ...(effectiveToken ? { Authorization: `Bearer ${effectiveToken}` } : {})
        },
        body: JSON.stringify({ ids })
      });
      if (!res.ok) {
        const err = await res.json().catch(() => null);
        setActionNotice({
          type: 'error',
          message: err?.error || `Falha ao excluir credenciais no servidor (HTTP ${res.status}).`,
        });
      }
    } catch {
      setActionNotice({
        type: 'warning',
        message: 'Exclusão aplicada localmente, mas não sincronizada com o servidor.',
      });
    }
  };

  const handleClearAll = async () => {
    setCredentials([]);
    saveOfflineCredentials([]);
    clearCredentialsInIdb().catch(() => {});
    const newStats = calculateStatsOffline([], rules, organizationDomains);
    setStats(newStats);
    saveOfflineStats(newStats);

    if (staticMode) return;

    try {
      const effectiveToken = sessionId || localStorage.getItem('sieve_sess_id') || '';
      const res = await fetch('/api/credentials/clear-all', {
        method: 'POST',
        headers: {
          ...(effectiveToken ? { Authorization: `Bearer ${effectiveToken}` } : {})
        }
      });
      if (!res.ok) {
        const err = await res.json().catch(() => null);
        setActionNotice({
          type: 'error',
          message: err?.error || `Falha ao limpar credenciais no servidor (HTTP ${res.status}).`,
        });
      }
    } catch {
      setActionNotice({
        type: 'warning',
        message: 'Base local limpa, mas não foi possível contactar o servidor.',
      });
    }
  };

  // ----------------------------------------------------------------------------
  // ACTIVE TESTING MOTOR (SEQUENTIAL SCANNING TRACKER)
  // ----------------------------------------------------------------------------
  const handleTestSelected = async (ids: string[]) => {
    if (ids.length === 0) return;
    if (staticMode) {
      setActionNotice({
        type: 'warning',
        message: 'Validação corporativa ativa (AD/LDAPS/SSO/API) requer a versão self-hosted do Sieve (Node.js ou Docker).',
      });
      return;
    }
    setIsTesting(true);
    setActionNotice(null);
    setTestProgress({ current: 0, total: ids.length });

    const batchSize = 10;
    const totalCount = ids.length;
    let completed = 0;

    if (apiConfig && apiConfig.enabled === false) {
      setActionNotice({
        type: 'warning',
        message: 'Validação corporativa desativada. Ative-a na aba AUTOMAÇÃO antes de testar credenciais.',
      });
      setIsTesting(false);
      setTestProgress(null);
      return;
    }

    try {
      let failureMessage = '';
      for (let i = 0; i < ids.length; i += batchSize) {
        const batch = ids.slice(i, i + batchSize);
        setTestProgress({ current: completed, total: totalCount });

        try {
          const res = await fetch('/api/tester/run', {
            method: 'POST',
            headers: {
              'Content-Type': 'application/json',
              Authorization: `Bearer ${sessionId}`
            },
            body: JSON.stringify({ ids: batch })
          });
          if (!res.ok) {
            const errData = await res.json().catch(() => null);
            failureMessage = errData?.error || `Falha na validação corporativa (HTTP ${res.status}).`;
            break;
          }
        } catch (err: unknown) {
          const msg = err instanceof Error ? err.message : String(err);
          failureMessage = `Servidor Sieve inacessível durante a validação: ${msg}`;
          break;
        }

        completed += batch.length;
      }
      setTestProgress({ current: totalCount, total: totalCount });

      if (failureMessage) {
        // Never fabricate 'valid'/'invalid' results locally; mark batch as error and alert operator
        const testIdSet = new Set(ids);
        const updated = credentials.map(c => {
          if (testIdSet.has(c.id)) {
            return {
              ...c,
              testStatus: 'error' as const,
              testedAt: new Date().toISOString(),
              testResponse: failureMessage
            };
          }
          return c;
        });
        setCredentials(updated);
        saveOfflineCredentials(updated);
        const newStats = calculateStatsOffline(updated, rules, organizationDomains);
        setStats(newStats);
        saveOfflineStats(newStats);
        setActionNotice({ type: 'error', message: failureMessage });
      } else {
        await loadApplicationState();
      }
    } catch (e: unknown) {
      const msg = e instanceof Error ? e.message : String(e);
      setActionNotice({ type: 'error', message: `Erro na validação corporativa: ${msg}` });
    } finally {
      setIsTesting(false);
      setTestProgress(null);
    }
  };

  const handleUpdateCredential = async (updatedCred: Credential) => {
    const updated = credentials.map(c => c.id === updatedCred.id ? updatedCred : c);
    setCredentials(updated);
    saveOfflineCredentials(updated);
    const newStats = calculateStatsOffline(updated, rules, organizationDomains);
    setStats(newStats);
    saveOfflineStats(newStats);

    if (staticMode) return;

    const effectiveToken = sessionId || localStorage.getItem('sieve_sess_id') || '';
    try {
      const res = await fetch(`/api/credentials/${encodeURIComponent(updatedCred.id)}`, {
        method: 'PATCH',
        credentials: 'include',
        headers: {
          'Content-Type': 'application/json',
          ...(effectiveToken ? { Authorization: `Bearer ${effectiveToken}` } : {})
        },
        body: JSON.stringify({ 
          ctiNote: updatedCred.ctiNote,
          internal: updatedCred.internal 
        })
      });
      if (!res.ok) {
        const err = await res.json().catch(() => null);
        setActionNotice({
          type: 'error',
          message: err?.error || `Falha ao atualizar credencial no servidor (HTTP ${res.status}).`,
        });
      }
    } catch (err) {
      console.warn('Falha ao atualizar credencial no servidor:', err);
    }
  };

  const handleUpdateContextBatch = async (ids: string[], context: 'internal' | 'external' | '') => {
    if (!ids || ids.length === 0) return;
    const idSet = new Set(ids);
    const updated = credentials.map(c => idSet.has(c.id) ? { ...c, internal: context } : c);
    setCredentials(updated);
    saveOfflineCredentials(updated);
    const newStats = calculateStatsOffline(updated, rules, organizationDomains);
    setStats(newStats);
    saveOfflineStats(newStats);

    if (staticMode) return;

    const effectiveToken = sessionId || localStorage.getItem('sieve_sess_id') || '';
    try {
      const res = await fetch('/api/credentials/update-context-batch', {
        method: 'POST',
        credentials: 'include',
        headers: {
          'Content-Type': 'application/json',
          ...(effectiveToken ? { Authorization: `Bearer ${effectiveToken}` } : {})
        },
        body: JSON.stringify({ ids, context })
      });
      if (!res.ok) {
        const err = await res.json().catch(() => null);
        setActionNotice({
          type: 'error',
          message: err?.error || `Falha ao atualizar lote de contextos no servidor (HTTP ${res.status}).`,
        });
      }
    } catch (err) {
      console.warn('Falha ao atualizar lote de contextos no servidor:', err);
    }
  };


  // ----------------------------------------------------------------------------
  // POLICY RULES / ENDPOINT ADAPTERS
  // ----------------------------------------------------------------------------
  
  const handleUpdateRule = async (updatedRule: ComplianceRule) => {
    const updatedRules = rules.map(r => r.id === updatedRule.id ? updatedRule : r);
    setRules(updatedRules);
    saveOfflineRules(updatedRules);

    const reevaluated = credentials.map(c => {
      const { complianceStatus, failedRules } = evaluateCredentialOffline(c, updatedRules);
      return { ...c, complianceStatus, failedRules };
    });
    setCredentials(reevaluated);
    saveOfflineCredentials(reevaluated);
    const newStats = calculateStatsOffline(reevaluated, updatedRules, organizationDomains);
    setStats(newStats);
    saveOfflineStats(newStats);

    if (staticMode) return;

    try {
      const res = await fetch('/api/rules/update', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${sessionId}`
        },
        body: JSON.stringify(updatedRule)
      });
      if (!res.ok) {
        const err = await res.json().catch(() => null);
        setActionNotice({
          type: 'error',
          message: err?.error || `Falha ao atualizar regra no servidor (HTTP ${res.status}).`,
        });
      }
    } catch {
      setActionNotice({ type: 'warning', message: 'Regra atualizada localmente; servidor indisponível.' });
    }
  };

  const handleCreateRule = async (newRuleData: Omit<ComplianceRule, 'id' | 'enabled'>) => {
    const tempId = `rule_${Date.now()}`;
    const newRule: ComplianceRule = {
      ...newRuleData,
      id: tempId,
      enabled: true
    };
    const updatedRules = [...rules, newRule];
    setRules(updatedRules);
    saveOfflineRules(updatedRules);

    const reevaluated = credentials.map(c => {
      const { complianceStatus, failedRules } = evaluateCredentialOffline(c, updatedRules);
      return { ...c, complianceStatus, failedRules };
    });
    setCredentials(reevaluated);
    saveOfflineCredentials(reevaluated);
    const newStats = calculateStatsOffline(reevaluated, updatedRules, organizationDomains);
    setStats(newStats);
    saveOfflineStats(newStats);

    if (staticMode) return;

    try {
      const res = await fetch('/api/rules/create', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${sessionId}`
        },
        body: JSON.stringify(newRuleData)
      });
      if (res.ok) {
        const data = await res.json().catch(() => null);
        if (data?.rule?.id) {
          setRules((prev) => {
            const reconciled = prev.map((r) => (r.id === tempId ? data.rule : r));
            saveOfflineRules(reconciled);
            return reconciled;
          });
        }
      } else {
        const err = await res.json().catch(() => null);
        setActionNotice({
          type: 'error',
          message: err?.error || `Falha ao criar regra no servidor (HTTP ${res.status}).`,
        });
      }
    } catch {
      setActionNotice({ type: 'warning', message: 'Regra criada localmente; servidor indisponível.' });
    }
  };

  const handleDeleteRule = async (id: string) => {
    const updatedRules = rules.filter(r => r.id !== id);
    setRules(updatedRules);
    saveOfflineRules(updatedRules);

    const reevaluated = credentials.map(c => {
      const { complianceStatus, failedRules } = evaluateCredentialOffline(c, updatedRules);
      return { ...c, complianceStatus, failedRules };
    });
    setCredentials(reevaluated);
    saveOfflineCredentials(reevaluated);
    const newStats = calculateStatsOffline(reevaluated, updatedRules, organizationDomains);
    setStats(newStats);
    saveOfflineStats(newStats);

    if (staticMode) return;

    try {
      const res = await fetch(`/api/rules/${encodeURIComponent(id)}`, {
        method: 'DELETE',
        headers: { Authorization: `Bearer ${sessionId}` }
      });
      if (!res.ok) {
        const err = await res.json().catch(() => null);
        setActionNotice({
          type: 'error',
          message: err?.error || `Falha ao excluir regra no servidor (HTTP ${res.status}).`,
        });
      }
    } catch {
      setActionNotice({ type: 'warning', message: 'Regra excluída localmente; servidor indisponível.' });
    }
  };

  const handleRestoreDefaultRules = async () => {
    let updatedRules = INITIAL_OFFLINE_RULES.map(r => ({ ...r, enabled: false }));
    if (!staticMode) {
      try {
        const token = sessionId || localStorage.getItem('sieve_sess_id') || '';
        const res = await fetch('/api/rules/restore-defaults', {
          method: 'POST',
          credentials: 'include',
          headers: {
            'Content-Type': 'application/json',
            ...(token ? { Authorization: `Bearer ${token}` } : {})
          }
        });
        if (res.ok) {
          const data = await res.json().catch(() => null);
          if (data?.rules && Array.isArray(data.rules) && data.rules.length > 0) {
            updatedRules = data.rules;
          }
        } else {
          const err = await res.json().catch(() => null);
          setActionNotice({
            type: 'error',
            message: err?.error || `Falha ao restaurar regras padrão no servidor (HTTP ${res.status}).`,
          });
        }
      } catch {
        setActionNotice({ type: 'warning', message: 'Regras padrão restauradas localmente; servidor indisponível.' });
      }
    }

    setRules(updatedRules);
    saveOfflineRules(updatedRules);

    const reevaluated = credentials.map(c => {
      const { complianceStatus, failedRules } = evaluateCredentialOffline(c, updatedRules);
      return { ...c, complianceStatus, failedRules };
    });
    setCredentials(reevaluated);
    saveOfflineCredentials(reevaluated);
    const newStats = calculateStatsOffline(reevaluated, updatedRules, organizationDomains);
    setStats(newStats);
    saveOfflineStats(newStats);
  };

  const handleUpdateIrrelevantRule = async (updatedRule: IrrelevantRule) => {
    const updated = irrelevantRules.map(r => r.id === updatedRule.id ? updatedRule : r);
    setIrrelevantRules(updated);
    saveOfflineIrrelevantRules(updated);

    if (staticMode) return;

    try {
      const res = await fetch('/api/irrelevant-rules/update', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${sessionId}`
        },
        body: JSON.stringify(updatedRule)
      });
      if (!res.ok) {
        const err = await res.json().catch(() => null);
        setActionNotice({
          type: 'error',
          message: err?.error || `Falha ao atualizar regra de irrelevância (HTTP ${res.status}).`,
        });
      }
    } catch {
      setActionNotice({ type: 'warning', message: 'Regra de irrelevância atualizada localmente; servidor indisponível.' });
    }
  };

  const handleCreateIrrelevantRule = async (newRuleData: Omit<IrrelevantRule, 'id' | 'enabled'>) => {
    const tempId = `irr_${Date.now()}`;
    const newRule: IrrelevantRule = {
      ...newRuleData,
      id: tempId,
      enabled: true
    };
    const updated = [...irrelevantRules, newRule];
    setIrrelevantRules(updated);
    saveOfflineIrrelevantRules(updated);

    if (staticMode) return;

    try {
      const res = await fetch('/api/irrelevant-rules/create', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${sessionId}`
        },
        body: JSON.stringify(newRuleData)
      });
      if (res.ok) {
        const data = await res.json().catch(() => null);
        if (data?.rule?.id) {
          setIrrelevantRules((prev) => {
            const reconciled = prev.map((r) => (r.id === tempId ? data.rule : r));
            saveOfflineIrrelevantRules(reconciled);
            return reconciled;
          });
        }
      } else {
        const err = await res.json().catch(() => null);
        setActionNotice({
          type: 'error',
          message: err?.error || `Falha ao criar regra de irrelevância (HTTP ${res.status}).`,
        });
      }
    } catch {
      setActionNotice({ type: 'warning', message: 'Regra de irrelevância criada localmente; servidor indisponível.' });
    }
  };

  const handleDeleteIrrelevantRule = async (id: string) => {
    const updated = irrelevantRules.filter(r => r.id !== id);
    setIrrelevantRules(updated);
    saveOfflineIrrelevantRules(updated);

    if (staticMode) return;

    try {
      const res = await fetch(`/api/irrelevant-rules/${encodeURIComponent(id)}`, {
        method: 'DELETE',
        headers: { Authorization: `Bearer ${sessionId}` }
      });
      if (!res.ok) {
        const err = await res.json().catch(() => null);
        setActionNotice({
          type: 'error',
          message: err?.error || `Falha ao excluir regra de irrelevância (HTTP ${res.status}).`,
        });
      }
    } catch {
      setActionNotice({ type: 'warning', message: 'Regra excluída localmente; servidor indisponível.' });
    }
  };

  const handleUpdateApiConfig = async (newApiConfig: ApiTesterConfig) => {
    setApiConfig(newApiConfig);
    saveOfflineApiConfig(newApiConfig);
    if (staticMode) return;

    try {
      const res = await fetch('/api/tester/config', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${sessionId}`
        },
        body: JSON.stringify(newApiConfig)
      });
      if (!res.ok) {
        const err = await res.json().catch(() => null);
        setActionNotice({
          type: 'error',
          message: err?.error || `Falha ao salvar configuração de autenticação no servidor (HTTP ${res.status}).`,
        });
      }
    } catch {
      setActionNotice({ type: 'warning', message: 'Configuração de autenticação salva localmente; servidor indisponível.' });
    }
  };

  const handleUpdateWebhookConfig = async (newWebhookConfig: WebhookConfig) => {
    setWebhookConfig(newWebhookConfig);
    saveOfflineWebhookConfig(newWebhookConfig);
    if (staticMode) return;

    try {
      const res = await fetch('/api/webhook/config', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${sessionId}`
        },
        body: JSON.stringify(newWebhookConfig)
      });
      if (!res.ok) {
        const err = await res.json().catch(() => null);
        setActionNotice({
          type: 'error',
          message: err?.error || `Falha ao salvar configuração de webhook no servidor (HTTP ${res.status}).`,
        });
      }
    } catch {
      setActionNotice({ type: 'warning', message: 'Webhook salvo localmente; servidor indisponível.' });
    }
  };

  const handleUpdateResetApiConfig = async (newResetConfig: ResetApiConfig) => {
    setResetApiConfig(newResetConfig);
    saveOfflineResetApiConfig(newResetConfig);
    if (staticMode) return;

    try {
      const res = await fetch('/api/tester/reset-config', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${sessionId}`
        },
        body: JSON.stringify(newResetConfig)
      });
      if (!res.ok) {
        const err = await res.json().catch(() => null);
        setActionNotice({
          type: 'error',
          message: err?.error || `Falha ao salvar configuração de reset no servidor (HTTP ${res.status}).`,
        });
      } else {
        const data = await res.json().catch(() => null);
        if (data?.resetApiConfig) {
          setResetApiConfig(data.resetApiConfig);
          saveOfflineResetApiConfig(data.resetApiConfig);
        }
      }
    } catch {
      setActionNotice({ type: 'warning', message: 'Configuração de reset salva localmente; servidor indisponível.' });
    }
  };

  const handleResetSelected = async (ids: string[]) => {
    if (ids.length === 0) return;
    if (staticMode) {
      setActionNotice({
        type: 'warning',
        message: 'Reset remoto de senha em diretórios corporativos ou sistemas web requer a versão self-hosted do Sieve (Node.js ou Docker).',
      });
      return;
    }
    setIsTesting(true);
    setActionNotice(null);
    try {
      const res = await fetch('/api/tester/run-reset', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${sessionId}`
        },
        body: JSON.stringify({ ids })
      });
      if (!res.ok) {
        const err = await res.json().catch(() => null);
        setActionNotice({
          type: 'error',
          message: err?.error || `Falha ao executar reset remoto de senha no diretório (HTTP ${res.status}). Nenhuma conta foi marcada como redefinida.`,
        });
        return;
      }
      const resultData = await res.json().catch(() => null);
      await loadApplicationState();
      if (resultData && typeof resultData.processed === 'number') {
        const okCount = Number(resultData.successCount || 0);
        const total = Number(resultData.processed || 0);
        const routed = Number(resultData.routedByProfileCount || 0);
        const routeHint = routed > 0 ? ` (${routed} roteada(s) via perfil web por domínio)` : '';
        if (okCount === 0 && total > 0) {
          setActionNotice({
            type: 'warning',
            message: `Reset processado para ${total} conta(s)${routeHint}, mas nenhuma foi confirmada como redefinida. Abra os detalhes da credencial para ver o retorno do endpoint.`,
          });
        } else if (okCount < total) {
          setActionNotice({
            type: 'warning',
            message: `Reset concluído parcialmente: ${okCount} de ${total} conta(s) redefinida(s)${routeHint}. Consulte os detalhes das contas pendentes.`,
          });
        }
      }
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : String(err);
      // Never fabricate isReset: true locally when backend reset failed
      setActionNotice({
        type: 'error',
        message: `Não foi possível contactar o servidor Sieve para executar o reset remoto: ${msg}. Nenhuma conta foi alterada.`,
      });
    } finally {
      setIsTesting(false);
    }
  };

  // Filter out lists to get unique leak sources (includes server-wide stats sources when paginated)
  const leakSources: string[] = useMemo(() => {
    const set = new Set<string>();
    credentials.forEach((c) => {
      if (c.source) set.add(c.source);
    });
    if (stats?.sources && Array.isArray(stats.sources)) {
      stats.sources.forEach((entry) => {
        if (entry?.name) set.add(entry.name);
      });
    }
    return Array.from(set);
  }, [credentials, stats]);

  // Check if webhook is genuinely configured with a non-empty URL
  const isWebhookConfigured = Boolean(webhookConfig?.url && webhookConfig.url.trim().length > 0);

  if (authChecking) {
    return (
      <div className="h-screen bg-[#0A0A0B] text-slate-300 flex flex-col items-center justify-center font-sans">
        <div className="flex flex-col items-center gap-4">
          <div className="w-12 h-12 bg-cyan-950/40 border border-cyan-800/40 rounded-xl flex items-center justify-center shadow-[0_0_20px_rgba(6,182,212,0.2)]">
            <Shield className="w-6 h-6 text-cyan-400 animate-pulse" />
          </div>
          <div className="text-center">
            <div className="text-base font-mono text-white font-extrabold tracking-widest">Sieve</div>
            <div className="text-[10px] font-mono text-slate-400 mt-0.5">Tratamento de Credenciais</div>
            <div className="text-xs font-mono text-cyan-400 mt-2 flex items-center justify-center gap-2">
              <Loader2 className="w-3.5 h-3.5 animate-spin" />
              <span>Verificando autenticação...</span>
            </div>
            <button
              type="button"
              onClick={() => {
                localStorage.removeItem('sieve_sess_id');
                localStorage.removeItem('sieve_user');
                setSessionId('');
                setCurrentUser(null);
                setAuthChecking(false);
              }}
              className="mt-4 text-[11px] font-mono text-cyan-400/80 hover:text-cyan-300 underline underline-offset-4 cursor-pointer transition"
            >
              Ir para tela de login
            </button>
          </div>
        </div>
      </div>
    );
  }

  if (!currentUser) {
    return <Login onLoginSuccess={handleLoginSuccess} />;
  }

  return (
    <div className="h-screen bg-[#0A0A0B] text-slate-300 flex flex-col font-sans antialiased overflow-hidden">
      
      {/* 1. TOP SECURE BAR NAVIGATION */}
      <header id="app-navbar" className="bg-[#0E0E11] border-b border-slate-800/50 sticky top-0 z-40 px-6 py-4 flex items-center justify-between shadow-md">
        <div className="flex items-center gap-2">
          <div className="w-8 h-8 bg-cyan-950/40 border border-cyan-800/40 rounded flex items-center justify-center shadow-[0_0_12px_rgba(6,182,212,0.15)]">
            <Shield className="w-4.5 h-4.5 text-cyan-400" />
          </div>
          <div>
            <h1 className="text-sm font-extrabold text-white tracking-widest font-mono">Sieve</h1>
            <span className="text-[9px] text-cyan-400/80 font-mono uppercase tracking-wider block">Tratamento de Credenciais</span>
          </div>
        </div>

        {/* Sync panel indicator */}
        <div className="hidden sm:flex items-center gap-4">
          {staticMode ? (
            <div
              className="flex items-center gap-1.5 bg-cyan-50 dark:bg-cyan-950/30 border border-cyan-200 dark:border-cyan-800/50 px-3 py-1.5 rounded-full text-[10px] font-mono text-cyan-800 dark:text-cyan-300"
              title="Armazenamento exclusivo no seu navegador (IndexedDB + localStorage)"
            >
              <HardDrive className="w-3 h-3 text-cyan-600 dark:text-cyan-400" />
              <span className="font-bold">MODO NAVEGADOR LOCAL</span>
            </div>
          ) : (
            <>
              <button
                type="button"
                onClick={() => setActiveTab('settings')}
                aria-label={`Configurar Notificador Webhook (${!isWebhookConfigured ? 'não configurado' : webhookConfig?.enabled ? 'ativo' : 'desativado'})`}
                title={!isWebhookConfigured ? 'Webhook não configurado. Clique para configurar.' : webhookConfig?.enabled ? 'Notificador Webhook ativo' : 'Notificador Webhook desativado'}
                className="flex items-center gap-1.5 bg-[#0A0A0B] border border-slate-800/50 hover:border-slate-700/80 px-3 py-1.5 rounded-full text-[10px] font-mono text-slate-400 cursor-pointer transition focus-visible:ring-2 focus-visible:ring-cyan-500 focus-visible:outline-none"
              >
                <Radio className={`w-3 h-3 ${!isWebhookConfigured ? 'text-slate-600' : webhookConfig?.enabled ? 'text-emerald-400 animate-pulse' : 'text-slate-500'}`} />
                <span>Notificador Webhook: </span>
                <span className={
                  !isWebhookConfigured
                    ? 'text-slate-500 font-normal'
                    : webhookConfig?.enabled
                      ? 'text-emerald-400 font-bold'
                      : 'text-amber-500/80'
                }>
                  {!isWebhookConfigured ? 'NÃO CONFIGURADO' : webhookConfig?.enabled ? 'ATIVO' : 'DESATIVADO'}
                </span>
              </button>

              <button
                onClick={() => {
                  if (isSyncing) return;
                  loadApplicationState();
                }}
                disabled={isSyncing}
                aria-label="Sincronizar banco de dados"
                className="p-1.5 bg-[#141418] hover:bg-[#1A1A1E] border border-slate-800/60 text-slate-400 rounded transition hover:text-white shrink-0 cursor-pointer focus-visible:ring-2 focus-visible:ring-cyan-500 focus-visible:outline-none"
                title="Atualizar Notificador Webhook e Banco de Dados"
              >
                <RefreshCw className={`w-3.5 h-3.5 ${isSyncing ? 'animate-spin text-cyan-400' : ''}`} />
              </button>
            </>
          )}
        </div>

        {/* User profile & Logout / Clear Local Data button */}
        <div className="flex items-center gap-3 border-l border-slate-800/80 pl-4">
          {staticMode ? (
            <>
              <div className="text-right">
                <div className="text-xs font-bold text-slate-200">{currentUser.name}</div>
                <div className="text-[9px] text-cyan-400 tracking-wider uppercase font-mono">Offline / Privado</div>
              </div>
              <button
                type="button"
                onClick={handleLogout}
                aria-label="Limpar dados locais"
                title="Limpar todos os dados armazenados neste navegador"
                className="p-1.5 bg-[#141418] hover:bg-rose-950/40 border border-slate-800/60 hover:border-rose-800/60 text-slate-400 hover:text-rose-400 rounded transition shrink-0 cursor-pointer focus-visible:ring-2 focus-visible:ring-rose-500 focus-visible:outline-none"
              >
                <Trash2 className="w-3.5 h-3.5" />
              </button>
            </>
          ) : (
            <>
              <button
                onClick={() => setActiveTab('profile')}
                className="text-right hover:opacity-80 transition cursor-pointer text-left"
                title="Abrir Meu Perfil"
              >
                <div className="text-xs font-bold text-slate-200">{currentUser.name}</div>
                <div className="text-[9px] text-cyan-400 tracking-wider uppercase font-mono">Administrador</div>
              </button>
              <button
                onClick={() => setActiveTab('profile')}
                title="Abrir Meu Perfil"
                className="w-8 h-8 rounded-full bg-cyan-950/60 border border-cyan-800/60 flex items-center justify-center text-xs text-cyan-300 font-bold font-mono hover:border-cyan-500 transition cursor-pointer"
              >
                {currentUser.name.substring(0, 2).toUpperCase()}
              </button>
              <button
                onClick={handleLogout}
                aria-label="Sair do sistema"
                title="Encerrar sessão segura"
                className="p-1.5 bg-[#141418] hover:bg-rose-950/40 border border-slate-800/60 hover:border-rose-800/60 text-slate-400 hover:text-rose-400 rounded transition shrink-0 cursor-pointer focus-visible:ring-2 focus-visible:ring-rose-500 focus-visible:outline-none"
              >
                <LogOut className="w-3.5 h-3.5" />
              </button>
            </>
          )}
        </div>
      </header>

      {/* 2. BODY TAB ENGINE SYSTEM */}
      <div className="flex-1 flex flex-col md:flex-row overflow-hidden">
        
        {/* Side Treatment Drawer */}
        <aside id="app-sidebar" className="md:w-64 bg-[#0E0E11] border-r border-slate-800/40 py-6 px-4 shrink-0 flex flex-col justify-between overflow-y-auto">
          <div className="space-y-6">
            <div className="space-y-1.5 px-2">
              <span className="text-[10px] font-mono text-slate-500 uppercase tracking-widest block">Menu de Tratamento</span>
            </div>

            <nav className="space-y-1">
              <button
                onClick={() => setActiveTab('dashboard')}
                className={`w-full flex items-center gap-3 px-3 py-2.5 rounded-lg font-mono text-xs text-left transition uppercase tracking-wider cursor-pointer font-bold focus-visible:ring-2 focus-visible:ring-cyan-500 focus-visible:outline-none ${
                  activeTab === 'dashboard'
                    ? 'bg-slate-800/50 border border-slate-700 text-cyan-400'
                    : 'text-slate-400 hover:text-slate-100 hover:bg-slate-800/20 border border-transparent'
                }`}
              >
                <Key className="w-4 h-4 shrink-0" />
                <span>Dashboard</span>
              </button>

              <button
                onClick={() => setActiveTab('credentials')}
                aria-label="Credenciais"
                className={`w-full flex items-center gap-3 px-3 py-2.5 rounded-lg font-mono text-xs text-left transition uppercase tracking-wider cursor-pointer font-bold focus-visible:ring-2 focus-visible:ring-cyan-500 focus-visible:outline-none ${
                  activeTab === 'credentials'
                    ? 'bg-slate-800/50 border border-slate-700 text-cyan-400'
                    : 'text-slate-400 hover:text-slate-100 hover:bg-slate-800/20 border border-transparent'
                }`}
              >
                <Server className="w-4 h-4 shrink-0" />
                <span>Credenciais</span>
                {credentials.length > 0 && (
                  <span className="bg-slate-900 text-slate-400 border border-slate-800 text-[10px] rounded px-1.5 py-0.5 ml-auto">
                    {credentials.length}
                  </span>
                )}
              </button>

              <button
                onClick={() => setActiveTab('rules')}
                aria-label="Políticas"
                className={`w-full flex items-center gap-3 px-3 py-2.5 rounded-lg font-mono text-xs text-left transition uppercase tracking-wider cursor-pointer font-bold focus-visible:ring-2 focus-visible:ring-cyan-500 focus-visible:outline-none ${
                  activeTab === 'rules'
                    ? 'bg-slate-800/50 border border-slate-700 text-cyan-400'
                    : 'text-slate-400 hover:text-slate-100 hover:bg-slate-800/20 border border-transparent'
                }`}
              >
                <ClipboardList className="w-4 h-4 shrink-0" />
                <span>Políticas</span>
              </button>

              <button
                onClick={() => setActiveTab('tester')}
                className={`w-full flex items-center gap-3 px-3 py-2.5 rounded-lg font-mono text-xs text-left transition uppercase tracking-wider cursor-pointer font-bold focus-visible:ring-2 focus-visible:ring-cyan-500 focus-visible:outline-none ${
                  activeTab === 'tester'
                    ? 'bg-slate-800/50 border border-slate-700 text-cyan-400'
                    : 'text-slate-400 hover:text-slate-100 hover:bg-slate-800/20 border border-transparent'
                }`}
              >
                <Zap className="w-4 h-4 shrink-0" />
                <span>AUTOMAÇÃO</span>
              </button>

              <button
                onClick={() => setActiveTab('settings')}
                className={`w-full flex items-center gap-3 px-3 py-2.5 rounded-lg font-mono text-xs text-left transition uppercase tracking-wider cursor-pointer font-bold focus-visible:ring-2 focus-visible:ring-cyan-500 focus-visible:outline-none ${
                  activeTab === 'settings'
                    ? 'bg-slate-800/50 border border-slate-700 text-cyan-400'
                    : 'text-slate-400 hover:text-slate-100 hover:bg-slate-800/20 border border-transparent'
                }`}
              >
                <Settings className="w-4 h-4 shrink-0" />
                <span>Configurações</span>
              </button>

              {!staticMode && (
                <button
                  onClick={() => setActiveTab('profile')}
                  aria-label="Perfil"
                  className={`w-full flex items-center gap-3 px-3 py-2.5 rounded-lg font-mono text-xs text-left transition uppercase tracking-wider cursor-pointer font-bold focus-visible:ring-2 focus-visible:ring-cyan-500 focus-visible:outline-none ${
                    activeTab === 'profile'
                      ? 'bg-slate-800/50 border border-slate-700 text-cyan-400'
                      : 'text-slate-400 hover:text-slate-100 hover:bg-slate-800/20 border border-transparent'
                  }`}
                >
                  <UserIcon className="w-4 h-4 shrink-0 text-cyan-400" />
                  <span>Perfil</span>
                </button>
              )}
            </nav>
          </div>

          <div className="pt-6 border-t border-slate-800/50 px-2 space-y-1.5 text-[10px] font-mono text-slate-500 leading-normal">
            <div>Versão: <span className="text-slate-400">v{__APP_VERSION__}</span></div>
            <div>Data: <span className="text-slate-400">07/12/2026</span></div>
            <div>Identidades: <span className="text-slate-400">{credentials.length}</span></div>
            <div>Severidade: <span className={stats && stats.validCount > 0 ? 'text-rose-400 font-bold' : 'text-emerald-400'}>
              {stats && stats.validCount > 0 ? 'CRÍTICO' : 'SEGURO'}
            </span></div>
          </div>
        </aside>

        {/* Active Content Body */}
        <main className="flex-1 p-6 md:p-8 overflow-y-auto w-full max-w-none">

          {staticMode && showStaticBanner && (
            <div
              role="status"
              className="mb-6 p-3.5 rounded-xl border bg-cyan-50/80 dark:bg-cyan-950/25 border-cyan-200 dark:border-cyan-800/60 text-cyan-900 dark:text-cyan-200 text-xs font-mono flex flex-col sm:flex-row sm:items-center justify-between gap-3"
            >
              <div className="flex items-start sm:items-center gap-2.5">
                <HardDrive className="w-4 h-4 text-cyan-600 dark:text-cyan-400 shrink-0 mt-0.5 sm:mt-0" />
                <span>
                  <b>Modo Navegador Local:</b> seus dados ficam salvos exclusivamente neste dispositivo (IndexedDB / localStorage) e nunca são enviados a nenhum servidor.
                </span>
              </div>
              <div className="flex items-center gap-2 shrink-0">
                {credentials.length === 0 && (
                  <button
                    type="button"
                    onClick={handleLoadDemoData}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-cyan-600 hover:bg-cyan-700 dark:bg-cyan-500/20 dark:hover:bg-cyan-500/30 border border-cyan-700/20 dark:border-cyan-500/40 text-white dark:text-cyan-200 text-[10px] font-bold uppercase tracking-wider cursor-pointer transition"
                  >
                    <Database className="w-3.5 h-3.5" />
                    Carregar Demo (@acme.corp)
                  </button>
                )}
                <button
                  type="button"
                  onClick={() => setShowStaticBanner(false)}
                  aria-label="Ocultar aviso de modo local"
                  className="p-1 hover:bg-cyan-200/60 dark:hover:bg-white/10 rounded transition cursor-pointer shrink-0"
                >
                  <X className="w-3.5 h-3.5" />
                </button>
              </div>
            </div>
          )}

          {actionNotice && (
            <div
              role="alert"
              className={`mb-6 p-3.5 rounded-xl border text-xs font-mono flex items-center justify-between gap-3 ${
                actionNotice.type === 'error'
                  ? 'bg-rose-950/30 border-rose-800/80 text-rose-300'
                  : 'bg-amber-950/30 border-amber-800/80 text-amber-300'
              }`}
            >
              <div className="flex items-center gap-2">
                <AlertCircle className="w-4 h-4 shrink-0" />
                <span>{actionNotice.message}</span>
              </div>
              <button
                type="button"
                onClick={() => setActionNotice(null)}
                aria-label="Fechar aviso"
                className="p-1 hover:bg-white/10 rounded transition cursor-pointer shrink-0"
              >
                <X className="w-3.5 h-3.5" />
              </button>
            </div>
          )}
          
          {/* Active Testing progress top banner */}
          <AnimatePresence>
            {isTesting && testProgress && (
              <motion.div 
                initial={{ opacity: 0, height: 0 }}
                animate={{ opacity: 1, height: 'auto' }}
                exit={{ opacity: 0, height: 0 }}
                className="bg-amber-950/20 border border-amber-800 text-amber-200 p-4 rounded-xl mb-6 shadow-md overflow-hidden"
              >
                <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 font-mono text-xs">
                  <div className="flex items-center gap-2">
                    <Loader2 className="w-4 h-4 text-amber-500 animate-spin shrink-0" />
                    <span><b>VARREDURA EM CURSO:</b> Verificando credenciais contra endpoint da corporação...</span>
                  </div>
                  <div className="font-bold">
                    {testProgress.current} / {testProgress.total} ({Math.round((testProgress.current / testProgress.total) * 100)}%)
                  </div>
                </div>

                {/* Progress bar background */}
                <div className="w-full bg-[#0A0A0B] rounded-full h-1.5 mt-3 overflow-hidden border border-slate-800">
                  <div 
                    className="bg-amber-500 h-1.5 transition-all duration-300 rounded-full"
                    style={{ width: `${(testProgress.current / testProgress.total) * 100}%` }}
                  ></div>
                </div>
              </motion.div>
            )}
          </AnimatePresence>

          {/* Core App Tab Routing */}
          <ErrorBoundary key={activeTab} fallbackTitle="Falha ao carregar visualização" onReset={() => loadApplicationState()}>
            <Suspense
              fallback={
                <div className="flex items-center justify-center py-20 text-xs font-mono text-cyan-400 gap-2">
                  <Loader2 className="w-4 h-4 animate-spin" />
                  <span>Carregando módulo...</span>
                </div>
              }
            >
              {activeTab === 'dashboard' && (
                <Dashboard
                  stats={stats || calculateStatsOffline(credentials, rules, organizationDomains)}
                  credentials={credentials}
                  onNavigateToTab={setActiveTab}
                  rules={rules}
                />
              )}

              {activeTab === 'credentials' && (
                <CredentialsTable
                  credentials={credentials}
                  sources={leakSources}
                  onUploadSuccess={handleUploadSuccess}
                  onDeleteMany={handleDeleteMany}
                  onClearAll={handleClearAll}
                  onTestSelected={handleTestSelected}
                  isTesting={isTesting}
                  onResetSelected={handleResetSelected}
                  apiConfig={apiConfig}
                  resetApiConfig={resetApiConfig}
                  irrelevantRules={irrelevantRules}
                  onUpdateCredential={handleUpdateCredential}
                  onUpdateContextBatch={handleUpdateContextBatch}
                  serverTotal={!staticMode ? serverPagination.total : undefined}
                  serverPage={!staticMode ? serverPagination.page : undefined}
                  serverPageSize={!staticMode ? serverPagination.limit : undefined}
                  isLoadingServerPage={!staticMode ? serverPagination.loading : false}
                  onServerQueryChange={!staticMode ? handleServerQueryChange : undefined}
                />
              )}

              {activeTab === 'rules' && (
                <RulesConfig
                  rules={rules}
                  onUpdateRule={handleUpdateRule}
                  onCreateRule={handleCreateRule}
                  onDeleteRule={handleDeleteRule}
                  onRestoreDefaultRules={handleRestoreDefaultRules}
                  irrelevantRules={irrelevantRules}
                  onUpdateIrrelevantRule={handleUpdateIrrelevantRule}
                  onCreateIrrelevantRule={handleCreateIrrelevantRule}
                  onDeleteIrrelevantRule={handleDeleteIrrelevantRule}
                />
              )}

              {activeTab === 'tester' && apiConfig && (
                <TesterSetup
                  apiConfig={apiConfig}
                  onUpdateApiConfig={handleUpdateApiConfig}
                  resetApiConfig={resetApiConfig}
                  onUpdateResetApiConfig={handleUpdateResetApiConfig}
                  sessionId={sessionId}
                  onReloadCredentials={loadApplicationState}
                />
              )}

              {activeTab === 'settings' && (
                <SettingsPage
                  domains={organizationDomains}
                  sessionId={sessionId}
                  onUpdateDomains={(newDomains) => {
                    setOrganizationDomains(newDomains);
                    saveOfflineOrgDomains(newDomains);
                    if (staticMode) {
                      computeAndSaveStats(credentials, rules, newDomains);
                    } else {
                      loadApplicationState();
                    }
                  }}
                  webhookConfig={webhookConfig}
                  onUpdateWebhookConfig={handleUpdateWebhookConfig}
                  onDatabaseRestored={loadApplicationState}
                  onLoadDemoData={staticMode ? handleLoadDemoData : undefined}
                  theme={theme}
                  onThemeChange={setTheme}
                />
              )}

              {!staticMode && activeTab === 'profile' && (
                <UserProfile
                  sessionId={sessionId}
                  currentUser={currentUser}
                  onUpdateCurrentUser={(updatedUser) => {
                    setCurrentUser(updatedUser);
                    localStorage.setItem('sieve_user', JSON.stringify(updatedUser));
                    saveOfflineUser(updatedUser);
                  }}
                  theme={theme}
                />
              )}
            </Suspense>
          </ErrorBoundary>

        </main>
      </div>
    </div>
  );
}
