import React, { useState, useEffect, useRef } from 'react';
import { 
  Shield, Globe, Trash2, Plus, Info, AlertCircle, CheckCircle2, 
  Bell, Send, Loader2, Activity, Database, Download, Upload, FileJson,
  Lock, Unlock, Eye, EyeOff, Sun, Moon, Palette, Sliders
} from 'lucide-react';
import { motion } from 'motion/react';
import { WebhookConfig, BackupFile } from '../types';
import { encryptBackup, decryptBackup, getBackupAlgorithmLabel } from '../lib/crypto';
import {
  clearAllLocalSieveData,
  loadOfflineCsvHeaderMapping,
  saveOfflineCsvHeaderMapping,
  buildLocalBackupSnapshot,
  restoreLocalBackupSnapshot,
} from '../lib/offlineStorage';
import { isStaticMode } from '../lib/runtimeMode';
import { INITIAL_CSV_HEADER_MAPPING } from '../lib/defaults';
import { Modal } from './Modal';

interface SettingsPageProps {
  domains: string[];
  sessionId: string | null;
  onUpdateDomains: (newDomains: string[]) => void;
  webhookConfig: WebhookConfig | null;
  onUpdateWebhookConfig: (config: WebhookConfig) => void;
  onDatabaseRestored?: () => void;
  onLoadDemoData?: () => void;
  theme?: 'dark' | 'light';
  onThemeChange?: (theme: 'dark' | 'light') => void;
}

export default function SettingsPage({
  domains,
  sessionId,
  onUpdateDomains,
  webhookConfig,
  onUpdateWebhookConfig,
  onDatabaseRestored,
  onLoadDemoData,
  theme = 'dark',
  onThemeChange
}: SettingsPageProps) {
  const staticMode = isStaticMode();
  // --- Domains Local States ---
  const [newDomain, setNewDomain] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [success, setSuccess] = useState('');
  const reloadTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  // --- CSV Header Mapping States ---
  const [csvMapping, setCsvMapping] = useState<Record<string, string>>(() => ({
    ...INITIAL_CSV_HEADER_MAPPING,
  }));
  const [csvMappingLoading, setCsvMappingLoading] = useState(false);
  const [csvMappingSuccess, setCsvMappingSuccess] = useState('');
  const [csvMappingError, setCsvMappingError] = useState('');

  useEffect(() => {
    if (staticMode) {
      setCsvMapping(loadOfflineCsvHeaderMapping());
      return () => {
        if (reloadTimerRef.current) clearTimeout(reloadTimerRef.current);
      };
    }

    const abortCtrl = new AbortController();
    const fetchCsvMapping = async () => {
      try {
        const res = await fetch('/api/csv-header-mapping', {
          headers: {
            Authorization: `Bearer ${sessionId}`
          },
          signal: abortCtrl.signal,
        });
        if (res.ok) {
          const data = await res.json().catch(() => null);
          if (!abortCtrl.signal.aborted && data?.mapping) {
            setCsvMapping(prev => ({ ...prev, ...data.mapping }));
          }
        } else if (!abortCtrl.signal.aborted) {
          setCsvMappingError('Falha ao obter o mapeamento de campos CSV do servidor.');
        }
      } catch (err: unknown) {
        if (abortCtrl.signal.aborted) return;
        setCsvMappingError('Erro ao buscar o mapeamento de campos CSV: ' + (err instanceof Error ? err.message : String(err)));
      }
    };
    void fetchCsvMapping();
    return () => {
      abortCtrl.abort();
      if (reloadTimerRef.current) clearTimeout(reloadTimerRef.current);
    };
  }, [sessionId, staticMode]);

  const handleUpdateCsvMapping = async (e: React.FormEvent) => {
    e.preventDefault();
    setCsvMappingLoading(true);
    setCsvMappingSuccess('');
    setCsvMappingError('');

    if (staticMode) {
      saveOfflineCsvHeaderMapping(csvMapping);
      setCsvMappingSuccess('Mapeamento de colunas CSV salvo localmente no navegador!');
      setCsvMappingLoading(false);
      return;
    }

    try {
      const res = await fetch('/api/csv-header-mapping', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${sessionId}`
        },
        body: JSON.stringify({ mapping: csvMapping })
      });
      if (res.ok) {
        const data = await res.json().catch(() => null);
        if (data?.mapping) {
          setCsvMapping(prev => ({ ...prev, ...data.mapping }));
          setCsvMappingSuccess('Mapeamento de colunas CSV atualizado com sucesso!');
        } else {
          setCsvMappingError('Falha ao processar as configurações de cabeçalhos.');
        }
      } else {
        setCsvMappingError('Servidor Sieve retornou erro ao salvar.');
      }
    } catch (err: unknown) {
      setCsvMappingError('Erro: ' + (err instanceof Error ? err.message : String(err)));
    } finally {
      setCsvMappingLoading(false);
    }
  };


  // --- Webhooks Local States ---
  const [webhookUrl, setWebhookUrl] = useState('');
  const [webhookEnabled, setWebhookEnabled] = useState(false);
  const [alertOnValid, setAlertOnValid] = useState(true);
  const [alertOnNonCompliant, setAlertOnNonCompliant] = useState(false);
  const [webhookSaveStatus, setWebhookSaveStatus] = useState('');
  const [webhookTestStatus, setWebhookTestStatus] = useState('');
  const [isTestingWebhook, setIsTestingWebhook] = useState(false);
  const [savingWebhook, setSavingWebhook] = useState(false);

  // --- Backup & Restore Local States ---
  const [exporting, setExporting] = useState(false);
  const [exportProgress, setExportProgress] = useState(0);
  const [exportStatusText, setExportStatusText] = useState('');
  const [restoring, setRestoring] = useState(false);
  const [importProgress, setImportProgress] = useState(0);
  const [importStatusText, setImportStatusText] = useState('');
  const [backupError, setBackupError] = useState('');
  const [backupSuccess, setBackupSuccess] = useState('');
  const fileInputRef = React.useRef<HTMLInputElement>(null);

  // Password Modals State
  const [showExportModal, setShowExportModal] = useState(false);
  const [exportPassword, setExportPassword] = useState('');
  const [showExportPassword, setShowExportPassword] = useState(false);

  const [showImportModal, setShowImportModal] = useState(false);
  const [importPassword, setImportPassword] = useState('');
  const [showImportPassword, setShowImportPassword] = useState(false);
  const [pendingBackupFile, setPendingBackupFile] = useState<BackupFile | null>(null);
  const [importModalError, setImportModalError] = useState('');
  const [showClearStorageModal, setShowClearStorageModal] = useState(false);

  const handleExportDatabase = () => {
    setBackupError('');
    setBackupSuccess('');
    setExportPassword('');
    setShowExportPassword(false);
    setExportProgress(0);
    setExportStatusText('');
    setShowExportModal(true);
  };

  const handleClearLocalStorage = () => {
    setShowClearStorageModal(true);
  };

  const executeClearLocalStorage = async () => {
    try {
      if (!staticMode) {
        await fetch('/api/auth/logout', {
          method: 'POST',
          credentials: 'include',
          headers: sessionId ? { Authorization: `Bearer ${sessionId}` } : undefined,
        }).catch(() => {});
      }
      await clearAllLocalSieveData(true);
      setShowClearStorageModal(false);
      setBackupSuccess('Armazenamento local limpo com sucesso! Caches, IndexedDB e sessão do navegador foram removidos.');
      setSuccess('Armazenamento local limpo com sucesso!');
      reloadTimerRef.current = setTimeout(() => {
        window.location.reload();
      }, 1200);
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : String(err);
      setShowClearStorageModal(false);
      setBackupError(`Erro ao limpar armazenamento: ${msg}`);
    }
  };

  const executeExportDatabase = async () => {
    if (!exportPassword) {
      setBackupError('Defina uma senha de segurança para proteger o backup.');
      return;
    }
    setBackupError('');
    setBackupSuccess('');
    setExporting(true);
    setExportProgress(15);
    setExportStatusText(staticMode ? 'Coletando dados locais do navegador...' : 'Obtendo base de dados do servidor...');

    try {
      let dbContent: unknown;
      if (staticMode) {
        dbContent = await buildLocalBackupSnapshot();
      } else {
        const res = await fetch('/api/database/backup', {
          headers: {
            Authorization: `Bearer ${sessionId}`
          }
        });
        if (!res.ok) throw new Error('Não foi possível obter os dados do servidor.');
        dbContent = await res.json();
      }
      
      setExportProgress(35);
      setExportStatusText('Processando registros do banco...');
      
      // Encrypt the content with strong AES-256-GCM (PBKDF2 600,000 iterations)
      setExportProgress(55);
      setExportStatusText('Criptografando com AES-256-GCM (PBKDF2 600.000 iterações)...');
      await new Promise(r => setTimeout(r, 40));

      const dbString = JSON.stringify(dbContent);
      setExportProgress(75);
      const encryptedPayload = await encryptBackup(dbString, exportPassword);
      
      setExportProgress(90);
      setExportStatusText('Gerando arquivo seguro para download...');
      await new Promise(r => setTimeout(r, 40));

      const backupWrapper = {
        name: "Sieve Secure Database Backup",
        encrypted: true,
        algorithm: getBackupAlgorithmLabel(encryptedPayload),
        createdAt: new Date().toISOString(),
        payload: encryptedPayload
      };

      // Create a blob and download it to local system
      const blob = new Blob([JSON.stringify(backupWrapper, null, 2)], { type: 'application/json' });
      const url = window.URL.createObjectURL(blob);
      const link = document.createElement('a');
      link.href = url;
      link.download = `sieve_secure_backup_${new Date().toISOString().split('T')[0]}.json`;
      document.body.appendChild(link);
      link.click();
      document.body.removeChild(link);
      window.URL.revokeObjectURL(url);
      
      setExportProgress(100);
      setExportStatusText('Exportação concluída com sucesso!');
      await new Promise(r => setTimeout(r, 400));

      setShowExportModal(false);
      setBackupSuccess('Exportação protegida concluída! O backup foi criptografado com sua senha secreta e baixado.');
      setExportPassword('');
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : String(err);
      setBackupError(`Erro ao exportar base de dados protegida: ${msg}`);
      setShowExportModal(false);
    } finally {
      setExporting(false);
      setExportProgress(0);
      setExportStatusText('');
    }
  };

  const handleImportDatabase = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;

    setBackupError('');
    setBackupSuccess('');
    setRestoring(true);

    const reader = new FileReader();
    reader.onload = async (event) => {
      try {
        const text = event.target?.result;
        if (typeof text !== 'string') {
          throw new Error('Falha na leitura física do arquivo de backup.');
        }

        let parsedData: unknown;
        try {
          parsedData = JSON.parse(text);
        } catch (jsonErr) {
          throw new Error('O arquivo selecionado não contém um formato de backup JSON válido.', { cause: jsonErr });
        }

        if (typeof parsedData !== 'object' || parsedData === null) {
          throw new Error('O arquivo selecionado não contém um formato de backup JSON válido.');
        }

        const backupRecord = parsedData as Record<string, unknown>;

        // Check if the file is encrypted with our wrapper
        if (Boolean(backupRecord.encrypted) && typeof backupRecord.payload === 'string') {
          setPendingBackupFile(backupRecord as unknown as BackupFile);
          setImportPassword('');
          setImportModalError('');
          setShowImportPassword(false);
          setShowImportModal(true);
          setRestoring(false); // pause restore pending password submission
          return;
        }

        // Backwards compatibility / Legacy warning for unencrypted backups
        if (!('credentials' in backupRecord) || !Array.isArray(backupRecord.credentials)) {
          throw new Error('O arquivo não possui uma assinatura de criptografia válida ou sua estrutura é incompatível.');
        }

        if (staticMode) {
          await restoreLocalBackupSnapshot(backupRecord);
        } else {
          await uploadBackupToServer(backupRecord);
        }

        setBackupSuccess('Restauração de backup legada sem criptografia realizada com sucesso. Recomendamos gerar um novo backup criptografado!');
        if (onDatabaseRestored) {
          onDatabaseRestored();
        }
      } catch (err: unknown) {
        setBackupError(err instanceof Error ? err.message : String(err));
      } finally {
        setRestoring(false);
        if (fileInputRef.current) {
          fileInputRef.current.value = '';
        }
      }
    };

    reader.onerror = () => {
      setBackupError('Falha crítica de leitura do arquivo.');
      setRestoring(false);
    };

    reader.readAsText(file);
  };

  const RESTORE_CHUNK_SIZE = 5000;

  const uploadBackupToServer = async (
    backupRecord: Record<string, unknown>,
    onProgress?: (percent: number, label: string) => void
  ): Promise<void> => {
    const creds = Array.isArray(backupRecord.credentials) ? backupRecord.credentials : [];
    const authHeaders = {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${sessionId}`,
    };

    if (creds.length <= RESTORE_CHUNK_SIZE) {
      const res = await fetch('/api/database/restore', {
        method: 'POST',
        headers: authHeaders,
        body: JSON.stringify(backupRecord),
      });
      if (!res.ok) {
        const errData = await res.json().catch(() => ({}));
        throw new Error(errData.error || 'Erro ao gravar os dados restaurados.');
      }
      return;
    }

    const { credentials: _ignoredCreds, ...metadata } = backupRecord;
    void _ignoredCreds;
    const totalChunks = Math.ceil(creds.length / RESTORE_CHUNK_SIZE);

    onProgress?.(72, `Iniciando restauração em lotes (${totalChunks} lotes para ${creds.length} credenciais)...`);
    const initRes = await fetch('/api/database/restore/init', {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({ metadata, totalChunks }),
    });
    if (!initRes.ok) {
      const errData = await initRes.json().catch(() => ({}));
      throw new Error(errData.error || 'Erro ao iniciar sessão de restauração em lotes.');
    }
    const initData = (await initRes.json()) as { restoreId?: string };
    if (!initData.restoreId) {
      throw new Error('Servidor não retornou identificador de restauração em lotes.');
    }

    for (let i = 0; i < totalChunks; i++) {
      const start = i * RESTORE_CHUNK_SIZE;
      const slice = creds.slice(start, start + RESTORE_CHUNK_SIZE);
      const pct = Math.min(95, 75 + Math.round(((i + 1) / totalChunks) * 20));
      onProgress?.(pct, `Enviando lote ${i + 1}/${totalChunks} (${Math.min(start + slice.length, creds.length)}/${creds.length} credenciais)...`);

      const chunkRes = await fetch('/api/database/restore/chunk', {
        method: 'POST',
        headers: authHeaders,
        body: JSON.stringify({
          restoreId: initData.restoreId,
          chunkIndex: i,
          credentials: slice,
        }),
      });
      if (!chunkRes.ok) {
        const errData = await chunkRes.json().catch(() => ({}));
        throw new Error(errData.error || `Erro ao enviar lote ${i + 1}/${totalChunks}.`);
      }
    }

    onProgress?.(97, 'Consolidando e persistindo base restaurada no servidor...');
    const commitRes = await fetch('/api/database/restore/commit', {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({ restoreId: initData.restoreId }),
    });
    if (!commitRes.ok) {
      const errData = await commitRes.json().catch(() => ({}));
      throw new Error(errData.error || 'Erro ao concluir restauração em lotes.');
    }
  };

  const executeImportDecryption = async () => {
    if (!importPassword) {
      setImportModalError('A senha de descriptografia é obrigatória.');
      return;
    }

    setImportModalError('');
    setRestoring(true);
    setImportProgress(15);
    setImportStatusText('Iniciando descriptografia AES-GCM (PBKDF2 60.000 iterações)...');
    await new Promise(r => setTimeout(r, 60));

    try {
      if (!pendingBackupFile || !pendingBackupFile.payload) {
        throw new Error('Nenhum dado de backup criptografado pendente encontrado.');
      }

      setImportProgress(35);
      setImportStatusText('Derivando chave criptográfica e decodificando payload...');
      await new Promise(r => setTimeout(r, 40));

      // Decrypt the file payload
      const decryptedString = await decryptBackup(pendingBackupFile.payload, importPassword);
      
      setImportProgress(60);
      setImportStatusText('Descriptografia bem-sucedida! Validando integridade dos registros...');
      await new Promise(r => setTimeout(r, 40));

      let parsedData: unknown;
      try {
        parsedData = JSON.parse(decryptedString);
      } catch (e) {
        throw new Error('Os dados descriptografados estão corrompidos ou em formato inválido.', { cause: e });
      }

      if (typeof parsedData !== 'object' || parsedData === null) {
        throw new Error('A estrutura interna dos dados descriptografados não contém uma lista de credenciais válida.');
      }

      const backupRecord = parsedData as Record<string, unknown>;

      if (!('credentials' in backupRecord) || !Array.isArray(backupRecord.credentials)) {
        throw new Error('A estrutura interna dos dados descriptografados não contém uma lista de credenciais válida.');
      }

      const credCount = backupRecord.credentials.length;
      setImportProgress(75);
      setImportStatusText(
        staticMode
          ? `Gravando ${credCount} credenciais no armazenamento local do navegador...`
          : `Gravando ${credCount} credenciais no banco do servidor...`
      );

      if (staticMode) {
        await restoreLocalBackupSnapshot(backupRecord);
      } else {
        await uploadBackupToServer(backupRecord, (percent, label) => {
          setImportProgress(percent);
          setImportStatusText(label);
        });
      }

      setImportProgress(100);
      setImportStatusText('Restauração e sincronização concluídas com sucesso total!');
      await new Promise(r => setTimeout(r, 350));

      setBackupSuccess('Recuperação de dados concluída! O backup criptografado foi validado, descriptografado e restaurado com sucesso total.');
      setShowImportModal(false);
      setPendingBackupFile(null);
      setImportPassword('');
      
      if (onDatabaseRestored) {
        onDatabaseRestored();
      }
    } catch (err: unknown) {
      const msg = (err instanceof Error && err.message) ? err.message : 'Senha incorreta ou falha crítica de descriptografia.';
      setImportModalError(msg);
    } finally {
      setRestoring(false);
      setImportProgress(0);
      setImportStatusText('');
      if (fileInputRef.current) {
        fileInputRef.current.value = '';
      }
    }
  };

  // Sync Webhook config when loaded
  useEffect(() => {
    if (webhookConfig) {
      setWebhookUrl(webhookConfig.url || '');
      setWebhookEnabled(webhookConfig.enabled || false);
      setAlertOnValid(webhookConfig.alertOnValid !== false); // default to true
      setAlertOnNonCompliant(webhookConfig.alertOnNonCompliant || false);
    }
  }, [webhookConfig]);

  // --- Domain Handlers ---
  const handleAddDomain = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    setSuccess('');

    const domainClean = newDomain.trim().toLowerCase();
    if (!domainClean) {
      setError('Por favor, informe um domínio.');
      return;
    }

    const domainRegex = /^([a-z0-9]+(-[a-z0-9]+)*\.)+[a-z]{2,}$/;
    if (!domainRegex.test(domainClean)) {
      setError('Formato de domínio inválido (ex: acme.corp ou suaempresa.com.br).');
      return;
    }

    if (domains.includes(domainClean)) {
      setError('Este domínio já está cadastrado.');
      return;
    }

    if (staticMode) {
      const nextDomains = [...domains, domainClean];
      onUpdateDomains(nextDomains);
      setNewDomain('');
      setSuccess(`Domínio "${domainClean}" cadastrado localmente!`);
      return;
    }

    setLoading(true);
    try {
      const res = await fetch('/api/organization-domains', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${sessionId}`
        },
        body: JSON.stringify({ domain: domainClean })
      });

      if (res.ok) {
        const data = await res.json();
        onUpdateDomains(data.domains);
        setNewDomain('');
        setSuccess(`Domínio "${domainClean}" cadastrado com sucesso!`);
      } else {
        const errData = await res.json();
        setError(errData.error || 'Erro ao cadastrar domínio.');
      }
    } catch {
      setError('Falha na comunicação com o servidor.');
    } finally {
      setLoading(false);
    }
  };

  const handleDeleteDomain = async (domain: string) => {
    setError('');
    setSuccess('');

    if (staticMode) {
      const nextDomains = domains.filter((d) => d !== domain);
      onUpdateDomains(nextDomains);
      setSuccess(`Domínio "${domain}" removido localmente.`);
      return;
    }

    setLoading(true);

    try {
      const res = await fetch('/api/organization-domains/delete', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${sessionId}`
        },
        body: JSON.stringify({ domain })
      });

      if (res.ok) {
        const data = await res.json();
        onUpdateDomains(data.domains);
        setSuccess(`Domínio "${domain}" removido com sucesso.`);
      } else {
        const errData = await res.json();
        setError(errData.error || 'Erro ao remover domínio.');
      }
    } catch {
      setError('Falha na comunicação com o servidor.');
    } finally {
      setLoading(false);
    }
  };

  // --- Webhook Handlers ---
  const handleSaveWebhook = async (e: React.FormEvent) => {
    e.preventDefault();
    setWebhookSaveStatus('');
    setSavingWebhook(true);

    try {
      const updatedConfig = {
        url: webhookUrl.trim(),
        enabled: webhookEnabled,
        alertOnValid,
        alertOnNonCompliant
      };
      
      await onUpdateWebhookConfig(updatedConfig);
      setWebhookSaveStatus('Integração de Webhook salva com sucesso!');
      setTimeout(() => setWebhookSaveStatus(''), 4000);
    } catch {
      setWebhookSaveStatus('Erro ao atualizar webhook.');
    } finally {
      setSavingWebhook(false);
    }
  };

  const handleTriggerTestWebhook = async () => {
    if (staticMode) {
      setWebhookTestStatus('Disparo de Webhooks requer a versão self-hosted do Sieve (Node.js ou Docker).');
      return;
    }

    if (!webhookUrl) {
      setWebhookTestStatus('Erro: URL do webhook em branco.');
      return;
    }

    setIsTestingWebhook(true);
    setWebhookTestStatus('');

    try {
      const res = await fetch('/api/webhook/test', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          ...(sessionId ? { Authorization: `Bearer ${sessionId}` } : {})
        },
        body: JSON.stringify({ url: webhookUrl })
      });
      if (res.ok) {
        setWebhookTestStatus('Webhook disparado! Verifique seu canal corporativo (Discord / Slack).');
      } else {
        const d = await res.json();
        setWebhookTestStatus(`Erro: ${d.error}`);
      }
    } catch {
      setWebhookTestStatus('Erro de rede ao conectar.');
    } finally {
      setIsTestingWebhook(false);
    }
  };

  return (
    <motion.div 
      initial={{ opacity: 0, y: 10 }}
      animate={{ opacity: 1, y: 0 }}
      exit={{ opacity: 0 }}
      className="p-6 md:p-8 space-y-10 flex-1 min-w-0 font-sans"
    >
      {/* Page Header */}
      <div>
        <div className="flex items-center gap-2 text-cyan-400 font-mono text-[10px] uppercase tracking-wider font-bold mb-1">
          <Shield className="w-3.5 h-3.5" />
          <span>Configurações Operacionais</span>
        </div>
        <h2 className="text-xl font-extrabold text-white tracking-tight">Preferências do Sistema & Webhooks</h2>
        <p className="text-xs text-slate-400 mt-1 max-w-3xl leading-relaxed">
          Configure as regras estruturais e canais de resposta a vazamento. Gerencie os domínios corporativos para identificar incidentes nas credenciais no escopo da sua empresa e conecte os alertas do Sieve diretamente com canais do Slack, Discord ou Teams usando Webhooks.
        </p>
      </div>

      {/* BLOCK 1: ORGANIZATION DOMAINS */}
      <section className="space-y-4">
        <div>
          <h3 className="text-sm font-bold font-mono uppercase text-zinc-300 flex items-center gap-2 tracking-wider">
            <Globe className="w-4 h-4 text-cyan-400" />
            1. Domínios Corporativos Legítimos
          </h3>
          <div className="h-[1px] bg-zinc-800/60 mt-1.5 w-full"></div>
        </div>

        <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
          {/* Domains List Panel (Left - col-span-2) */}
          <div className="bg-[#0E0E11] border border-zinc-800/80 rounded-xl p-6 lg:col-span-2">
            <h4 className="text-xs font-sans font-bold text-white mb-2">
              Domínios Cadastrados ({domains.length})
            </h4>
            <p className="text-[11px] text-zinc-400 mb-6 font-sans">
              Estas chaves controlam as marcações dinâmicas das credenciais vazadas e alertam em caso de violação de subdomínios corporativos legítimos da organização.
            </p>

            {domains.length === 0 ? (
              <div className="border border-dashed border-zinc-800 rounded-xl py-12 flex flex-col items-center justify-center text-center">
                <Globe className="w-8 h-8 text-zinc-700 mb-2 animate-pulse" />
                <div className="text-xs font-mono text-zinc-500 uppercase tracking-wider font-bold">Nenhum Domínio Configurado</div>
                <p className="text-[11px] text-zinc-600 max-w-sm mt-1">
                  Todas as credenciais serão tratadas temporariamente sem detecção automática de ativos corporativos internos.
                </p>
              </div>
            ) : (
              <div className="grid grid-cols-1 md:grid-cols-2 gap-3.5">
                {domains.map((domain, idx) => (
                  <div 
                    key={idx}
                    className="bg-[#0A0A0B] border border-zinc-800/70 hover:border-zinc-800 rounded-lg p-3.5 flex items-center justify-between transition group"
                  >
                    <div className="flex items-center gap-3 min-w-0">
                      <div className="w-7 h-7 rounded bg-cyan-950/20 border border-cyan-800/60 flex items-center justify-center text-cyan-400 text-xs shrink-0 font-bold">
                        {idx + 1}
                      </div>
                      <div className="min-w-0">
                        <div className="text-xs font-mono font-bold text-zinc-200 truncate" title={domain}>
                          {domain}
                        </div>
                        <div className="text-[9px] text-zinc-600 font-mono uppercase tracking-wider">
                          Domínio Ativo
                        </div>
                      </div>
                    </div>

                    <button
                      onClick={() => handleDeleteDomain(domain)}
                      disabled={loading}
                      aria-label={`Remover domínio ${domain}`}
                      className="text-zinc-600 hover:text-red-400 p-1.5 rounded hover:bg-[#141418]/60 transition cursor-pointer disabled:opacity-40"
                      title={`Remover domínio "${domain}"`}
                    >
                      <Trash2 className="w-3.5 h-3.5" />
                    </button>
                  </div>
                ))}
              </div>
            )}
          </div>

          {/* Domain Form Panel (Right - col-span-1) */}
          <div className="bg-[#0E0E11] border border-zinc-800/80 rounded-xl p-6 lg:col-span-1 flex flex-col justify-between">
            <div>
              <h4 className="text-xs font-sans font-bold text-white mb-2 flex items-center gap-2">
                Novo Domínio Legítimo
              </h4>
              <p className="text-[11px] text-zinc-400 mb-4 leading-normal">
                Insira o domínio raiz da organização. E-mails e conexões vinculados a este domínio serão automaticamente rastreados e catalogados no Dashboard.
              </p>

              <form onSubmit={handleAddDomain} className="space-y-4">
                <div>
                  <label className="text-[9px] font-mono text-zinc-500 uppercase tracking-wider block font-bold mb-1.5">
                    Endereço de Domínio
                  </label>
                  <input
                    type="text"
                    value={newDomain}
                    onChange={(e) => setNewDomain(e.target.value)}
                    placeholder="ex: acme.corp ou suaempresa.com.br"
                    disabled={loading}
                    aria-label="Endereço de novo domínio corporativo legítimo"
                    className="w-full bg-[#0A0A0B] border border-zinc-800 rounded px-3.5 py-2 text-xs text-zinc-200 placeholder-zinc-700 focus:outline-none focus:border-cyan-500 font-mono"
                  />
                </div>

                {error && (
                  <div className="bg-red-950/20 border border-red-900/40 p-3 rounded-lg flex items-start gap-2 text-[11.5px] text-red-400 animate-fadeIn">
                    <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" />
                    <span>{error}</span>
                  </div>
                )}

                {success && (
                  <div className="bg-emerald-950/20 border border-emerald-900/40 p-3 rounded-lg flex items-start gap-2 text-[11.5px] text-emerald-400 animate-fadeIn">
                    <CheckCircle2 className="w-4 h-4 shrink-0 mt-0.5" />
                    <span>{success}</span>
                  </div>
                )}

                <button
                  type="submit"
                  disabled={loading}
                  className="w-full bg-cyan-950/20 hover:bg-cyan-900/30 border border-cyan-800/60 hover:border-cyan-500 text-cyan-400 py-2.5 rounded-lg text-xs font-mono font-bold uppercase tracking-wider transition cursor-pointer flex items-center justify-center gap-2 disabled:opacity-40"
                >
                  <Plus className="w-4 h-4" />
                  Cadastrar Domínio
                </button>
              </form>
            </div>

            <div className="bg-[#141418] border border-zinc-800 p-4 rounded-lg text-[10.5px] text-zinc-500 font-mono mt-6 flex gap-2">
              <Info className="w-4 h-4 text-cyan-500 shrink-0 mt-0.5" />
              <p className="leading-snug">
                Cadastre os domínios corporativos oficiais da sua organização (ex: <code className="text-cyan-400">suaempresa.com.br</code>) para correlacionar vazamentos e contas corporativas internas expostas.
              </p>
            </div>
          </div>
        </div>
      </section>

      {/* BLOCK 2: WEBHOOK CONFIGURATION */}
      <section className="space-y-4">
        <div>
          <h3 className="text-sm font-bold font-mono uppercase text-zinc-300 flex items-center gap-2 tracking-wider">
            <Bell className="w-4 h-4 text-red-400" />
            2. Notificações Estruturadas & Alertas (Webhooks)
          </h3>
          <div className="h-[1px] bg-zinc-800/60 mt-1.5 w-full"></div>
        </div>

        <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
          {/* Webhook Settings Panel */}
          <div className="bg-[#0E0E11] border border-zinc-800/80 rounded-xl p-6 lg:col-span-2 space-y-6">
            <div>
              <h4 className="text-xs font-sans font-bold text-white mb-2 flex items-center gap-2">
                Painel do Notificador de Incidentes
              </h4>
              <p className="text-[11px] text-zinc-400 leading-normal">
                Conecte o Sieve diretamente com seus canais internos por meio de Webhooks do Discord, Slack ou MS Teams para receber alertas instantâneos de conformidade em lotes importados ou análises de senha de funcionários.
              </p>
            </div>

            {staticMode && (
              <div className="p-3.5 rounded-lg border bg-amber-50 dark:bg-amber-950/25 border-amber-200 dark:border-amber-800/60 text-amber-900 dark:text-amber-200 text-xs font-mono flex items-start gap-2.5">
                <Info className="w-4 h-4 text-amber-600 dark:text-amber-400 shrink-0 mt-0.5" />
                <span>
                  O disparo de notificações via Webhook requer o backend self-hosted (Node.js ou Docker). No Modo Navegador Local, nenhuma requisição externa é disparada.
                </span>
              </div>
            )}

            {webhookSaveStatus && (
              <div className="p-3 bg-emerald-950/20 border border-emerald-900 text-emerald-300 rounded-lg text-xs font-mono animate-fadeIn">
                {webhookSaveStatus}
              </div>
            )}

            <form onSubmit={handleSaveWebhook} className="space-y-5 text-xs font-mono">
              <div className="flex items-center justify-between p-4 bg-[#0A0A0B] border border-zinc-800 rounded-lg">
                <div>
                  <span className="font-bold text-zinc-200 block">Ativar Envio de Notificações</span>
                  <span className="text-[10px] text-zinc-500 leading-relaxed">Encaminhar logs estruturados em tempo de varredura ativa</span>
                </div>
                <input
                  type="checkbox"
                  checked={webhookEnabled}
                  onChange={(e) => setWebhookEnabled(e.target.checked)}
                  aria-label="Ativar Envio de Notificações via Webhook"
                  className="rounded border-zinc-800 bg-[#0A0A0B] text-cyan-400 focus:ring-cyan-500 w-5 h-5 cursor-pointer"
                />
              </div>

              <div className="space-y-1.5">
                <label className="text-[10px] text-zinc-500 uppercase font-bold tracking-widest block">
                  URL de Integração (Slack / Discord Integration)
                </label>
                <input
                  type="text"
                  placeholder="Ex: https://discord.com/api/webhooks/999/xxx"
                  value={webhookUrl}
                  onChange={(e) => setWebhookUrl(e.target.value)}
                  disabled={!webhookEnabled}
                  aria-label="URL de Integração Webhook Slack ou Discord"
                  className="w-full bg-[#0A0A0B] border border-zinc-800 rounded-lg px-3.5 py-2.5 text-xs text-zinc-200 focus:outline-none focus:border-cyan-500 disabled:opacity-30 font-mono"
                />
              </div>

              <div className="space-y-3 p-4 bg-[#0A0A0B] border border-zinc-800/50 rounded-lg">
                <label className="text-[10px] text-zinc-500 uppercase font-bold tracking-widest block">
                  Filtros de Alarme do Canal
                </label>
                
                <div className="flex items-center gap-3 select-none">
                  <input
                    id="validOnly"
                    type="checkbox"
                    checked={alertOnValid}
                    onChange={(e) => setAlertOnValid(e.target.checked)}
                    disabled={!webhookEnabled}
                    className="rounded border-zinc-800 bg-[#0A0A0B] text-cyan-500 focus:ring-cyan-500 w-4 h-4 cursor-pointer"
                  />
                  <label htmlFor="validOnly" className="text-[11px] text-zinc-400 cursor-pointer">
                    Notificar ao identificar credencial <b className="text-emerald-400">Ativa (Válida)</b> no motor de varredura
                  </label>
                </div>

                <div className="flex items-center gap-3 select-none">
                  <input
                    id="nonComp"
                    type="checkbox"
                    checked={alertOnNonCompliant}
                    onChange={(e) => setAlertOnNonCompliant(e.target.checked)}
                    disabled={!webhookEnabled}
                    className="rounded border-zinc-800 bg-[#0A0A0B] text-cyan-500 focus:ring-cyan-500 w-4 h-4 cursor-pointer"
                  />
                  <label htmlFor="nonComp" className="text-[11px] text-zinc-400 cursor-pointer">
                    Notificar imediatamente ao catalogar credenciais <b className="text-red-400">Desconformes</b> no Sieve
                  </label>
                </div>
              </div>

              <div className="flex gap-2.5 justify-end pt-3">
                <button
                  type="button"
                  onClick={handleTriggerTestWebhook}
                  disabled={isTestingWebhook || !webhookUrl}
                  className="bg-[#141418] hover:bg-zinc-900 border border-zinc-800 text-zinc-300 font-bold px-4 py-2.5 rounded-lg cursor-pointer transition uppercase flex items-center gap-2 disabled:opacity-40 text-[10px]"
                >
                  <Send className="w-3.5 h-3.5 text-cyan-500" />
                  {isTestingWebhook ? 'Enviando...' : 'Testar Comunicação'}
                </button>
                
                <button
                  type="submit"
                  disabled={savingWebhook}
                  className="bg-cyan-950/20 hover:bg-cyan-900/30 border border-cyan-800/80 hover:border-cyan-500 text-cyan-400 font-bold px-5 py-2.5 rounded-lg cursor-pointer transition uppercase text-[10px] disabled:opacity-40"
                >
                  {savingWebhook ? 'Salvando...' : 'Salvar Preferências'}
                </button>
              </div>
            </form>
          </div>

          {/* Webhook Response Log & Help */}
          <div className="bg-[#0E0E11] border border-zinc-800/80 rounded-xl p-6 lg:col-span-1 flex flex-col justify-between space-y-4">
            <div>
              <h4 className="text-xs font-sans font-bold text-white mb-2">
                Logs de Resposta & Ajuda
              </h4>
              <p className="text-[11px] text-zinc-400 leading-relaxed mb-4">
                Quando você clica em <b>Testar Comunicação</b>, um payload no formato rico do Discord composto por embeds contendo credenciais mascaradas e alertas de vulnerabilidade será disparado.
              </p>

              {webhookTestStatus ? (
                <div className="p-3.5 bg-[#0A0A0B] border border-zinc-800 text-zinc-400 font-mono text-[10.5px] rounded-lg overflow-y-auto max-h-[170px] animate-fadeIn line-clamp-4">
                  <span className="text-zinc-600 uppercase block font-bold text-[9px] mb-1.5 tracking-wider">Log Sieve Webhook:</span>
                  {webhookTestStatus}
                </div>
              ) : (
                <div className="p-4 border border-dashed border-zinc-800 rounded-lg flex flex-col items-center justify-center text-center py-8">
                  <Activity className="w-6 h-6 text-zinc-700 mb-1.5 animate-pulse" />
                  <span className="text-[9px] font-mono text-zinc-500 uppercase tracking-wider font-bold">Nenhum teste disparado</span>
                </div>
              )}
            </div>

            <div className="bg-[#141418] border border-zinc-800/80 p-3.5 rounded-lg text-[10.5px] text-zinc-500 font-mono space-y-1">
              <span className="text-[9px] font-bold text-cyan-500 uppercase block tracking-wider">Estrutura do Alerta:</span>
              <p className="leading-snug">
                • Classificação de vazamento<br />
                • Origem / Banco de dados<br />
                • Status da Conta (Comprovada/Inativa)
              </p>
            </div>
          </div>
        </div>
      </section>

      {/* BLOCK 3: DATABASE BACKUP & RESTORE */}
      <section className="space-y-4 border-t border-zinc-800 pt-8 mt-6">
        <div>
          <h3 className="text-sm font-bold font-mono uppercase text-zinc-300 flex items-center gap-2 tracking-wider">
            <Database className="w-4 h-4 text-amber-500" />
            3. Salvaguarda de Dados (Backup & Recuperação Sieve)
          </h3>
          <div className="h-[1px] bg-zinc-800/60 mt-1.5 w-full"></div>
        </div>

        <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
          <div className="bg-[#0E0E11] border border-zinc-800/80 rounded-xl p-6 lg:col-span-2 space-y-6">
            <div>
              <h4 className="text-xs font-sans font-bold text-white mb-2 flex items-center gap-1.5">
                <Database className="w-4 h-4 text-cyan-500" />
                Backup Local e Autônomo Sieve (.json)
              </h4>
              <p className="text-[11px] text-zinc-400 leading-normal font-sans">
                Como os containers em nuvem do Sieve reiniciam e limpam o disco em intervalos periódicos, você pode exportar as suas credenciais cadastradas, regras configuradas e integrações em um arquivo de backup local seguro e recuperá-los instantaneamente no início do próximo dia de trabalho.
              </p>
            </div>

            {backupSuccess && (
              <div className="p-3 bg-emerald-950/25 border border-emerald-900/40 text-emerald-400 rounded-lg text-xs font-mono animate-fadeIn flex items-center gap-2">
                <CheckCircle2 className="w-4 h-4 shrink-0 text-emerald-400" />
                <span>{backupSuccess}</span>
              </div>
            )}

            {backupError && (
              <div className="p-3 bg-red-950/20 border border-red-900 text-red-300 rounded-lg text-xs font-mono animate-fadeIn flex items-center gap-2">
                <AlertCircle className="w-4 h-4 shrink-0 text-red-400" />
                <span>{backupError}</span>
              </div>
            )}

            <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs font-mono">
              {/* Card A: Export */}
              <div className="bg-[#0A0A0B] border border-zinc-800 p-5 rounded-lg flex flex-col justify-between space-y-4">
                <div className="space-y-1.5">
                  <span className="font-bold text-zinc-200 block text-xs flex items-center gap-1.5 font-sans">
                    <Download className="w-3.5 h-3.5 text-cyan-400" />
                    Gerar Exportação
                  </span>
                  <span className="text-[11px] text-zinc-500 leading-relaxed font-sans block">
                    Faça download de todas as credenciais vazadas e suas respectivas parametrizações do Sieve no formato JSON original.
                  </span>
                </div>

                {exporting && (
                  <div className="space-y-1.5 p-2.5 bg-[#141418] rounded-lg border border-cyan-900/40 animate-fade-in font-sans">
                    <div className="flex items-center justify-between text-[11px] text-cyan-400 font-mono">
                      <span className="flex items-center gap-1.5 font-sans truncate text-[10.5px]">
                        <Loader2 className="w-3 h-3 animate-spin shrink-0 text-cyan-400" />
                        {exportStatusText || 'Exportando...'}
                      </span>
                      <span className="font-bold shrink-0">{exportProgress}%</span>
                    </div>
                    <div className="w-full bg-[#0A0A0B] border border-zinc-800 rounded-full h-2 overflow-hidden">
                      <div 
                        className="bg-cyan-500 h-full transition-all duration-300 rounded-full shadow-[0_0_8px_rgba(6,182,212,0.5)]" 
                        style={{ width: `${exportProgress}%` }}
                      />
                    </div>
                  </div>
                )}

                <button
                  type="button"
                  onClick={handleExportDatabase}
                  disabled={exporting}
                  className="w-full bg-[#141418] hover:bg-zinc-900 border border-zinc-800 hover:border-cyan-800 text-zinc-300 hover:text-cyan-400 font-bold px-4 py-2.5 rounded-lg cursor-pointer transition uppercase text-[10px] tracking-wider disabled:opacity-45 font-mono flex items-center justify-center gap-1.5"
                >
                  {exporting ? (
                    <>
                      <Loader2 className="w-3.5 h-3.5 animate-spin" />
                      Exportando ({exportProgress}%)...
                    </>
                  ) : (
                    <>
                      <Download className="w-3.5 h-3.5" />
                      Exportar Banco Sieve
                    </>
                  )}
                </button>
              </div>

              {/* Card B: Import */}
              <div className="bg-[#0A0A0B] border border-zinc-800 p-5 rounded-lg flex flex-col justify-between space-y-4 text-xs font-mono">
                <div className="space-y-1.5">
                  <span className="font-bold text-zinc-200 block text-xs flex items-center gap-1.5 font-sans">
                    <Upload className="w-3.5 h-3.5 text-amber-500" />
                    Restaurar do Backup
                  </span>
                  <span className="text-[11px] text-zinc-500 leading-relaxed font-sans block">
                    Selecione um arquivo de backup prévio <b>(.json)</b> para sobregravar seu banco de dados e restaurar o estado completo.
                  </span>
                </div>
                <div>
                  <input
                    ref={fileInputRef}
                    id="db-restore-file"
                    type="file"
                    accept=".json"
                    onChange={handleImportDatabase}
                    className="hidden"
                  />
                  <button
                    type="button"
                    onClick={() => fileInputRef.current?.click()}
                    disabled={restoring}
                    className="w-full bg-[#141418] hover:bg-zinc-900 border border-zinc-800 hover:border-amber-900/50 text-zinc-300 hover:text-amber-400 font-bold px-4 py-2.5 rounded-lg cursor-pointer transition uppercase text-[10px] tracking-wider disabled:opacity-45 font-mono flex items-center justify-center gap-1.5"
                  >
                    {restoring ? (
                      <>
                        <Loader2 className="w-3.5 h-3.5 animate-spin text-amber-500" />
                        Restaurando...
                      </>
                    ) : (
                      <>
                        <Upload className="w-3.5 h-3.5 text-amber-500" />
                        Upload Backup .JSON
                      </>
                    )}
                  </button>
                </div>
              </div>

              {/* Card C: Limpeza de Armazenamento Local */}
              <div className="bg-[#0A0A0B] border border-zinc-800 p-5 rounded-lg flex flex-col justify-between space-y-4 text-xs font-mono md:col-span-2">
                <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
                  <div className="space-y-1">
                    <span className="font-bold text-zinc-200 block text-xs flex items-center gap-1.5 font-sans">
                      <Trash2 className="w-3.5 h-3.5 text-rose-500" />
                      Privacidade & Limpeza de Armazenamento Local (localStorage)
                    </span>
                    <span className="text-[11px] text-zinc-500 leading-relaxed font-sans block">
                      Como o Sieve opera 100% offline, todas as identidades e configurações ficam salvas no navegador desta máquina. Ao encerrar sessões em computadores compartilhados ou corporativos, limpe o cache local abaixo.
                    </span>
                  </div>
                  <button
                    type="button"
                    onClick={handleClearLocalStorage}
                    className="shrink-0 bg-rose-950/20 hover:bg-rose-950/40 border border-rose-900/50 hover:border-rose-600/80 text-rose-400 font-bold px-4 py-2.5 rounded-lg cursor-pointer transition uppercase text-[10px] tracking-wider font-mono flex items-center justify-center gap-1.5"
                  >
                    <Trash2 className="w-3.5 h-3.5 text-rose-500" />
                    Limpar Armazenamento Local
                  </button>
                </div>
              </div>

              {staticMode && onLoadDemoData && (
                <div className="bg-zinc-50 dark:bg-[#0A0A0B] border border-zinc-200 dark:border-zinc-800 p-5 rounded-lg flex flex-col justify-between space-y-4 text-xs font-mono md:col-span-2">
                  <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
                    <div className="space-y-1">
                      <span className="font-bold text-zinc-900 dark:text-zinc-200 block text-xs flex items-center gap-1.5 font-sans">
                        <Database className="w-3.5 h-3.5 text-cyan-600 dark:text-cyan-400" />
                        Base Fictícia de Demonstração (@acme.corp)
                      </span>
                      <span className="text-[11px] text-zinc-600 dark:text-zinc-500 leading-relaxed font-sans block">
                        Carregue um conjunto de credenciais fictícias diretamente no IndexedDB do seu navegador para testar gráficos, regras e relatórios sem enviar arquivos reais.
                      </span>
                    </div>
                    <button
                      type="button"
                      onClick={() => {
                        onLoadDemoData();
                        setBackupSuccess('Base fictícia de demonstração (@acme.corp) carregada localmente no navegador!');
                      }}
                      className="shrink-0 bg-cyan-50 hover:bg-cyan-100 dark:bg-cyan-950/30 dark:hover:bg-cyan-900/40 border border-cyan-200 dark:border-cyan-800/70 text-cyan-800 dark:text-cyan-300 font-bold px-4 py-2.5 rounded-lg cursor-pointer transition uppercase text-[10px] tracking-wider font-mono flex items-center justify-center gap-1.5"
                    >
                      <Database className="w-3.5 h-3.5" />
                      Carregar Dados Demo
                    </button>
                  </div>
                </div>
              )}
            </div>
          </div>

          {/* Guidelines / Help */}
          <div className="bg-[#0E0E11] border border-zinc-800/80 rounded-xl p-6 lg:col-span-1 flex flex-col justify-between space-y-4 text-xs font-mono">
            <div className="space-y-4">
              <h4 className="text-xs font-sans font-bold text-white flex items-center gap-1.5">
                <FileJson className="w-4 h-4 text-amber-500" />
                Instruções de Uso
              </h4>
              <div className="text-[11px] text-zinc-400 leading-relaxed space-y-3 font-sans">
                <p>
                  <b>1. Ao encerrar o expediente:</b> Clique em <span className="text-cyan-400 font-bold">Exportar Banco Sieve</span> para obter o backup offline atualizado.
                </p>
                <p>
                  <b>2. No início de cada dia:</b> Após o Sieve inicializar, vá em Configurações, selecione <span className="text-amber-500 font-bold font-sans text-[11px]">Upload Backup .JSON</span> e escolha o arquivo baixado.
                </p>
                <p>
                  <b>3. Consistência Total:</b> Suas regras, endpoints de webhook, validações AD e toda a massa de dados de credenciais voltarão ao ar instantaneamente.
                </p>
              </div>
            </div>

            <div className="bg-[#141418] border border-zinc-800 p-3 rounded-lg text-[10.5px] text-zinc-500 font-mono text-center">
              Recurso Sieve Autônomo focado em privacidade absoluta de dados corporativos.
            </div>
          </div>
        </div>
      </section>

      {/* BLOCK 4: PALETTE / THEME SELECTION */}
      <section className="space-y-4 border-t border-zinc-800 pt-8 mt-6">
        <div>
          <h3 className="text-sm font-bold font-mono uppercase text-zinc-300 flex items-center gap-2 tracking-wider">
            <Palette className="w-4 h-4 text-cyan-400" />
            4. Paleta de Cores & Apresentação (Tema)
          </h3>
          <div className="h-[1px] bg-zinc-800/60 mt-1.5 w-full"></div>
        </div>

        <div className="bg-[#0E0E11] border border-zinc-800/80 rounded-xl p-6 space-y-6">
          <div>
            <h4 className="text-xs font-sans font-bold text-white mb-2 flex items-center gap-1.5">
              Personalização Visual do Sieve
            </h4>
            <p className="text-[11px] text-zinc-400 leading-normal font-sans">
              Gerencie a paleta de cores preferida para sua interface de tratamento. Selecione entre o clássico estilo Dark Mode focado em operações norturnas de alta legibilidade de terminal, ou a nova paleta Light Mode ideal para apresentações executivas e relatórios claros de tratamento.
            </p>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4 max-w-xl text-left">
            {/* Dark Mode Button Option */}
            <button
              id="theme-toggle-dark"
              type="button"
              onClick={() => onThemeChange?.('dark')}
              className={`flex items-center gap-4 p-4 rounded-lg border text-left cursor-pointer transition select-none w-full ${
                theme === 'dark'
                  ? 'bg-cyan-950/25 border-cyan-500 text-white shadow-[0_0_12px_rgba(6,182,212,0.15)]'
                  : 'bg-[#0A0A0B] border-zinc-800 hover:border-zinc-800 text-zinc-400 hover:text-zinc-200'
              }`}
            >
              <div className={`p-2.5 rounded-lg border shrink-0 ${
                theme === 'dark' ? 'bg-cyan-900/30 border-cyan-500/50 text-cyan-400' : 'bg-[#141418] border-zinc-800 text-zinc-500'
              }`}>
                <Moon className="w-5 h-5" />
              </div>
              <div className="min-w-0">
                <span className="block text-xs font-mono font-bold uppercase tracking-wider text-white">Classic Dark Mode</span>
                <span className="block text-[10px] text-zinc-500 font-sans mt-0.5 whitespace-normal leading-normal">Operações críticas seguras e eye-safe com contraste ideal de laboratório</span>
              </div>
            </button>

            {/* Light Mode Button Option */}
            <button
              id="theme-toggle-light"
              type="button"
              onClick={() => onThemeChange?.('light')}
              className={`flex items-center gap-4 p-4 rounded-lg border text-left cursor-pointer transition select-none w-full ${
                theme === 'light'
                  ? 'bg-cyan-950/25 border-cyan-500 text-[#0891b2]'
                  : 'bg-[#0A0A0B] border-zinc-800 hover:border-zinc-800 text-zinc-400 hover:text-zinc-200'
              }`}
            >
              <div className={`p-2.5 rounded-lg border shrink-0 ${
                theme === 'light' ? 'bg-cyan-50 border-cyan-200 text-[#0891b2]' : 'bg-[#141418] border-zinc-800 text-zinc-500'
              }`}>
                <Sun className="w-5 h-5" />
              </div>
              <div className="min-w-0">
                <span className="block text-xs font-mono font-bold uppercase tracking-wider text-white">Modern Light Mode</span>
                <span className="block text-[10px] text-zinc-500 font-sans mt-0.5 whitespace-normal leading-normal">Estilo moderno de alta legibilidade, ideal para relatórios corporativos executivos</span>
              </div>
            </button>
          </div>
        </div>
      </section>

      {/* BLOCK 5: DYNAMIC CSV IMPORT HEADER MAPPING */}
      <section className="space-y-4 border-t border-zinc-800 pt-8 mt-6">
        <div>
          <h3 className="text-sm font-bold font-mono uppercase text-zinc-300 flex items-center gap-2 tracking-wider">
            <Sliders className="w-4 h-4 text-cyan-400" />
            5. Mapeamento de Cabeçalhos para Importação de CSV
          </h3>
          <div className="h-[1px] bg-zinc-800/60 mt-1.5 w-full"></div>
        </div>

        <div className="bg-[#0E0E11] border border-zinc-800/80 rounded-xl p-6 space-y-6">
          <div>
            <h4 className="text-xs font-sans font-bold text-white mb-2 flex items-center gap-2">
              Definição de Aliases de Colunas
            </h4>
            <p className="text-[11px] text-zinc-400 leading-normal font-sans">
              Especifique uma lista separada por vírgulas de termos ou nomes de colunas que o leitor de arquivos (.csv ou .txt) deve procurar para identificar cada campo. O Sieve removerá automaticamente acentos e normalizará os termos para garantir ampla compatibilidade.
            </p>
          </div>

          <form onSubmit={handleUpdateCsvMapping} className="space-y-4">
            <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
              <div>
                <label className="text-[10px] font-mono text-zinc-400 uppercase tracking-wider block font-bold mb-1.5">
                  Usuário / Login (username)
                </label>
                <input
                  type="text"
                  value={csvMapping.username}
                  onChange={(e) => setCsvMapping(prev => ({ ...prev, username: e.target.value }))}
                  placeholder="usuario, user, login, nome"
                  aria-label="Mapeamento de Cabeçalho CSV para Usuário ou Login"
                  className="w-full bg-[#070708] border border-zinc-800 hover:border-zinc-800 focus:border-cyan-500 text-xs px-3.5 py-2.5 rounded-lg text-white font-mono placeholder-zinc-700 outline-none transition"
                />
              </div>

              <div>
                <label className="text-[10px] font-mono text-zinc-400 uppercase tracking-wider block font-bold mb-1.5">
                  Endereço de E-mail (email)
                </label>
                <input
                  type="text"
                  value={csvMapping.email}
                  onChange={(e) => setCsvMapping(prev => ({ ...prev, email: e.target.value }))}
                  placeholder="email, e-mail, mail"
                  aria-label="Mapeamento de Cabeçalho CSV para Endereço de E-mail"
                  className="w-full bg-[#070708] border border-zinc-800 hover:border-zinc-800 focus:border-cyan-500 text-xs px-3.5 py-2.5 rounded-lg text-white font-mono placeholder-zinc-700 outline-none transition"
                />
              </div>

              <div>
                <label className="text-[10px] font-mono text-zinc-400 uppercase tracking-wider block font-bold mb-1.5">
                  Senha (password)
                </label>
                <input
                  type="text"
                  value={csvMapping.password}
                  onChange={(e) => setCsvMapping(prev => ({ ...prev, password: e.target.value }))}
                  placeholder="senha, password, pass, key"
                  aria-label="Mapeamento de Cabeçalho CSV para Senha"
                  className="w-full bg-[#070708] border border-zinc-800 hover:border-zinc-800 focus:border-cyan-500 text-xs px-3.5 py-2.5 rounded-lg text-white font-mono placeholder-zinc-700 outline-none transition"
                />
              </div>

              <div>
                <label className="text-[10px] font-mono text-zinc-400 uppercase tracking-wider block font-bold mb-1.5">
                  URL / Host (url)
                </label>
                <input
                  type="text"
                  value={csvMapping.url}
                  onChange={(e) => setCsvMapping(prev => ({ ...prev, url: e.target.value }))}
                  placeholder="url, link, site, host"
                  aria-label="Mapeamento de Cabeçalho CSV para URL ou Host"
                  className="w-full bg-[#070708] border border-zinc-800 hover:border-zinc-800 focus:border-cyan-500 text-xs px-3.5 py-2.5 rounded-lg text-white font-mono placeholder-zinc-700 outline-none transition"
                />
              </div>

              <div>
                <label className="text-[10px] font-mono text-zinc-400 uppercase tracking-wider block font-bold mb-1.5">
                  Fonte / Origem (source)
                </label>
                <input
                  type="text"
                  value={csvMapping.source}
                  onChange={(e) => setCsvMapping(prev => ({ ...prev, source: e.target.value }))}
                  placeholder="fonte, origem, source, leak"
                  aria-label="Mapeamento de Cabeçalho CSV para Fonte ou Origem"
                  className="w-full bg-[#070708] border border-zinc-800 hover:border-zinc-800 focus:border-cyan-500 text-xs px-3.5 py-2.5 rounded-lg text-white font-mono placeholder-zinc-700 outline-none transition"
                />
              </div>

              <div>
                <label className="text-[10px] font-mono text-zinc-400 uppercase tracking-wider block font-bold mb-1.5">
                  CPF (cpf)
                </label>
                <input
                  type="text"
                  value={csvMapping.cpf}
                  onChange={(e) => setCsvMapping(prev => ({ ...prev, cpf: e.target.value }))}
                  placeholder="cpf"
                  aria-label="Mapeamento de Cabeçalho CSV para CPF"
                  className="w-full bg-[#070708] border border-zinc-800 hover:border-zinc-800 focus:border-cyan-500 text-xs px-3.5 py-2.5 rounded-lg text-white font-mono placeholder-zinc-700 outline-none transition"
                />
              </div>

              <div>
                <label className="text-[10px] font-mono text-zinc-400 uppercase tracking-wider block font-bold mb-1.5">
                  Vazamento Interno (internal)
                </label>
                <input
                  type="text"
                  value={csvMapping.internal}
                  onChange={(e) => setCsvMapping(prev => ({ ...prev, internal: e.target.value }))}
                  placeholder="interno, internal"
                  aria-label="Mapeamento de Cabeçalho CSV para Vazamento Interno"
                  className="w-full bg-[#070708] border border-zinc-800 hover:border-zinc-800 focus:border-cyan-500 text-xs px-3.5 py-2.5 rounded-lg text-white font-mono placeholder-zinc-700 outline-none transition"
                />
              </div>

              <div>
                <label className="text-[10px] font-mono text-zinc-400 uppercase tracking-wider block font-bold mb-1.5">
                  Data do Vazamento (breachDate)
                </label>
                <input
                  type="text"
                  value={csvMapping.breachDate}
                  onChange={(e) => setCsvMapping(prev => ({ ...prev, breachDate: e.target.value }))}
                  placeholder="data_vazamento, data, breach_date"
                  aria-label="Mapeamento de Cabeçalho CSV para Data do Vazamento"
                  className="w-full bg-[#070708] border border-zinc-800 hover:border-zinc-800 focus:border-cyan-500 text-xs px-3.5 py-2.5 rounded-lg text-white font-mono placeholder-zinc-700 outline-none transition"
                />
              </div>

              <div>
                <label className="text-[10px] font-mono text-zinc-400 uppercase tracking-wider block font-bold mb-1.5">
                  User Agent / Navegador (userAgent)
                </label>
                <input
                  type="text"
                  value={csvMapping.userAgent}
                  onChange={(e) => setCsvMapping(prev => ({ ...prev, userAgent: e.target.value }))}
                  placeholder="user_agent, browser, navegador"
                  aria-label="Mapeamento de Cabeçalho CSV para User Agent ou Navegador"
                  className="w-full bg-[#070708] border border-zinc-800 hover:border-zinc-800 focus:border-cyan-500 text-xs px-3.5 py-2.5 rounded-lg text-white font-mono placeholder-zinc-700 outline-none transition"
                />
              </div>

              <div>
                <label className="text-[10px] font-mono text-zinc-400 uppercase tracking-wider block font-bold mb-1.5">
                  Endereço IP (ipAddress)
                </label>
                <input
                  type="text"
                  value={csvMapping.ipAddress}
                  onChange={(e) => setCsvMapping(prev => ({ ...prev, ipAddress: e.target.value }))}
                  placeholder="ip, ip_address, address, endereco"
                  aria-label="Mapeamento de Cabeçalho CSV para Endereço IP"
                  className="w-full bg-[#070708] border border-zinc-800 hover:border-zinc-800 focus:border-cyan-500 text-xs px-3.5 py-2.5 rounded-lg text-white font-mono placeholder-zinc-700 outline-none transition"
                />
              </div>

              <div>
                <label className="text-[10px] font-mono text-zinc-400 uppercase tracking-wider block font-bold mb-1.5">
                  Data de Infecção (infectionDate)
                </label>
                <input
                  type="text"
                  value={csvMapping.infectionDate || ''}
                  onChange={(e) => setCsvMapping(prev => ({ ...prev, infectionDate: e.target.value }))}
                  placeholder="infection_date, data_infeccao"
                  aria-label="Mapeamento de Cabeçalho CSV para Data de Infecção"
                  className="w-full bg-[#070708] border border-zinc-800 hover:border-zinc-800 focus:border-cyan-500 text-xs px-3.5 py-2.5 rounded-lg text-white font-mono placeholder-zinc-700 outline-none transition"
                />
              </div>
            </div>

            {csvMappingError && (
              <div className="bg-red-950/20 border border-red-900/40 p-3 rounded-lg flex items-start gap-2 text-[11.5px] text-red-400 mt-2 animate-fadeIn font-mono">
                <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" />
                <span>{csvMappingError}</span>
              </div>
            )}

            {csvMappingSuccess && (
              <div className="bg-emerald-950/20 border border-emerald-900/40 p-3 rounded-lg flex items-start gap-2 text-[11.5px] text-emerald-400 mt-2 animate-fadeIn font-mono">
                <CheckCircle2 className="w-4 h-4 shrink-0 mt-0.5" />
                <span>{csvMappingSuccess}</span>
              </div>
            )}

            <div className="flex justify-end pt-2">
              <button
                type="submit"
                disabled={csvMappingLoading}
                className="bg-cyan-600 hover:bg-cyan-500 border border-cyan-500 hover:border-cyan-400 text-white font-mono font-bold text-[10px] tracking-wider uppercase px-5 py-2.5 rounded-lg transition disabled:opacity-45 flex items-center gap-1.5 cursor-pointer shadow-[0_0_12px_rgba(6,182,212,0.15)] hover:shadow-[0_0_16px_rgba(6,182,212,0.3)] select-none"
              >
                {csvMappingLoading ? (
                  <>
                    <Loader2 className="w-3.5 h-3.5 animate-spin" />
                    Salvando Parâmetros...
                  </>
                ) : (
                  <>
                    <Sliders className="w-3.5 h-3.5" />
                    Salvar Parâmetros de Importação
                  </>
                )}
              </button>
            </div>
          </form>
        </div>
      </section>

      {/* MODAL: EXPORTAR COM SENHA */}
      <Modal
        open={showExportModal}
        onClose={() => !exporting && setShowExportModal(false)}
        closeDisabled={exporting}
        titleId="modal-export-backup-title"
        maxWidthClassName="max-w-md"
        containerClassName="bg-[#0E0E11] border border-cyan-800/30 rounded-xl w-full shadow-2xl overflow-hidden"
        title={
          <div className="flex items-center gap-3">
            <div className="p-2.5 bg-cyan-950/20 border border-cyan-900/40 rounded-xl text-cyan-400">
              <Lock className="w-5 h-5" />
            </div>
            <div>
              <h3 className="text-xs font-bold font-mono uppercase text-white tracking-wider">Criptografar Backup</h3>
              <p className="text-[11px] text-zinc-400 font-sans">Forneça uma senha para embaralhar e proteger o arquivo.</p>
            </div>
          </div>
        }
      >
        <div className="p-6 space-y-5">
          <div className="space-y-4">
            <div className="space-y-1.5">
              <label htmlFor="export-backup-password" className="text-[10px] font-mono uppercase text-zinc-400 tracking-wider font-bold">
                Definir Senha de Segurança
              </label>
              <div className="relative">
                <input
                  id="export-backup-password"
                  type={showExportPassword ? 'text' : 'password'}
                  value={exportPassword}
                  onChange={(e) => setExportPassword(e.target.value)}
                  placeholder="Insira a senha secreta do backup..."
                  className="w-full bg-[#070708] border border-zinc-800 hover:border-zinc-700 focus:border-cyan-500 text-xs px-3.5 py-2.5 rounded-lg text-white font-mono placeholder-zinc-700 outline-none transition pr-10"
                  onKeyDown={(e) => {
                    if (e.key === 'Enter' && exportPassword) void executeExportDatabase();
                  }}
                />
                <button
                  type="button"
                  onClick={() => setShowExportPassword(!showExportPassword)}
                  aria-label={showExportPassword ? 'Ocultar senha do backup' : 'Exibir senha do backup'}
                  className="absolute right-3 top-1/2 -translate-y-1/2 text-zinc-400 hover:text-zinc-200 transition cursor-pointer"
                >
                  {showExportPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                </button>
              </div>
              <span className="text-[9.5px] text-zinc-500 leading-relaxed font-sans block font-medium">
                Aviso: Guarde esta senha pois ela será obrigatória para descriptografar e restaurar este backup.
              </span>
            </div>

            {exporting && (
              <div className="space-y-2 p-3 bg-[#070708] rounded-lg border border-cyan-900/50 animate-fade-in font-sans">
                <div className="flex items-center justify-between text-xs text-cyan-400 font-mono">
                  <span className="flex items-center gap-2 font-sans truncate text-[11px]">
                    <Loader2 className="w-3.5 h-3.5 animate-spin shrink-0 text-cyan-400" />
                    {exportStatusText || 'Processando exportação...'}
                  </span>
                  <span className="font-bold shrink-0">{exportProgress}%</span>
                </div>
                <div className="w-full bg-[#141418] border border-zinc-800 rounded-full h-2 overflow-hidden">
                  <div
                    className="bg-cyan-500 h-full transition-all duration-300 rounded-full shadow-[0_0_8px_rgba(6,182,212,0.5)]"
                    style={{ width: `${exportProgress}%` }}
                  />
                </div>
              </div>
            )}
          </div>

          <div className="flex items-center gap-3 pt-2">
            <button
              type="button"
              onClick={() => setShowExportModal(false)}
              disabled={exporting}
              className="flex-1 bg-transparent hover:bg-zinc-900 disabled:opacity-40 border border-zinc-800 text-zinc-400 hover:text-white font-bold py-2.5 rounded-lg text-[10px] font-mono tracking-wider transition uppercase cursor-pointer"
            >
              Cancelar
            </button>
            <button
              type="button"
              onClick={() => void executeExportDatabase()}
              disabled={!exportPassword || exporting}
              className="flex-1 bg-cyan-600 hover:bg-cyan-500 disabled:bg-cyan-950/20 disabled:border-cyan-900/30 disabled:text-cyan-800 border border-cyan-500 text-white font-bold py-2.5 rounded-lg text-[10px] font-mono tracking-wider transition uppercase flex items-center justify-center gap-1.5 cursor-pointer"
            >
              {exporting ? (
                <>
                  <Loader2 className="w-3.5 h-3.5 animate-spin" />
                  <span>Exportando ({exportProgress}%)...</span>
                </>
              ) : (
                <>
                  <Download className="w-3.5 h-3.5" />
                  <span>Exportar Protegido</span>
                </>
              )}
            </button>
          </div>
        </div>
      </Modal>

      {/* MODAL: IMPORTAR / DESCRIPTOGRAFAR COM SENHA */}
      <Modal
        open={showImportModal}
        onClose={() => {
          if (restoring) return;
          setShowImportModal(false);
          setPendingBackupFile(null);
        }}
        closeDisabled={restoring}
        titleId="modal-import-backup-title"
        maxWidthClassName="max-w-md"
        containerClassName="bg-[#0E0E11] border border-amber-800/30 rounded-xl w-full shadow-2xl overflow-hidden"
        title={
          <div className="flex items-center gap-3">
            <div className="p-2.5 bg-amber-950/20 border border-amber-900/40 rounded-xl text-amber-500">
              <Unlock className="w-5 h-5" />
            </div>
            <div>
              <h3 className="text-xs font-bold font-mono uppercase text-white tracking-wider">Descriptografar Backup</h3>
              <p className="text-[11px] text-zinc-400 font-sans">
                Este arquivo de backup está criptografado. Digite a senha correspondente para restaurá-lo.
              </p>
            </div>
          </div>
        }
      >
        <div className="p-6 space-y-5">
          {importModalError && (
            <div role="alert" className="p-3 bg-red-950/20 border border-red-900 text-red-400 rounded-lg text-xs font-mono flex items-center gap-2">
              <AlertCircle className="w-4 h-4 shrink-0" />
              <span>{importModalError}</span>
            </div>
          )}

          <div className="space-y-4">
            <div className="space-y-1.5">
              <label htmlFor="import-backup-password" className="text-[10px] font-mono uppercase text-zinc-400 tracking-wider font-bold">
                Chave de Descriptografia
              </label>
              <div className="relative">
                <input
                  id="import-backup-password"
                  type={showImportPassword ? 'text' : 'password'}
                  value={importPassword}
                  onChange={(e) => setImportPassword(e.target.value)}
                  placeholder="Digite a senha deste backup..."
                  disabled={restoring}
                  className="w-full bg-[#070708] border border-zinc-800 hover:border-zinc-700 focus:border-amber-500 text-xs px-3.5 py-2.5 rounded-lg text-white font-mono placeholder-zinc-700 outline-none transition pr-10 disabled:opacity-50"
                  onKeyDown={(e) => {
                    if (e.key === 'Enter' && importPassword && !restoring) void executeImportDecryption();
                  }}
                />
                <button
                  type="button"
                  onClick={() => setShowImportPassword(!showImportPassword)}
                  aria-label={showImportPassword ? 'Ocultar senha do backup' : 'Exibir senha do backup'}
                  className="absolute right-3 top-1/2 -translate-y-1/2 text-zinc-400 hover:text-zinc-200 transition cursor-pointer"
                >
                  {showImportPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                </button>
              </div>
            </div>

            {restoring && (
              <div className="space-y-2 p-3 bg-[#070708] rounded-lg border border-amber-900/50 animate-fade-in font-sans">
                <div className="flex items-center justify-between text-xs text-amber-400 font-mono">
                  <span className="flex items-center gap-2 font-sans truncate text-[11px]">
                    <Loader2 className="w-3.5 h-3.5 animate-spin shrink-0 text-amber-400" />
                    {importStatusText || 'Descriptografando backup...'}
                  </span>
                  <span className="font-bold shrink-0">{importProgress}%</span>
                </div>
                <div className="w-full bg-[#141418] border border-zinc-800 rounded-full h-2 overflow-hidden">
                  <div
                    className="bg-amber-500 h-full transition-all duration-300 rounded-full shadow-[0_0_8px_rgba(245,158,11,0.5)]"
                    style={{ width: `${importProgress}%` }}
                  />
                </div>
              </div>
            )}
          </div>

          <div className="flex items-center gap-3 pt-2">
            <button
              type="button"
              onClick={() => {
                setShowImportModal(false);
                setPendingBackupFile(null);
              }}
              disabled={restoring}
              className="flex-1 bg-transparent hover:bg-zinc-900 border border-zinc-800 text-zinc-400 hover:text-white font-bold py-2.5 rounded-lg text-[10px] font-mono tracking-wider transition uppercase cursor-pointer disabled:opacity-40"
            >
              Cancelar
            </button>
            <button
              type="button"
              onClick={() => void executeImportDecryption()}
              disabled={!importPassword || restoring}
              className="flex-1 bg-amber-600 hover:bg-amber-500 disabled:bg-amber-950/20 disabled:border-amber-900/30 disabled:text-amber-800 border border-amber-500 text-black font-bold py-2.5 rounded-lg text-[10px] font-mono tracking-wider transition uppercase flex items-center justify-center gap-1.5 cursor-pointer shadow-md"
            >
              {restoring ? (
                <>
                  <Loader2 className="w-3.5 h-3.5 animate-spin text-black" />
                  <span>Processando ({importProgress}%)...</span>
                </>
              ) : (
                <>
                  <Unlock className="w-3.5 h-3.5 text-black" />
                  <span>Descriptografar</span>
                </>
              )}
            </button>
          </div>
        </div>
      </Modal>

      {/* Confirmation Modal for Clearing Local Storage */}
      <Modal
        open={showClearStorageModal}
        onClose={() => setShowClearStorageModal(false)}
        titleId="modal-clear-storage-title"
        maxWidthClassName="max-w-md"
        containerClassName="bg-[#0E0E11] border border-rose-900/60 rounded-xl w-full shadow-2xl overflow-hidden"
        title={
          <div className="flex items-center gap-3">
            <div className="p-2 bg-rose-950/40 border border-rose-900/50 rounded-lg text-rose-400">
              <Trash2 className="w-5 h-5" />
            </div>
            <div>
              <h3 className="text-sm font-bold text-white font-sans">Limpar Armazenamento Local</h3>
              <p className="text-[11px] text-zinc-400 font-sans">Esta ação remove dados em cache no navegador desta máquina</p>
            </div>
          </div>
        }
      >
        <div className="p-6 space-y-5">
          <div className="bg-rose-950/20 border border-rose-900/30 p-3.5 rounded-lg text-xs font-mono text-rose-300/90 leading-relaxed space-y-1.5">
            <p>
              Atenção: Todas as credenciais em cache (localStorage e IndexedDB), regras, métricas e sua sessão ativa serão removidas deste navegador.
            </p>
            <p className="text-[10.5px] text-zinc-400 font-sans">
              Recomendado ao encerrar o uso em computadores compartilhados. Seus dados no servidor Sieve não serão afetados se houver sincronização ativa.
            </p>
          </div>

          <div className="flex gap-3 pt-2">
            <button
              type="button"
              onClick={() => setShowClearStorageModal(false)}
              className="flex-1 bg-transparent hover:bg-zinc-900 border border-zinc-800 text-zinc-400 hover:text-white font-bold py-2.5 rounded-lg text-[10px] font-mono tracking-wider transition uppercase cursor-pointer"
            >
              Cancelar
            </button>
            <button
              type="button"
              onClick={() => void executeClearLocalStorage()}
              className="flex-1 bg-rose-600 hover:bg-rose-500 border border-rose-500 text-white font-bold py-2.5 rounded-lg text-[10px] font-mono tracking-wider transition uppercase flex items-center justify-center gap-1.5 cursor-pointer shadow-md"
            >
              <Trash2 className="w-3.5 h-3.5" />
              <span>Confirmar Limpeza</span>
            </button>
          </div>
        </div>
      </Modal>
    </motion.div>
  );
}
