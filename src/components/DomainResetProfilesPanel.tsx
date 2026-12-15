import React, { useMemo, useState } from 'react';
import {
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Globe2,
  Loader2,
  Plus,
  Route,
  ShieldAlert,
  Trash2,
  Webhook,
  Wifi,
} from 'lucide-react';
import type { DomainResetProfile, HttpResetMethod, ResetProfilePreset } from '../types';
import {
  HTTP_RESET_METHODS,
  RESET_PROFILE_PRESETS,
  extractHostnameFromCredentialUrl,
  parseDomainPatternsInput,
  resolveDomainResetProfile,
} from '../lib/resetProfiles';
import { HeadersEditor, type HeaderRow } from './HeadersEditor';

interface DomainResetProfilesPanelProps {
  profiles: DomainResetProfile[];
  onChangeProfiles: (next: DomainResetProfile[]) => void;
  fallbackToDefault: boolean;
  onChangeFallbackToDefault: (next: boolean) => void;
  disabled?: boolean;
  sessionId?: string | null;
}

interface ProfileTestFeedback {
  loading: boolean;
  success?: boolean;
  message?: string;
  latencyMs?: number;
}

function headersRecordToRows(record?: Record<string, string>): HeaderRow[] {
  const entries = Object.entries(record || {});
  if (entries.length === 0) {
    return [{ key: 'Content-Type', value: 'application/json' }];
  }
  return entries.map(([key, value]) => ({ key, value: String(value ?? '') }));
}

function headerRowsToRecord(rows: HeaderRow[]): Record<string, string> {
  const out: Record<string, string> = {};
  for (const row of rows) {
    const k = row.key.trim();
    if (k) out[k] = row.value.trim();
  }
  return out;
}

function createProfileFromPreset(preset: ResetProfilePreset, existingCount: number): DomainResetProfile {
  const def = RESET_PROFILE_PRESETS[preset];
  const uniqueSuffix = `${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 6)}`;
  return {
    id: `web_reset_${uniqueSuffix}`,
    name: `${def.shortLabel} ${existingCount + 1}`,
    enabled: true,
    preset,
    domainPatterns: [],
    url: '',
    method: def.defaultMethod,
    headers: { ...def.defaultHeaders },
    bodyTemplate: def.defaultBodyTemplate,
    successCondition: def.defaultSuccessCondition,
    successValue: def.defaultSuccessValue,
    notes: '',
  };
}

export const DomainResetProfilesPanel: React.FC<DomainResetProfilesPanelProps> = ({
  profiles,
  onChangeProfiles,
  fallbackToDefault,
  onChangeFallbackToDefault,
  disabled = false,
  sessionId,
}) => {
  const [expandedIds, setExpandedIds] = useState<Record<string, boolean>>({});
  const [domainDrafts, setDomainDrafts] = useState<Record<string, string>>({});
  const [testFeedback, setTestFeedback] = useState<Record<string, ProfileTestFeedback>>({});
  const [routeProbeUrl, setRouteProbeUrl] = useState('');

  const activeCount = useMemo(
    () => profiles.filter((p) => p.enabled && p.url.trim() && p.domainPatterns.length > 0).length,
    [profiles]
  );

  const probeResult = useMemo(() => {
    const trimmed = routeProbeUrl.trim();
    if (!trimmed) return null;
    const hostname = extractHostnameFromCredentialUrl(trimmed);
    const matched = resolveDomainResetProfile(trimmed, profiles);
    return { hostname, matched };
  }, [routeProbeUrl, profiles]);

  const handleAddPreset = (preset: ResetProfilePreset) => {
    const created = createProfileFromPreset(preset, profiles.length);
    onChangeProfiles([...profiles, created]);
    setExpandedIds((prev) => ({ ...prev, [created.id]: true }));
    setDomainDrafts((prev) => ({ ...prev, [created.id]: '' }));
  };

  const handleUpdateProfile = (id: string, patch: Partial<DomainResetProfile>) => {
    onChangeProfiles(profiles.map((p) => (p.id === id ? { ...p, ...patch } : p)));
  };

  const handleRemoveProfile = (id: string) => {
    onChangeProfiles(profiles.filter((p) => p.id !== id));
    setExpandedIds((prev) => {
      const next = { ...prev };
      delete next[id];
      return next;
    });
    setDomainDrafts((prev) => {
      const next = { ...prev };
      delete next[id];
      return next;
    });
    setTestFeedback((prev) => {
      const next = { ...prev };
      delete next[id];
      return next;
    });
  };

  const handleApplyPresetTemplate = (profile: DomainResetProfile, nextPreset: ResetProfilePreset) => {
    const def = RESET_PROFILE_PRESETS[nextPreset];
    handleUpdateProfile(profile.id, {
      preset: nextPreset,
      method: def.defaultMethod,
      headers: { ...def.defaultHeaders },
      bodyTemplate: def.defaultBodyTemplate,
      successCondition: def.defaultSuccessCondition,
      successValue: def.defaultSuccessValue,
    });
  };

  const handleTestProfile = async (profile: DomainResetProfile) => {
    setTestFeedback((prev) => ({ ...prev, [profile.id]: { loading: true } }));
    try {
      const headers: Record<string, string> = { 'Content-Type': 'application/json' };
      if (sessionId) headers['Authorization'] = `Bearer ${sessionId}`;

      const res = await fetch('/api/tester/test-reset-connection', {
        method: 'POST',
        headers,
        body: JSON.stringify({ testProfile: profile }),
      });

      const data = await res.json().catch(() => null);
      if (data && typeof data.success === 'boolean') {
        setTestFeedback((prev) => ({
          ...prev,
          [profile.id]: {
            loading: false,
            success: data.success,
            message: data.message,
            latencyMs: data.latencyMs,
          },
        }));
      } else {
        setTestFeedback((prev) => ({
          ...prev,
          [profile.id]: {
            loading: false,
            success: false,
            message: `Resposta inválida do servidor (HTTP ${res.status}).`,
          },
        }));
      }
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : String(err);
      setTestFeedback((prev) => ({
        ...prev,
        [profile.id]: {
          loading: false,
          success: false,
          message: `Falha ao testar conectividade do perfil: ${msg}`,
        },
      }));
    }
  };

  const presetKeys = Object.keys(RESET_PROFILE_PRESETS) as ResetProfilePreset[];

  return (
    <div className="space-y-4 rounded-xl border border-zinc-200 dark:border-zinc-800 bg-zinc-50 dark:bg-[#08080A] p-4">
      <div className="flex flex-wrap items-start justify-between gap-3 border-b border-zinc-200 dark:border-zinc-800/80 pb-3">
        <div className="space-y-1">
          <div className="flex items-center gap-2 flex-wrap">
            <Route className="w-4 h-4 text-amber-600 dark:text-amber-400 shrink-0" />
            <h3 className="text-xs font-extrabold uppercase tracking-wider text-zinc-900 dark:text-zinc-100 font-mono">
              Perfis por Domínio — Sistemas Web com Base Própria (Sem SSO / AD)
            </h3>
            <span className="text-[10px] font-mono px-2 py-0.5 rounded border border-amber-300 dark:border-amber-800/60 bg-amber-50 dark:bg-amber-950/30 text-amber-700 dark:text-amber-300">
              {activeCount} {activeCount === 1 ? 'perfil ativo' : 'perfis ativos'}
            </span>
          </div>
          <p className="text-[11px] text-zinc-600 dark:text-zinc-400 font-sans leading-relaxed">
            Roteia automaticamente o reset de credenciais pelo domínio da URL para endpoints HTTP próprios (<code className="font-mono">POST</code>/<code className="font-mono">PUT</code>/<code className="font-mono">PATCH</code>), SCIM 2.0 ou webhooks de orquestração (n8n, SOAR, ITSM). Apenas URLs cadastradas abaixo são acionadas.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-1.5">
          {presetKeys.map((presetKey) => {
            const def = RESET_PROFILE_PRESETS[presetKey];
            return (
              <button
                key={presetKey}
                type="button"
                disabled={disabled}
                onClick={() => handleAddPreset(presetKey)}
                className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg text-[10px] font-mono font-bold uppercase tracking-wider border border-zinc-300 dark:border-zinc-700 bg-white dark:bg-zinc-900 text-zinc-800 dark:text-zinc-200 hover:border-amber-500 hover:text-amber-700 dark:hover:text-amber-300 transition cursor-pointer disabled:opacity-40"
                title={def.description}
              >
                <Plus className="w-3 h-3 text-amber-600 dark:text-amber-400" />
                <span>{def.shortLabel}</span>
              </button>
            );
          })}
        </div>
      </div>

      {/* Fallback policy checkbox */}
      <label className="flex items-start gap-2.5 text-[11px] font-sans text-zinc-700 dark:text-zinc-300 cursor-pointer">
        <input
          type="checkbox"
          checked={fallbackToDefault}
          disabled={disabled}
          onChange={(e) => onChangeFallbackToDefault(e.target.checked)}
          className="mt-0.5 rounded border-zinc-400 dark:border-zinc-700 bg-white dark:bg-[#0A0A0B] text-amber-500 focus:ring-amber-500 w-3.5 h-3.5 cursor-pointer"
        />
        <span>
          <strong>Usar provedor padrão (AD/LDAP ou API IAM global)</strong> quando o domínio da credencial não corresponder a nenhum perfil web cadastrado acima. Desmarque se quiser restringir o reset exclusivamente aos sistemas listados abaixo.
        </span>
      </label>

      {profiles.length === 0 ? (
        <div className="rounded-lg border border-dashed border-zinc-300 dark:border-zinc-800 bg-white/70 dark:bg-[#0A0A0B]/70 p-4 text-center space-y-1">
          <p className="text-xs font-mono text-zinc-700 dark:text-zinc-300">
            Nenhum perfil de sistema web cadastrado.
          </p>
          <p className="text-[11px] font-sans text-zinc-500 dark:text-zinc-500">
            Clique em um dos modelos acima (<strong>API REST</strong>, <strong>Esqueci Senha</strong>, <strong>SCIM 2.0</strong> ou <strong>Webhook / n8n</strong>) para adicionar sistemas que não usam SSO com o AD.
          </p>
        </div>
      ) : (
        <div className="space-y-3">
          {profiles.map((profile) => {
            const isExpanded = Boolean(expandedIds[profile.id]);
            const presetDef = RESET_PROFILE_PRESETS[profile.preset] || RESET_PROFILE_PRESETS.custom_rest;
            const domainDraft =
              domainDrafts[profile.id] !== undefined
                ? domainDrafts[profile.id]
                : profile.domainPatterns.join(', ');
            const feedback = testFeedback[profile.id];

            return (
              <div
                key={profile.id}
                className="rounded-xl border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-[#0E0E11] overflow-hidden shadow-sm"
              >
                {/* Compact Header Row */}
                <div className="flex flex-wrap items-center justify-between gap-3 px-3.5 py-2.5 bg-zinc-50/80 dark:bg-[#121216] border-b border-zinc-200 dark:border-zinc-800/70">
                  <div className="flex items-center gap-2.5 min-w-0">
                    <input
                      type="checkbox"
                      checked={profile.enabled}
                      disabled={disabled}
                      aria-label={`Ativar perfil ${profile.name}`}
                      onChange={(e) => handleUpdateProfile(profile.id, { enabled: e.target.checked })}
                      className="rounded border-zinc-400 dark:border-zinc-700 bg-white dark:bg-[#0A0A0B] text-amber-500 focus:ring-amber-500 w-3.5 h-3.5 cursor-pointer shrink-0"
                    />
                    {profile.preset === 'webhook_orchestrator' ? (
                      <Webhook className="w-3.5 h-3.5 text-emerald-600 dark:text-emerald-400 shrink-0" />
                    ) : (
                      <Globe2 className="w-3.5 h-3.5 text-amber-600 dark:text-amber-400 shrink-0" />
                    )}
                    <button
                      type="button"
                      onClick={() =>
                        setExpandedIds((prev) => ({ ...prev, [profile.id]: !prev[profile.id] }))
                      }
                      className="text-left min-w-0 cursor-pointer"
                    >
                      <span className="text-xs font-bold font-mono text-zinc-900 dark:text-zinc-100 truncate block">
                        {profile.name || 'Sistema sem nome'}
                      </span>
                    </button>
                    <span className="text-[10px] font-mono font-bold px-1.5 py-0.5 rounded bg-zinc-200/80 dark:bg-zinc-800 text-zinc-700 dark:text-zinc-300">
                      {profile.method}
                    </span>
                    <span className="text-[10px] font-mono px-1.5 py-0.5 rounded border border-zinc-300 dark:border-zinc-700 text-zinc-600 dark:text-zinc-400">
                      {presetDef.shortLabel}
                    </span>
                  </div>

                  <div className="flex items-center gap-2">
                    <button
                      type="button"
                      disabled={disabled || !profile.url.trim() || feedback?.loading}
                      onClick={() => handleTestProfile(profile)}
                      className="inline-flex items-center gap-1 px-2.5 py-1 rounded-md text-[10px] font-mono font-bold uppercase border border-zinc-300 dark:border-zinc-700 bg-white dark:bg-zinc-900 text-amber-700 dark:text-amber-400 hover:border-amber-500 transition cursor-pointer disabled:opacity-40"
                    >
                      {feedback?.loading ? (
                        <Loader2 className="w-3 h-3 animate-spin" />
                      ) : (
                        <Wifi className="w-3 h-3" />
                      )}
                      <span>Testar</span>
                    </button>
                    <button
                      type="button"
                      onClick={() =>
                        setExpandedIds((prev) => ({ ...prev, [profile.id]: !prev[profile.id] }))
                      }
                      aria-label={isExpanded ? `Recolher perfil ${profile.name}` : `Expandir perfil ${profile.name}`}
                      className="inline-flex items-center gap-1 px-2 py-1 rounded-md text-[10px] font-mono text-zinc-700 dark:text-zinc-300 hover:bg-zinc-200/70 dark:hover:bg-zinc-800 cursor-pointer"
                    >
                      {isExpanded ? <ChevronUp className="w-3.5 h-3.5" /> : <ChevronDown className="w-3.5 h-3.5" />}
                      <span>{isExpanded ? 'Recolher' : 'Configurar'}</span>
                    </button>
                    <button
                      type="button"
                      disabled={disabled}
                      onClick={() => handleRemoveProfile(profile.id)}
                      aria-label={`Remover perfil ${profile.name}`}
                      className="p-1 text-zinc-500 hover:text-rose-600 dark:hover:text-rose-400 cursor-pointer disabled:opacity-40"
                    >
                      <Trash2 className="w-3.5 h-3.5" />
                    </button>
                  </div>
                </div>

                {/* Collapsed domain summary */}
                {!isExpanded && (
                  <div className="px-3.5 py-2 flex flex-wrap items-center gap-1.5 text-[10.5px] font-mono">
                    {profile.domainPatterns.length > 0 ? (
                      profile.domainPatterns.map((pat) => (
                        <span
                          key={pat}
                          className="px-2 py-0.5 rounded bg-amber-50 dark:bg-amber-950/30 border border-amber-200 dark:border-amber-900/60 text-amber-800 dark:text-amber-300"
                        >
                          {pat}
                        </span>
                      ))
                    ) : (
                      <span className="text-rose-600 dark:text-rose-400 font-sans">
                        Nenhum domínio configurado — clique em Configurar para definir os domínios-alvo.
                      </span>
                    )}
                    {profile.url && (
                      <span className="text-zinc-500 dark:text-zinc-500 truncate ml-auto max-w-xs" title={profile.url}>
                        → {profile.url}
                      </span>
                    )}
                  </div>
                )}

                {/* Inline test feedback */}
                {feedback && !feedback.loading && feedback.message && (
                  <div
                    className={`mx-3.5 my-2.5 p-2.5 rounded-lg border text-[11px] font-mono flex items-start gap-2 ${
                      feedback.success
                        ? 'bg-emerald-50 dark:bg-emerald-950/30 border-emerald-200 dark:border-emerald-800/70 text-emerald-800 dark:text-emerald-300'
                        : 'bg-rose-50 dark:bg-red-950/30 border-rose-200 dark:border-red-800/70 text-rose-800 dark:text-red-300'
                    }`}
                  >
                    {feedback.success ? (
                      <CheckCircle2 className="w-3.5 h-3.5 mt-0.5 shrink-0" />
                    ) : (
                      <ShieldAlert className="w-3.5 h-3.5 mt-0.5 shrink-0" />
                    )}
                    <div className="min-w-0 flex-1">
                      <span>{feedback.message}</span>
                      {feedback.latencyMs !== undefined && (
                        <span className="ml-2 opacity-75">({feedback.latencyMs} ms)</span>
                      )}
                    </div>
                  </div>
                )}

                {/* Expanded Configuration Form */}
                {isExpanded && (
                  <div className="p-4 space-y-3.5 text-xs font-mono">
                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                      <div className="space-y-1">
                        <label className="text-[10px] text-zinc-600 dark:text-zinc-400 uppercase font-bold tracking-wider block">
                          Nome do Sistema Web
                        </label>
                        <input
                          type="text"
                          value={profile.name}
                          onChange={(e) => handleUpdateProfile(profile.id, { name: e.target.value })}
                          placeholder="Ex: ERP Interno, Portal de Clientes"
                          className="w-full bg-white dark:bg-[#0A0A0B] border border-zinc-300 dark:border-zinc-800 rounded-lg px-3 py-2 text-xs text-zinc-900 dark:text-zinc-200 focus:outline-none focus:border-amber-500"
                        />
                      </div>

                      <div className="space-y-1">
                        <label className="text-[10px] text-zinc-600 dark:text-zinc-400 uppercase font-bold tracking-wider block">
                          Tipo / Modelo de Integração
                        </label>
                        <select
                          value={profile.preset}
                          onChange={(e) =>
                            handleApplyPresetTemplate(profile, e.target.value as ResetProfilePreset)
                          }
                          className="w-full bg-white dark:bg-[#0A0A0B] border border-zinc-300 dark:border-zinc-800 rounded-lg px-3 py-2 text-xs text-zinc-900 dark:text-zinc-200 focus:outline-none focus:border-amber-500 cursor-pointer"
                        >
                          {presetKeys.map((key) => (
                            <option key={key} value={key}>
                              {RESET_PROFILE_PRESETS[key].label}
                            </option>
                          ))}
                        </select>
                      </div>
                    </div>

                    <div className="space-y-1">
                      <div className="flex items-center justify-between gap-2">
                        <label className="text-[10px] text-zinc-600 dark:text-zinc-400 uppercase font-bold tracking-wider block">
                          Domínios Associados (separados por vírgula)
                        </label>
                        <span className="text-[9.5px] text-zinc-500 font-sans">
                          Aceita exato ou wildcard: erp.empresa.com.br, *.portal.corp.local
                        </span>
                      </div>
                      <input
                        type="text"
                        value={domainDraft}
                        onChange={(e) => {
                          const rawVal = e.target.value;
                          setDomainDrafts((prev) => ({ ...prev, [profile.id]: rawVal }));
                          handleUpdateProfile(profile.id, {
                            domainPatterns: parseDomainPatternsInput(rawVal),
                          });
                        }}
                        placeholder="Ex: erp.empresa.com.br, *.portal.empresa.com.br"
                        className="w-full bg-white dark:bg-[#0A0A0B] border border-zinc-300 dark:border-zinc-800 rounded-lg px-3 py-2 text-xs text-zinc-900 dark:text-zinc-200 focus:outline-none focus:border-amber-500"
                      />
                      {profile.domainPatterns.length > 0 && (
                        <div className="flex flex-wrap gap-1.5 pt-1">
                          {profile.domainPatterns.map((pat) => (
                            <span
                              key={pat}
                              className="text-[10px] px-2 py-0.5 rounded bg-amber-50 dark:bg-amber-950/30 border border-amber-200 dark:border-amber-900/60 text-amber-800 dark:text-amber-300"
                            >
                              {pat}
                            </span>
                          ))}
                        </div>
                      )}
                    </div>

                    <div className="space-y-1">
                      <div className="flex items-center justify-between gap-2">
                        <label className="text-[10px] text-zinc-600 dark:text-zinc-400 uppercase font-bold tracking-wider block">
                          URL do Endpoint de Reset / Webhook
                        </label>
                        <span className="text-[9.5px] text-zinc-500 font-sans">
                          Placeholders no path/query: {'{{username}}'}, {'{{email}}'}, {'{{domain}}'}
                        </span>
                      </div>
                      <input
                        type="text"
                        value={profile.url}
                        onChange={(e) => handleUpdateProfile(profile.id, { url: e.target.value })}
                        placeholder={presetDef.defaultUrlPlaceholder}
                        className="w-full bg-white dark:bg-[#0A0A0B] border border-zinc-300 dark:border-zinc-800 rounded-lg px-3 py-2 text-xs text-zinc-900 dark:text-zinc-200 focus:outline-none focus:border-amber-500"
                      />
                    </div>

                    <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                      <div className="space-y-1">
                        <label className="text-[10px] text-zinc-600 dark:text-zinc-400 uppercase font-bold tracking-wider block">
                          Método HTTP
                        </label>
                        <select
                          value={profile.method}
                          onChange={(e) =>
                            handleUpdateProfile(profile.id, { method: e.target.value as HttpResetMethod })
                          }
                          className="w-full bg-white dark:bg-[#0A0A0B] border border-zinc-300 dark:border-zinc-800 rounded-lg px-3 py-2 text-xs text-zinc-900 dark:text-zinc-200 focus:outline-none focus:border-amber-500 cursor-pointer"
                        >
                          {HTTP_RESET_METHODS.map((m) => (
                            <option key={m} value={m}>
                              {m}
                            </option>
                          ))}
                        </select>
                      </div>

                      <div className="space-y-1">
                        <label className="text-[10px] text-zinc-600 dark:text-zinc-400 uppercase font-bold tracking-wider block">
                          Condição de Sucesso
                        </label>
                        <select
                          value={profile.successCondition}
                          onChange={(e) =>
                            handleUpdateProfile(profile.id, {
                              successCondition: e.target.value as
                                | 'status_code'
                                | 'contains_string'
                                | 'json_property',
                            })
                          }
                          className="w-full bg-white dark:bg-[#0A0A0B] border border-zinc-300 dark:border-zinc-800 rounded-lg px-3 py-2 text-xs text-zinc-900 dark:text-zinc-200 focus:outline-none focus:border-amber-500 cursor-pointer"
                        >
                          <option value="status_code">Código HTTP (ex: 200,202,204 ou 2xx)</option>
                          <option value="contains_string">Corpo contém texto</option>
                          <option value="json_property">Campo JSON (ex: ok=true)</option>
                        </select>
                      </div>

                      <div className="space-y-1">
                        <label className="text-[10px] text-zinc-600 dark:text-zinc-400 uppercase font-bold tracking-wider block">
                          Valor Esperado
                        </label>
                        <input
                          type="text"
                          value={profile.successValue}
                          onChange={(e) => handleUpdateProfile(profile.id, { successValue: e.target.value })}
                          placeholder="200,202,204"
                          className="w-full bg-white dark:bg-[#0A0A0B] border border-zinc-300 dark:border-zinc-800 rounded-lg px-3 py-2 text-xs text-zinc-900 dark:text-zinc-200 focus:outline-none focus:border-amber-500"
                        />
                      </div>
                    </div>

                    <HeadersEditor
                      headers={headersRecordToRows(profile.headers)}
                      onChange={(rows) =>
                        handleUpdateProfile(profile.id, { headers: headerRowsToRecord(rows) })
                      }
                      title="Cabeçalhos HTTP do Perfil"
                    />

                    <div className="space-y-1">
                      <div className="flex items-center justify-between gap-2 flex-wrap">
                        <label className="text-[10px] text-zinc-600 dark:text-zinc-400 uppercase font-bold tracking-wider block">
                          Template do Payload (Body)
                        </label>
                        <span className="text-[9.5px] text-zinc-500 font-sans">
                          Tokens: {'{{username}}'}, {'{{email}}'}, {'{{domain}}'}, {'{{url}}'}, {'{{source}}'}, {'{{credentialId}}'}, {'{{requestedAt}}'}
                        </span>
                      </div>
                      <textarea
                        rows={4}
                        value={profile.bodyTemplate}
                        disabled={profile.method === 'GET'}
                        onChange={(e) => handleUpdateProfile(profile.id, { bodyTemplate: e.target.value })}
                        className="w-full bg-white dark:bg-[#0A0A0B] border border-zinc-300 dark:border-zinc-800 rounded-lg p-2.5 text-zinc-900 dark:text-zinc-100 font-mono text-xs focus:outline-none focus:border-amber-500 disabled:opacity-40"
                      />
                    </div>

                    <div className="space-y-1">
                      <label className="text-[10px] text-zinc-600 dark:text-zinc-400 uppercase font-bold tracking-wider block">
                        Nota Operacional (Opcional)
                      </label>
                      <input
                        type="text"
                        value={profile.notes || ''}
                        onChange={(e) => handleUpdateProfile(profile.id, { notes: e.target.value })}
                        placeholder="Ex: Dispara fluxo n8n que força reset no banco local do ERP"
                        className="w-full bg-white dark:bg-[#0A0A0B] border border-zinc-300 dark:border-zinc-800 rounded-lg px-3 py-1.5 text-xs font-sans text-zinc-900 dark:text-zinc-200 focus:outline-none focus:border-amber-500"
                      />
                    </div>
                  </div>
                )}
              </div>
            );
          })}

          {/* Instant local routing simulator (zero network calls) */}
          <div className="pt-2 border-t border-zinc-200 dark:border-zinc-800/80 space-y-1.5">
            <label className="text-[10px] text-zinc-600 dark:text-zinc-400 uppercase font-bold tracking-wider block font-mono">
              Simulador Local de Roteamento por URL (Sem disparo real)
            </label>
            <input
              type="text"
              value={routeProbeUrl}
              onChange={(e) => setRouteProbeUrl(e.target.value)}
              placeholder="Cole uma URL de credencial para testar qual perfil será escolhido (ex: https://erp.empresa.com.br/login)"
              className="w-full bg-white dark:bg-[#0A0A0B] border border-zinc-300 dark:border-zinc-800 rounded-lg px-3 py-1.5 text-xs font-mono text-zinc-900 dark:text-zinc-200 focus:outline-none focus:border-amber-500"
            />
            {probeResult && (
              <div className="text-[11px] font-mono pt-0.5">
                {probeResult.matched ? (
                  <span className="text-emerald-700 dark:text-emerald-400">
                    ✓ Domínio <strong>{probeResult.hostname}</strong> → Perfil{' '}
                    <strong>{probeResult.matched.profile.name}</strong> ({probeResult.matched.profile.method}, padrão{' '}
                    <code>{probeResult.matched.matchedPattern}</code>)
                  </span>
                ) : (
                  <span className="text-zinc-600 dark:text-zinc-400">
                    {probeResult.hostname
                      ? `• Domínio "${probeResult.hostname}" sem perfil web correspondente — ${
                          fallbackToDefault
                            ? 'seguirá para o provedor padrão (AD/LDAP ou API IAM).'
                            : 'não será disparado (fallback desativado).'
                        }`
                      : '• Nenhum domínio web válido detectado nesta URL.'}
                  </span>
                )}
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
};
