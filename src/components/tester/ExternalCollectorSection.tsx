import React from 'react';
import {
  Activity,
  AlertCircle,
  CheckCircle2,
  CloudDownload,
  Loader2,
} from 'lucide-react';

interface ExternalCollectorSectionProps {
  collectorEnabled: boolean;
  setCollectorEnabled: (v: boolean) => void;
  collectorUrl: string;
  setCollectorUrl: (v: string) => void;
  collectorMethod: 'GET' | 'POST';
  setCollectorMethod: (v: 'GET' | 'POST') => void;
  collectorInterval: number;
  setCollectorInterval: (v: number) => void;
  collectorJsonPath: string;
  setCollectorJsonPath: (v: string) => void;
  collectorHeaders: string;
  setCollectorHeaders: (v: string) => void;
  collectorBodyTemplate: string;
  setCollectorBodyTemplate: (v: string) => void;
  collectorLastRunStatus: 'success' | 'error' | 'idle' | string;
  collectorLastRunAt: string | null;
  collectorLastRunMessage: string | null;
  collectorSaveStatus: string | null;
  collectorSyncResult: { success: boolean; message: string } | null;
  isSyncingCollector: boolean;
  isSavingCollector: boolean;
  onTriggerCollectorSync: () => void;
  onSaveCollectorConfig: () => void;
}

export function ExternalCollectorSection({
  collectorEnabled,
  setCollectorEnabled,
  collectorUrl,
  setCollectorUrl,
  collectorMethod,
  setCollectorMethod,
  collectorInterval,
  setCollectorInterval,
  collectorJsonPath,
  setCollectorJsonPath,
  collectorHeaders,
  setCollectorHeaders,
  collectorBodyTemplate,
  setCollectorBodyTemplate,
  collectorLastRunStatus,
  collectorLastRunAt,
  collectorLastRunMessage,
  collectorSaveStatus,
  collectorSyncResult,
  isSyncingCollector,
  isSavingCollector,
  onTriggerCollectorSync,
  onSaveCollectorConfig,
}: ExternalCollectorSectionProps) {
  return (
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

        <div className="pt-2 flex flex-wrap items-center justify-between gap-3 border-t border-zinc-800/60">
          <button
            type="button"
            onClick={onTriggerCollectorSync}
            disabled={!collectorEnabled || isSyncingCollector || !collectorUrl.trim()}
            className="bg-zinc-900 hover:bg-zinc-800 border border-zinc-700 hover:border-cyan-500 text-cyan-400 font-bold px-4 py-2.5 rounded-lg cursor-pointer transition uppercase text-[11px] tracking-wider flex items-center gap-2 disabled:opacity-50"
            title={!collectorUrl.trim() ? 'Insira a URL da API acima para testar' : 'Disparar download imediato de credenciais'}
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
            onClick={onSaveCollectorConfig}
            disabled={isSavingCollector}
            className="bg-cyan-950/40 hover:bg-cyan-900/50 border border-cyan-800 hover:border-cyan-400 text-cyan-300 font-bold px-6 py-2.5 rounded-lg cursor-pointer transition uppercase text-[11px] tracking-wider shadow-lg disabled:opacity-50"
          >
            {isSavingCollector ? 'Salvando...' : 'Salvar Configurações da API'}
          </button>
        </div>
      </div>
    </div>
  );
}
