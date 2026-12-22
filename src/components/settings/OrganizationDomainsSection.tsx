import React from 'react';
import {
  AlertCircle,
  CheckCircle2,
  Globe,
  Info,
  Plus,
  Trash2,
} from 'lucide-react';

interface OrganizationDomainsSectionProps {
  domains: string[];
  newDomain: string;
  setNewDomain: (v: string) => void;
  loading: boolean;
  error: string | null;
  success: string | null;
  onAddDomain: (e: React.FormEvent) => void;
  onDeleteDomain: (domain: string) => void;
}

export function OrganizationDomainsSection({
  domains,
  newDomain,
  setNewDomain,
  loading,
  error,
  success,
  onAddDomain,
  onDeleteDomain,
}: OrganizationDomainsSectionProps) {
  return (
    <section className="space-y-4">
      <div>
        <h3 className="text-sm font-bold font-mono uppercase text-zinc-300 flex items-center gap-2 tracking-wider">
          <Globe className="w-4 h-4 text-cyan-400" />
          1. Domínios Corporativos Legítimos
        </h3>
        <div className="h-[1px] bg-zinc-800/60 mt-1.5 w-full"></div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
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
                    onClick={() => onDeleteDomain(domain)}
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

        <div className="bg-[#0E0E11] border border-zinc-800/80 rounded-xl p-6 lg:col-span-1 flex flex-col justify-between">
          <div>
            <h4 className="text-xs font-sans font-bold text-white mb-2 flex items-center gap-2">
              Novo Domínio Legítimo
            </h4>
            <p className="text-[11px] text-zinc-400 mb-4 leading-normal">
              Insira o domínio raiz da organização. E-mails e conexões vinculados a este domínio serão automaticamente rastreados e catalogados no Dashboard.
            </p>

            <form onSubmit={onAddDomain} className="space-y-4">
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
  );
}
