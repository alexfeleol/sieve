import React from 'react';
import {
  Cloud,
  CloudDownload,
  KeyRound,
  Server,
  ShieldCheck,
} from 'lucide-react';

export function IntegrationSecurityGuide() {
  return (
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
  );
}
