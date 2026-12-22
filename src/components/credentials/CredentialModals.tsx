import React from 'react';
import { motion } from 'motion/react';
import {
  AlertTriangle,
  Check,
  Eye,
  EyeOff,
  FileText,
  Info,
  Loader2,
  Save,
  Terminal,
} from 'lucide-react';
import type { Credential } from '../../types';

export interface ConfirmModalState {
  isOpen: boolean;
  title: string;
  description: string;
  confirmText: string;
  cancelText: string;
  isDestructive: boolean;
  onConfirm: () => void;
}

interface ApiResponseInspectorModalProps {
  inspectingResponse: string | null;
  inspectingCredential: Credential | null;
  onClose: () => void;
}

export function ApiResponseInspectorModal({
  inspectingResponse,
  inspectingCredential,
  onClose,
}: ApiResponseInspectorModalProps) {
  if (!inspectingResponse || !inspectingCredential) return null;

  return (
    <div id="inspector-panel" className="fixed inset-0 bg-black/85 z-50 flex items-center justify-center p-4 backdrop-blur-sm">
      <motion.div
        role="dialog"
        aria-modal="true"
        aria-label="Trace de Erro na API do Sieve"
        initial={{ opacity: 0, scale: 0.95 }}
        animate={{ opacity: 1, scale: 1 }}
        className="w-full max-w-2xl bg-[#0E0E11] border border-zinc-800 rounded-xl shadow-2xl p-6"
      >
        <div className="flex items-center justify-between border-b border-zinc-800/80 pb-3 mb-4">
          <div className="flex items-center gap-2 text-amber-500">
            <Terminal className="w-4 h-4" />
            <h3 className="text-sm font-mono uppercase tracking-widest font-bold">Trace de Erro na API do Sieve</h3>
          </div>
          <button
            onClick={onClose}
            className="text-zinc-500 hover:text-white font-bold cursor-pointer text-xs font-mono px-2 py-1 bg-[#141418] border border-zinc-800 rounded"
          >
            FECHAR
          </button>
        </div>

        <div className="text-xs space-y-3 font-mono">
          <div className="bg-[#0A0A0B] p-3 rounded-lg text-zinc-400 border border-zinc-800/60 space-y-0.5">
            <div><span className="text-zinc-600">ID DA CREDENCIAL:</span> {inspectingCredential.id}</div>
            <div><span className="text-zinc-600">IDENTIDADE:</span> {inspectingCredential.email || inspectingCredential.username}</div>
            <div><span className="text-zinc-600">FONTE DE CONEXÃO:</span> {inspectingCredential.source}</div>
            {inspectingCredential.ipAddress && <div><span className="text-zinc-600">ENDEREÇO IP:</span> {inspectingCredential.ipAddress}</div>}
            {inspectingCredential.userAgent && <div><span className="text-zinc-600">USER AGENT:</span> {inspectingCredential.userAgent}</div>}
            {inspectingCredential.infectionDate && <div><span className="text-zinc-600">DATA INFECÇÃO:</span> {inspectingCredential.infectionDate}</div>}
            <div><span className="text-zinc-600">MECANISMO DE AUTORIZAÇÃO:</span> active API / SSO-AD</div>
          </div>

          <div>
            <span className="text-zinc-400 block mb-1">RETORNO DA REQUISIÇÃO (SERVER OUTPUT):</span>
            <pre className="bg-[#0A0A0B] text-red-400 p-4 rounded-lg border border-zinc-900/80 overflow-x-auto text-[11px] leading-relaxed max-h-[220px]">
              {inspectingResponse}
            </pre>
          </div>

          <p className="text-[10px] text-zinc-500 italic">
            Logs gerados pela camada proxy do Sieve para auxílio na identificação de falhas de transporte, erros de CORS ou cabeçalhos inválidos.
          </p>
        </div>
      </motion.div>
    </div>
  );
}

interface ConfirmActionModalProps {
  confirmModal: ConfirmModalState;
  onCancel: () => void;
}

export function ConfirmActionModal({ confirmModal, onCancel }: ConfirmActionModalProps) {
  if (!confirmModal.isOpen) return null;

  return (
    <div id="confirm-dialog-overlay" className="fixed inset-0 bg-black/85 z-[100] flex items-center justify-center p-4 backdrop-blur-sm">
      <motion.div
        role="dialog"
        aria-modal="true"
        aria-label={confirmModal.title || 'Diálogo de Confirmação'}
        initial={{ opacity: 0, scale: 0.95 }}
        animate={{ opacity: 1, scale: 1 }}
        className="w-full max-w-md bg-[#0E0E11] border border-zinc-800/80 rounded-xl shadow-2xl p-6 relative overflow-hidden"
      >
        <div className={`absolute top-0 left-0 right-0 h-1 ${confirmModal.isDestructive ? 'bg-gradient-to-r from-red-500/50 via-rose-600/50 to-red-500/50' : 'bg-gradient-to-r from-cyan-500/50 via-teal-600/50 to-cyan-500/50'}`} />

        <div className="flex gap-4 items-start mt-2">
          <div className={`p-3 rounded-lg border shrink-0 ${confirmModal.isDestructive ? 'bg-red-950/20 border-red-900/50 text-red-400' : 'bg-cyan-950/20 border-cyan-900/50 text-cyan-400'}`}>
            <AlertTriangle className="w-5 h-5 animate-pulse" />
          </div>
          <div className="space-y-1.5 flex-1">
            <h3 className="text-sm font-sans tracking-tight text-zinc-100 font-bold uppercase">{confirmModal.title}</h3>
            <p className="text-xs text-zinc-400 leading-relaxed font-sans">{confirmModal.description}</p>
          </div>
        </div>

        <div className="flex items-center justify-end gap-2.5 mt-6 border-t border-zinc-900/80 pt-4">
          <button
            onClick={onCancel}
            className="px-3.5 py-2 bg-[#141418] hover:bg-[#1C1C22] border border-zinc-800 text-zinc-400 hover:text-white rounded-lg text-xs font-sans font-medium transition cursor-pointer select-none"
          >
            {confirmModal.cancelText}
          </button>
          <button
            onClick={confirmModal.onConfirm}
            className={`px-3.5 py-2 rounded-lg text-xs font-sans font-medium transition cursor-pointer select-none border ${confirmModal.isDestructive ? 'bg-red-950/40 hover:bg-red-900/50 border-red-800/80 text-red-300 hover:text-white' : 'bg-cyan-950/40 hover:bg-cyan-900/50 border-cyan-800/80 text-cyan-300 hover:text-white'}`}
          >
            {confirmModal.confirmText}
          </button>
        </div>
      </motion.div>
    </div>
  );
}

interface CredentialDetailsModalProps {
  credential: Credential | null;
  ctiNoteInput: string;
  onCtiNoteChange: (value: string) => void;
  ctiNoteSaved: boolean;
  isSavingCtiNote: boolean;
  onSaveCtiNote: () => void;
  revealedPasswords: Record<string, string>;
  revealingId: string | null;
  onRevealPassword: (id: string) => void;
  onContextChange: (cred: Credential, newContext: 'internal' | 'external' | '') => void;
  onClose: () => void;
}

export function CredentialDetailsModal({
  credential,
  ctiNoteInput,
  onCtiNoteChange,
  ctiNoteSaved,
  isSavingCtiNote,
  onSaveCtiNote,
  revealedPasswords,
  revealingId,
  onRevealPassword,
  onContextChange,
  onClose,
}: CredentialDetailsModalProps) {
  if (!credential) return null;

  return (
    <div id="credential-details-overlay" className="fixed inset-0 bg-black/60 dark:bg-black/85 z-55 flex items-center justify-center p-4 backdrop-blur-sm overflow-y-auto">
      <motion.div
        role="dialog"
        aria-modal="true"
        aria-label="Ficha de Vazamento Detalhada"
        initial={{ opacity: 0, y: 15 }}
        animate={{ opacity: 1, y: 0 }}
        className="w-full max-w-4xl bg-white dark:bg-[#0E0E11] border border-zinc-200 dark:border-zinc-800 rounded-xl shadow-2xl p-6 relative my-8"
      >
        <div className="flex items-center justify-between border-b border-zinc-200 dark:border-zinc-800/80 pb-3 mb-4">
          <div className="flex items-center gap-2.5 text-cyan-600 dark:text-cyan-400">
            <Info className="w-4 h-4 text-cyan-600 dark:text-cyan-400" />
            <h3 className="text-sm font-mono uppercase tracking-widest font-bold text-zinc-900 dark:text-zinc-100">Ficha de Vazamento Detalhada (Sieve DB)</h3>
          </div>
          <button
            onClick={onClose}
            className="text-zinc-600 dark:text-zinc-400 hover:text-zinc-900 dark:hover:text-white font-bold cursor-pointer text-xs font-mono px-3 py-1.5 bg-zinc-100 dark:bg-[#141418] border border-zinc-300 dark:border-zinc-800 rounded-lg hover:bg-zinc-200 dark:hover:bg-[#1C1C22] transition"
          >
            FECHAR FICHA
          </button>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-3.5 max-h-[60vh] overflow-y-auto p-1 text-xs">
          {/* NOTA DE CTI (Cyber Threat Intelligence) */}
          <div className="bg-cyan-50/70 dark:bg-[#121217] border border-cyan-200 dark:border-cyan-800/50 hover:border-cyan-400 dark:hover:border-cyan-600/70 transition p-4 rounded-xl space-y-3 md:col-span-2 lg:col-span-3 shadow-sm">
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-cyan-200/80 dark:border-zinc-800/80 pb-2.5">
              <div className="flex items-center gap-2">
                <span className="p-1.5 bg-cyan-100 dark:bg-cyan-950/70 rounded-md border border-cyan-300 dark:border-cyan-700/60 text-cyan-700 dark:text-cyan-400">
                  <FileText className="w-4 h-4" />
                </span>
                <div>
                  <span className="text-xs text-cyan-800 dark:text-cyan-300 font-mono font-bold uppercase tracking-wider block">
                    Nota de CTI (Cyber Threat Intelligence)
                  </span>
                  <span className="text-[10.5px] text-zinc-600 dark:text-zinc-400 font-sans block">
                    Contexto investigativo, campanha de phishing, ator de ameaça, ticket de incidente ou máquina afetada
                  </span>
                </div>
              </div>

              {ctiNoteSaved && (
                <span className="inline-flex items-center gap-1 text-[11px] font-mono text-emerald-700 dark:text-emerald-400 bg-emerald-100 dark:bg-emerald-950/50 border border-emerald-300 dark:border-emerald-800 px-2.5 py-1 rounded-md animate-fadeIn">
                  <Check className="w-3.5 h-3.5" />
                  Nota de CTI salva com sucesso
                </span>
              )}
            </div>

            <div className="space-y-2">
              <textarea
                value={ctiNoteInput}
                onChange={(e) => onCtiNoteChange(e.target.value)}
                placeholder="Inclua um texto investigativo para contextualizar esta credencial (ex: Credencial extraída de log Lumma Stealer em máquina de desenvolvedor; Incidente INC-4029; Campanha de phishing direcionada ao financeiro em Out/2024)."
                rows={3}
                aria-label="Nota de CTI"
                className="w-full bg-white dark:bg-[#08080A] border border-zinc-300 dark:border-zinc-800 focus:border-cyan-500 rounded-lg p-3 text-xs text-zinc-900 dark:text-zinc-200 placeholder-zinc-400 dark:placeholder-zinc-600 focus:outline-none transition resize-y font-sans leading-relaxed shadow-inner"
              />

              <div className="flex items-center justify-between pt-0.5">
                <span className="text-[10px] font-mono text-zinc-500 dark:text-zinc-400">
                  {ctiNoteInput.length} caracteres
                </span>

                <button
                  type="button"
                  onClick={onSaveCtiNote}
                  disabled={isSavingCtiNote || ctiNoteInput === (credential.ctiNote || '')}
                  className="bg-cyan-600 hover:bg-cyan-700 dark:bg-cyan-950/60 dark:hover:bg-cyan-900/70 border border-cyan-600 dark:border-cyan-700 text-white dark:text-cyan-200 px-3.5 py-1.5 rounded-lg text-xs font-mono font-bold transition inline-flex items-center gap-1.5 cursor-pointer disabled:opacity-40 disabled:cursor-not-allowed shadow-sm"
                >
                  {isSavingCtiNote ? (
                    <Loader2 className="w-3.5 h-3.5 animate-spin text-white dark:text-cyan-400" />
                  ) : (
                    <Save className="w-3.5 h-3.5 text-white dark:text-cyan-400" />
                  )}
                  <span>{isSavingCtiNote ? 'Salvando...' : 'Salvar Nota de CTI'}</span>
                </button>
              </div>
            </div>
          </div>

          {/* Identity & Basic Credentials */}
          <div className="bg-zinc-50 dark:bg-[#121216] border border-zinc-200 dark:border-zinc-800/50 p-3 rounded-lg space-y-1 shadow-sm">
            <span className="text-[10px] text-zinc-500 dark:text-zinc-400 font-mono block uppercase">Identidade / E-mail</span>
            <span className="font-mono text-zinc-900 dark:text-zinc-100 break-all text-sm font-bold">{credential.email || '-'}</span>
          </div>

          <div className="bg-zinc-50 dark:bg-[#121216] border border-zinc-200 dark:border-zinc-800/50 p-3 rounded-lg space-y-1 shadow-sm">
            <span className="text-[10px] text-zinc-500 dark:text-zinc-400 font-mono block uppercase">Usuário / Login</span>
            <span className="font-mono text-zinc-900 dark:text-zinc-100 break-all text-sm">{credential.username || '-'}</span>
          </div>

          <div className="bg-zinc-50 dark:bg-[#121216] border border-zinc-200 dark:border-zinc-800/50 p-3 rounded-lg space-y-1 shadow-sm">
            <span className="text-[10px] text-zinc-500 dark:text-zinc-400 font-mono block uppercase">Senha</span>
            <div className="flex items-center justify-between gap-2">
              <span className="font-mono text-amber-600 dark:text-yellow-400 break-all text-sm font-bold">
                {revealedPasswords[credential.id] ? revealedPasswords[credential.id] : '••••••••'}
              </span>
              <button
                type="button"
                onClick={() => onRevealPassword(credential.id)}
                disabled={revealingId === credential.id}
                aria-label={revealedPasswords[credential.id] ? 'Ocultar senha' : 'Revelar senha'}
                className="p-1 text-zinc-500 hover:text-zinc-200 transition cursor-pointer shrink-0"
                title={revealedPasswords[credential.id] ? 'Mascarar Senha' : 'Revelar Senha do Banco'}
              >
                {revealedPasswords[credential.id]
                  ? <EyeOff className="w-3.5 h-3.5 text-cyan-400" />
                  : <Eye className="w-3.5 h-3.5" />}
              </button>
            </div>
          </div>

          <div className="bg-zinc-50 dark:bg-[#121216] border border-zinc-200 dark:border-zinc-800/50 p-3 rounded-lg space-y-1 shadow-sm">
            <span className="text-[10px] text-zinc-500 dark:text-zinc-400 font-mono block uppercase">Hash de Senha (MD5/SHA/etc)</span>
            <span className="font-mono text-zinc-800 dark:text-zinc-300 break-all">{credential.passwordHash || '-'}</span>
          </div>

          <div className="bg-zinc-50 dark:bg-[#121216] border border-zinc-200 dark:border-zinc-800/50 p-3 rounded-lg space-y-1 shadow-sm">
            <span className="text-[10px] text-zinc-500 dark:text-zinc-400 font-mono block uppercase">Domínio de E-mail</span>
            <span className="font-mono text-zinc-800 dark:text-zinc-300 break-all">{credential.mailDomain || '-'}</span>
          </div>

          {/* Personal Info */}
          <div className="bg-zinc-50 dark:bg-[#121216] border border-zinc-200 dark:border-zinc-800/50 p-3 rounded-lg space-y-1 shadow-sm">
            <span className="text-[10px] text-zinc-500 dark:text-zinc-400 font-mono block uppercase">Nome Completo</span>
            <span className="font-sans text-zinc-900 dark:text-zinc-100 font-bold block">{credential.name || '-'}</span>
          </div>

          <div className="bg-zinc-50 dark:bg-[#121216] border border-zinc-200 dark:border-zinc-800/50 p-3 rounded-lg space-y-1 shadow-sm">
            <span className="text-[10px] text-zinc-500 dark:text-zinc-400 font-mono block uppercase">CPF</span>
            <span className="font-mono text-zinc-900 dark:text-zinc-100 font-bold">{credential.cpf || '-'}</span>
          </div>

          <div className="bg-zinc-50 dark:bg-[#121216] border border-zinc-200 dark:border-zinc-800/50 p-3 rounded-lg space-y-1 shadow-sm">
            <span className="text-[10px] text-zinc-500 dark:text-zinc-400 font-mono block uppercase">CNPJ</span>
            <span className="font-mono text-zinc-800 dark:text-zinc-200">{credential.cnpj || '-'}</span>
          </div>

          <div className="bg-zinc-50 dark:bg-[#121216] border border-zinc-200 dark:border-zinc-800/50 p-3 rounded-lg space-y-1 shadow-sm">
            <span className="text-[10px] text-zinc-500 dark:text-zinc-400 font-mono block uppercase">RG</span>
            <span className="font-mono text-zinc-800 dark:text-zinc-300">{credential.rg || '-'}</span>
          </div>

          <div className="bg-zinc-50 dark:bg-[#121216] border border-zinc-200 dark:border-zinc-800/50 p-3 rounded-lg space-y-1 shadow-sm">
            <span className="text-[10px] text-zinc-500 dark:text-zinc-400 font-mono block uppercase">RG ou Inscrição Estadual</span>
            <span className="font-mono text-zinc-800 dark:text-zinc-300">{credential.rgOrIe || '-'}</span>
          </div>

          <div className="bg-zinc-50 dark:bg-[#121216] border border-zinc-200 dark:border-zinc-800/50 p-3 rounded-lg space-y-1 shadow-sm">
            <span className="text-[10px] text-zinc-500 dark:text-zinc-400 font-mono block uppercase">Gênero</span>
            <span className="font-sans text-zinc-800 dark:text-zinc-300 capitalize">{credential.gender || '-'}</span>
          </div>

          <div className="bg-zinc-50 dark:bg-[#121216] border border-zinc-200 dark:border-zinc-800/50 p-3 rounded-lg space-y-1 shadow-sm">
            <span className="text-[10px] text-zinc-500 dark:text-zinc-400 font-mono block uppercase">Nome da Mãe</span>
            <span className="font-sans text-zinc-800 dark:text-zinc-300">{credential.motherName || '-'}</span>
          </div>

          <div className="bg-zinc-50 dark:bg-[#121216] border border-zinc-200 dark:border-zinc-800/50 p-3 rounded-lg space-y-1 shadow-sm">
            <span className="text-[10px] text-zinc-500 dark:text-zinc-400 font-mono block uppercase">Telefone / Contato</span>
            <span className="font-mono text-zinc-900 dark:text-zinc-200">{credential.phone || '-'}</span>
          </div>

          <div className="bg-zinc-50 dark:bg-[#121216] border border-zinc-200 dark:border-zinc-800/50 p-3 rounded-lg space-y-1 md:col-span-2 shadow-sm">
            <span className="text-[10px] text-zinc-500 dark:text-zinc-400 font-mono block uppercase">Endereço Cadastrado</span>
            <span className="font-sans text-zinc-700 dark:text-zinc-300">{credential.address || '-'}</span>
          </div>

          {/* Professional Context */}
          <div className="bg-zinc-50 dark:bg-[#121216] border border-zinc-200 dark:border-zinc-800/50 p-3 rounded-lg space-y-1 shadow-sm">
            <span className="text-[10px] text-zinc-500 dark:text-zinc-400 font-mono block uppercase">Cargo / Ocupação</span>
            <span className="font-sans text-zinc-800 dark:text-zinc-300">{credential.occupation || '-'}</span>
          </div>

          <div className="bg-zinc-50 dark:bg-[#121216] border border-zinc-200 dark:border-zinc-800/50 p-3 rounded-lg space-y-1 shadow-sm">
            <span className="text-[10px] text-zinc-500 dark:text-zinc-400 font-mono block uppercase">Empresa Vinculada</span>
            <span className="font-sans text-zinc-900 dark:text-zinc-200 font-bold">{credential.companyName || '-'}</span>
          </div>

          <div className="bg-zinc-50 dark:bg-[#121216] border border-zinc-200 dark:border-zinc-800/50 p-3 rounded-lg space-y-1.5 shadow-sm">
            <span className="text-[10px] text-zinc-500 dark:text-zinc-400 font-mono block uppercase">Classificação de Contexto</span>
            <div className="flex items-center gap-1.5 pt-0.5">
              <button
                type="button"
                onClick={() => onContextChange(credential, 'internal')}
                className={`px-2.5 py-1 rounded text-[10px] font-mono font-medium transition cursor-pointer border ${
                  credential.internal === 'internal'
                    ? 'bg-cyan-950/60 border-cyan-700 text-cyan-300 ring-1 ring-cyan-500/50 font-bold'
                    : 'bg-zinc-800/60 border-zinc-700/60 text-zinc-400 hover:text-zinc-200 hover:bg-zinc-800'
                }`}
              >
                Interno
              </button>
              <button
                type="button"
                onClick={() => onContextChange(credential, 'external')}
                className={`px-2.5 py-1 rounded text-[10px] font-mono font-medium transition cursor-pointer border ${
                  credential.internal === 'external'
                    ? 'bg-amber-950/60 border-amber-700 text-amber-300 ring-1 ring-amber-500/50 font-bold'
                    : 'bg-zinc-800/60 border-zinc-700/60 text-zinc-400 hover:text-zinc-200 hover:bg-zinc-800'
                }`}
              >
                Externo
              </button>
              <button
                type="button"
                onClick={() => onContextChange(credential, '')}
                className={`px-2.5 py-1 rounded text-[10px] font-mono font-medium transition cursor-pointer border ${
                  !credential.internal
                    ? 'bg-zinc-800 border-zinc-600 text-zinc-200 ring-1 ring-zinc-500/50 font-bold'
                    : 'bg-zinc-800/60 border-zinc-700/60 text-zinc-500 hover:text-zinc-300 hover:bg-zinc-800'
                }`}
              >
                Indefinido
              </button>
            </div>
          </div>

          {/* Ingress / Stealer Details */}
          <div className="bg-zinc-50 dark:bg-[#121216] border border-zinc-200 dark:border-zinc-800/50 p-3 rounded-lg space-y-1 shadow-sm">
            <span className="text-[10px] text-zinc-500 dark:text-zinc-400 font-mono block uppercase">Endereço IP</span>
            <span className="font-mono text-zinc-800 dark:text-zinc-200">{credential.ipAddress || '-'}</span>
          </div>

          <div className="bg-zinc-50 dark:bg-[#121216] border border-zinc-200 dark:border-zinc-800/50 p-3 rounded-lg space-y-1 shadow-sm">
            <span className="text-[10px] text-zinc-500 dark:text-zinc-400 font-mono block uppercase">Nome do Host (Machine Name)</span>
            <span className="font-mono text-zinc-800 dark:text-zinc-300 break-all">{credential.hostname || '-'}</span>
          </div>

          <div className="bg-zinc-50 dark:bg-[#121216] border border-zinc-200 dark:border-zinc-800/50 p-3 rounded-lg space-y-1 shadow-sm">
            <span className="text-[10px] text-zinc-500 dark:text-zinc-400 font-mono block uppercase">Data de Infecção</span>
            <span className="font-mono text-zinc-800 dark:text-zinc-300">{credential.infectionDate || '-'}</span>
          </div>

          <div className="bg-zinc-50 dark:bg-[#121216] border border-zinc-200 dark:border-zinc-800/50 p-3 rounded-lg space-y-1 shadow-sm">
            <span className="text-[10px] text-zinc-500 dark:text-zinc-400 font-mono block uppercase">Família do Malware (Stealer)</span>
            <span className="font-mono text-rose-700 dark:text-rose-400 uppercase font-black bg-rose-100 dark:bg-rose-950/20 border border-rose-300 dark:border-rose-900/40 px-1.5 py-0.5 rounded text-[10.5px] inline-block mt-0.5">
              {credential.stealerFamily || '-'}
            </span>
          </div>

          <div className="bg-zinc-50 dark:bg-[#121216] border border-zinc-200 dark:border-zinc-800/50 p-3 rounded-lg space-y-1 shadow-sm">
            <span className="text-[10px] text-zinc-500 dark:text-zinc-400 font-mono block uppercase">Hardware ID (HWID)</span>
            <span className="font-mono text-zinc-700 dark:text-zinc-400 break-all text-[11px]">{credential.hardwareId || '-'}</span>
          </div>

          <div className="bg-zinc-50 dark:bg-[#121216] border border-zinc-200 dark:border-zinc-800/50 p-3 rounded-lg space-y-1 shadow-sm">
            <span className="text-[10px] text-zinc-500 dark:text-zinc-400 font-mono block uppercase">Nome do Pacote (Package OS)</span>
            <span className="font-mono text-zinc-700 dark:text-zinc-300 break-all">{credential.packageName || '-'}</span>
          </div>

          <div className="bg-zinc-50 dark:bg-[#121216] border border-zinc-200 dark:border-zinc-800/50 p-3 rounded-lg space-y-1 md:col-span-2 shadow-sm">
            <span className="text-[10px] text-zinc-500 dark:text-zinc-400 font-mono block uppercase">Caminho de Instalação do Malware</span>
            <span className="font-mono text-zinc-700 dark:text-zinc-400 break-all text-[11px] block">{credential.malwareInstallationPath || '-'}</span>
          </div>

          {/* Target / Destination */}
          <div className="bg-zinc-50 dark:bg-[#121216] border border-zinc-200 dark:border-zinc-800/50 p-3 rounded-lg space-y-1 md:col-span-3 shadow-sm">
            <span className="text-[10px] text-zinc-500 dark:text-zinc-400 font-mono block uppercase">Endereço de Destino / URL Alvo</span>
            <span className="font-mono text-zinc-800 dark:text-zinc-300 break-all text-sm block">{credential.url || '-'}</span>
          </div>

          {/* Metadata log info */}
          <div className="bg-zinc-50 dark:bg-[#121216] border border-zinc-200 dark:border-zinc-800/50 p-3 rounded-lg space-y-1 shadow-sm">
            <span className="text-[10px] text-zinc-500 dark:text-zinc-400 font-mono block uppercase">Fonte / Origem do Vazamento</span>
            <span className="font-sans text-zinc-800 dark:text-zinc-300 block">{credential.source || '-'}</span>
          </div>

          <div className="bg-zinc-50 dark:bg-[#121216] border border-zinc-200 dark:border-zinc-800/50 p-3 rounded-lg space-y-1 shadow-sm">
            <span className="text-[10px] text-zinc-500 dark:text-zinc-400 font-mono block uppercase">Data Registrada do Vazamento</span>
            <span className="font-mono text-zinc-800 dark:text-zinc-300 block">{credential.breachDate || '-'}</span>
          </div>

          <div className="bg-zinc-50 dark:bg-[#121216] border border-zinc-200 dark:border-zinc-800/50 p-3 rounded-lg space-y-1 shadow-sm">
            <span className="text-[10px] text-zinc-500 dark:text-zinc-400 font-mono block uppercase">Status de Testagem</span>
            <span className="font-mono text-zinc-800 dark:text-zinc-300 capitalize block">{credential.testStatus || 'Não verificado'}</span>
          </div>

          {/* Related collections */}
          <div className="bg-zinc-50 dark:bg-[#121216] border border-zinc-200 dark:border-zinc-800/50 p-3 rounded-lg space-y-1 md:col-span-3 shadow-sm">
            <span className="text-[10px] text-zinc-500 dark:text-zinc-400 font-mono block uppercase">E-mails Correlacionados na Entrada</span>
            <span className="font-mono text-zinc-700 dark:text-zinc-300 block break-words max-h-24 overflow-y-auto">{credential.entryEmails || '-'}</span>
          </div>

          <div className="bg-zinc-50 dark:bg-[#121216] border border-zinc-200 dark:border-zinc-800/50 p-3 rounded-lg space-y-1 md:col-span-3 shadow-sm">
            <span className="text-[10px] text-zinc-500 dark:text-zinc-400 font-mono block uppercase">Telefones Correlacionados na Entrada</span>
            <span className="font-mono text-zinc-700 dark:text-zinc-300 block break-words max-h-24 overflow-y-auto">{credential.entryPhones || '-'}</span>
          </div>

          <div className="bg-zinc-50 dark:bg-[#121216] border border-zinc-200 dark:border-zinc-800/50 p-3 rounded-lg space-y-1 md:col-span-3 shadow-sm">
            <span className="text-[10px] text-zinc-500 dark:text-zinc-400 font-mono block uppercase">User Agent (Browser fingerprint)</span>
            <span className="font-mono text-zinc-700 dark:text-zinc-400 block break-all text-[11px]">{credential.userAgent || '-'}</span>
          </div>
        </div>

        <p className="text-[10.5px] text-zinc-500 dark:text-zinc-400 italic mt-4 border-t border-zinc-200 dark:border-zinc-900/80 pt-3">
          Ficha cadastral completa e unificada gerada conforme estrutura de colunas mapeada na importação do Sieve.
        </p>
      </motion.div>
    </div>
  );
}
