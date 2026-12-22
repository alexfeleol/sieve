import React from 'react';
import { Trash2 } from 'lucide-react';
import { Modal } from '../Modal';

interface ClearStorageConfirmModalProps {
  open: boolean;
  onClose: () => void;
  onConfirm: () => void;
}

export function ClearStorageConfirmModal({
  open,
  onClose,
  onConfirm,
}: ClearStorageConfirmModalProps) {
  return (
    <Modal
      open={open}
      onClose={onClose}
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
            onClick={onClose}
            className="flex-1 bg-transparent hover:bg-zinc-900 border border-zinc-800 text-zinc-400 hover:text-white font-bold py-2.5 rounded-lg text-[10px] font-mono tracking-wider transition uppercase cursor-pointer"
          >
            Cancelar
          </button>
          <button
            type="button"
            onClick={onConfirm}
            className="flex-1 bg-rose-600 hover:bg-rose-500 border border-rose-500 text-white font-bold py-2.5 rounded-lg text-[10px] font-mono tracking-wider transition uppercase flex items-center justify-center gap-1.5 cursor-pointer shadow-md"
          >
            <Trash2 className="w-3.5 h-3.5" />
            <span>Confirmar Limpeza</span>
          </button>
        </div>
      </div>
    </Modal>
  );
}
