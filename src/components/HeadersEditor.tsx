import React, { useState } from 'react';
import { Eye, EyeOff, Plus, Trash2 } from 'lucide-react';

export interface HeaderRow {
  key: string;
  value: string;
}

export interface HeadersEditorProps {
  headers: HeaderRow[];
  onChange: (next: HeaderRow[]) => void;
  title?: string;
}

function isSensitiveHeaderKey(key: string): boolean {
  const lower = key.toLowerCase();
  return (
    lower.includes('authorization') ||
    lower.includes('token') ||
    lower.includes('secret') ||
    lower.includes('api-key') ||
    lower.includes('apikey')
  );
}

export const HeadersEditor: React.FC<HeadersEditorProps> = ({
  headers,
  onChange,
  title = 'Cabeçalhos HTTP (Headers)',
}) => {
  const [revealedIdx, setRevealedIdx] = useState<Record<number, boolean>>({});

  const handleAdd = () => {
    onChange([...headers, { key: '', value: '' }]);
  };

  const handleRemove = (index: number) => {
    onChange(headers.filter((_, i) => i !== index));
  };

  const handleUpdate = (index: number, field: 'key' | 'value', val: string) => {
    const updated = headers.map((item, i) => (i === index ? { ...item, [field]: val } : item));
    onChange(updated);
  };

  return (
    <div className="space-y-2">
      <div className="flex items-center justify-between">
        <span className="text-[11px] font-mono text-zinc-600 dark:text-zinc-400 uppercase tracking-wider">{title}</span>
        <button
          type="button"
          onClick={handleAdd}
          className="text-[11px] font-mono text-cyan-700 dark:text-cyan-400 hover:text-cyan-600 dark:hover:text-cyan-300 flex items-center gap-1 cursor-pointer"
        >
          <Plus className="w-3.5 h-3.5" />
          Adicionar Header
        </button>
      </div>

      <div className="space-y-2">
        {headers.map((header, idx) => {
          const sensitive = isSensitiveHeaderKey(header.key);
          const isVisible = !sensitive || Boolean(revealedIdx[idx]);

          return (
            <div key={idx} className="flex items-center gap-2">
              <input
                type="text"
                placeholder="Nome (ex: Authorization)"
                value={header.key}
                onChange={(e) => handleUpdate(idx, 'key', e.target.value)}
                aria-label={`Nome do header ${idx + 1}`}
                className="w-1/3 bg-white dark:bg-[#09090B] border border-zinc-300 dark:border-zinc-800 rounded-lg px-3 py-2 text-xs font-mono text-zinc-900 dark:text-zinc-200 focus:outline-none focus:border-cyan-500"
              />
              <div className="relative flex-1">
                <input
                  type={isVisible ? 'text' : 'password'}
                  placeholder="Valor (ex: Bearer ...)"
                  value={header.value}
                  onChange={(e) => handleUpdate(idx, 'value', e.target.value)}
                  aria-label={`Valor do header ${header.key || idx + 1}`}
                  className="w-full bg-white dark:bg-[#09090B] border border-zinc-300 dark:border-zinc-800 rounded-lg pl-3 pr-9 py-2 text-xs font-mono text-zinc-900 dark:text-zinc-200 focus:outline-none focus:border-cyan-500"
                />
                {sensitive && (
                  <button
                    type="button"
                    onClick={() =>
                      setRevealedIdx((prev) => ({ ...prev, [idx]: !prev[idx] }))
                    }
                    aria-label={isVisible ? 'Ocultar valor do header' : 'Exibir valor do header'}
                    className="absolute right-2 top-1/2 -translate-y-1/2 p-1 text-zinc-500 dark:text-zinc-400 hover:text-zinc-900 dark:hover:text-zinc-200 cursor-pointer"
                  >
                    {isVisible ? <EyeOff className="w-3.5 h-3.5" /> : <Eye className="w-3.5 h-3.5" />}
                  </button>
                )}
              </div>
              <button
                type="button"
                onClick={() => handleRemove(idx)}
                aria-label={`Remover header ${header.key || idx + 1}`}
                className="p-2 text-zinc-500 hover:text-rose-600 dark:hover:text-rose-400 rounded-lg transition-colors cursor-pointer"
              >
                <Trash2 className="w-3.5 h-3.5" />
              </button>
            </div>
          );
        })}
      </div>
    </div>
  );
};
