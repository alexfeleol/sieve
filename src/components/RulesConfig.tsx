import React, { useState } from 'react';
import { ComplianceRule, RuleType, IrrelevantRule, IrrelevantRuleType } from '../types';
import {
  ShieldCheck, AlertTriangle, ToggleLeft, ToggleRight, Trash2, Plus, Info,
  Settings, ClipboardList, Pencil, X, Check, Ban, RotateCcw
} from 'lucide-react';
import { motion } from 'motion/react';
import { isSafeRegexPattern } from '../lib/complianceEngine';

interface RulesConfigProps {
  rules: ComplianceRule[];
  onUpdateRule: (updated: ComplianceRule) => void;
  onCreateRule: (rule: Omit<ComplianceRule, 'id' | 'enabled'>) => void;
  onDeleteRule: (id: string) => void;
  onRestoreDefaultRules?: () => void;
  irrelevantRules?: IrrelevantRule[];
  onUpdateIrrelevantRule?: (updated: IrrelevantRule) => void;
  onCreateIrrelevantRule?: (rule: Omit<IrrelevantRule, 'id' | 'enabled'>) => void;
  onDeleteIrrelevantRule?: (id: string) => void;
}

function validateRegexInput(val: string): string | null {
  const trimmed = val.trim();
  if (!trimmed) {
    return 'Informe uma expressão regular válida.';
  }
  if (trimmed.length > 250) {
    return 'A expressão regular não pode exceder 250 caracteres.';
  }
  try {
    new RegExp(trimmed, 'i');
  } catch {
    return 'Sintaxe de expressão regular inválida.';
  }
  if (!isSafeRegexPattern(trimmed)) {
    return 'Expressão regular insegura (evite quantificadores aninhados / risco de ReDoS).';
  }
  return null;
}

export default function RulesConfig({
  rules,
  onUpdateRule,
  onCreateRule,
  onDeleteRule,
  onRestoreDefaultRules,
  irrelevantRules = [],
  onUpdateIrrelevantRule,
  onCreateIrrelevantRule,
  onDeleteIrrelevantRule,
}: RulesConfigProps) {
  // New rule state
  const [isAdding, setIsAdding] = useState(false);
  const [confirmRestoreDefaults, setConfirmRestoreDefaults] = useState(false);
  const [newName, setNewName] = useState('');
  const [newDesc, setNewDesc] = useState('');
  const [newType, setNewType] = useState<RuleType>('min_length');
  const [newValue, setNewValue] = useState('');
  const [formError, setFormError] = useState('');

  // Irrelevant rules states
  const [isAddingIrr, setIsAddingIrr] = useState(false);
  const [newIrrName, setNewIrrName] = useState('');
  const [newIrrDesc, setNewIrrDesc] = useState('');
  const [newIrrType, setNewIrrType] = useState<IrrelevantRuleType>('email_contains');
  const [newIrrValue, setNewIrrValue] = useState('');
  const [irrFormError, setIrrFormError] = useState('');

  // Editing irrelevant rules states
  const [editingIrrRuleId, setEditingIrrRuleId] = useState<string | null>(null);
  const [editIrrName, setEditIrrName] = useState('');
  const [editIrrDesc, setEditIrrDesc] = useState('');
  const [editIrrType, setEditIrrType] = useState<IrrelevantRuleType>('email_contains');
  const [editIrrValue, setEditIrrValue] = useState('');
  const [editIrrError, setEditIrrError] = useState('');
  const [confirmDeleteIrrId, setConfirmDeleteIrrId] = useState<string | null>(null);

  // Edit states
  const [editingRuleId, setEditingRuleId] = useState<string | null>(null);
  const [editName, setEditName] = useState('');
  const [editDesc, setEditDesc] = useState('');
  const [editType, setEditType] = useState<RuleType>('min_length');
  const [editValue, setEditValue] = useState('');
  const [editError, setEditError] = useState('');
  const [confirmDeleteId, setConfirmDeleteId] = useState<string | null>(null);

  const handleStartEdit = (rule: ComplianceRule) => {
    setEditingRuleId(rule.id);
    setEditName(rule.name);
    setEditDesc(rule.description);
    setEditType(rule.type);
    setEditValue(rule.value);
    setEditError('');
  };

  const handleSaveEdit = (e: React.FormEvent, rule: ComplianceRule) => {
    e.preventDefault();
    setEditError('');

    if (!editName.trim()) {
      setEditError('Forneça um nome válido.');
      return;
    }

    if (editType === 'min_length' || editType === 'max_length') {
      const parsedValue = parseInt(editValue, 10);
      if (isNaN(parsedValue) || parsedValue <= 0) {
        setEditError('Forneça um número inteiro positivo.');
        return;
      }
    }

    if (editType === 'regex_match') {
      const regexErr = validateRegexInput(editValue);
      if (regexErr) {
        setEditError(regexErr);
        return;
      }
    }

    onUpdateRule({
      ...rule,
      name: editName.trim(),
      description: editDesc.trim(),
      type: editType,
      value: editValue.trim()
    });

    setEditingRuleId(null);
  };

  const handleToggleRule = (rule: ComplianceRule) => {
    onUpdateRule({
      ...rule,
      enabled: !rule.enabled
    });
  };

  const handleCreateRule = (e: React.FormEvent) => {
    e.preventDefault();
    setFormError('');

    if (!newName.trim()) {
      setFormError('Forneça um nome legível para a regra.');
      return;
    }

    if (newType === 'min_length' || newType === 'max_length') {
      const parsedValue = parseInt(newValue, 10);
      if (isNaN(parsedValue) || parsedValue <= 0) {
        setFormError('Forneça um número inteiro positivo válido como valor comparador.');
        return;
      }
    }

    if (newType === 'regex_match') {
      const regexErr = validateRegexInput(newValue);
      if (regexErr) {
        setFormError(regexErr);
        return;
      }
    }

    onCreateRule({
      name: newName.trim(),
      description: newDesc.trim(),
      type: newType,
      value: newValue.trim()
    });

    // Reset Form
    setNewName('');
    setNewDesc('');
    setNewType('min_length');
    setNewValue('');
    setIsAdding(false);
  };

  const getFriendlyType = (type: RuleType) => {
    switch (type) {
      case 'min_length': return 'Comprimento Mínimo';
      case 'max_length': return 'Comprimento Máximo';
      case 'forbidden_pattern': return 'Padrão Proibido';
      case 'no_special_char': return 'Caracteres Especiais Proibidos (User)';
      case 'required_special_char': return 'Caractere Especial Obrigatório';
      case 'regex_match': return 'Filtro por Regex Expressivo';
      default: return 'Geral';
    }
  };

  const handleStartEditIrr = (rule: IrrelevantRule) => {
    setEditingIrrRuleId(rule.id);
    setEditIrrName(rule.name);
    setEditIrrDesc(rule.description || '');
    setEditIrrType((rule.type as IrrelevantRuleType) || 'email_contains');
    setEditIrrValue(rule.value || '');
    setEditIrrError('');
  };

  const handleSaveEditIrr = (e: React.FormEvent, rule: IrrelevantRule) => {
    e.preventDefault();
    setEditIrrError('');

    if (!editIrrName.trim()) {
      setEditIrrError('Forneça um nome válido.');
      return;
    }
    if (!editIrrValue.trim()) {
      setEditIrrError('Forneça os termos de correspondência.');
      return;
    }
    if (editIrrType === 'regex_match') {
      const regexErr = validateRegexInput(editIrrValue);
      if (regexErr) {
        setEditIrrError(regexErr);
        return;
      }
    }

    onUpdateIrrelevantRule?.({
      ...rule,
      name: editIrrName.trim(),
      description: editIrrDesc.trim(),
      type: editIrrType,
      value: editIrrValue.trim()
    });

    setEditingIrrRuleId(null);
  };

  const handleToggleIrrRule = (rule: IrrelevantRule) => {
    onUpdateIrrelevantRule?.({
      ...rule,
      enabled: !rule.enabled
    });
  };

  const handleCreateIrrRule = (e: React.FormEvent) => {
    e.preventDefault();
    setIrrFormError('');

    if (!newIrrName.trim()) {
      setIrrFormError('Forneça um nome legível para a regra.');
      return;
    }
    if (!newIrrValue.trim()) {
      setIrrFormError('Forneça termos de correspondência.');
      return;
    }
    if (newIrrType === 'regex_match') {
      const regexErr = validateRegexInput(newIrrValue);
      if (regexErr) {
        setIrrFormError(regexErr);
        return;
      }
    }

    onCreateIrrelevantRule?.({
      name: newIrrName.trim(),
      description: newIrrDesc.trim(),
      type: newIrrType,
      value: newIrrValue.trim()
    });

    // Reset Form
    setNewIrrName('');
    setNewIrrDesc('');
    setNewIrrType('email_contains');
    setNewIrrValue('');
    setIsAddingIrr(false);
  };

  const getFriendlyIrrType = (type: IrrelevantRuleType | string) => {
    switch (type) {
      case 'email_contains': return 'E-mail contém termo';
      case 'email_ends': return 'E-mail termina com domínio';
      case 'url_contains': return 'URL do sistema contém';
      case 'username_contains': return 'Nome de usuário contém';
      case 'ip_equals': return 'IP da infecção contém';
      case 'any_contains': return 'Qualquer campo contém';
      case 'regex_match': return 'Filtro por Regex Expressivo';
      default: return 'Geral';
    }
  };

  return (
    <div className="space-y-8 animate-fade-in font-sans">
      
      {/* Introduction box */}
      <div className="bg-[#0E0E11] border border-zinc-800/80 rounded-xl p-6 flex flex-col md:flex-row md:items-center justify-between gap-6">
        <div className="space-y-2">
          <h2 className="text-xs font-mono uppercase tracking-widest font-bold text-zinc-200 flex items-center gap-2">
            <ClipboardList className="w-4 h-4 text-cyan-500" />
            Políticas (Detection Rules)
          </h2>
          <p className="text-xs text-zinc-400 max-w-2xl leading-relaxed">
            Aqui você define padrões de criticidade de vazamento. O Sieve avalia cada linha importada do combolist contra as regras ativadas abaixo para classificar o nível de complacência e acelerar mitigações imediatas. 
          </p>
        </div>
        <div className="flex items-center gap-2.5 shrink-0">
          {onRestoreDefaultRules && (
            confirmRestoreDefaults ? (
              <div className="flex items-center gap-1.5 bg-amber-950/40 border border-amber-800/70 px-2.5 py-1.5 rounded-lg">
                <span className="text-[10px] font-mono text-amber-200">Sobrescrever regras?</span>
                <button
                  type="button"
                  onClick={() => {
                    onRestoreDefaultRules();
                    setConfirmRestoreDefaults(false);
                  }}
                  className="bg-amber-600 hover:bg-amber-500 text-slate-950 font-bold text-[10px] px-2 py-1 rounded cursor-pointer font-mono uppercase"
                >
                  Confirmar
                </button>
                <button
                  type="button"
                  onClick={() => setConfirmRestoreDefaults(false)}
                  className="bg-zinc-800 hover:bg-zinc-700 text-zinc-200 text-[10px] px-2 py-1 rounded cursor-pointer font-mono uppercase"
                >
                  Cancelar
                </button>
              </div>
            ) : (
              <button
                type="button"
                onClick={() => setConfirmRestoreDefaults(true)}
                aria-label="Restaurar regras padrão"
                title="Restaurar regras recomendadas originais (desativadas)"
                className="bg-[#141418] hover:bg-zinc-900 border border-zinc-800 text-zinc-300 font-bold text-[11px] px-3.5 py-2.5 rounded-lg transition shrink-0 cursor-pointer flex items-center gap-1.5 font-mono uppercase tracking-wider focus-visible:ring-2 focus-visible:ring-cyan-500 focus-visible:outline-none"
              >
                <RotateCcw className="w-3.5 h-3.5 text-zinc-400" />
                Restaurar Padrão
              </button>
            )
          )}
          <button
            type="button"
            onClick={() => setIsAdding(!isAdding)}
            aria-expanded={isAdding}
            aria-label={isAdding ? 'Fechar formulário de nova regra customizada' : 'Abrir formulário de nova regra customizada'}
            className="bg-[#141418] hover:bg-zinc-900 border border-zinc-800 text-zinc-200 font-bold text-[11px] px-4 py-2.5 rounded-lg transition shrink-0 cursor-pointer flex items-center gap-1.5 font-mono uppercase tracking-wider focus-visible:ring-2 focus-visible:ring-cyan-500 focus-visible:outline-none"
          >
            <Plus className="w-4 h-4" />
            {isAdding ? 'Ver Regras Ativas' : 'Nova Regra Customizada'}
          </button>
        </div>
      </div>

      {isAdding && (
        <motion.div 
          initial={{ opacity: 0, y: -10 }}
          animate={{ opacity: 1, y: 0 }}
          className="bg-[#0E0E11] border border-zinc-800 rounded-xl p-6 max-w-xl mx-auto shadow-2xl"
        >
          <div className="flex items-center gap-2 mb-4">
            <Settings className="w-4 h-4 text-cyan-500 motion-reduce:animate-none" />
            <h3 className="text-xs font-mono font-bold uppercase tracking-wider text-zinc-200">Nova Regra de Detecção de Risco</h3>
          </div>

          {formError && (
            <div role="alert" className="p-3 bg-red-950/20 border border-red-900/50 text-red-200 rounded-lg text-xs mb-4 flex items-center gap-2">
              <AlertTriangle className="w-4 h-4 text-red-400 shrink-0" />
              <span>{formError}</span>
            </div>
          )}

          <form onSubmit={handleCreateRule} className="space-y-4">
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
              <div className="space-y-1">
                <label className="text-[10px] font-mono text-zinc-500 uppercase tracking-widest block font-bold">Nome Curto da Regra</label>
                <input
                  type="text"
                  aria-label="Nome Curto da Regra"
                  placeholder="Ex: Senha de Administração Trivial"
                  value={newName}
                  onChange={(e) => setNewName(e.target.value)}
                  className="w-full bg-[#0A0A0B] border border-zinc-800 rounded-lg px-3 py-2 text-xs text-zinc-200 placeholder-zinc-700 focus:outline-none focus:border-cyan-500"
                />
              </div>

              <div className="space-y-1">
                <label className="text-[10px] font-mono text-zinc-500 uppercase tracking-widest block font-bold">Tipo Comparador</label>
                <select
                  value={newType}
                  aria-label="Tipo Comparador de Regra"
                  onChange={(e) => setNewType(e.target.value as RuleType)}
                  className="w-full bg-[#0A0A0B] border border-zinc-800 rounded-lg px-3 py-2 text-xs text-zinc-300 focus:outline-none focus:border-cyan-500"
                >
                  <option value="min_length">Mínimo Comprimento de Senha</option>
                  <option value="max_length">Máximo Comprimento de Senha</option>
                  <option value="forbidden_pattern">Substrings/Padrões Proibidos</option>
                  <option value="no_special_char">Caracteres especiais no Usuário (Bloqueio)</option>
                  <option value="required_special_char">Símbolo Especial Requerido na Senha</option>
                  <option value="regex_match">Expressão Regular (Regex)</option>
                </select>
              </div>
            </div>

            <div className="space-y-1">
              <label className="text-[10px] font-mono text-zinc-500 uppercase tracking-widest block font-bold">Parâmetros / Valores de Verificação</label>
              <input
                type="text"
                aria-label="Parâmetros ou Valores de Verificação da Regra"
                placeholder={
                  newType === 'min_length' ? 'Ex: 8 ou 12 (caracteres)' :
                  newType === 'forbidden_pattern' ? 'Ex: 123456,mudar123,admin (separados por vírgula)' :
                  newType === 'regex_match' ? 'Ex: (adm|ceo|diretoria)@email\\.com\\.br$' : 'Para este tipo, nenhum valor adicional é exigido.'
                }
                value={newValue}
                onChange={(e) => setNewValue(e.target.value)}
                disabled={newType === 'no_special_char' || newType === 'required_special_char'}
                className="w-full bg-[#0A0A0B] border border-zinc-800 rounded-lg px-3 py-2 text-xs text-zinc-200 placeholder-zinc-600 focus:outline-none focus:border-cyan-500 disabled:opacity-40"
              />
            </div>

            <div className="space-y-1">
              <label className="text-[10px] font-mono text-zinc-500 uppercase tracking-widest block font-bold">Descrição explicativa da regra ao Board</label>
              <textarea
                aria-label="Descrição explicativa da regra ao Board"
                placeholder="Exemplo: Força o compliance com politicas de SSO alertando se as senhas corporativas vazadas no log estão fracas."
                rows={2}
                value={newDesc}
                onChange={(e) => setNewDesc(e.target.value)}
                className="w-full bg-[#0A0A0B] border border-zinc-800 rounded-lg px-3 py-2 text-xs text-zinc-200 placeholder-zinc-700 focus:outline-none focus:border-cyan-500"
              />
            </div>

            <div className="flex justify-end gap-2 pt-2">
              <button
                type="button"
                onClick={() => setIsAdding(false)}
                className="text-xs text-zinc-400 bg-[#0A0A0B] border border-zinc-800 hover:bg-[#141418] px-4 py-2 rounded-lg cursor-pointer transition font-mono uppercase font-bold"
              >
                Voltar
              </button>
              <button
                type="submit"
                className="text-xs bg-[#141418] hover:bg-zinc-900 border border-zinc-800 text-zinc-200 px-4 py-2 rounded-lg cursor-pointer transition font-mono uppercase font-bold"
              >
                Ativar Regra
              </button>
            </div>
          </form>
        </motion.div>
      )}

      {/* Rules list Grid */}
      {rules.length === 0 ? (
        <div className="bg-[#0E0E11] border border-dashed border-zinc-800 rounded-xl p-10 text-center space-y-4">
          <ShieldCheck className="w-10 h-10 text-zinc-600 mx-auto" />
          <div className="space-y-1">
            <h3 className="text-sm font-bold text-zinc-200 font-sans">Nenhuma Política Cadastrada</h3>
            <p className="text-xs text-zinc-500 max-w-md mx-auto">
              Nenhuma regra de detecção está configurada no momento. Você pode cadastrar novas regras customizadas ou restaurar o conjunto de políticas recomendadas (desativadas por padrão).
            </p>
          </div>
          {onRestoreDefaultRules && (
            <button
              onClick={onRestoreDefaultRules}
              className="bg-cyan-950/40 hover:bg-cyan-900/50 border border-cyan-800/60 text-cyan-300 font-bold text-xs px-5 py-2.5 rounded-lg transition cursor-pointer inline-flex items-center gap-2 font-mono uppercase tracking-wider"
            >
              <RotateCcw className="w-4 h-4 text-cyan-400" />
              Restaurar Regras Recomendadas
            </button>
          )}
        </div>
      ) : (
        <div className="grid grid-cols-1 md:grid-cols-2 gap-5">
          {rules.map(rule => {
          const isEditing = editingRuleId === rule.id;
          const isConfirmingDelete = confirmDeleteId === rule.id;

          return (
            <div 
              key={rule.id}
              className={`bg-[#0E0E11] border rounded-xl p-5 flex flex-col justify-between transition min-h-[190px] ${
                rule.enabled ? 'border-zinc-800 shadow-lg' : 'border-zinc-900/60 opacity-60'
              } ${isEditing ? 'border-cyan-500/80 shadow-cyan-950/20' : ''}`}
            >
              {isEditing ? (
                <form onSubmit={(e) => handleSaveEdit(e, rule)} className="space-y-4 flex-1 flex flex-col justify-between">
                  <div className="space-y-3">
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-[10px] font-mono font-bold uppercase tracking-wider text-cyan-400">Editar Regra</span>
                      {editError && (
                        <span className="text-[10px] text-red-400 truncate max-w-[185px] font-medium" title={editError}>
                          ⚠️ {editError}
                        </span>
                      )}
                    </div>
                    
                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
                      <div className="space-y-1">
                        <label className="text-[9px] font-mono text-zinc-500 uppercase tracking-wider block font-bold">Nome Curto</label>
                        <input
                          type="text"
                          aria-label="Editar Nome Curto da Regra"
                          value={editName}
                          onChange={(e) => setEditName(e.target.value)}
                          className="w-full bg-[#0A0A0B] border border-zinc-800 rounded px-2.5 py-1.5 text-xs text-zinc-200 placeholder-zinc-700 focus:outline-none focus:border-cyan-500"
                        />
                      </div>
                      
                      <div className="space-y-1">
                        <label className="text-[9px] font-mono text-zinc-500 uppercase tracking-wider block font-bold">Tipo Comparador</label>
                        <select
                          value={editType}
                          aria-label="Editar Tipo Comparador da Regra"
                          onChange={(e) => setEditType(e.target.value as RuleType)}
                          className="w-full bg-[#0A0A0B] border border-zinc-800 rounded px-2 py-1.5 text-xs text-zinc-300 focus:outline-none focus:border-cyan-500"
                        >
                          <option value="min_length">Mínimo Comprimento</option>
                          <option value="max_length">Máximo Comprimento</option>
                          <option value="forbidden_pattern">Substrings/Padrões</option>
                          <option value="no_special_char">Sem especiais no Usuário</option>
                          <option value="required_special_char">Especial na Senha</option>
                          <option value="regex_match">Expressão Regular (Regex)</option>
                        </select>
                      </div>
                    </div>

                    <div className="space-y-1">
                      <label className="text-[9px] font-mono text-zinc-500 uppercase tracking-wider block font-bold">Parâmetros / Valores</label>
                      <input
                        type="text"
                        aria-label="Editar Parâmetros ou Valores da Regra"
                        value={editValue}
                        onChange={(e) => setEditValue(e.target.value)}
                        disabled={editType === 'no_special_char' || editType === 'required_special_char'}
                        className="w-full bg-[#0A0A0B] border border-zinc-800 rounded px-2.5 py-1.5 text-xs text-zinc-200 focus:outline-none focus:border-cyan-500 disabled:opacity-40 font-mono"
                      />
                    </div>

                    <div className="space-y-1">
                      <label className="text-[9px] font-mono text-zinc-500 uppercase tracking-wider block font-bold">Descrição</label>
                      <textarea
                        rows={1}
                        aria-label="Editar Descrição da Regra"
                        value={editDesc}
                        onChange={(e) => setEditDesc(e.target.value)}
                        className="w-full bg-[#0A0A0B] border border-zinc-800 rounded px-2.5 py-1 text-xs text-zinc-200 focus:outline-none focus:border-cyan-500 resize-none font-sans"
                      />
                    </div>
                  </div>

                  <div className="flex justify-end gap-2 pt-2 border-t border-zinc-800 mt-2">
                    <button
                      type="button"
                      onClick={() => setEditingRuleId(null)}
                      className="text-[10px] text-zinc-400 bg-zinc-900 border border-zinc-800 hover:bg-[#141418] px-3 py-1.5 rounded cursor-pointer transition font-mono uppercase font-bold flex items-center gap-1"
                    >
                      <X className="w-3.5 h-3.5" /> Cancelar
                    </button>
                    <button
                      type="submit"
                      className="text-[10px] bg-[#141418] hover:bg-zinc-900 border border-zinc-800 text-zinc-200 px-3.5 py-1.5 rounded cursor-pointer transition font-mono uppercase font-bold flex items-center gap-1"
                    >
                      <Check className="w-3.5 h-3.5" /> Salvar
                    </button>
                  </div>
                </form>
              ) : (
                <>
                  <div>
                    <div className="flex items-center justify-between gap-4 mb-2">
                      <span className="bg-[#141418] border border-zinc-800/80 text-zinc-400 font-mono text-[9px] uppercase tracking-wider px-2 py-0.5 rounded">
                        {getFriendlyType(rule.type)}
                      </span>
                      
                      <div className="flex items-center gap-1.5">
                        <button
                          type="button"
                          role="switch"
                          aria-checked={rule.enabled}
                          onClick={() => handleToggleRule(rule)}
                          aria-label={rule.enabled ? `Desabilitar regra ${rule.name}` : `Habilitar regra ${rule.name}`}
                          className="text-zinc-400 hover:text-white transition shrink-0 cursor-pointer focus-visible:ring-2 focus-visible:ring-cyan-500 focus-visible:outline-none rounded"
                          title={rule.enabled ? 'Desabilitar Regra' : 'Habilitar Regra'}
                        >
                          {rule.enabled ? (
                            <ToggleRight className="w-8 h-8 text-emerald-500" />
                          ) : (
                            <ToggleLeft className="w-8 h-8 text-zinc-600" />
                          )}
                        </button>

                        <button
                          onClick={() => handleStartEdit(rule)}
                          aria-label={`Editar regra ${rule.name}`}
                          className="text-[#64748B] hover:text-cyan-400 p-1.5 rounded hover:bg-[#141418]/60 transition cursor-pointer focus-visible:ring-2 focus-visible:ring-cyan-500 focus-visible:outline-none"
                          title="Editar regra"
                        >
                          <Pencil className="w-3.5 h-3.5" />
                        </button>

                        <button
                          onClick={() => setConfirmDeleteId(rule.id)}
                          aria-label={`Apagar regra ${rule.name}`}
                          className="text-[#64748B] hover:text-red-400 p-1.5 rounded hover:bg-[#141418]/60 transition cursor-pointer focus-visible:ring-2 focus-visible:ring-red-500 focus-visible:outline-none"
                          title="Apagar regra"
                        >
                          <Trash2 className="w-3.5 h-3.5" />
                        </button>
                      </div>
                    </div>

                    <h3 className="text-sm font-sans font-bold text-white leading-snug">{rule.name}</h3>
                    <p className="text-xs text-zinc-400 mt-1 max-w-sm">{rule.description}</p>
                  </div>

                  {isConfirmingDelete ? (
                    <div className="bg-red-950/20 border border-red-900/40 p-3 rounded-lg flex items-center justify-between gap-2 mt-4 text-[11px]">
                      <span className="text-red-200 font-medium">Confirmar exclusão? Todas as credenciais serão re-avaliadas.</span>
                      <div className="flex gap-2 shrink-0">
                        <button
                          onClick={() => {
                            onDeleteRule(rule.id);
                            setConfirmDeleteId(null);
                          }}
                          className="px-2.5 py-1 bg-red-900 hover:bg-red-800 text-white font-bold rounded transition cursor-pointer text-[10px] font-mono uppercase"
                        >
                          Excluir
                        </button>
                        <button
                          onClick={() => setConfirmDeleteId(null)}
                          className="px-2.5 py-1 bg-zinc-800 hover:bg-zinc-700 text-zinc-300 rounded transition cursor-pointer text-[10px] font-mono uppercase"
                        >
                          Não
                        </button>
                      </div>
                    </div>
                  ) : (
                    <div className="border-t border-zinc-800/60 pt-3 mt-4 flex items-center justify-between text-[11px] font-mono text-zinc-500">
                      <span className="inline-flex items-center gap-1.5">
                        <Info className="w-3.5 h-3.5 text-cyan-500 shrink-0" />
                        {rule.value ? (
                          <>Parâmetro: <code className="text-cyan-400 font-bold bg-[#141418] px-1.5 py-0.5 rounded border border-zinc-800">{rule.value}</code></>
                        ) : (
                          'Avaliação Dinâmica Ativa'
                        )}
                      </span>
                      <span className={rule.enabled ? 'text-emerald-400' : 'text-zinc-600'}>
                        {rule.enabled ? 'MONITORANDO' : 'DESATIVADO'}
                      </span>
                    </div>
                  )}
                </>
              )}
            </div>
          );
        })}
      </div>
      )}

      {/* Separator / Header inside RulesConfig.tsx */}
      <div className="border-t border-zinc-900 pt-8 mt-12 space-y-6">
        <div className="bg-[#0E0E11] border border-zinc-800/80 rounded-xl p-6 flex flex-col md:flex-row md:items-center justify-between gap-6">
          <div className="space-y-2">
            <h2 className="text-xs font-mono uppercase tracking-widest font-bold text-zinc-200 flex items-center gap-2">
              <Ban className="w-4 h-4 text-amber-500 motion-reduce:animate-none" />
              Regras de Dados Irrelevantes (Exclusões)
            </h2>
            <p className="text-xs text-zinc-400 max-w-2xl leading-relaxed">
              Adicione regras, domínios ou padrões de sistemas e e-mails que são irrelevantes para o monitoramento (ex: contas desativadas, sistemas offline, ambientes de teste). As credenciais correspondentes receberão uma TAG visual <strong className="text-amber-500">IRRELEVANTE</strong> automática para filtragem e exclusão dinâmica de relatórios.
            </p>
          </div>
          <button
            type="button"
            onClick={() => setIsAddingIrr(!isAddingIrr)}
            aria-expanded={isAddingIrr}
            aria-label={isAddingIrr ? 'Fechar formulário de nova regra de exclusão' : 'Abrir formulário de nova regra de exclusão'}
            className="bg-[#141418] hover:bg-zinc-900 border border-zinc-800 text-zinc-200 font-bold text-[11px] px-4 py-2.5 rounded-lg transition shrink-0 cursor-pointer flex items-center gap-1.5 font-mono uppercase tracking-wider focus-visible:ring-2 focus-visible:ring-amber-500 focus-visible:outline-none"
          >
            <Plus className="w-4 h-4" />
            {isAddingIrr ? 'Regras de Irrelevância Ativas' : 'Nova Regra de Exclusão'}
          </button>
        </div>

        {isAddingIrr && (
          <motion.div 
            initial={{ opacity: 0, y: -10 }}
            animate={{ opacity: 1, y: 0 }}
            className="bg-[#0E0E11] border border-zinc-800 rounded-xl p-6 max-w-xl mx-auto shadow-2xl"
          >
            <div className="flex items-center gap-2 mb-4">
              <Settings className="w-4 h-4 text-amber-500 motion-reduce:animate-none" />
              <h3 className="text-xs font-mono font-bold uppercase tracking-wider text-zinc-200">Adicionar Regra de Irrelevância</h3>
            </div>

            {irrFormError && (
              <div role="alert" className="p-3 bg-red-950/20 border border-red-900/50 text-red-200 rounded-lg text-xs mb-4 flex items-center gap-2">
                <AlertTriangle className="w-4 h-4 text-red-400 shrink-0" />
                <span>{irrFormError}</span>
              </div>
            )}

            <form onSubmit={handleCreateIrrRule} className="space-y-4">
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                <div className="space-y-1">
                  <label className="text-[10px] font-mono text-zinc-500 uppercase tracking-widest block font-bold">Identificação Externa</label>
                  <input
                    type="text"
                    aria-label="Identificação Externa da Regra de Irrelevância"
                    placeholder="Ex: E-mails inativos"
                    value={newIrrName}
                    onChange={(e) => setNewIrrName(e.target.value)}
                    className="w-full bg-[#0A0A0B] border border-zinc-800 rounded-lg px-3 py-2 text-xs text-zinc-200 placeholder-zinc-700 focus:outline-none focus:border-amber-500"
                  />
                </div>

                <div className="space-y-1">
                  <label className="text-[10px] font-mono text-zinc-500 uppercase tracking-widest block font-bold">Tipo de Exclusão</label>
                  <select
                    value={newIrrType}
                    aria-label="Tipo de Exclusão da Regra de Irrelevância"
                    onChange={(e) => setNewIrrType(e.target.value as IrrelevantRuleType)}
                    className="w-full bg-[#0A0A0B] border border-zinc-800 rounded-lg px-3 py-2 text-xs text-zinc-300 focus:outline-none focus:border-amber-500"
                  >
                    <option value="email_contains">E-mail contém substring</option>
                    <option value="email_ends">E-mail pertence ao domínio (endsWith)</option>
                    <option value="url_contains">URL do sistema vazado contém</option>
                    <option value="username_contains">Nome de usuário contém</option>
                    <option value="ip_equals">IP do hacker / infecção coincide</option>
                    <option value="any_contains">Qualquer campo contém termo</option>
                    <option value="regex_match">Incompatibilidade por Regex (Expressão)</option>
                  </select>
                </div>
              </div>

              <div className="space-y-1">
                <label className="text-[10px] font-mono text-zinc-500 uppercase tracking-widest block font-bold">Filtros / Termos de Correspondência (separados por vírgula)</label>
                <input
                  type="text"
                  aria-label="Filtros e Termos de Correspondência de Irrelevância"
                  placeholder={
                    newIrrType === 'email_ends' ? 'Ex: inativo.corp, antigo.com.br, descontinuado.org' :
                    newIrrType === 'regex_match' ? 'Ex: (desativado|old-[0-9]+)@empresa\\.com' :
                    'Ex: termo1, termo2, termo3 (qualquer um deles corresponderá)'
                  }
                  value={newIrrValue}
                  onChange={(e) => setNewIrrValue(e.target.value)}
                  className="w-full bg-[#0A0A0B] border border-zinc-800 rounded-lg px-3 py-2 text-xs text-zinc-200 placeholder-zinc-600 focus:outline-none focus:border-amber-500"
                />
              </div>

              <div className="space-y-1">
                <label className="text-[10px] font-mono text-zinc-500 uppercase tracking-widest block font-bold">Resumo Organizacional</label>
                <textarea
                  aria-label="Resumo Organizacional da Exclusão"
                  placeholder="Exemplo: Força a marcação como irrelevante de contas inativas informadas pela área de TI."
                  rows={2}
                  value={newIrrDesc}
                  onChange={(e) => setNewIrrDesc(e.target.value)}
                  className="w-full bg-[#0A0A0B] border border-zinc-800 rounded-lg px-3 py-2 text-xs text-zinc-200 placeholder-zinc-700 focus:outline-none focus:border-amber-500"
                />
              </div>

              <div className="flex justify-end gap-2 pt-2">
                <button
                  type="button"
                  onClick={() => setIsAddingIrr(false)}
                  className="text-xs text-zinc-400 bg-[#0A0A0B] border border-zinc-800 hover:bg-[#141418] px-4 py-2 rounded-lg cursor-pointer transition font-mono uppercase font-bold"
                >
                  Voltar
                </button>
                <button
                  type="submit"
                  className="text-xs bg-[#141418] hover:bg-zinc-900 border border-zinc-800 text-zinc-200 px-4 py-2 rounded-lg cursor-pointer transition font-mono uppercase font-bold"
                >
                  Salvar Regra
                </button>
              </div>
            </form>
          </motion.div>
        )}

        {/* Irrelevant rules list Grid */}
        <div className="grid grid-cols-1 md:grid-cols-2 gap-5">
          {(irrelevantRules || []).map(rule => {
            const isEditing = editingIrrRuleId === rule.id;
            const isConfirmingDelete = confirmDeleteIrrId === rule.id;

            return (
              <div 
                key={rule.id}
                className={`bg-[#0E0E11] border rounded-xl p-5 flex flex-col justify-between transition min-h-[190px] ${
                  rule.enabled ? 'border-zinc-800 shadow-lg' : 'border-zinc-900/60 opacity-60'
                } ${isEditing ? 'border-amber-500/80 shadow-amber-950/20' : ''}`}
              >
                {isEditing ? (
                  <form onSubmit={(e) => handleSaveEditIrr(e, rule)} className="space-y-4 flex-1 flex flex-col justify-between">
                    <div className="space-y-3">
                      <div className="flex items-center justify-between gap-2">
                        <span className="text-[10px] font-mono font-bold uppercase tracking-wider text-amber-500 font-bold">Editar Regra de Exclusão</span>
                        {editIrrError && (
                          <span className="text-[10px] text-red-400 truncate max-w-[185px] font-medium" title={editIrrError}>
                            ⚠️ {editIrrError}
                          </span>
                        )}
                      </div>
                      
                      <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
                        <div className="space-y-1">
                          <label className="text-[9px] font-mono text-zinc-500 uppercase tracking-wider block font-bold">Identificação Curta</label>
                          <input
                            type="text"
                            aria-label="Editar Identificação Curta da Regra de Irrelevância"
                            value={editIrrName}
                            onChange={(e) => setEditIrrName(e.target.value)}
                            className="w-full bg-[#0A0A0B] border border-zinc-800 rounded px-2.5 py-1.5 text-xs text-zinc-200 placeholder-zinc-700 focus:outline-none focus:border-amber-500"
                          />
                        </div>
                        
                        <div className="space-y-1">
                          <label className="text-[9px] font-mono text-zinc-500 uppercase tracking-wider block font-bold">Tipo do Filtro</label>
                          <select
                            value={editIrrType}
                            aria-label="Editar Tipo de Filtro da Regra de Irrelevância"
                            onChange={(e) => setEditIrrType(e.target.value as IrrelevantRuleType)}
                            className="w-full bg-[#0A0A0B] border border-zinc-800 rounded px-2 py-1.5 text-xs text-zinc-300 focus:outline-none focus:border-amber-500"
                          >
                            <option value="email_contains">E-mail contém substring</option>
                            <option value="email_ends">E-mail termina com domínio</option>
                            <option value="url_contains">URL do sistema contém</option>
                            <option value="username_contains">Nome de usuário contém</option>
                            <option value="ip_equals">Endereço IP coincide</option>
                            <option value="any_contains">Qualquer campo contém</option>
                            <option value="regex_match">Expressão Regular (Regex)</option>
                          </select>
                        </div>
                      </div>

                      <div className="space-y-1">
                        <label className="text-[9px] font-mono text-zinc-500 uppercase tracking-wider block font-bold">Termos de Exclusão</label>
                        <input
                          type="text"
                          aria-label="Editar Termos de Exclusão da Regra de Irrelevância"
                          value={editIrrValue}
                          onChange={(e) => setEditIrrValue(e.target.value)}
                          className="w-full bg-[#0A0A0B] border border-zinc-800 rounded px-2.5 py-1.5 text-xs text-zinc-200 focus:outline-none focus:border-amber-500 font-mono"
                        />
                      </div>

                      <div className="space-y-1">
                        <label className="text-[9px] font-mono text-zinc-500 uppercase tracking-wider block font-bold">Resumo / Detalhes</label>
                        <textarea
                          rows={1}
                          aria-label="Editar Resumo ou Detalhes da Regra de Irrelevância"
                          value={editIrrDesc}
                          onChange={(e) => setEditIrrDesc(e.target.value)}
                          className="w-full bg-[#0A0A0B] border border-zinc-800 rounded px-2.5 py-1 text-xs text-zinc-200 focus:outline-none focus:border-amber-500 resize-none font-sans"
                        />
                      </div>
                    </div>

                    <div className="flex justify-end gap-2 pt-2 border-t border-zinc-800 mt-2">
                      <button
                        type="button"
                        onClick={() => setEditingIrrRuleId(null)}
                        className="text-[10px] text-zinc-400 bg-zinc-900 border border-zinc-800 hover:bg-[#141418] px-3 py-1.5 rounded cursor-pointer transition font-mono uppercase font-bold flex items-center gap-1"
                      >
                        <X className="w-3.5 h-3.5" /> Cancelar
                      </button>
                      <button
                        type="submit"
                        className="text-[10px] bg-[#141418] hover:bg-zinc-900 border border-zinc-800 text-zinc-200 px-3.5 py-1.5 rounded cursor-pointer transition font-mono uppercase font-bold flex items-center gap-1"
                      >
                        <Check className="w-3.5 h-3.5" /> Salvar
                      </button>
                    </div>
                  </form>
                ) : (
                  <>
                    <div>
                      <div className="flex items-center justify-between gap-4 mb-2">
                        <span className="bg-[#141418] border border-zinc-800/80 text-amber-500 font-mono text-[9px] uppercase tracking-wider px-2 py-0.5 rounded">
                          {getFriendlyIrrType(rule.type)}
                        </span>
                        
                        <div className="flex items-center gap-1.5">
                          <button
                            type="button"
                            role="switch"
                            aria-checked={rule.enabled}
                            onClick={() => handleToggleIrrRule(rule)}
                            aria-label={rule.enabled ? `Desabilitar regra de exclusão ${rule.name}` : `Habilitar regra de exclusão ${rule.name}`}
                            className="text-zinc-400 hover:text-white transition shrink-0 cursor-pointer focus-visible:ring-2 focus-visible:ring-amber-500 focus-visible:outline-none rounded"
                            title={rule.enabled ? 'Desabilitar Regra' : 'Habilitar Regra'}
                          >
                            {rule.enabled ? (
                              <ToggleRight className="w-8 h-8 text-amber-500" />
                            ) : (
                              <ToggleLeft className="w-8 h-8 text-zinc-600" />
                            )}
                          </button>

                          <button
                            onClick={() => handleStartEditIrr(rule)}
                            aria-label={`Editar regra de exclusão ${rule.name}`}
                            className="text-[#64748B] hover:text-amber-400 p-1.5 rounded hover:bg-[#141418]/60 transition cursor-pointer focus-visible:ring-2 focus-visible:ring-amber-500 focus-visible:outline-none"
                            title="Editar regra de exclusão"
                          >
                            <Pencil className="w-3.5 h-3.5" />
                          </button>

                          <button
                            onClick={() => setConfirmDeleteIrrId(rule.id)}
                            aria-label={`Apagar regra de exclusão ${rule.name}`}
                            className="text-[#64748B] hover:text-red-400 p-1.5 rounded hover:bg-[#141418]/60 transition cursor-pointer focus-visible:ring-2 focus-visible:ring-red-500 focus-visible:outline-none"
                            title="Apagar regra de exclusão"
                          >
                            <Trash2 className="w-3.5 h-3.5" />
                          </button>
                        </div>
                      </div>

                      <h3 className="text-sm font-sans font-bold text-white leading-snug">{rule.name}</h3>
                      <p className="text-xs text-zinc-400 mt-1 max-w-sm">{rule.description}</p>
                    </div>

                    {isConfirmingDelete ? (
                      <div className="bg-red-950/20 border border-red-900/40 p-3 rounded-lg flex items-center justify-between gap-2 mt-4 text-[11px]">
                        <span className="text-red-200 font-medium">Confirmar exclusão? Credenciais associadas perderão a tag se não houver outra correspondência.</span>
                        <div className="flex gap-2 shrink-0">
                          <button
                            onClick={() => {
                              onDeleteIrrelevantRule?.(rule.id);
                              setConfirmDeleteIrrId(null);
                            }}
                            className="px-2.5 py-1 bg-red-900 hover:bg-red-800 text-white font-bold rounded transition cursor-pointer text-[10px] font-mono uppercase"
                          >
                            Excluir
                          </button>
                          <button
                            onClick={() => setConfirmDeleteIrrId(null)}
                            className="px-2.5 py-1 bg-zinc-800 hover:bg-zinc-700 text-zinc-300 rounded transition cursor-pointer text-[10px] font-mono uppercase"
                          >
                            Não
                          </button>
                        </div>
                      </div>
                    ) : (
                      <div className="border-t border-zinc-800/60 pt-3 mt-4 flex items-center justify-between text-[11px] font-mono text-zinc-500">
                        <span className="inline-flex items-center gap-1.5">
                          <Info className="w-3.5 h-3.5 text-amber-500 shrink-0" />
                          {rule.value ? (
                            <>Termos: <code className="text-amber-500 font-bold bg-[#141418] px-1.5 py-0.5 rounded border border-zinc-950/10 shadow">{rule.value}</code></>
                          ) : (
                            'Filtro Vazio'
                          )}
                        </span>
                        <span className={rule.enabled ? 'text-amber-500 font-bold font-mono' : 'text-zinc-600'}>
                          {rule.enabled ? 'EXCLUINDO' : 'PROPAGADO / DESATIVADO'}
                        </span>
                      </div>
                    )}
                  </>
                )}
              </div>
            );
          })}
        </div>
      </div>

    </div>
  );
}
