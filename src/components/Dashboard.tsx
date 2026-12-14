import React from 'react';
import { DashboardStats, Credential, ComplianceRule } from '../types';
import { loadOfflineOrgDomains, loadOfflineRules } from '../lib/offlineStorage';
import { calculateDashboardStats, extractCredentialMonthKey } from '../lib/statsEngine';
import { ResponsiveContainer, BarChart, Bar, XAxis, YAxis, Tooltip, PieChart, Pie, Cell, Legend } from 'recharts';
import { 
  Shield, ShieldAlert, Key, HelpCircle, Activity, Share2, Terminal, User, Lock, Globe, Server, 
  Calendar, TrendingUp, Users, CalendarDays, BarChart2, UserPlus, Clock, Eye, EyeOff,
  Bug, FileText, Fingerprint, Monitor, RotateCcw, Filter
} from 'lucide-react';
import { motion } from 'motion/react';

interface DashboardProps {
  stats?: DashboardStats | null;
  credentials?: Credential[];
  onNavigateToTab: (tab: string) => void;
  rules?: ComplianceRule[];
}

export const EMPTY_STATS: DashboardStats = {
  totalCount: 0,
  untestedCount: 0,
  validCount: 0,
  invalidCount: 0,
  errorCount: 0,
  compliantCount: 0,
  nonCompliantCount: 0,
  corporateCount: 0,
  sources: [],
  brokenRules: [],
  topUser: "Nenhum",
  topUserCount: 0,
  topPassword: "••••••••",
  topPasswordCount: 0,
  topDomain: "Nenhum",
  topDomainCount: 0,
  topSystem: "Nenhum",
  topSystemCount: 0,
  topColaboradores: [],
  topClientes: [],
  topFontes: [],
  topUrls: [],
  topDomains: [],
  topPasswords: [],
  topDates: [],
  topMeses: [],
  newestFirstSeenUser: { user: "Nenhum", date: "Nenhum" },
  oldestLastSeenUser: { user: "Nenhum", date: "Nenhum" },
  internalCount: 0,
  externalCount: 0,
  topMonthName: "Nenhum",
  topMonthCount: 0,
  topYearName: "Nenhum",
  topYearCount: 0,
  monthlyTimeline: [],
  stealerFamilyCount: 0,
  topStealers: [],
  resetCount: 0,
  resetRate: "0",
  ctiNotesCount: 0,
  ctiCoverageRate: "0",
  piiExposedCount: 0,
  piiExposureRate: "0",
  distinctEndpointsCount: 0,
  topEndpoints: [],
  uniqueUsersCount: 0
};

/**
 * Modern light tooltip for Recharts charts that eliminates black boxes with dark text.
 */
const ModernLightTooltip = ({ active, payload, label }: any) => {
  if (!active || !payload || !payload.length) return null;
  return (
    <div className="bg-white border border-slate-300 rounded-lg p-2.5 shadow-xl text-xs font-mono z-50">
      {label && <p className="font-bold text-slate-900 text-[11px] mb-1.5 border-b border-slate-200 pb-1">{label}</p>}
      <div className="space-y-1">
        {payload.map((entry: any, idx: number) => (
          <div key={idx} className="flex items-center justify-between gap-3 text-slate-900">
            <span className="flex items-center gap-1.5 font-medium">
              <span
                className="w-2.5 h-2.5 rounded-full shrink-0"
                style={{ backgroundColor: entry.color || entry.fill || '#06b6d4' }}
              />
              <span className="text-slate-700 font-semibold">{entry.name || 'Vazamentos'}:</span>
            </span>
            <span className="font-bold text-slate-950 font-mono">{entry.value}</span>
          </div>
        ))}
      </div>
    </div>
  );
};

function formatMonthYear(val?: string): string {
  if (!val || val === "Nenhum") return "Nenhum";
  if (val.includes(" de ")) return val;
  const monthNamesLong: Record<string, string> = {
    "jan": "Janeiro", "fev": "Fevereiro", "mar": "Março", "abr": "Abril",
    "mai": "Maio", "jun": "Junho", "jul": "Julho", "ago": "Agosto",
    "set": "Setembro", "out": "Outubro", "nov": "Novembro", "dez": "Dezembro",
    "01": "Janeiro", "02": "Fevereiro", "03": "Março", "04": "Abril",
    "05": "Maio", "06": "Junho", "07": "Julho", "08": "Agosto",
    "09": "Setembro", "10": "Outubro", "11": "Novembro", "12": "Dezembro",
    "1": "Janeiro", "2": "Fevereiro", "3": "Março", "4": "Abril",
    "5": "Maio", "6": "Junho", "7": "Julho", "8": "Agosto",
    "9": "Setembro"
  };
  if (val.includes("/")) {
    const [mo, yr] = val.split("/");
    const cleanMo = mo.trim().toLowerCase();
    const moName = monthNamesLong[cleanMo] || mo;
    return `${moName} de ${yr.trim()}`;
  }
  if (val.includes("-")) {
    const [yr, mo] = val.split("-");
    const cleanMo = mo.trim().toLowerCase();
    const moName = monthNamesLong[cleanMo] || mo;
    return `${moName} de ${yr.trim()}`;
  }
  return val;
}

export default function Dashboard({ stats, credentials = [], onNavigateToTab, rules }: DashboardProps) {
  const [selectedMonthKey, setSelectedMonthKey] = React.useState<string | null>(null);
  const [showPasswords, setShowPasswords] = React.useState<boolean>(false);
  const [hideManualUpload, setHideManualUpload] = React.useState<boolean>(true);

  const effectiveRules = React.useMemo(() => {
    return (rules && rules.length > 0) ? rules : loadOfflineRules();
  }, [rules]);

  // Set of disabled rule names/IDs to strictly exclude them from non-compliance metrics
  const disabledRuleNamesSet = React.useMemo(() => {
    const set = new Set<string>();
    if (Array.isArray(effectiveRules)) {
      effectiveRules.forEach(r => {
        if (r && r.enabled === false) {
          if (r.name) set.add(r.name.trim().toLowerCase());
          if (r.id) set.add(r.id.trim().toLowerCase());
        }
      });
    }
    return set;
  }, [effectiveRules]);

  const selectedMonthLabel = React.useMemo(() => {
    if (!selectedMonthKey) return '';
    const monthNamesLong = [
      "Janeiro", "Fevereiro", "Março", "Abril", "Maio", "Junho", 
      "Julho", "Agosto", "Setembro", "Outubro", "Novembro", "Dezembro"
    ];
    const [year, monthStr] = selectedMonthKey.split("-");
    const monthIdx = parseInt(monthStr, 10) - 1;
    return (monthIdx >= 0 && monthIdx < 12) 
      ? `${monthNamesLong[monthIdx]} de ${year}` 
      : `${monthStr}/${year}`;
  }, [selectedMonthKey]);

  // Compute stats object dynamically based on active selection (null for global baseline)
  const activeStats = React.useMemo<DashboardStats>(() => {
    const creds = Array.isArray(credentials) ? credentials : [];
    const hasCreds = creds.length > 0;
    const hasValidStats = Boolean(stats && typeof stats.totalCount === 'number' && stats.totalCount > 0);

    // If no month is selected:
    if (!selectedMonthKey) {
      // If we have valid precomputed stats and they cover current credentials, use them directly
      if (hasValidStats && (!hasCreds || (stats?.totalCount || 0) >= creds.length)) {
        return stats!;
      }
      if (!hasCreds) {
        return stats || EMPTY_STATS;
      }
    }

    const activeCredentials = selectedMonthKey
      ? creds.filter(c => extractCredentialMonthKey(c) === selectedMonthKey)
      : creds;

    const orgDomains = loadOfflineOrgDomains();
    const computed = calculateDashboardStats(activeCredentials, effectiveRules, orgDomains);
    const effectiveBaseStats = stats || EMPTY_STATS;

    return {
      ...computed,
      topClientes: selectedMonthKey ? computed.topClientes : (effectiveBaseStats.topClientes || computed.topClientes),
      topFontes: selectedMonthKey ? computed.topFontes : (effectiveBaseStats.topFontes || computed.topFontes),
      topUrls: selectedMonthKey ? computed.topUrls : (effectiveBaseStats.topUrls || computed.topUrls),
      topMeses: selectedMonthKey ? computed.topMeses : (effectiveBaseStats.topMeses || computed.topMeses),
      topMonthName: selectedMonthKey ? selectedMonthLabel : (effectiveBaseStats.topMonthName || computed.topMonthName),
      topMonthCount: selectedMonthKey ? activeCredentials.length : (effectiveBaseStats.topMonthCount || computed.topMonthCount),
      topYearName: effectiveBaseStats.topYearName || computed.topYearName,
      topYearCount: effectiveBaseStats.topYearCount || computed.topYearCount,
      monthlyTimeline: (effectiveBaseStats.monthlyTimeline && effectiveBaseStats.monthlyTimeline.length > 0)
        ? effectiveBaseStats.monthlyTimeline
        : computed.monthlyTimeline,
      stealerFamilyCount: selectedMonthKey ? computed.stealerFamilyCount : (effectiveBaseStats.stealerFamilyCount ?? computed.stealerFamilyCount),
      topStealers: selectedMonthKey ? computed.topStealers : (effectiveBaseStats.topStealers && effectiveBaseStats.topStealers.length > 0 ? effectiveBaseStats.topStealers : computed.topStealers),
      resetCount: selectedMonthKey ? computed.resetCount : (effectiveBaseStats.resetCount ?? computed.resetCount),
      resetRate: selectedMonthKey ? computed.resetRate : (effectiveBaseStats.resetRate ?? computed.resetRate),
      ctiNotesCount: selectedMonthKey ? computed.ctiNotesCount : (effectiveBaseStats.ctiNotesCount ?? computed.ctiNotesCount),
      ctiCoverageRate: selectedMonthKey ? computed.ctiCoverageRate : (effectiveBaseStats.ctiCoverageRate ?? computed.ctiCoverageRate),
      piiExposedCount: selectedMonthKey ? computed.piiExposedCount : (effectiveBaseStats.piiExposedCount ?? computed.piiExposedCount),
      piiExposureRate: selectedMonthKey ? computed.piiExposureRate : (effectiveBaseStats.piiExposureRate ?? computed.piiExposureRate),
      distinctEndpointsCount: selectedMonthKey ? computed.distinctEndpointsCount : (effectiveBaseStats.distinctEndpointsCount ?? computed.distinctEndpointsCount),
      topEndpoints: selectedMonthKey ? computed.topEndpoints : (effectiveBaseStats.topEndpoints && effectiveBaseStats.topEndpoints.length > 0 ? effectiveBaseStats.topEndpoints : computed.topEndpoints),
      uniqueUsersCount: selectedMonthKey ? computed.uniqueUsersCount : (effectiveBaseStats.uniqueUsersCount ?? computed.uniqueUsersCount),
    };
  }, [selectedMonthKey, credentials, stats, effectiveRules, selectedMonthLabel]);

  const safeStats: DashboardStats = activeStats || stats || EMPTY_STATS;

  const {
    totalCount = 0,
    compliantCount = 0,
    nonCompliantCount = 0,
    validCount = 0,
    invalidCount = 0,
    errorCount = 0,
    untestedCount = 0,
    corporateCount = 0,
    sources = [],
    brokenRules = [],
    topUser = "Nenhum",
    topUserCount = 0,
    topPassword = "••••••••",
    topPasswordCount = 0,
    topDomain = "Nenhum",
    topDomainCount = 0,
    topSystem = "Nenhum",
    topSystemCount = 0,
    topColaboradores = [],
    topClientes = [],
    topFontes = [],
    topUrls = [],
    topDomains = [],
    topPasswords = [],
    topDates = [],
    topMeses = [],
    newestFirstSeenUser = { user: "Nenhum", date: "Nenhum" },
    oldestLastSeenUser = { user: "Nenhum", date: "Nenhum" },
    internalCount = 0,
    externalCount = 0,
    topMonthName = "Nenhum",
    topMonthCount = 0,
    topYearName = "Nenhum",
    topYearCount = 0,
    monthlyTimeline = [],
    stealerFamilyCount = 0,
    topStealers = [],
    resetCount = 0,
    resetRate = '0',
    ctiNotesCount = 0,
    ctiCoverageRate = '0',
    piiExposedCount = 0,
    piiExposureRate = '0',
    distinctEndpointsCount = 0,
    topEndpoints = [],
  } = safeStats;

  const computedUniqueUsersCount = React.useMemo(() => {
    // When a month filter is active, trust the month-scoped stat even when it is 0
    if (selectedMonthKey) {
      return typeof safeStats.uniqueUsersCount === 'number' ? safeStats.uniqueUsersCount : 0;
    }
    if (typeof safeStats.uniqueUsersCount === 'number' && safeStats.uniqueUsersCount > 0) {
      return safeStats.uniqueUsersCount;
    }
    const set = new Set<string>();
    const creds = credentials || [];
    for (let i = 0; i < creds.length; i++) {
      const c = creds[i];
      const raw = (c.username && c.username.trim() !== "" && c.username.trim() !== "-")
        ? c.username
        : (c.email || "");
      const norm = raw.trim().toLowerCase();
      if (norm && norm !== "-") {
        set.add(norm);
      }
    }
    return set.size;
  }, [selectedMonthKey, safeStats.uniqueUsersCount, credentials]);

  const complianceData = React.useMemo(() => [
    { name: 'Em Conformidade', value: compliantCount, color: '#10b981' },
    { name: 'Fora do Padrão', value: nonCompliantCount, color: '#f43f5e' }
  ].filter(d => d.value > 0), [compliantCount, nonCompliantCount]);

  // If no compliance data has been uploaded yet, show fallback placeholders
  const hasComplianceData = complianceData.length > 0;
  const complianceChartData = hasComplianceData ? complianceData : [
    { name: 'Nenhum Registro', value: 1, color: '#27272a' }
  ];

  const statusData = React.useMemo(() => [
    { name: 'Válidas (Ativas)', value: validCount, color: '#10b981' },
    { name: 'Inválidas', value: invalidCount, color: '#52525b' },
    { name: 'Erro de Teste', value: errorCount, color: '#d97706' },
    { name: 'Não Testadas', value: untestedCount, color: '#06b6d4' }
  ].filter(d => d.value > 0), [validCount, invalidCount, errorCount, untestedCount]);

  const hasStatusData = statusData.length > 0;
  const statusChartData = hasStatusData ? statusData : [
    { name: 'Nenhum Registro', value: 1, color: '#27272a' }
  ];

  // Map rules breakdown with useMemo to prevent repeated sort operations
  // Strictly filter out disabled rules so only active rules appear in the chart
  const rulesChartData = React.useMemo(() => {
    return brokenRules
      .filter(r => {
        const nameLower = (r.name || "").trim().toLowerCase();
        const idLower = (r.ruleId || "").trim().toLowerCase();
        if (disabledRuleNamesSet.has(nameLower) || disabledRuleNamesSet.has(idLower)) {
          return false;
        }
        return r.count > 0;
      })
      .map(r => ({
        name: r.name,
        vazamentos: r.count
      }))
      .sort((a, b) => b.vazamentos - a.vazamentos);
  }, [brokenRules, disabledRuleNamesSet]);

  const isGenericSource = React.useCallback((name: string) => {
    const n = (name || '').trim().toLowerCase();
    return n === 'upload manual' || n === 'upload manual csv' || n === 'upload' || n === 'manual upload';
  }, []);

  const manualUploadCount = React.useMemo(() => {
    const found = sources.find(s => isGenericSource(s.name));
    return found ? found.count : 0;
  }, [sources, isGenericSource]);

  const sourceChartData = React.useMemo(() => {
    return sources
      .filter(s => {
        if (hideManualUpload && isGenericSource(s.name)) {
          return false;
        }
        return s.count > 0;
      })
      .map(s => ({
        name: s.name,
        vazamentos: s.count
      }))
      .sort((a, b) => b.vazamentos - a.vazamentos);
  }, [sources, hideManualUpload, isGenericSource]);

  const effectiveTopFontes = React.useMemo(() => {
    if (!hideManualUpload) return topFontes;
    return (sources || [])
      .filter(s => !isGenericSource(s.name) && s.count > 0)
      .sort((a, b) => b.count - a.count)
      .slice(0, 5);
  }, [hideManualUpload, topFontes, sources, isGenericSource]);

  // Percentage calculations
  const totalChecked = validCount + invalidCount + errorCount;
  const activeRate = totalChecked > 0 ? ((validCount / totalChecked) * 100).toFixed(1) : '0';
  const complianceRate = totalCount > 0 ? ((compliantCount / totalCount) * 100).toFixed(1) : '100';

  const effectiveInternalCount = React.useMemo(() => {
    // When zoomed into a month, never fall back to global credentials (prevents >100% rates)
    if (selectedMonthKey) {
      return typeof internalCount === 'number' ? internalCount : 0;
    }
    if (typeof internalCount === 'number' && internalCount > 0) {
      return internalCount;
    }
    if (!credentials || credentials.length === 0) {
      return internalCount || 0;
    }
    let count = 0;
    for (let i = 0; i < credentials.length; i++) {
      const c = credentials[i];
      if (c.internal === 'internal' || c.source === 'Vazamento Interno') {
        count++;
      }
    }
    return count;
  }, [selectedMonthKey, internalCount, credentials]);

  const rawInternalRate = totalCount > 0 ? Math.min(100, (effectiveInternalCount / totalCount) * 100) : 0;
  const internalRate = rawInternalRate % 1 === 0 ? rawInternalRate.toFixed(0) : rawInternalRate.toFixed(1);

  const formatDateString = (str: string) => {
    if (!str) return 'Não especificada';
    const parts = str.split('-');
    if (parts.length === 3) {
      return `${parts[2]}/${parts[1]}/${parts[0]}`;
    }
    return str;
  };


  return (
    <div className="space-y-8 animate-fade-in">
      {/* Active Temporal Zoom Banner */}
      {selectedMonthKey && (
        <motion.div 
          initial={{ opacity: 0, y: -10 }}
          animate={{ opacity: 1, y: 0 }}
          className="bg-cyan-950/20 border border-cyan-800/80 rounded-xl p-4 flex flex-col sm:flex-row items-center justify-between gap-4 animate-fadeIn"
        >
          <div className="flex items-center gap-3">
            <div className="p-2 bg-cyan-900/30 rounded-lg text-cyan-400">
              <CalendarDays className="w-5 h-5 animate-pulse" />
            </div>
            <div>
              <h4 className="text-sm font-bold text-white">Zoom Temporal Ativo — {selectedMonthLabel}</h4>
              <p className="text-xs text-zinc-400">Todos os indicadores subordinados, canais, regras violadas e domínios base foram filtrados para este período.</p>
            </div>
          </div>
          <button
            onClick={() => setSelectedMonthKey(null)}
            className="text-xs font-mono font-bold text-cyan-400 hover:text-cyan-300 bg-cyan-950/40 border border-cyan-800/80 px-4 py-2 rounded-lg cursor-pointer transition hover:bg-cyan-900/40 shrink-0 focus-visible:ring-2 focus-visible:ring-cyan-500 focus-visible:outline-none"
          >
            Remover Filtro (Ver Geral)
          </button>
        </motion.div>
      )}

      {/* Overview Stat Cards */}
      <div className="grid grid-cols-1 sm:grid-cols-2 md:grid-cols-3 lg:grid-cols-6 gap-5 animate-fadeIn">
        <motion.div 
          whileHover={{ y: -2 }}
          className="bg-[#0E0E11] border border-zinc-800/80 rounded-xl p-5 shadow-lg flex items-center justify-between"
        >
          <div className="space-y-1">
            <p className="text-xs font-mono text-zinc-400 uppercase tracking-widest">Total de Credenciais</p>
            <h3 className="text-3xl font-black text-white tracking-tight">{totalCount}</h3>
            <p className="text-[10px] text-cyan-500 font-mono">logs de vazamento extraídos</p>
          </div>
          <div className="p-3 bg-[#141418] rounded-xl border border-zinc-800 text-cyan-400">
            <Key className="w-5 h-5" />
          </div>
        </motion.div>

        <motion.div 
          whileHover={{ y: -2 }}
          role="button"
          tabIndex={0}
          aria-label="Ir para Gerenciamento de Domínios Corporativos Legítimos nas Configurações"
          className="bg-[#0E0E11] border border-cyan-950/30 rounded-xl p-5 shadow-lg flex items-center justify-between cursor-pointer group hover:border-cyan-500/50 transition-all duration-300 focus-visible:ring-2 focus-visible:ring-cyan-500 focus-visible:outline-none"
          onClick={() => onNavigateToTab('settings')}
          onKeyDown={(e) => {
            if (e.key === 'Enter' || e.key === ' ') {
              e.preventDefault();
              onNavigateToTab('settings');
            }
          }}
          title="Clique para gerenciar domínios corporativos legítimos"
        >
          <div className="space-y-1">
            <p className="text-xs font-mono text-cyan-400 font-bold uppercase tracking-widest">Domínio Org.</p>
            <h3 className="text-3xl font-black text-cyan-400 tracking-tight group-hover:text-cyan-300">{corporateCount}</h3>
            <p className="text-[10px] text-zinc-500 font-mono">contêm login ou URL legítimo</p>
          </div>
          <div className="p-3 bg-cyan-950/20 group-hover:bg-cyan-950/40 rounded-xl border border-cyan-800/60 group-hover:border-cyan-600 text-cyan-400 transition-all">
            <Globe className="w-5 h-5" />
          </div>
        </motion.div>

        <motion.div 
          whileHover={{ y: -2 }}
          className="bg-[#0E0E11] border border-zinc-800/80 rounded-xl p-5 shadow-lg flex items-center justify-between"
        >
          <div className="space-y-1">
            <p className="text-xs font-mono text-red-400 uppercase tracking-widest">Fora de Padrão</p>
            <h3 className="text-3xl font-black text-red-500 tracking-tight">{nonCompliantCount}</h3>
            <p className="text-[10px] text-zinc-500 font-mono">Violam compliance ({complianceRate}% seguras)</p>
          </div>
          <div className="p-3 bg-[#141418] rounded-xl border border-zinc-800 text-red-400">
            <ShieldAlert className="w-5 h-5" />
          </div>
        </motion.div>

        <motion.div 
          whileHover={{ y: -2 }}
          className="bg-[#0E0E11] border border-zinc-800/80 rounded-xl p-5 shadow-lg flex items-center justify-between"
        >
          <div className="space-y-1">
            <p className="text-xs font-mono text-emerald-400 uppercase tracking-widest">Senhas Válidas</p>
            <h3 className="text-3xl font-black text-emerald-500 tracking-tight">{validCount}</h3>
            <p className="text-[10px] text-zinc-500 font-mono">Taxa ativa: {activeRate}%</p>
          </div>
          <div className="p-3 bg-[#141418] rounded-xl border border-zinc-800 text-emerald-400">
            <Shield className="w-5 h-5" />
          </div>
        </motion.div>

        <motion.div 
          whileHover={{ y: -2 }}
          className="bg-[#0E0E11] border border-zinc-800/80 rounded-xl p-5 shadow-lg flex items-center justify-between"
        >
          <div className="space-y-1">
            <p className="text-xs font-mono text-cyan-400 uppercase tracking-widest">Credenciais Internas (%)</p>
            <h3 className="text-3xl font-black text-cyan-400 tracking-tight">{internalRate}%</h3>
            <p className="text-[10px] text-zinc-500 font-mono">{effectiveInternalCount} de {totalCount} da base</p>
          </div>
          <div className="p-3 bg-[#141418] rounded-xl border border-zinc-800 text-cyan-400">
            <Lock className="w-5 h-5" />
          </div>
        </motion.div>

        <motion.div 
          whileHover={{ y: -2 }}
          className="bg-[#0E0E11] border border-zinc-800/80 rounded-xl p-5 shadow-lg flex items-center justify-between"
        >
          <div className="space-y-1">
            <p className="text-xs font-mono text-amber-500 uppercase tracking-widest">Não Testadas</p>
            <h3 className="text-3xl font-black text-amber-500 tracking-tight">{untestedCount}</h3>
            <p className="text-[10px] text-zinc-500 font-mono">Aguardando API de validação</p>
          </div>
          <div className="p-3 bg-[#141418] rounded-xl border border-zinc-800 text-amber-500">
            <HelpCircle className="w-5 h-5" />
          </div>
        </motion.div>
      </div>

      {/* Target Investigation & Intel Cards */}
      {totalCount > 0 && (
        <div className="space-y-3">
          <h3 className="text-[10px] font-mono text-zinc-500 uppercase tracking-widest block font-bold">Indicadores de Investigação & Saturação</h3>
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-6 gap-5">
            <motion.div 
              whileHover={{ y: -2 }}
              className="bg-[#0E0E11] border border-[#1e293b]/70 rounded-xl p-5 shadow-lg flex items-center justify-between"
            >
              <div className="space-y-1 min-w-0 flex-1">
                <p className="text-xs font-mono text-zinc-400 uppercase tracking-widest">Identidade Mais Visada</p>
                <h3 className="text-sm font-bold text-white tracking-tight truncate font-sans" title={topUser}>{topUser || 'Nenhum'}</h3>
                <p className="text-[10px] text-zinc-500 font-mono mt-0.5">{topUserCount || 0} ocorrências no leak</p>
              </div>
              <div className="p-3 bg-[#141418] rounded-xl border border-zinc-800 text-cyan-400 shrink-0 ml-3">
                <User className="w-5 h-5" />
              </div>
            </motion.div>

            <motion.div 
              whileHover={{ y: -2 }}
              className="bg-[#0E0E11] border border-[#1e293b]/70 rounded-xl p-5 shadow-lg flex items-center justify-between"
            >
              <div className="space-y-1 min-w-0 flex-1">
                <div className="flex items-center justify-between pr-2">
                  <p className="text-xs font-mono text-zinc-400 uppercase tracking-widest">Senha Mais Observada</p>
                  <button
                    type="button"
                    onClick={() => setShowPasswords(!showPasswords)}
                    className="text-zinc-500 hover:text-cyan-400 transition p-0.5 rounded cursor-pointer"
                    title={showPasswords ? "Ocultar senha" : "Exibir senha"}
                    aria-label={showPasswords ? "Ocultar senha mais observada" : "Exibir senha mais observada"}
                  >
                    {showPasswords ? <EyeOff className="w-3.5 h-3.5" /> : <Eye className="w-3.5 h-3.5" />}
                  </button>
                </div>
                <h3 className="text-sm font-extrabold text-cyan-400 tracking-tight truncate font-mono mt-0.5" title={showPasswords ? topPassword : "Senha Ocultada"}>
                  {!topPassword || topPassword === "Nenhuma"
                    ? "Nenhuma"
                    : showPasswords
                      ? (topPassword.includes("Masked") || topPassword.includes("🕵️") ? "Confidencial [Sieve]" : topPassword)
                      : "••••••••"}
                </h3>
                <p className="text-[10px] text-zinc-500 font-mono mt-0.5">{topPasswordCount || 0} vazamentos idênticos</p>
              </div>
              <div className="p-3 bg-[#141418] rounded-xl border border-zinc-800 text-cyan-400 shrink-0 ml-3">
                <Lock className="w-5 h-5" />
              </div>
            </motion.div>

            <motion.div 
              whileHover={{ y: -2 }}
              className="bg-[#0E0E11] border border-[#1e293b]/70 rounded-xl p-5 shadow-lg flex items-center justify-between"
            >
              <div className="space-y-1 min-w-0 flex-1">
                <p className="text-xs font-mono text-zinc-400 uppercase tracking-widest">Domínio Base Mais Visado</p>
                <h3 className="text-sm font-bold text-white tracking-tight truncate font-mono mt-0.5" title={topDomain}>{topDomain || 'Nenhum'}</h3>
                <p className="text-[10px] text-zinc-500 font-mono mt-0.5">{topDomainCount || 0} credenciais expostas</p>
              </div>
              <div className="p-3 bg-[#141418] rounded-xl border border-zinc-800 text-cyan-400 shrink-0 ml-3">
                <Globe className="w-5 h-5" />
              </div>
            </motion.div>

            <motion.div 
              whileHover={{ y: -2 }}
              className="bg-[#0E0E11] border border-[#1e293b]/70 rounded-xl p-5 shadow-lg flex items-center justify-between"
            >
              <div className="space-y-1 min-w-0 flex-1">
                <p className="text-xs font-mono text-zinc-400 uppercase tracking-widest">Sistema/Subdomain Crítico</p>
                <h3 className="text-sm font-bold text-white tracking-tight truncate font-mono mt-0.5" title={topSystem}>{topSystem || 'Nenhum'}</h3>
                <p className="text-[10px] text-zinc-500 font-mono mt-0.5">{topSystemCount || 0} credenciais sob risco</p>
              </div>
              <div className="p-3 bg-[#141418] rounded-xl border border-zinc-800 text-cyan-400 shrink-0 ml-3">
                <Server className="w-5 h-5" />
              </div>
            </motion.div>

            {/* Novo usuário observado */}
            <motion.div 
              whileHover={{ y: -2 }}
              className="bg-[#0E0E11] border border-[#1e293b]/70 rounded-xl p-5 shadow-lg flex items-center justify-between animate-fadeIn"
            >
              <div className="space-y-1 min-w-0 flex-1">
                <p className="text-xs font-mono text-zinc-400 uppercase tracking-widest">Novo Usuário Observado</p>
                <h3 className="text-sm font-bold text-white tracking-tight truncate font-sans mt-0.5" title={newestFirstSeenUser?.user || 'Nenhum'}>
                  {newestFirstSeenUser?.user || 'Nenhum'}
                </h3>
                <p className="text-[10px] text-cyan-400 font-mono mt-0.5">
                  Prim.: {newestFirstSeenUser?.date ? formatDateString(newestFirstSeenUser.date) : 'Nenhum'}
                </p>
              </div>
              <div className="p-3 bg-[#141418] rounded-xl border border-zinc-800 text-cyan-400 shrink-0 ml-3">
                <UserPlus className="w-5 h-5" />
              </div>
            </motion.div>

            {/* Último usuário observado */}
            <motion.div 
              whileHover={{ y: -2 }}
              className="bg-[#0E0E11] border border-[#1e293b]/70 rounded-xl p-5 shadow-lg flex items-center justify-between animate-fadeIn"
            >
              <div className="space-y-1 min-w-0 flex-1">
                <p className="text-xs font-mono text-zinc-400 uppercase tracking-widest">Último Usuário Observado</p>
                <h3 className="text-sm font-bold text-white tracking-tight truncate font-sans mt-0.5" title={oldestLastSeenUser?.user || 'Nenhum'}>
                  {oldestLastSeenUser?.user || 'Nenhum'}
                </h3>
                <p className="text-[10px] text-amber-500 font-mono mt-0.5" title="Mais antigo sem nova observação">
                  Últ.: {oldestLastSeenUser?.date ? formatDateString(oldestLastSeenUser.date) : 'Nenhum'}
                </p>
              </div>
              <div className="p-3 bg-[#141418] rounded-xl border border-zinc-800 text-amber-500 shrink-0 ml-3">
                <Clock className="w-5 h-5" />
              </div>
            </motion.div>
          </div>
        </div>
      )}

      {/* CTI Threat Intelligence & Incident Mitigation Cards */}
      {totalCount > 0 && (
        <div className="space-y-3">
          <div className="flex items-center justify-between">
            <h3 className="text-[10px] font-mono text-zinc-500 uppercase tracking-widest block font-bold">
              Inteligência Tática CTI & Mitigação Operacional
            </h3>
            <span className="text-[9px] font-mono text-cyan-400 uppercase tracking-wider font-semibold">
              Monitoramento Ativo
            </span>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-6 gap-5">
            {/* Card 1: Usuários Únicos */}
            <motion.div 
              whileHover={{ y: -2 }}
              className="bg-[#0E0E11] border border-indigo-950/40 rounded-xl p-5 shadow-lg flex items-center justify-between"
            >
              <div className="space-y-1 min-w-0 flex-1">
                <p className="text-xs font-mono text-indigo-400 uppercase tracking-widest">Usuários Únicos</p>
                <h3 className="text-xl font-black text-indigo-400 tracking-tight font-mono mt-0.5">
                  {computedUniqueUsersCount}
                </h3>
                <p className="text-[10px] text-zinc-500 font-mono mt-0.5">
                  {totalCount > 0 
                    ? `${totalCount} credenciais (${((computedUniqueUsersCount / totalCount) * 100).toFixed(1)}% do total)` 
                    : 'Identidades sem duplicação'}
                </p>
              </div>
              <div className="p-3 bg-indigo-950/20 rounded-xl border border-indigo-900/40 text-indigo-400 shrink-0 ml-3">
                <Users className="w-5 h-5" />
              </div>
            </motion.div>

            {/* Card 2: Stealer Dominante */}
            <motion.div 
              whileHover={{ y: -2 }}
              className="bg-[#0E0E11] border border-rose-950/40 rounded-xl p-5 shadow-lg flex items-center justify-between"
            >
              <div className="space-y-1 min-w-0 flex-1">
                <p className="text-xs font-mono text-rose-400 uppercase tracking-widest">Família Stealer Dominante</p>
                <h3 className="text-sm font-bold text-white tracking-tight truncate font-mono mt-0.5" title={topStealers[0]?.name || 'Nenhum identificado'}>
                  {topStealers[0]?.name || 'Nenhum'}
                </h3>
                <p className="text-[10px] text-zinc-500 font-mono mt-0.5">
                  {stealerFamilyCount > 0 ? `${stealerFamilyCount} famílias (${topStealers[0]?.count || 0} infecções)` : 'Sem infostealers reportados'}
                </p>
              </div>
              <div className="p-3 bg-rose-950/20 rounded-xl border border-rose-900/40 text-rose-400 shrink-0 ml-3">
                <Bug className="w-5 h-5" />
              </div>
            </motion.div>

            {/* Card 2: Contas Resetadas / Neutralizadas */}
            <motion.div 
              whileHover={{ y: -2 }}
              className="bg-[#0E0E11] border border-emerald-950/40 rounded-xl p-5 shadow-lg flex items-center justify-between"
            >
              <div className="space-y-1 min-w-0 flex-1">
                <p className="text-xs font-mono text-emerald-400 uppercase tracking-widest">Contas Resetadas (AD/IAM)</p>
                <h3 className="text-xl font-black text-emerald-400 tracking-tight font-mono mt-0.5">
                  {resetCount}
                </h3>
                <p className="text-[10px] text-zinc-500 font-mono mt-0.5">
                  Taxa de contenção: {resetRate}% de válidas
                </p>
              </div>
              <div className="p-3 bg-emerald-950/20 rounded-xl border border-emerald-900/40 text-emerald-400 shrink-0 ml-3">
                <RotateCcw className="w-5 h-5" />
              </div>
            </motion.div>

            {/* Card 3: Triagem CTI */}
            <motion.div 
              whileHover={{ y: -2 }}
              className="bg-[#0E0E11] border border-cyan-950/40 rounded-xl p-5 shadow-lg flex items-center justify-between"
            >
              <div className="space-y-1 min-w-0 flex-1">
                <p className="text-xs font-mono text-cyan-400 uppercase tracking-widest">Dossiês CTI Preenchidos</p>
                <h3 className="text-xl font-black text-cyan-400 tracking-tight font-mono mt-0.5">
                  {ctiNotesCount}
                </h3>
                <p className="text-[10px] text-zinc-500 font-mono mt-0.5">
                  {ctiCoverageRate}% com notas contextuais
                </p>
              </div>
              <div className="p-3 bg-cyan-950/20 rounded-xl border border-cyan-900/40 text-cyan-400 shrink-0 ml-3">
                <FileText className="w-5 h-5" />
              </div>
            </motion.div>

            {/* Card 4: Exposição de Dados Pessoais (LGPD) */}
            <motion.div 
              whileHover={{ y: -2 }}
              className="bg-[#0E0E11] border border-amber-950/40 rounded-xl p-5 shadow-lg flex items-center justify-between"
            >
              <div className="space-y-1 min-w-0 flex-1">
                <p className="text-xs font-mono text-amber-400 uppercase tracking-widest">Exposição Crítica PII (LGPD)</p>
                <h3 className="text-xl font-black text-amber-400 tracking-tight font-mono mt-0.5">
                  {piiExposedCount}
                </h3>
                <p className="text-[10px] text-zinc-500 font-mono mt-0.5">
                  {piiExposureRate}% com CPF/Telefone/Dados
                </p>
              </div>
              <div className="p-3 bg-amber-950/20 rounded-xl border border-amber-900/40 text-amber-400 shrink-0 ml-3">
                <Fingerprint className="w-5 h-5" />
              </div>
            </motion.div>

            {/* Card 5: Endpoints / Hosts Afetados */}
            <motion.div 
              whileHover={{ y: -2 }}
              className="bg-[#0E0E11] border border-[#1e293b]/70 rounded-xl p-5 shadow-lg flex items-center justify-between"
            >
              <div className="space-y-1 min-w-0 flex-1">
                <p className="text-xs font-mono text-zinc-400 uppercase tracking-widest">Endpoints Afetados</p>
                <h3 className="text-xl font-black text-white tracking-tight font-mono mt-0.5">
                  {distinctEndpointsCount}
                </h3>
                <p className="text-[10px] text-zinc-500 font-mono mt-0.5 truncate" title={topEndpoints[0]?.name || ''}>
                  {topEndpoints[0]?.name ? `Foco: ${topEndpoints[0].name}` : 'Nenhum host reportado'}
                </p>
              </div>
              <div className="p-3 bg-[#141418] rounded-xl border border-zinc-800 text-cyan-400 shrink-0 ml-3">
                <Monitor className="w-5 h-5" />
              </div>
            </motion.div>
          </div>
        </div>
      )}

      {totalCount === 0 ? (
        <div className="bg-[#0E0E11] border border-zinc-800 rounded-xl p-12 text-center max-w-xl mx-auto space-y-4">
          <Activity className="w-12 h-12 text-cyan-400 mx-auto animate-pulse" />
          <h2 className="text-lg font-bold text-white font-sans">Sem Dados de Vazamento Disponíveis</h2>
          <p className="text-xs text-zinc-400 leading-relaxed font-mono">
            Antes de analisar indicadores, faça o upload de um arquivo CSV contendo registros de logs de stealer, combolists ou credenciais corporativas.
          </p>
          <button 
            onClick={() => onNavigateToTab('credentials')}
            className="mt-2 text-xs bg-cyan-950/40 border border-cyan-800/80 hover:bg-cyan-900/40 text-cyan-300 font-mono tracking-widest uppercase px-5 py-2.5 rounded-lg transition inline-flex items-center gap-2 cursor-pointer focus-visible:ring-2 focus-visible:ring-cyan-500 focus-visible:outline-none"
          >
            Ir para Importação de CSV
          </button>
        </div>
      ) : (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
          
          {/* Chart 1: Compliance Ratio */}
          <div className="bg-[#0E0E11] border border-zinc-800/80 rounded-xl p-5 flex flex-col justify-between h-[360px]">
            <div>
              <h2 className="text-xs font-mono uppercase tracking-widest font-bold text-zinc-200 flex items-center gap-2">
                <Shield className="w-4 h-4 text-cyan-400" />
                Índice de Conformidade Político-Organizacional
              </h2>
              <p className="text-[11px] text-zinc-500 mt-1">Status de senhas em relação às regras e especificações ativas da organização</p>
            </div>
            
            <div className="flex-1 min-h-[180px] mt-4 flex items-center justify-center">
              <ResponsiveContainer width="100%" height="100%">
                <PieChart>
                  <Pie
                    data={complianceChartData}
                    cx="50%"
                    cy="50%"
                    innerRadius={60}
                    outerRadius={85}
                    paddingAngle={4}
                    dataKey="value"
                  >
                    {complianceChartData.map((entry, index) => (
                      <Cell key={`cell-${index}`} fill={entry.color} />
                    ))}
                  </Pie>
                  <Tooltip content={<ModernLightTooltip />} />
                  <Legend verticalAlign="bottom" height={36} iconType="rect" wrapperStyle={{ fontSize: '12px' }} />
                </PieChart>
              </ResponsiveContainer>
            </div>
          </div>

          {/* Chart 2: API Tested Status */}
          <div className="bg-[#0E0E11] border border-zinc-800/80 rounded-xl p-5 flex flex-col justify-between h-[360px]">
            <div>
              <h2 className="text-xs font-mono uppercase tracking-widest font-bold text-zinc-200 flex items-center gap-2">
                <Activity className="w-4 h-4 text-cyan-400" />
                Status de Validação Externa (Ativação de Web/AD)
              </h2>
              <p className="text-[11px] text-zinc-500 mt-1">Verificação de validade de senhas utilizando a API corporativa configurável</p>
            </div>
            
            <div className="flex-1 min-h-[180px] mt-4 flex items-center justify-center">
              <ResponsiveContainer width="100%" height="100%">
                <PieChart>
                  <Pie
                    data={statusChartData}
                    cx="50%"
                    cy="50%"
                    innerRadius={60}
                    outerRadius={85}
                    paddingAngle={4}
                    dataKey="value"
                  >
                    {statusChartData.map((entry, index) => (
                      <Cell key={`cell-${index}`} fill={entry.color} />
                    ))}
                  </Pie>
                  <Tooltip content={<ModernLightTooltip />} />
                  <Legend verticalAlign="bottom" height={36} iconType="rect" />
                </PieChart>
              </ResponsiveContainer>
            </div>
          </div>

          {/* Chart 3: Source Distribution */}
          <div className="bg-[#0E0E11] border border-zinc-800/80 rounded-xl p-5 h-[340px] flex flex-col justify-between">
            <div>
              <div className="flex items-center justify-between gap-2">
                <h2 className="text-xs font-mono uppercase tracking-widest font-bold text-zinc-200 flex items-center gap-2">
                  <Share2 className="w-4 h-4 text-cyan-400" />
                  Principais Vetores & Fontes de Vazamento
                </h2>
                {manualUploadCount > 0 && (
                  <button
                    onClick={() => setHideManualUpload(prev => !prev)}
                    className={`text-[10px] font-mono px-2 py-1 rounded border transition-colors flex items-center gap-1.5 shrink-0 cursor-pointer ${
                      hideManualUpload
                        ? 'bg-cyan-950/40 border-cyan-800/60 text-cyan-300 hover:bg-cyan-900/50'
                        : 'bg-zinc-800 border-zinc-700 text-zinc-400 hover:text-zinc-200'
                    }`}
                    title={
                      hideManualUpload
                        ? `Clique para incluir "Upload Manual" (${manualUploadCount.toLocaleString()} registros)`
                        : 'Clique para ocultar "Upload Manual" e ver apenas vetores específicos de ameaças'
                    }
                  >
                    <Filter className="w-3 h-3" />
                    <span>{hideManualUpload ? `Ocultando Manual (${manualUploadCount})` : 'Exibindo Todas'}</span>
                  </button>
                )}
              </div>
              <p className="text-[11px] text-zinc-500 mt-1">
                {hideManualUpload && manualUploadCount > 0
                  ? `Exibindo apenas fontes de CTI e stealers (${manualUploadCount.toLocaleString()} registros de Upload Manual ocultados)`
                  : 'Saturação e volume por origem de log de stealers ou lists'}
              </p>
            </div>
            <div className="flex-1 mt-4">
              {sourceChartData.length > 0 ? (
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={sourceChartData} layout="vertical">
                    <XAxis type="number" stroke="#52525b" fontSize={11} />
                    <YAxis dataKey="name" type="category" stroke="#52525b" width={110} fontSize={10} />
                    <Tooltip content={<ModernLightTooltip />} />
                    <Bar dataKey="vazamentos" fill="#06b6d4" radius={[0, 4, 4, 0]} />
                  </BarChart>
                </ResponsiveContainer>
              ) : (
                <div className="h-full flex items-center justify-center text-xs text-zinc-500 font-mono text-center px-4 leading-relaxed">
                  {manualUploadCount > 0 ? (
                    <>
                      Nenhuma fonte específica registrada.{' '}
                      <button
                        onClick={() => setHideManualUpload(false)}
                        className="text-cyan-400 underline ml-1 hover:text-cyan-300 cursor-pointer"
                      >
                        Exibir Upload Manual ({manualUploadCount})
                      </button>
                    </>
                  ) : (
                    'Nenhum dado'
                  )}
                </div>
              )}
            </div>
          </div>

          {/* Chart 4: Broken Rules breakdown rankings */}
          <div className="bg-[#0E0E11] border border-zinc-800/80 rounded-xl p-5 h-[340px] flex flex-col justify-between">
            <div>
              <h2 className="text-xs font-mono uppercase tracking-widest font-bold text-zinc-200 flex items-center gap-2">
                <Terminal className="w-4 h-4 text-cyan-400" />
                Inconformidades Políticas de Senha
              </h2>
              <p className="text-[11px] text-zinc-500 mt-1">Análise volumétrica de regras violadas</p>
            </div>
            <div className="flex-1 mt-4">
              {rulesChartData.length > 0 ? (
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={rulesChartData}>
                    <XAxis dataKey="name" stroke="#52525b" fontSize={9} interval={0} />
                    <YAxis stroke="#52525b" fontSize={11} />
                    <Tooltip content={<ModernLightTooltip />} />
                    <Bar dataKey="vazamentos" fill="#f43f5e" radius={[4, 4, 0, 0]} />
                  </BarChart>
                </ResponsiveContainer>
              ) : (
                <div className="h-full flex items-center justify-center text-xs text-zinc-500 font-mono text-center px-6 leading-relaxed">
                  Nenhuma inconformidade registrada nos logs carregados.
                </div>
              )}
            </div>
          </div>

          {/* Chart 5: Chronological Monthly Timeline */}
          <div className={`bg-[#0E0E11] border rounded-xl p-5 h-[340px] flex flex-col justify-between lg:col-span-2 transition-all duration-300 ${
            selectedMonthKey ? 'border-cyan-500/50 shadow-[0_0_15px_-3px_rgba(6,182,212,0.15)] bg-[#0f151b]' : 'border-zinc-800/80'
          }`}>
            <div>
              <div className="flex items-center justify-between">
                <h2 className="text-xs font-mono uppercase tracking-widest font-bold text-zinc-200 flex items-center gap-2">
                  <BarChart2 className="w-4 h-4 text-cyan-400" />
                  Vazamentos ao Longo do Ano (Volumetria Mensal)
                </h2>
                {selectedMonthKey && (
                  <span className="text-[10px] bg-cyan-500/15 text-cyan-400 border border-cyan-500/30 px-2 py-0.5 rounded-full font-mono animate-pulse">
                    Filtro Ativo
                  </span>
                )}
              </div>
              <p className="text-[11px] text-zinc-500 mt-1">
                Série temporal cronológica de credenciais. <strong className="text-cyan-400 font-medium">Clique em qualquer barra de mês</strong> para filtrar subordinados por domínio ou fontes daquele período.
              </p>
            </div>
            <div className="flex-1 mt-4">
              {monthlyTimeline && monthlyTimeline.length > 0 ? (
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart 
                    data={monthlyTimeline}
                    onClick={(state: any) => {
                      if (state && state.activePayload && state.activePayload.length > 0) {
                        const clickedData = state.activePayload[0].payload;
                        if (clickedData && clickedData.key) {
                          setSelectedMonthKey(clickedData.key === selectedMonthKey ? null : clickedData.key);
                        }
                      }
                    }}
                  >
                    <XAxis dataKey="month" stroke="#52525b" fontSize={10} tickLine={false} />
                    <YAxis stroke="#52525b" fontSize={11} tickLine={false} />
                    <Tooltip content={<ModernLightTooltip />} />
                    <Bar dataKey="vazamentos" name="Credenciais" radius={[4, 4, 0, 0]}>
                      {monthlyTimeline.map((entry, index) => {
                        const isSelected = selectedMonthKey === entry.key;
                        const hasSelection = selectedMonthKey !== null;
                        return (
                          <Cell 
                            key={`cell-${index}`} 
                            fill={isSelected ? '#06b6d4' : hasSelection ? '#27272a' : '#06b6d4'}
                            className="cursor-pointer transition-all duration-255"
                            opacity={isSelected ? 1 : hasSelection ? 0.35 : 1}
                          />
                        );
                      })}
                    </Bar>
                  </BarChart>
                </ResponsiveContainer>
              ) : (
                <div className="h-full flex items-center justify-center text-xs text-zinc-500 font-mono text-center">
                  Importe dados para visualizar a distribuição temporal de vazamentos.
                </div>
              )}
            </div>
          </div>

        </div>
      )}

      {/* Advanced Scope & Temporal indicators */}
      {totalCount > 0 && (
        <div className="space-y-3 animate-fadeIn duration-500">
          <h3 className="text-[10px] font-mono text-zinc-500 uppercase tracking-widest block font-bold">Origem de Escopo & Tendência Temporal</h3>
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-5">
            
            {/* Internal count */}
            <motion.div 
              whileHover={{ y: -2 }}
              className="bg-[#0E0E11] border border-cyan-800/25 border-l-4 border-l-cyan-500 rounded-xl p-5 shadow-lg flex items-center justify-between"
            >
              <div className="space-y-1">
                <p className="text-xs font-mono text-zinc-400 uppercase tracking-widest">Credenciais Internas</p>
                <h3 className="text-2xl font-black text-cyan-400 tracking-tight">{internalCount}</h3>
                <p className="text-[10px] text-zinc-500 font-sans">Vazamentos de escopo corporativo/interno</p>
              </div>
              <div className="p-3 bg-[#141418] rounded-xl border border-zinc-800 text-cyan-400 shrink-0 ml-2">
                <Shield className="w-5 h-5" />
              </div>
            </motion.div>

            {/* External count */}
            <motion.div 
              whileHover={{ y: -2 }}
              className="bg-[#0E0E11] border border-amber-800/25 border-l-4 border-l-amber-500 rounded-xl p-5 shadow-lg flex items-center justify-between"
            >
              <div className="space-y-1">
                <p className="text-xs font-mono text-zinc-400 uppercase tracking-widest">Credenciais Externas</p>
                <h3 className="text-2xl font-black text-amber-500 tracking-tight">{externalCount}</h3>
                <p className="text-[10px] text-zinc-500 font-sans">Oriundas de serviços externos públicos</p>
              </div>
              <div className="p-3 bg-[#141418] rounded-xl border border-zinc-800 text-amber-500 shrink-0 ml-2">
                <Share2 className="w-5 h-5" />
              </div>
            </motion.div>

            {/* Month with most breaches */}
            <motion.div 
              whileHover={{ y: -2 }}
              className="bg-[#0E0E11] border border-zinc-800/80 rounded-xl p-5 shadow-lg flex items-center justify-between"
            >
              <div className="space-y-1 min-w-0 flex-1">
                <p className="text-xs font-mono text-zinc-400 uppercase tracking-widest">Mês de Maior Vazamento</p>
                <h3 className="text-base font-extrabold text-white tracking-tight truncate" title={formatMonthYear(topMonthName)}>
                  {formatMonthYear(topMonthName)}
                </h3>
                <p className="text-[10px] text-cyan-500 font-mono">{topMonthCount} leaks observados</p>
              </div>
              <div className="p-3 bg-[#141418] rounded-xl border border-zinc-800 text-cyan-400 shrink-0 ml-2">
                <Calendar className="w-5 h-5" />
              </div>
            </motion.div>

            {/* Year with most breaches */}
            <motion.div 
              whileHover={{ y: -2 }}
              className="bg-[#0E0E11] border border-zinc-800/80 rounded-xl p-5 shadow-lg flex items-center justify-between"
            >
              <div className="space-y-1">
                <p className="text-xs font-mono text-zinc-400 uppercase tracking-widest">Ano Crítico de Exposição</p>
                <h3 className="text-lg font-extrabold text-white tracking-tight">{topYearName}</h3>
                <p className="text-[10px] text-cyan-500 font-mono">{topYearCount} leaks observados</p>
              </div>
              <div className="p-3 bg-[#141418] rounded-xl border border-zinc-800 text-cyan-400 shrink-0 ml-2">
                <TrendingUp className="w-5 h-5" />
              </div>
            </motion.div>

          </div>
        </div>
      )}

      {/* High-risk Rankings Bento Grid (Top 5 listings) */}
      {totalCount > 0 && (
        <div className="space-y-4 mt-8">
          <div className="flex items-center justify-between">
            <h3 className="text-[10px] font-mono text-zinc-500 uppercase tracking-widest block font-bold">Investigação Avançada: Rankings de Saturação (Top 5)</h3>
            <span className="text-[9px] font-mono text-cyan-500/80 uppercase font-semibold">10 Dimensões Analíticas</span>
          </div>
          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 xl:grid-cols-4 gap-6">

            {/* 1. Top 5 Colaboradores */}
            <div className="bg-[#0E0E11] border border-cyan-900/30 rounded-xl p-5 flex flex-col justify-between h-[360px] shadow-lg">
              <div className="space-y-1">
                <div className="flex items-center gap-2">
                  <Users className="w-4 h-4 text-cyan-400" />
                  <h4 className="text-xs font-bold text-white uppercase font-mono tracking-wider">Top 5 Colaboradores</h4>
                </div>
                <p className="text-[10px] text-zinc-500 leading-tight">Identidades organizacionais mais frequentes nos leaks</p>
              </div>

              <div className="flex-1 mt-4 space-y-2 overflow-y-auto pr-1">
                {topColaboradores.length > 0 ? (
                  topColaboradores.map((item, idx) => (
                    <div key={idx} className="flex items-center justify-between p-2.5 bg-[#070708] border border-zinc-900 rounded-lg hover:border-zinc-800 transition">
                      <div className="flex items-center gap-2 min-w-0">
                        <span className="w-5 h-5 flex items-center justify-center rounded bg-zinc-800 text-[9px] font-bold font-mono text-zinc-400 shrink-0">
                          #{idx + 1}
                        </span>
                        <span className="text-[11.5px] text-zinc-300 truncate font-mono" title={item.name}>
                          {item.name}
                        </span>
                      </div>
                      <span className="text-[10px] font-mono font-bold text-cyan-400 ml-1 shrink-0 bg-cyan-950/20 px-1.5 py-0.5 rounded border border-cyan-900/30">
                        {item.count} leaks
                      </span>
                    </div>
                  ))
                ) : (
                  <div className="h-full flex items-center justify-center text-xs text-zinc-500 font-mono">Nenhum registro</div>
                )}
              </div>
            </div>

            {/* 2. Top 5 Clientes (Usuários Externos) */}
            <div className="bg-[#0E0E11] border border-amber-900/30 rounded-xl p-5 flex flex-col justify-between h-[360px] shadow-lg">
              <div className="space-y-1">
                <div className="flex items-center gap-2">
                  <UserPlus className="w-4 h-4 text-amber-400" />
                  <h4 className="text-xs font-bold text-white uppercase font-mono tracking-wider">Top 5 Clientes</h4>
                </div>
                <p className="text-[10px] text-zinc-500 leading-tight">Usuários e clientes finais externos com maior incidência</p>
              </div>

              <div className="flex-1 mt-4 space-y-2 overflow-y-auto pr-1">
                {topClientes.length > 0 ? (
                  topClientes.map((item, idx) => (
                    <div key={idx} className="flex items-center justify-between p-2.5 bg-[#070708] border border-zinc-900 rounded-lg hover:border-amber-900/30 transition">
                      <div className="flex items-center gap-2 min-w-0">
                        <span className="w-5 h-5 flex items-center justify-center rounded bg-amber-950/40 text-[9px] font-bold font-mono text-amber-400 shrink-0 border border-amber-900/30">
                          #{idx + 1}
                        </span>
                        <span className="text-[11.5px] text-zinc-300 truncate font-mono" title={item.name}>
                          {item.name}
                        </span>
                      </div>
                      <span className="text-[10px] font-mono font-bold text-amber-400 ml-1 shrink-0 bg-amber-950/20 px-1.5 py-0.5 rounded border border-amber-900/30">
                        {item.count} leaks
                      </span>
                    </div>
                  ))
                ) : (
                  <div className="h-full flex items-center justify-center text-xs text-zinc-500 font-mono">Nenhum cliente externo</div>
                )}
              </div>
            </div>

            {/* 3. Top 5 Fontes de Vazamento */}
            <div className="bg-[#0E0E11] border border-zinc-800/80 rounded-xl p-5 flex flex-col justify-between h-[360px] shadow-lg">
              <div className="space-y-1">
                <div className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <Server className="w-4 h-4 text-cyan-400" />
                    <h4 className="text-xs font-bold text-white uppercase font-mono tracking-wider">Top 5 Fontes</h4>
                  </div>
                  {manualUploadCount > 0 && hideManualUpload && (
                    <span className="text-[9px] font-mono text-cyan-400 bg-cyan-950/40 px-1.5 py-0.5 rounded border border-cyan-800/40">
                      Sem Manual
                    </span>
                  )}
                </div>
                <p className="text-[10px] text-zinc-500 leading-tight">Principais origens e combolists de vazamento de dados</p>
              </div>

              <div className="flex-1 mt-4 space-y-2 overflow-y-auto pr-1">
                {effectiveTopFontes.length > 0 ? (
                  effectiveTopFontes.map((item, idx) => (
                    <div key={idx} className="flex items-center justify-between p-2.5 bg-[#070708] border border-zinc-900 rounded-lg hover:border-zinc-800 transition">
                      <div className="flex items-center gap-2 min-w-0">
                        <span className="w-5 h-5 flex items-center justify-center rounded bg-zinc-800 text-[9px] font-bold font-mono text-zinc-400 shrink-0">
                          #{idx + 1}
                        </span>
                        <span className="text-[11.5px] text-zinc-300 truncate font-mono" title={item.name}>
                          {item.name}
                        </span>
                      </div>
                      <span className="text-[10px] font-mono font-bold text-cyan-400 ml-1 shrink-0 bg-cyan-950/20 px-1.5 py-0.5 rounded border border-cyan-900/30">
                        {item.count} leaks
                      </span>
                    </div>
                  ))
                ) : (
                  <div className="h-full flex items-center justify-center text-xs text-zinc-500 font-mono">Nenhum registro</div>
                )}
              </div>
            </div>

            {/* 4. Top 5 URLs de Destino (Subdomínios Críticos) */}
            <div className="bg-[#0E0E11] border border-emerald-900/30 rounded-xl p-5 flex flex-col justify-between h-[360px] shadow-lg">
              <div className="space-y-1">
                <div className="flex items-center gap-2">
                  <Activity className="w-4 h-4 text-emerald-400" />
                  <h4 className="text-xs font-bold text-white uppercase font-mono tracking-wider">Top 5 URLs de Destino</h4>
                </div>
                <p className="text-[10px] text-zinc-500 leading-tight">Sistemas e subdomínios críticos mais afetados (sem path)</p>
              </div>

              <div className="flex-1 mt-4 space-y-2 overflow-y-auto pr-1">
                {topUrls.length > 0 ? (
                  topUrls.map((item, idx) => (
                    <div key={idx} className="flex items-center justify-between p-2.5 bg-[#070708] border border-zinc-900 rounded-lg hover:border-emerald-900/30 transition">
                      <div className="flex items-center gap-2 min-w-0">
                        <span className="w-5 h-5 flex items-center justify-center rounded bg-emerald-950/40 text-[9px] font-bold font-mono text-emerald-400 shrink-0 border border-emerald-900/30">
                          #{idx + 1}
                        </span>
                        <span className="text-[11.5px] text-emerald-300/90 truncate font-mono" title={item.name}>
                          {item.name}
                        </span>
                      </div>
                      <span className="text-[10px] font-mono font-bold text-emerald-400 ml-1 shrink-0 bg-emerald-950/20 px-1.5 py-0.5 rounded border border-emerald-900/30">
                        {item.count} leaks
                      </span>
                    </div>
                  ))
                ) : (
                  <div className="h-full flex items-center justify-center text-xs text-zinc-500 font-mono">Nenhum registro</div>
                )}
              </div>
            </div>

            {/* 5. Top 5 Domínios Base */}
            <div className="bg-[#0E0E11] border border-zinc-800/80 rounded-xl p-5 flex flex-col justify-between h-[360px] shadow-lg">
              <div className="space-y-1">
                <div className="flex items-center gap-2">
                  <Globe className="w-4 h-4 text-cyan-400" />
                  <h4 className="text-xs font-bold text-white uppercase font-mono tracking-wider">Top 5 Domínios Base</h4>
                </div>
                <p className="text-[10px] text-zinc-500 leading-tight">Serviços e domínios raiz mais saturados</p>
              </div>

              <div className="flex-1 mt-4 space-y-2 overflow-y-auto pr-1">
                {topDomains.length > 0 ? (
                  topDomains.map((item, idx) => (
                    <div key={idx} className="flex items-center justify-between p-2.5 bg-[#070708] border border-zinc-900 rounded-lg hover:border-zinc-800 transition">
                      <div className="flex items-center gap-2 min-w-0">
                        <span className="w-5 h-5 flex items-center justify-center rounded bg-zinc-800 text-[9px] font-bold font-mono text-zinc-400 shrink-0">
                          #{idx + 1}
                        </span>
                        <span className="text-[11.5px] text-zinc-300 truncate font-mono" title={item.name}>
                          {item.name}
                        </span>
                      </div>
                      <span className="text-[10px] font-mono font-bold text-cyan-400 ml-1 shrink-0 bg-cyan-950/20 px-1.5 py-0.5 rounded border border-cyan-900/30">
                        {item.count} leaks
                      </span>
                    </div>
                  ))
                ) : (
                  <div className="h-full flex items-center justify-center text-xs text-zinc-500 font-mono">Nenhum registro</div>
                )}
              </div>
            </div>

            {/* 6. Top 5 Senhas */}
            <div className="bg-[#0E0E11] border border-zinc-800/80 rounded-xl p-5 flex flex-col justify-between h-[360px] shadow-lg">
              <div className="space-y-1">
                <div className="flex items-center justify-between">
                  <div className="flex items-center gap-2">
                    <Lock className="w-4 h-4 text-cyan-400" />
                    <h4 className="text-xs font-bold text-white uppercase font-mono tracking-wider">Top 5 Senhas Mais Vazadas</h4>
                  </div>
                  <button
                    type="button"
                    onClick={() => setShowPasswords(!showPasswords)}
                    className="text-zinc-500 hover:text-cyan-400 transition p-1 rounded flex items-center gap-1 text-[10px] font-mono cursor-pointer"
                    title={showPasswords ? "Ocultar senhas" : "Exibir senhas"}
                    aria-label={showPasswords ? "Ocultar senhas do Top 5" : "Exibir senhas do Top 5"}
                  >
                    {showPasswords ? <EyeOff className="w-3.5 h-3.5" /> : <Eye className="w-3.5 h-3.5" />}
                    <span>{showPasswords ? "Ocultar" : "Exibir"}</span>
                  </button>
                </div>
                <p className="text-[10px] text-zinc-500 leading-tight">Padrões repetitivos de chaves comuns expostas</p>
              </div>

              <div className="flex-1 mt-4 space-y-2 overflow-y-auto pr-1">
                {topPasswords.length > 0 ? (
                  topPasswords.map((item, idx) => {
                    const displayPwd = showPasswords
                      ? (item.name.includes("Masked") || item.name.includes("🕵️") ? "Confidencial [Sieve]" : item.name)
                      : "••••••••";
                    return (
                      <div key={idx} className="flex items-center justify-between p-2.5 bg-[#070708] border border-zinc-900 rounded-lg hover:border-cyan-950/30 transition">
                        <div className="flex items-center gap-2 min-w-0">
                          <span className="w-5 h-5 flex items-center justify-center rounded bg-zinc-800 text-[9px] font-bold font-mono text-zinc-400 shrink-0">
                            #{idx + 1}
                          </span>
                          <span className="text-[11.5px] text-cyan-400 font-mono select-all truncate" title={showPasswords ? item.name : "Senha Ocultada"}>
                            {displayPwd}
                          </span>
                        </div>
                        <span className="text-[10px] font-mono font-bold text-cyan-400 ml-1 shrink-0 bg-cyan-950/20 px-1.5 py-0.5 rounded border border-cyan-900/30">
                          {item.count} leaks
                        </span>
                      </div>
                    );
                  })
                ) : (
                  <div className="h-full flex items-center justify-center text-xs text-zinc-500 font-mono">Nenhum registro</div>
                )}
              </div>
            </div>

            {/* 7. Top 5 Datas */}
            <div className="bg-[#0E0E11] border border-zinc-800/80 rounded-xl p-5 flex flex-col justify-between h-[360px] shadow-lg">
              <div className="space-y-1">
                <div className="flex items-center gap-2">
                  <CalendarDays className="w-4 h-4 text-cyan-400" />
                  <h4 className="text-xs font-bold text-white uppercase font-mono tracking-wider">Top 5 Datas Críticas</h4>
                </div>
                <p className="text-[10px] text-zinc-500 leading-tight">Datas com registros incidentais mais expressivos</p>
              </div>

              <div className="flex-1 mt-4 space-y-2 overflow-y-auto pr-1">
                {topDates.length > 0 ? (
                  topDates.map((item, idx) => (
                    <div key={idx} className="flex items-center justify-between p-2.5 bg-[#070708] border border-zinc-900 rounded-lg hover:border-zinc-800 transition">
                      <div className="flex items-center gap-2 min-w-0">
                        <span className="w-5 h-5 flex items-center justify-center rounded bg-zinc-800 text-[9px] font-bold font-mono text-zinc-400 shrink-0">
                          #{idx + 1}
                        </span>
                        <span className="text-[11.5px] text-zinc-300 font-mono truncate">
                          {formatDateString(item.name)}
                        </span>
                      </div>
                      <span className="text-[10px] font-mono font-bold text-cyan-400 ml-1 shrink-0 bg-cyan-950/20 px-1.5 py-0.5 rounded border border-cyan-900/30">
                        {item.count} leaks
                      </span>
                    </div>
                  ))
                ) : (
                  <div className="h-full flex items-center justify-center text-xs text-zinc-500 font-mono">Nenhum registro</div>
                )}
              </div>
            </div>

            {/* 8. Top 5 Meses Críticos (MM/AAAA) */}
            <div className="bg-[#0E0E11] border border-cyan-800/40 rounded-xl p-5 flex flex-col justify-between h-[360px] shadow-lg">
              <div className="space-y-1">
                <div className="flex items-center gap-2">
                  <Calendar className="w-4 h-4 text-cyan-400" />
                  <h4 className="text-xs font-bold text-white uppercase font-mono tracking-wider">Top 5 Meses Críticos</h4>
                </div>
                <p className="text-[10px] text-zinc-500 leading-tight">Meses com maior concentração de leaks (MM/AAAA)</p>
              </div>

              <div className="flex-1 mt-4 space-y-2 overflow-y-auto pr-1">
                {topMeses.length > 0 ? (
                  topMeses.map((item, idx) => {
                    const monthKey = item.key || item.name;
                    const isSelected = selectedMonthKey === monthKey;
                    return (
                      <button
                        type="button"
                        key={idx}
                        aria-pressed={isSelected}
                        onClick={() => setSelectedMonthKey(isSelected ? null : monthKey)}
                        className={`w-full text-left flex items-center justify-between p-2.5 rounded-lg border transition cursor-pointer ${
                          isSelected
                            ? 'bg-cyan-950/40 border-cyan-500/80 shadow-[0_0_12px_rgba(34,211,238,0.15)] ring-1 ring-cyan-500/40'
                            : 'bg-[#070708] border-zinc-900 hover:border-cyan-900/50 hover:bg-[#101015]'
                        }`}
                        title={isSelected ? 'Clique para remover filtro deste mês' : `Clique para filtrar painel por ${item.name}`}
                      >
                        <div className="flex items-center gap-2 min-w-0">
                          <span className={`w-5 h-5 flex items-center justify-center rounded text-[9px] font-bold font-mono shrink-0 ${
                            isSelected ? 'bg-cyan-500 text-black' : 'bg-zinc-800 text-zinc-400'
                          }`}>
                            #{idx + 1}
                          </span>
                          <span className={`text-[12px] font-mono font-bold truncate ${isSelected ? 'text-cyan-300' : 'text-zinc-200'}`}>
                            {item.name}
                          </span>
                          {isSelected && (
                            <span className="text-[8px] font-mono uppercase bg-cyan-900/60 text-cyan-300 px-1 py-0.5 rounded font-bold">
                              Filtrado
                            </span>
                          )}
                        </div>
                        <span className={`text-[10px] font-mono font-bold ml-1 shrink-0 px-1.5 py-0.5 rounded border ${
                          isSelected
                            ? 'bg-cyan-500/20 text-cyan-200 border-cyan-400/50'
                            : 'bg-cyan-950/20 text-cyan-400 border-cyan-900/30'
                        }`}>
                          {item.count} leaks
                        </span>
                      </button>
                    );
                  })
                ) : (
                  <div className="h-full flex items-center justify-center text-xs text-zinc-500 font-mono">Nenhum registro</div>
                )}
              </div>
            </div>

            {/* 9. Top 5 Famílias de Infostealers */}
            <div className="bg-[#0E0E11] border border-rose-900/30 rounded-xl p-5 flex flex-col justify-between h-[360px] shadow-lg">
              <div className="space-y-1">
                <div className="flex items-center gap-2">
                  <Bug className="w-4 h-4 text-rose-400" />
                  <h4 className="text-xs font-bold text-white uppercase font-mono tracking-wider">Top 5 Infostealers</h4>
                </div>
                <p className="text-[10px] text-zinc-500 leading-tight">Famílias de malwares que extraíram as credenciais</p>
              </div>

              <div className="flex-1 mt-4 space-y-2 overflow-y-auto pr-1">
                {topStealers.length > 0 ? (
                  topStealers.map((item, idx) => (
                    <div key={idx} className="flex items-center justify-between p-2.5 bg-[#070708] border border-zinc-900 rounded-lg hover:border-rose-900/30 transition">
                      <div className="flex items-center gap-2 min-w-0">
                        <span className="w-5 h-5 flex items-center justify-center rounded bg-rose-950/40 text-[9px] font-bold font-mono text-rose-400 shrink-0 border border-rose-900/30">
                          #{idx + 1}
                        </span>
                        <span className="text-[11.5px] text-rose-300/90 truncate font-mono" title={item.name}>
                          {item.name}
                        </span>
                      </div>
                      <span className="text-[10px] font-mono font-bold text-rose-400 ml-1 shrink-0 bg-rose-950/20 px-1.5 py-0.5 rounded border border-rose-900/30">
                        {item.count} logs
                      </span>
                    </div>
                  ))
                ) : (
                  <div className="h-full flex items-center justify-center text-xs text-zinc-500 font-mono">Nenhum stealer identificado</div>
                )}
              </div>
            </div>

            {/* 10. Top 5 Endpoints & Hostnames Comprometidos */}
            <div className="bg-[#0E0E11] border border-cyan-900/30 rounded-xl p-5 flex flex-col justify-between h-[360px] shadow-lg">
              <div className="space-y-1">
                <div className="flex items-center gap-2">
                  <Monitor className="w-4 h-4 text-cyan-400" />
                  <h4 className="text-xs font-bold text-white uppercase font-mono tracking-wider">Top 5 Endpoints Críticos</h4>
                </div>
                <p className="text-[10px] text-zinc-500 leading-tight">Estações de trabalho e hostnames com maior volume de vazamentos</p>
              </div>

              <div className="flex-1 mt-4 space-y-2 overflow-y-auto pr-1">
                {topEndpoints.length > 0 ? (
                  topEndpoints.map((item, idx) => (
                    <div key={idx} className="flex items-center justify-between p-2.5 bg-[#070708] border border-zinc-900 rounded-lg hover:border-cyan-900/30 transition">
                      <div className="flex items-center gap-2 min-w-0">
                        <span className="w-5 h-5 flex items-center justify-center rounded bg-cyan-950/40 text-[9px] font-bold font-mono text-cyan-400 shrink-0 border border-cyan-900/30">
                          #{idx + 1}
                        </span>
                        <span className="text-[11.5px] text-zinc-300 truncate font-mono" title={item.name}>
                          {item.name}
                        </span>
                      </div>
                      <span className="text-[10px] font-mono font-bold text-cyan-400 ml-1 shrink-0 bg-cyan-950/20 px-1.5 py-0.5 rounded border border-cyan-900/30">
                        {item.count} leaks
                      </span>
                    </div>
                  ))
                ) : (
                  <div className="h-full flex items-center justify-center text-xs text-zinc-500 font-mono">Nenhum host reportado</div>
                )}
              </div>
            </div>

          </div>
        </div>
      )}
    </div>
  );
}
