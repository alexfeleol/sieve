import React, { useState, useRef, useMemo, DragEvent } from 'react';
import { Credential, ResetApiConfig, IrrelevantRule, ApiTesterConfig } from '../types';
import { 
  Search, Upload, Trash2, Key, ShieldCheck, ShieldAlert,
  CheckCircle, XCircle, AlertTriangle, Play, Eye, EyeOff, Terminal, Sparkles, Filter, ChevronRight, HelpCircle,
  ArrowUpDown, ChevronUp, ChevronDown, KeyRound, Calendar, Sliders, Info, X, Download, Loader2, Layers,
  FileText, Save, Check, Globe
} from 'lucide-react';
import { motion } from 'motion/react';
import { matchAliases } from '../lib/complianceEngine';
import { resolveStealerFamily } from '../lib/stealerInference';
import { normalizeDate } from '../lib/dateUtils';
import { isStaticMode } from '../lib/runtimeMode';
import { loadOfflineCsvHeaderMapping } from '../lib/offlineStorage';
import { normalizeContext } from '../lib/normalizeContext';
import { INITIAL_CSV_HEADER_MAPPING } from '../lib/defaults';
import { escapeCsvValue, getCredentialIdentityKey } from '../lib/csvUtils';

const DEFAULT_CSV_HEADER_MAPPING = INITIAL_CSV_HEADER_MAPPING;
const MAX_UPLOAD_FILE_BYTES = 32 * 1024 * 1024; // 32 MB per file guard

interface CredentialsTableProps {
  credentials: Credential[];
  sources: string[];
  onUploadSuccess: (rows: Credential[]) => void;
  onDeleteMany: (ids: string[]) => void;
  onClearAll: () => void;
  onTestSelected: (ids: string[]) => void;
  isTesting: boolean;
  onResetSelected?: (ids: string[]) => void;
  apiConfig?: ApiTesterConfig | null;
  resetApiConfig?: ResetApiConfig | null;
  irrelevantRules?: IrrelevantRule[];
  onUpdateCredential?: (updated: Credential) => void;
  onUpdateContextBatch?: (ids: string[], context: 'internal' | 'external' | '') => Promise<void> | void;
  serverTotal?: number;
  serverPage?: number;
  serverPageSize?: number;
  isLoadingServerPage?: boolean;
  onServerQueryChange?: (params: {
    page: number;
    limit: number;
    search: string;
    source: string;
    status: string;
    compliance: string;
  }) => void;
}

export default function CredentialsTable({
  credentials,
  sources,
  onUploadSuccess,
  onDeleteMany,
  onClearAll,
  onTestSelected,
  isTesting,
  onResetSelected,
  apiConfig,
  resetApiConfig,
  irrelevantRules = [],
  onUpdateCredential,
  onUpdateContextBatch,
  serverTotal,
  serverPage = 1,
  serverPageSize = 2000,
  isLoadingServerPage = false,
  onServerQueryChange,
}: CredentialsTableProps) {
  // Search state
  const [search, setSearch] = useState('');
  const [passwordMatchIds, setPasswordMatchIds] = useState<string[]>([]);
  const [selectedSource, setSelectedSource] = useState('');
  const [selectedStatus, setSelectedStatus] = useState('');
  const [selectedCompliance, setSelectedCompliance] = useState('');
  const [selectedContext, setSelectedContext] = useState('');
  const [selectedRelevance, setSelectedRelevance] = useState<'all' | 'relevant' | 'irrelevant'>('all');
  const [selectedCtiNoteFilter, setSelectedCtiNoteFilter] = useState<'all' | 'with_note' | 'without_note'>('all');
  const [hideDuplicates, setHideDuplicates] = useState(false);
  const [startDate, setStartDate] = useState('');
  const [endDate, setEndDate] = useState('');

  // Reusable confirmation modal state
  const [confirmModal, setConfirmModal] = useState<{
    isOpen: boolean;
    title: string;
    description: string;
    confirmText: string;
    cancelText: string;
    isDestructive: boolean;
    onConfirm: () => void;
  }>({
    isOpen: false,
    title: '',
    description: '',
    confirmText: 'Confirmar',
    cancelText: 'Cancelar',
    isDestructive: false,
    onConfirm: () => {},
  });

  // Sorting state
  const [sortField, setSortField] = useState<string>('');
  const [sortDirection, setSortDirection] = useState<'asc' | 'desc'>('asc');

  // Column visibility states
  const [visibleColumns, setVisibleColumns] = useState<Record<string, boolean>>({
    password: true,
    context: true,
    url: true,
    breachDate: true,
    source: true,
    compliance: true,
    activation: true,
  });
  const [isColDropdownOpen, setIsColDropdownOpen] = useState(false);
  const colDropdownRef = useRef<HTMLDivElement>(null);

  // Context inline switcher state
  const [openContextDropdownId, setOpenContextDropdownId] = useState<string | null>(null);
  const [isUpdatingBatchContext, setIsUpdatingBatchContext] = useState(false);
  const contextDropdownRef = useRef<HTMLDivElement>(null);

  React.useEffect(() => {
    function handleClickOutside(event: MouseEvent) {
      if (colDropdownRef.current && !colDropdownRef.current.contains(event.target as Node)) {
        setIsColDropdownOpen(false);
      }
      if (contextDropdownRef.current && !contextDropdownRef.current.contains(event.target as Node)) {
        setOpenContextDropdownId(null);
      }
    }
    document.addEventListener("mousedown", handleClickOutside);
    return () => {
      document.removeEventListener("mousedown", handleClickOutside);
    };
  }, []);

  const handleRowContextChange = (cred: Credential, newContext: 'internal' | 'external' | '') => {
    if (onUpdateCredential) {
      onUpdateCredential({
        ...cred,
        internal: newContext
      });
    }
    if (viewingDetailsCred && viewingDetailsCred.id === cred.id) {
      setViewingDetailsCred(prev => prev ? ({ ...prev, internal: newContext }) : null);
    }
  };

  const handleBatchContextChange = async (newContext: 'internal' | 'external' | '') => {
    if (selectedIds.length === 0 || isUpdatingBatchContext) return;
    setIsUpdatingBatchContext(true);
    try {
      if (onUpdateContextBatch) {
        await onUpdateContextBatch(selectedIds, newContext);
      } else if (onUpdateCredential) {
        const idSet = new Set(selectedIds);
        for (const c of credentials) {
          if (idSet.has(c.id)) {
            onUpdateCredential({ ...c, internal: newContext });
          }
        }
      }
    } finally {
      setIsUpdatingBatchContext(false);
    }
  };

  // Pagination State
  const [currentPage, setCurrentPage] = useState(1);
  const [itemsPerPage, setItemsPerPage] = useState(100);

  // CSV Dynamic headers mapping state
  const [csvHeaderMapping, setCsvHeaderMapping] = useState(DEFAULT_CSV_HEADER_MAPPING);

  React.useEffect(() => {
    if (isStaticMode()) {
      setCsvHeaderMapping({
        ...DEFAULT_CSV_HEADER_MAPPING,
        ...loadOfflineCsvHeaderMapping(),
      });
      return;
    }

    let isMounted = true;
    const token = localStorage.getItem('sieve_sess_id');
    fetch('/api/csv-header-mapping', {
      headers: token ? { Authorization: `Bearer ${token}` } : {}
    })
      .then(async (res) => {
        if (!res || !res.ok) return null;
        const contentType = res.headers && typeof res.headers.get === 'function'
          ? (res.headers.get('content-type') || '')
          : '';
        if (contentType && !contentType.includes('application/json')) {
          return null;
        }
        return res.json().catch(() => null);
      })
      .then((data) => {
        if (!isMounted || !data) return;
        if (data.success && data.mapping) {
          setCsvHeaderMapping(() => ({
            ...DEFAULT_CSV_HEADER_MAPPING,
            ...data.mapping
          }));
        }
      })
      .catch(() => {
        // Silently fallback to DEFAULT_CSV_HEADER_MAPPING without logging unhandled errors
      });

    return () => {
      isMounted = false;
    };
  }, []);

  // Reset page to 1 automatically when filters or search terms change to prevent empty states
  React.useEffect(() => {
    setCurrentPage(1);
  }, [search, selectedSource, selectedStatus, selectedCompliance, selectedContext, selectedRelevance, selectedCtiNoteFilter, hideDuplicates, startDate, endDate, sortField, sortDirection]);

  React.useEffect(() => {
    const trimmed = search.trim();
    if (!trimmed) {
      setPasswordMatchIds([]);
      return;
    }

    if (isStaticMode()) {
      const q = trimmed.toLowerCase();
      const matched = credentials
        .filter((c) => c.password && String(c.password).toLowerCase().includes(q))
        .map((c) => c.id);
      setPasswordMatchIds(matched);
      return;
    }

    const controller = new AbortController();
    const delayDebounce = setTimeout(async () => {
      try {
        const token = localStorage.getItem('sieve_sess_id');
        const res = await fetch('/api/credentials/search-passwords', {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            ...(token ? { Authorization: `Bearer ${token}` } : {}),
          },
          body: JSON.stringify({ q: trimmed }),
          signal: controller.signal,
        });
        if (res.ok) {
          const data = await res.json().catch(() => null);
          if (data && Array.isArray(data.ids)) {
            setPasswordMatchIds(data.ids);
          }
        }
      } catch (err: unknown) {
        if (err instanceof DOMException && err.name === 'AbortError') return;
        console.error('Failed to search passwords on backend', err);
      }
    }, 250);

    return () => {
      clearTimeout(delayDebounce);
      controller.abort();
    };
  }, [search, credentials]);

  // Forward search/filter changes to the backend when server-side pagination is active
  const serverFilterMountedRef = useRef(false);
  const serverQueryCallbackRef = useRef(onServerQueryChange);
  serverQueryCallbackRef.current = onServerQueryChange;
  const isServerPaginated = Boolean(
    onServerQueryChange && serverTotal !== undefined && (serverTotal > serverPageSize || serverPage > 1)
  );

  React.useEffect(() => {
    if (!isServerPaginated) return;
    if (!serverFilterMountedRef.current) {
      serverFilterMountedRef.current = true;
      return;
    }
    const timer = setTimeout(() => {
      setCurrentPage(1);
      serverQueryCallbackRef.current?.({
        page: 1,
        limit: serverPageSize,
        search,
        source: selectedSource,
        status: selectedStatus,
        compliance: selectedCompliance,
      });
    }, 250);
    return () => clearTimeout(timer);
  }, [isServerPaginated, serverPageSize, search, selectedSource, selectedStatus, selectedCompliance]);

  // Table selection state
  const [selectedIds, setSelectedIds] = useState<string[]>([]);

  // Memoized Set lookups for O(1) membership checks
  const passwordMatchSet = useMemo(() => new Set(passwordMatchIds), [passwordMatchIds]);
  const selectedIdsSet = useMemo(() => new Set(selectedIds), [selectedIds]);

  // CSV Drag and Drop states
  const [dragActive, setDragActive] = useState(false);
  const [previewRows, setPreviewRows] = useState<Partial<Credential>[]>([]);
  const [uploadedFiles, setUploadedFiles] = useState<{ name: string; count: number }[]>([]);
  const [isProcessingCsv, setIsProcessingCsv] = useState(false);
  const [isSubmittingCsv, setIsSubmittingCsv] = useState(false);
  const [uploadProgress, setUploadProgress] = useState<{ percent: number; current: number; total: number; label: string }>({
    percent: 0,
    current: 0,
    total: 0,
    label: ''
  });
  const [csvError, setCsvError] = useState('');
  const fileInputRef = useRef<HTMLInputElement>(null);
  const ctiNoteTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  // Reveals & inspecting state
  const [revealedPasswords, setRevealedPasswords] = useState<Record<string, string>>({});
  const [revealingId, setRevealingId] = useState<string | null>(null);
  const [isRevealingAll, setIsRevealingAll] = useState(false);
  const [revealedAll, setRevealedAll] = useState(false);
  const [isExporting, setIsExporting] = useState(false);
  const [isExportingN8N, setIsExportingN8N] = useState(false);
  const [inspectingResponse, setInspectingResponse] = useState<string | null>(null);
  const [inspectingCredential, setInspectingCredential] = useState<Credential | null>(null);
  const [viewingDetailsCred, setViewingDetailsCred] = useState<Credential | null>(null);
  const [ctiNoteInput, setCtiNoteInput] = useState('');
  const [isSavingCtiNote, setIsSavingCtiNote] = useState(false);
  const [ctiNoteSaved, setCtiNoteSaved] = useState(false);

  React.useEffect(() => {
    return () => {
      if (ctiNoteTimerRef.current) clearTimeout(ctiNoteTimerRef.current);
    };
  }, []);

  React.useEffect(() => {
    if (ctiNoteTimerRef.current) {
      clearTimeout(ctiNoteTimerRef.current);
      ctiNoteTimerRef.current = null;
    }
    if (viewingDetailsCred) {
      setCtiNoteInput(viewingDetailsCred.ctiNote || '');
      setCtiNoteSaved(false);
    }
  }, [viewingDetailsCred?.id]);

  const handleSaveCtiNote = async () => {
    if (!viewingDetailsCred) return;
    setIsSavingCtiNote(true);
    try {
      const updatedCred: Credential = {
        ...viewingDetailsCred,
        ctiNote: ctiNoteInput.trim()
      };
      setViewingDetailsCred(updatedCred);

      if (onUpdateCredential) {
        onUpdateCredential(updatedCred);
      }

      setCtiNoteSaved(true);
      if (ctiNoteTimerRef.current) clearTimeout(ctiNoteTimerRef.current);
      ctiNoteTimerRef.current = setTimeout(() => {
        setCtiNoteSaved(false);
        ctiNoteTimerRef.current = null;
      }, 3000);
    } catch (err) {
      console.error('Falha ao salvar nota de CTI:', err);
    } finally {
      setIsSavingCtiNote(false);
    }
  };

  // Dismiss active modals on Escape key press
  React.useEffect(() => {
    function handleKeyDown(event: KeyboardEvent) {
      if (event.key === 'Escape') {
        if (confirmModal.isOpen) {
          setConfirmModal(prev => ({ ...prev, isOpen: false }));
        } else if (inspectingResponse) {
          setInspectingResponse(null);
          setInspectingCredential(null);
        } else if (viewingDetailsCred) {
          setViewingDetailsCred(null);
        }
      }
    }
    document.addEventListener('keydown', handleKeyDown);
    return () => {
      document.removeEventListener('keydown', handleKeyDown);
    };
  }, [confirmModal.isOpen, inspectingResponse, viewingDetailsCred]);

  // ----------------------------------------------------------------------------
  // INTELLIGENT CSV LOG PARSER
  // ----------------------------------------------------------------------------
  // ----------------------------------------------------------------------------
  // INTELLIGENT CSV LOG PARSER
  // ----------------------------------------------------------------------------
  const parseCsvText = (text: string) => {
    try {
      const sanitizedText = text.replace(/^\uFEFF/, '').trim();
      const lines = sanitizedText.split(/\r?\n/).map(line => line.trim()).filter(line => line.length > 0);
      if (lines.length === 0) throw new Error('O arquivo selecionado está vazio.');

      // Auto-detect separator: comma, semicolon, tab, or colon
      let separator = ',';
      const firstLine = lines[0];
      const commas = (firstLine.match(/,/g) || []).length;
      const semicolons = (firstLine.match(/;/g) || []).length;
      const tabs = (firstLine.match(/\t/g) || []).length;
      const colons = (firstLine.match(/:/g) || []).length;

      if (semicolons > commas && semicolons >= tabs && semicolons > colons) {
        separator = ';';
      } else if (tabs > commas && tabs > semicolons) {
        separator = '\t';
      } else if (colons > commas && colons > semicolons && colons > tabs) {
        separator = ':';
      }

      // Helper to clean quotes
      const cleanCell = (cell: unknown) => {
        if (cell === null || cell === undefined) return '';
        let cleaned = String(cell).replace(/\r/g, '').trim();
        if ((cleaned.startsWith('"') && cleaned.endsWith('"')) || (cleaned.startsWith("'") && cleaned.endsWith("'"))) {
          cleaned = cleaned.substring(1, cleaned.length - 1).replace(/\r/g, '').trim();
        }
        return cleaned;
      };

      // Split lines safely with quote preservation
      const splitLine = (line: string, sep: string) => {
        if (sep === ':') {
          const parts = line.split(':');
          if (parts.length >= 2) {
            return parts.map(p => cleanCell(p));
          }
        }
        
        const result: string[] = [];
        let current = '';
        let inQuotes = false;
        
        for (let i = 0; i < line.length; i++) {
          const char = line[i];
          if (char === '"') {
            inQuotes = !inQuotes;
          } else if (char === sep && !inQuotes) {
            result.push(cleanCell(current));
            current = '';
          } else {
            current += char;
          }
        }
        result.push(cleanCell(current));
        return result;
      };

      const parsedRows: Partial<Credential>[] = [];
      const headerRow = splitLine(lines[0], separator);
      
      const activeMapping: Record<string, string> = {};
      for (const [key, defaultAlias] of Object.entries(DEFAULT_CSV_HEADER_MAPPING)) {
        const customAlias = csvHeaderMapping ? (csvHeaderMapping as any)[key] : '';
        activeMapping[key] = (customAlias && customAlias.trim()) ? `${customAlias}, ${defaultAlias}` : defaultAlias;
      }

      // Match custom or standard header names
      const getHeaderMap = (headers: string[]) => {
        const map: Record<string, number> = {};
        const fieldEntries = Object.entries(activeMapping) as [string, string][];

        headers.forEach((h, idx) => {
          const cleanHeader = cleanCell(h).toLowerCase();
          if (!cleanHeader) return;
          for (let f = 0; f < fieldEntries.length; f++) {
            const [key, alias] = fieldEntries[f];
            if (key === 'passwordHash' && (cleanHeader === 'password' || cleanHeader === 'senha' || cleanHeader === 'pass')) {
              continue;
            }
            if (alias && matchAliases(cleanHeader, alias)) {
              if (map[key] === undefined) {
                map[key] = idx;
              }
            }
          }
        });
        return map;
      };

      let headerIndices = getHeaderMap(headerRow);

      const headerKeywords = new Set([
        'usuario', 'usuario', 'user', 'username', 'login', 'conta', 'account', 'id',
        'email', 'e-mail', 'mail',
        'senha', 'password', 'pass', 'pwd', 'word', 'key', 'secret',
        'url', 'link', 'site', 'host', 'dominio', 'domain',
        'fonte', 'origem', 'source', 'leak', 'breach', 'vazamento',
        'cpf', 'cnpj', 'rg', 'ip', 'useragent', 'user_agent',
        'data', 'date', 'data_vazamento', 'breach_date', 'breachdate', 'leak_date', 'leakdate'
      ]);

      const hasKnownHeaders = (
        headerIndices.username !== undefined ||
        headerIndices.email !== undefined ||
        headerIndices.password !== undefined ||
        headerIndices.url !== undefined ||
        headerIndices.breachDate !== undefined
      );

      const looksLikeHeaderRow = headerRow.some(cell => {
        const cleaned = cleanCell(cell).toLowerCase().replace(/[^a-z0-9_]/g, '');
        return headerKeywords.has(cleaned);
      });

      const hasHeaders = hasKnownHeaders || looksLikeHeaderRow;
      const startIndex = hasHeaders ? 1 : 0;

      if (!hasHeaders) {
        // Smart fallback column indices for raw lists without headers
        const sampleCols = splitLine(lines[0], separator);
        if (sampleCols.length === 2) {
          headerIndices = {
            username: 0,
            password: 1
          };
        } else if (sampleCols.length === 3) {
          if (sampleCols[0].startsWith('http') || sampleCols[0].includes('.')) {
            headerIndices = {
              url: 0,
              username: 1,
              password: 2
            };
          } else {
            headerIndices = {
              username: 0,
              password: 1,
              url: 2
            };
          }
        } else {
          headerIndices = {
            username: 0,
            password: 1,
            url: 2,
            breachDate: 3,
            source: 4
          };
        }
      }

      for (let i = startIndex; i < lines.length; i++) {
        const rowData = splitLine(lines[i], separator);
        if (rowData.length === 0 || (rowData.length === 1 && !rowData[0])) continue;

        let email = '';
        let username = '';
        let password = '';
        let url = '';
        let source = '';
        let cpf = '';
        let internal = '';
        let breachDate = '';
        let userAgent = '';
        let ipAddress = '';
        let infectionDate = '';
        let mailDomain = '';
        let passwordHash = '';
        let cnpj = '';
        let rg = '';
        let rgOrIe = '';
        let name = '';
        let gender = '';
        let motherName = '';
        let phone = '';
        let address = '';
        let occupation = '';
        let companyName = '';
        let hostname = '';
        let malwareInstallationPath = '';
        let hardwareId = '';
        let stealerFamily = '';
        let packageName = '';
        let entryEmails = '';
        let entryPhones = '';

        if (!hasHeaders && separator === ':') {
          // Classic leak ratio: user:pass or email:pass
          if (rowData.length >= 2) {
            const first = rowData[0];
            if (first.includes('@')) {
              email = first;
              username = first.split('@')[0];
            } else {
              username = first;
            }
            password = rowData[1];
            if (rowData.length >= 3) {
              if (rowData[2].startsWith('http') || rowData[2].includes('.')) {
                url = rowData[2];
              } else {
                source = rowData[2];
              }
            }
          }
        } else {
          // Standard index extraction based on found headers
          if (headerIndices.email !== undefined && rowData[headerIndices.email]) {
            email = rowData[headerIndices.email];
          }
          if (headerIndices.username !== undefined && rowData[headerIndices.username]) {
            username = rowData[headerIndices.username];
          } else if (email) {
            username = email.split('@')[0];
          }

          if (headerIndices.password !== undefined && rowData[headerIndices.password]) {
            password = rowData[headerIndices.password];
          }
          if (headerIndices.url !== undefined && rowData[headerIndices.url]) {
            url = rowData[headerIndices.url];
          }
          if (headerIndices.source !== undefined && rowData[headerIndices.source]) {
            source = rowData[headerIndices.source];
          }
          if (headerIndices.cpf !== undefined && rowData[headerIndices.cpf]) {
            cpf = rowData[headerIndices.cpf];
          }
          if (headerIndices.internal !== undefined && rowData[headerIndices.internal]) {
            internal = normalizeContext(rowData[headerIndices.internal]);
          }
          if (headerIndices.breachDate !== undefined && rowData[headerIndices.breachDate]) {
            breachDate = normalizeDate(rowData[headerIndices.breachDate]);
          }
          if (headerIndices.userAgent !== undefined && rowData[headerIndices.userAgent]) {
            userAgent = rowData[headerIndices.userAgent];
          }
          if (headerIndices.ipAddress !== undefined && rowData[headerIndices.ipAddress]) {
            ipAddress = rowData[headerIndices.ipAddress];
          }
          if (headerIndices.infectionDate !== undefined && rowData[headerIndices.infectionDate]) {
            infectionDate = rowData[headerIndices.infectionDate];
          }
          if (headerIndices.mailDomain !== undefined && rowData[headerIndices.mailDomain]) {
            mailDomain = rowData[headerIndices.mailDomain];
          }
          if (headerIndices.passwordHash !== undefined && rowData[headerIndices.passwordHash]) {
            passwordHash = rowData[headerIndices.passwordHash];
          }
          if (headerIndices.cnpj !== undefined && rowData[headerIndices.cnpj]) {
            cnpj = rowData[headerIndices.cnpj];
          }
          if (headerIndices.rg !== undefined && rowData[headerIndices.rg]) {
            rg = rowData[headerIndices.rg];
          }
          if (headerIndices.rgOrIe !== undefined && rowData[headerIndices.rgOrIe]) {
            rgOrIe = rowData[headerIndices.rgOrIe];
          }
          if (headerIndices.name !== undefined && rowData[headerIndices.name]) {
            name = rowData[headerIndices.name];
          }
          if (headerIndices.gender !== undefined && rowData[headerIndices.gender]) {
            gender = rowData[headerIndices.gender];
          }
          if (headerIndices.motherName !== undefined && rowData[headerIndices.motherName]) {
            motherName = rowData[headerIndices.motherName];
          }
          if (headerIndices.phone !== undefined && rowData[headerIndices.phone]) {
            phone = rowData[headerIndices.phone];
          }
          if (headerIndices.address !== undefined && rowData[headerIndices.address]) {
            address = rowData[headerIndices.address];
          }
          if (headerIndices.occupation !== undefined && rowData[headerIndices.occupation]) {
            occupation = rowData[headerIndices.occupation];
          }
          if (headerIndices.companyName !== undefined && rowData[headerIndices.companyName]) {
            companyName = rowData[headerIndices.companyName];
          }
          if (headerIndices.hostname !== undefined && rowData[headerIndices.hostname]) {
            hostname = rowData[headerIndices.hostname];
          }
          if (headerIndices.malwareInstallationPath !== undefined && rowData[headerIndices.malwareInstallationPath]) {
            malwareInstallationPath = rowData[headerIndices.malwareInstallationPath];
          }
          if (headerIndices.hardwareId !== undefined && rowData[headerIndices.hardwareId]) {
            hardwareId = rowData[headerIndices.hardwareId];
          }
          if (headerIndices.stealerFamily !== undefined && rowData[headerIndices.stealerFamily]) {
            stealerFamily = rowData[headerIndices.stealerFamily];
          }
          if (headerIndices.packageName !== undefined && rowData[headerIndices.packageName]) {
            packageName = rowData[headerIndices.packageName];
          }
          if (headerIndices.entryEmails !== undefined && rowData[headerIndices.entryEmails]) {
            entryEmails = rowData[headerIndices.entryEmails];
          }
          if (headerIndices.entryPhones !== undefined && rowData[headerIndices.entryPhones]) {
            entryPhones = rowData[headerIndices.entryPhones];
          }
        }

        // Double safety: Skip row if it looks like a header row
        const checkUser = (username || email).toLowerCase().trim();
        const checkPass = password.toLowerCase().trim();
        if (
          (checkUser === 'usuario' || checkUser === 'user' || checkUser === 'username' || checkUser === 'login' || checkUser === 'email' || checkUser === 'e-mail' || checkUser === 'identidade') &&
          (checkPass === 'senha' || checkPass === 'password' || checkPass === 'pass' || checkPass === 'pwd' || checkPass === 'word' || checkPass === '')
        ) {
          continue;
        }

        // Require at least email or username
        if (username || email) {
          parsedRows.push({
            username: username || email.split('@')[0] || 'unknown',
            email: email || '',
            password: password || '',
            url: url || '',
            source: source || '',
            cpf: cpf || '',
            internal: internal || '',
            breachDate: breachDate || '',
            userAgent: userAgent || '',
            ipAddress: ipAddress || '',
            infectionDate: infectionDate || '',
            mailDomain: mailDomain || '',
            passwordHash: passwordHash || '',
            cnpj: cnpj || '',
            rg: rg || '',
            rgOrIe: rgOrIe || '',
            name: name || '',
            gender: gender || '',
            motherName: motherName || '',
            phone: phone || '',
            address: address || '',
            occupation: occupation || '',
            companyName: companyName || '',
            hostname: hostname || '',
            malwareInstallationPath: malwareInstallationPath || '',
            hardwareId: hardwareId || '',
            stealerFamily: stealerFamily || resolveStealerFamily({ stealerFamily, source }) || '',
            packageName: packageName || '',
            entryEmails: entryEmails || '',
            entryPhones: entryPhones || ''
          });
        }
      }

      if (parsedRows.length === 0) {
        throw new Error('Nenhuma credencial válida foi extraída. Verifique se o formato do delimitador está correto.');
      }

      return parsedRows;
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : String(err);
      throw new Error(msg || 'Falha ao processar a estrutura de colunas do CSV.', { cause: err });
    }
  };

  const handleDrag = (e: DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    e.stopPropagation();
    if (e.type === "dragenter" || e.type === "dragover") {
      setDragActive(true);
    } else if (e.type === "dragleave") {
      setDragActive(false);
    }
  };

  const handleDrop = async (e: DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    e.stopPropagation();
    setDragActive(false);
    if (isSubmittingCsv || isProcessingCsv) return;
    setCsvError('');

    if (e.dataTransfer.files && e.dataTransfer.files.length > 0) {
      await processFiles(Array.from(e.dataTransfer.files));
    }
  };

  const handleFileChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    if (isSubmittingCsv || isProcessingCsv) return;
    setCsvError('');
    if (e.target.files && e.target.files.length > 0) {
      void processFiles(Array.from(e.target.files)).catch((err: unknown) => {
        const msg = err instanceof Error ? err.message : String(err);
        setCsvError(msg || 'Erro inesperado ao ler arquivos.');
      });
    }
  };

  const processFiles = async (files: File[]) => {
    const validFiles = files.filter(f => f.name.toLowerCase().endsWith('.csv') || f.name.toLowerCase().endsWith('.txt'));
    if (validFiles.length === 0) {
      setCsvError('Por favor, selecione apenas arquivos estruturados (.csv ou .txt)');
      return;
    }

    const oversized = validFiles.find(f => f.size > MAX_UPLOAD_FILE_BYTES);
    if (oversized) {
      setCsvError(`O arquivo "${oversized.name}" excede o limite de 32 MB. Divida o arquivo antes de importar.`);
      return;
    }

    setIsProcessingCsv(true);
    setCsvError('');
    setUploadProgress({
      percent: 5,
      current: 0,
      total: validFiles.length,
      label: `Lendo 0 de ${validFiles.length} arquivo(s)...`
    });

    try {
      const allRows: Partial<Credential>[] = [];
      const fileSummaries: { name: string; count: number }[] = [];
      const errorFiles: string[] = [];

      for (let i = 0; i < validFiles.length; i++) {
        const file = validFiles[i];
        const stepPercent = Math.round(((i) / validFiles.length) * 80) + 10;
        setUploadProgress({
          percent: stepPercent,
          current: i + 1,
          total: validFiles.length,
          label: `Processando arquivo ${i + 1}/${validFiles.length}: ${file.name}...`
        });

        try {
          const text = await new Promise<string>((resolve, reject) => {
            const reader = new FileReader();
            reader.onload = (e) => resolve(e.target?.result as string);
            reader.onerror = () => reject(new Error('Erro de leitura do filesystem.'));
            reader.readAsText(file);
          });

          const parsed = parseCsvText(text);
          if (parsed && parsed.length > 0) {
            allRows.push(...parsed);
            fileSummaries.push({ name: file.name, count: parsed.length });
          }
        } catch (err: unknown) {
          const msg = err instanceof Error ? err.message : String(err);
          errorFiles.push(`${file.name}: ${msg}`);
        }
      }

      setUploadProgress({
        percent: 100,
        current: validFiles.length,
        total: validFiles.length,
        label: `Leitura concluída (${allRows.length} credenciais extraídas)`
      });

      if (allRows.length === 0) {
        setCsvError(errorFiles.length > 0 
          ? `Falha ao extrair credenciais: ${errorFiles.join('; ')}`
          : 'Nenhuma credencial válida foi extraída dos arquivos selecionados.'
        );
        return;
      }

      setPreviewRows(allRows);
      setUploadedFiles(fileSummaries);

      if (errorFiles.length > 0) {
        setCsvError(`Atenção: ${errorFiles.length} arquivo(s) apresentaram erros: ${errorFiles.join('; ')}`);
      }
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : String(err);
      setCsvError(msg || 'Erro inesperado ao processar os arquivos.');
    } finally {
      setIsProcessingCsv(false);
    }
  };

  const executeCsvUpload = async () => {
    if (previewRows.length === 0 || isSubmittingCsv) return;
    setIsSubmittingCsv(true);

    const totalRows = previewRows.length;
    setUploadProgress({
      percent: 15,
      current: 0,
      total: totalRows,
      label: `Preparando e validando políticas para ${totalRows} credenciais...`
    });

    // Simulated smooth progress increments while the async operation writes to storage/API
    const timer = setInterval(() => {
      setUploadProgress(prev => {
        if (prev.percent >= 92) return prev;
        const nextPct = prev.percent + (prev.percent < 60 ? 15 : 6);
        const currentEstimated = Math.min(totalRows, Math.round((nextPct / 100) * totalRows));
        return {
          percent: nextPct,
          current: currentEstimated,
          total: totalRows,
          label: `Persistindo e indexando no banco de dados (${currentEstimated}/${totalRows})...`
        };
      });
    }, 200);

    try {
      await onUploadSuccess(previewRows as Credential[]);
      clearInterval(timer);
      setUploadProgress({
        percent: 100,
        current: totalRows,
        total: totalRows,
        label: `Sucesso! ${totalRows} credenciais catalogadas.`
      });

      // Quick visual confirmation before clearing preview
      await new Promise(r => setTimeout(r, 450));
      setPreviewRows([]);
      setUploadedFiles([]);
      if (fileInputRef.current) fileInputRef.current.value = '';
    } catch (err: unknown) {
      clearInterval(timer);
      console.error('Error executing CSV upload:', err);
      const msg = err instanceof Error ? err.message : 'Erro ao salvar as credenciais no banco de dados.';
      setCsvError(msg);
    } finally {
      clearInterval(timer);
      setIsSubmittingCsv(false);
      setUploadProgress({ percent: 0, current: 0, total: 0, label: '' });
    }
  };

  // ----------------------------------------------------------------------------
  // SECURE DECRYPT/REVEAL PASSWORDS
  // ----------------------------------------------------------------------------
  const handleRevealPassword = async (id: string) => {
    if (revealedPasswords[id]) {
      const updated = { ...revealedPasswords };
      delete updated[id];
      setRevealedPasswords(updated);
      return;
    }

    const targetCred = credentials.find(c => c.id === id);
    if (targetCred && typeof targetCred.password === 'string' && targetCred.password && !targetCred.password.includes('Masked')) {
      const localPwd = targetCred.password;
      setRevealedPasswords(prev => ({
        ...prev,
        [id]: localPwd
      }));
      return;
    }

    if (isStaticMode()) {
      return;
    }

    setRevealingId(id);
    try {
      const token = localStorage.getItem('sieve_sess_id');
      const res = await fetch('/api/credentials/reveal', {
         method: 'POST',
         headers: {
           'Content-Type': 'application/json',
           ...(token ? { Authorization: `Bearer ${token}` } : {})
         },
         body: JSON.stringify({ id })
      });
      if (res.ok) {
        const data = await res.json();
        if (typeof data.password === 'string' && data.password) {
          setRevealedPasswords(prev => ({
            ...prev,
            [id]: data.password
          }));
        }
      } else if (targetCred && typeof targetCred.password === 'string' && targetCred.password) {
        const fallbackPwd = targetCred.password;
        setRevealedPasswords(prev => ({
          ...prev,
          [id]: fallbackPwd
        }));
      }
    } catch (err) {
      console.error('Password reveal failed', err);
      if (targetCred && typeof targetCred.password === 'string' && targetCred.password) {
        const fallbackPwd = targetCred.password;
        setRevealedPasswords(prev => ({
          ...prev,
          [id]: fallbackPwd
        }));
      }
    } finally {
      setRevealingId(null);
    }
  };

  const handleToggleRevealAll = async () => {
    if (revealedAll) {
      setRevealedPasswords({});
      setRevealedAll(false);
      return;
    }

    setIsRevealingAll(true);
    try {
      const localMap: Record<string, string> = {};
      credentials.forEach(c => {
        if (c.password && !c.password.includes('Masked')) {
          localMap[c.id] = c.password;
        }
      });

      if (isStaticMode()) {
        setRevealedPasswords(localMap);
        setRevealedAll(true);
        return;
      }

      const token = localStorage.getItem('sieve_sess_id');
      const targetIds = sortedCredentials.map(c => c.id);
      const res = await fetch('/api/credentials/reveal-all', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          ...(token ? { Authorization: `Bearer ${token}` } : {})
        },
        body: JSON.stringify({ ids: targetIds })
      });

      if (res.ok) {
        const data = await res.json();
        if (data.passwords) {
          setRevealedPasswords({ ...localMap, ...data.passwords });
          setRevealedAll(true);
        } else {
          setRevealedPasswords(localMap);
          setRevealedAll(true);
        }
      } else {
        setRevealedPasswords(localMap);
        setRevealedAll(true);
      }
    } catch (err) {
      console.error('Failed to reveal all passwords', err);
      const localMap: Record<string, string> = {};
      credentials.forEach(c => {
        if (c.password && !c.password.includes('Masked')) {
          localMap[c.id] = c.password;
        }
      });
      setRevealedPasswords(localMap);
      setRevealedAll(true);
    } finally {
      setIsRevealingAll(false);
    }
  };

  const inspectResponsePayload = (cred: Credential) => {
    if (cred.testResponse) {
      setInspectingCredential(cred);
      setInspectingResponse(cred.testResponse);
    }
  };

  // ----------------------------------------------------------------------------
  // VALUE REPETITION QUANTITATIVE COUNTERS
  // ----------------------------------------------------------------------------
  // Optimization: Pre-compute frequencies map without allocating unused maps (e.g. cpfs, passwords)
  const frequencies = React.useMemo(() => {
    const identities: Record<string, number> = {};
    const destinations: Record<string, number> = {};
    const breachDates: Record<string, number> = {};
    const sourcesMap: Record<string, number> = {};

    credentials.forEach(c => {
      const identityValue = getCredentialIdentityKey(c);
      if (identityValue) {
        identities[identityValue] = (identities[identityValue] || 0) + 1;
      }

      const destValue = (c.url || '').trim();
      if (destValue) {
        destinations[destValue] = (destinations[destValue] || 0) + 1;
      }

      const bdValue = (c.breachDate || '').trim();
      if (bdValue) {
        breachDates[bdValue] = (breachDates[bdValue] || 0) + 1;
      }

      const srcValue = (c.source || '').trim();
      if (srcValue) {
        sourcesMap[srcValue] = (sourcesMap[srcValue] || 0) + 1;
      }
    });

    return {
      identities,
      destinations,
      breachDates,
      sourcesMap
    };
  }, [credentials]);

  const { withCtiNoteCount, withoutCtiNoteCount } = React.useMemo(() => {
    let withCount = 0;
    for (let i = 0; i < credentials.length; i++) {
      if (credentials[i].ctiNote && credentials[i].ctiNote!.trim().length > 0) {
        withCount++;
      }
    }
    return { withCtiNoteCount: withCount, withoutCtiNoteCount: credentials.length - withCount };
  }, [credentials]);

  // ----------------------------------------------------------------------------
  // FILTERS & SELECTION IMPLEMENTATION
  // ----------------------------------------------------------------------------
  const { filteredCredentials, duplicateCount } = React.useMemo(() => {
    const term = search.toLowerCase();
    const matching = credentials.filter(c => {
      // Optimization: Evaluate cheap exact equality and boolean predicate checks first
      // to short-circuit non-matching rows before executing multi-field string lowercasing and substring matching.
      if (selectedSource && c.source !== selectedSource) return false;
      if (selectedStatus && c.testStatus !== selectedStatus) return false;
      if (selectedCompliance && c.complianceStatus !== selectedCompliance) return false;

      if (selectedRelevance === 'relevant' && c.isIrrelevant) return false;
      if (selectedRelevance === 'irrelevant' && !c.isIrrelevant) return false;

      if (selectedCtiNoteFilter === 'with_note' && (!c.ctiNote || !c.ctiNote.trim())) return false;
      if (selectedCtiNoteFilter === 'without_note' && Boolean(c.ctiNote && c.ctiNote.trim())) return false;

      if (selectedContext === 'internal' && c.internal !== 'internal') return false;
      if (selectedContext === 'external' && c.internal !== 'external') return false;
      if (selectedContext === 'undefined' && (c.internal === 'internal' || c.internal === 'external')) return false;
      if (selectedContext === 'corporate' && !c.isCorporate) return false;
      if (selectedContext && selectedContext !== 'internal' && selectedContext !== 'external' && selectedContext !== 'corporate' && selectedContext !== 'undefined' && c.internal !== selectedContext) return false;

      if (startDate || endDate) {
        const cDate = c.breachDate || (c.uploadedAt ? c.uploadedAt.split('T')[0] : '');
        if (!cDate) return false;
        if (startDate && cDate < startDate) return false;
        if (endDate && cDate > endDate) return false;
      }

      if (!search) return true;

      // Support MM/AAAA date match in search query (e.g. '05/2023')
      const cDate = c.breachDate || (c.uploadedAt ? c.uploadedAt.split('T')[0] : '');
      let dateMatch = false;
      if (cDate) {
        if (cDate.toLowerCase().includes(term)) {
          dateMatch = true;
        } else if (cDate.includes('-')) {
          const parts = cDate.split('-');
          if (parts.length >= 2) {
            const mmAaaa = `${parts[1].padStart(2, '0')}/${parts[0]}`;
            if (mmAaaa.includes(term)) dateMatch = true;
          }
        }
      }

      // Check O(1) password match set first before lowercasing username/email/url/source/cpf
      return (
        passwordMatchSet.has(c.id) ||
        (c.username && c.username.toLowerCase().includes(term)) ||
        (c.email && c.email.toLowerCase().includes(term)) ||
        (c.url && c.url.toLowerCase().includes(term)) ||
        (c.source && c.source.toLowerCase().includes(term)) ||
        (c.cpf && c.cpf.toLowerCase().includes(term)) ||
        dateMatch
      );
    });

    const cleanString = (val: unknown) => {
      if (!val) return '';
      const s = String(val).trim();
      if (s.toLowerCase() === 'null' || s.toLowerCase() === 'undefined') return '';
      return s;
    };

    const normalizeUrl = (url: string) => {
      let cleaned = cleanString(url).toLowerCase();
      cleaned = cleaned.replace(/^(https?:\/\/)?(www\.)?/, '');
      if (cleaned.endsWith('/')) {
        cleaned = cleaned.slice(0, -1);
      }
      return cleaned;
    };

    // Optimization: Single-pass duplicate counting and optional array deduplication
    // Avoids constructing composite keys and running URL/string normalizations twice per item
    const seenKeys = new Set<string>();
    const deduped: Credential[] = [];
    let dupCount = 0;

    for (let i = 0; i < matching.length; i++) {
      const c = matching[i];
      const userVal = cleanString(c.email || c.username).toLowerCase();
      const cpfVal = cleanString(c.cpf).replace(/\D/g, '');
      const pwdVal = cleanString(c.passwordHash || c.password);
      const destVal = normalizeUrl(c.url);
      const key = `${userVal}||${cpfVal}||${pwdVal}||${destVal}`;

      if (seenKeys.has(key)) {
        dupCount++;
        if (!hideDuplicates) {
          deduped.push(c);
        }
      } else {
        seenKeys.add(key);
        deduped.push(c);
      }
    }

    return { filteredCredentials: deduped, duplicateCount: dupCount };
  }, [credentials, search, passwordMatchSet, selectedSource, selectedStatus, selectedCompliance, selectedContext, selectedRelevance, selectedCtiNoteFilter, hideDuplicates, startDate, endDate]);

  const handleSort = (field: string) => {
    if (sortField === field) {
      setSortDirection(prev => prev === 'asc' ? 'desc' : 'asc');
    } else {
      setSortField(field);
      setSortDirection('asc');
    }
  };

  // Optimization: Memoize sortedCredentials to prevent redundant O(N log N) array sorting
  // and array allocations on unrelated state updates (e.g., checkbox selections, password reveals, modal dialogs)
  const sortedCredentials = useMemo(() => {
    if (!sortField) return filteredCredentials;

    return [...filteredCredentials].sort((a, b) => {
      let valA: string = '';
      let valB: string = '';

      if (sortField === 'identity') {
        valA = a.email || a.username || '';
        valB = b.email || b.username || '';
      } else if (sortField === 'cpf') {
        valA = a.cpf || '';
        valB = b.cpf || '';
      } else if (sortField === 'context') {
        valA = a.internal || '';
        valB = b.internal || '';
      } else if (sortField === 'url') {
        valA = a.url || '';
        valB = b.url || '';
      } else if (sortField === 'breachDate') {
        valA = a.breachDate || '';
        valB = b.breachDate || '';
      } else if (sortField === 'source') {
        valA = a.source || '';
        valB = b.source || '';
      } else if (sortField === 'complianceStatus') {
        valA = a.complianceStatus || '';
        valB = b.complianceStatus || '';
      } else if (sortField === 'testStatus') {
        valA = a.testStatus || '';
        valB = b.testStatus || '';
      }

      return sortDirection === 'asc'
        ? valA.localeCompare(valB, undefined, { numeric: true, sensitivity: 'base' })
        : valB.localeCompare(valA, undefined, { numeric: true, sensitivity: 'base' });
    });
  }, [filteredCredentials, sortField, sortDirection]);

  const totalItems = sortedCredentials.length;
  const totalPages = Math.ceil(totalItems / itemsPerPage) || 1;
  const safePage = Math.min(currentPage, totalPages);
  
  const paginatedCredentials = React.useMemo(() => {
    const startIndex = (safePage - 1) * itemsPerPage;
    return sortedCredentials.slice(startIndex, startIndex + itemsPerPage);
  }, [sortedCredentials, safePage, itemsPerPage]);

  const handleSelectAll = (checked: boolean) => {
    if (checked) {
      setSelectedIds(sortedCredentials.map(c => c.id));
    } else {
      setSelectedIds([]);
    }
  };

  const handleToggleSelectRow = (id: string, checked: boolean) => {
    if (checked) {
      setSelectedIds(prev => [...prev, id]);
    } else {
      setSelectedIds(prev => prev.filter(rowId => rowId !== id));
    }
  };

  // Mass Test execution
  const handleTriggerTest = () => {
    if (selectedIds.length === 0) return;
    if (apiConfig && apiConfig.enabled === false) {
      setConfirmModal({
        isOpen: true,
        title: 'Módulo de Validação Corporativa Inativo',
        description: 'A Conexão Corporativa de Autenticação (Seção 1) está inativada nas configurações de "AUTOMAÇÃO". Ative a validação corporativa para conectar com Active Directory, LDAP, SSO ou API Gateway em produção.',
        confirmText: 'Entendido',
        cancelText: '',
        isDestructive: false,
        onConfirm: () => setConfirmModal(prev => ({ ...prev, isOpen: false }))
      });
      return;
    }
    onTestSelected(selectedIds);
    setSelectedIds([]); // reset selection
  };

  const handleTriggerReset = () => {
    if (selectedIds.length === 0 || !onResetSelected) return;
    setConfirmModal({
      isOpen: true,
      title: 'Solicitar Reset de Senhas em Lote',
      description: `Atenção: Confirma a solicitação de RESET DE SENHA para as ${selectedIds.length} credenciais selecionadas no barramento IAM/Active Directory corporativo?`,
      confirmText: 'Resetar Senhas',
      cancelText: 'Cancelar',
      isDestructive: true,
      onConfirm: () => {
        onResetSelected(selectedIds);
        setSelectedIds([]);
        setConfirmModal(prev => ({ ...prev, isOpen: false }));
      }
    });
  };

  const handleTriggerTestAll = () => {
    const listToTest = filteredCredentials.map(c => c.id);
    if (listToTest.length === 0) return;
    if (apiConfig && apiConfig.enabled === false) {
      setConfirmModal({
        isOpen: true,
        title: 'Módulo de Validação Corporativa Inativo',
        description: 'A Conexão Corporativa de Autenticação (Seção 1) está inativada nas configurações de "AUTOMAÇÃO". Ative a validação corporativa para conectar com Active Directory, LDAP, SSO ou API Gateway em produção.',
        confirmText: 'Entendido',
        cancelText: '',
        isDestructive: false,
        onConfirm: () => setConfirmModal(prev => ({ ...prev, isOpen: false }))
      });
      return;
    }
    onTestSelected(listToTest);
    setSelectedIds([]);
  };

  const handleMassDelete = () => {
    if (selectedIds.length === 0) return;
    setConfirmModal({
      isOpen: true,
      title: 'Excluir Credenciais Selecionadas',
      description: `Atenção extrema: Confirma a exclusão definitiva de ${selectedIds.length} credencial(is) selecionada(s) do Sieve? Esta ação não pode ser desfeita.`,
      confirmText: 'Excluir',
      cancelText: 'Cancelar',
      isDestructive: true,
      onConfirm: () => {
        onDeleteMany(selectedIds);
        setSelectedIds([]);
        setConfirmModal(prev => ({ ...prev, isOpen: false }));
      }
    });
  };

  // ----------------------------------------------------------------------------
  // EXPORT FILTERED CREDENTIALS AS CSV
  // ----------------------------------------------------------------------------
  const handleExportCsv = async (onlySelected: boolean = false) => {
    setIsExporting(true);
    await new Promise(r => setTimeout(r, 40));
    try {
      const targetCredentials = onlySelected
        ? sortedCredentials.filter(c => selectedIdsSet.has(c.id))
        : sortedCredentials;

      if (targetCredentials.length === 0) return;

      const headers = [
        'ID',
        'Usuario',
        'Email',
        'Senha',
        'Hash_Senha',
        'CPF',
        'Contexto',
        'Corporativo',
        'URL_Destino',
        'Fonte_Vazamento',
        'Data_Vazamento',
        'Data_Infeccao',
        'Data_Importacao',
        'Status_Conformidade',
        'Regras_Violadas',
        'Regras_Correspondentes',
        'Status_Teste',
        'Data_Teste',
        'Resposta_Teste',
        'Status_Reset',
        'Data_Reset',
        'Relevancia',
        'IP',
        'User_Agent',
        'Dominio_Email',
        'CNPJ',
        'RG',
        'Nome',
        'Telefone',
        'Cargo',
        'Empresa',
        'Endereco',
        'Hostname',
        'Malware_Path',
        'Hardware_ID',
        'Stealer_Family',
        'Nota_CTI'
      ];

      const rows = targetCredentials.map(c => {
        const passwordVal = revealedPasswords[c.id] || c.password || '';
        const contextVal = c.internal === 'internal' ? 'Interno' : c.internal === 'external' ? 'Externo' : 'Indefinido';
        const corporateVal = c.isCorporate ? 'Sim' : 'Não';
        const complianceVal = c.complianceStatus === 'compliant' ? 'Conforme' : c.complianceStatus === 'non_compliant' ? 'Desconforme' : (c.complianceStatus || 'Não Analisado');
        const failedRulesVal = Array.isArray(c.failedRules) ? c.failedRules.join('; ') : '';
        const matchedRulesVal = Array.isArray(c.matchedRules) ? c.matchedRules.join('; ') : '';
        
        let testStatusVal = 'Não Testado';
        if (c.testStatus === 'valid') testStatusVal = 'Ativa (Válida)';
        else if (c.testStatus === 'invalid') testStatusVal = 'Inativa (Inválida)';
        else if (c.testStatus === 'error') testStatusVal = 'Erro de Conexão';
        else if (c.testStatus) testStatusVal = String(c.testStatus);

        const resetVal = c.isReset ? 'Redefinida' : 'Pendente';
        const relevanceVal = c.isIrrelevant ? 'Irrelevante' : 'Relevante';

        return [
          escapeCsvValue(c.id),
          escapeCsvValue(c.username || ''),
          escapeCsvValue(c.email || ''),
          escapeCsvValue(passwordVal),
          escapeCsvValue(c.passwordHash || ''),
          escapeCsvValue(c.cpf || ''),
          escapeCsvValue(contextVal),
          escapeCsvValue(corporateVal),
          escapeCsvValue(c.url || ''),
          escapeCsvValue(c.source || ''),
          escapeCsvValue(c.breachDate || ''),
          escapeCsvValue(c.infectionDate || ''),
          escapeCsvValue(c.uploadedAt || ''),
          escapeCsvValue(complianceVal),
          escapeCsvValue(failedRulesVal),
          escapeCsvValue(matchedRulesVal),
          escapeCsvValue(testStatusVal),
          escapeCsvValue(c.testedAt || ''),
          escapeCsvValue(c.testResponse || ''),
          escapeCsvValue(resetVal),
          escapeCsvValue(c.resetAt || ''),
          escapeCsvValue(relevanceVal),
          escapeCsvValue(c.ipAddress || ''),
          escapeCsvValue(c.userAgent || ''),
          escapeCsvValue(c.mailDomain || ''),
          escapeCsvValue(c.cnpj || ''),
          escapeCsvValue(c.rg || c.rgOrIe || ''),
          escapeCsvValue(c.name || ''),
          escapeCsvValue(c.phone || ''),
          escapeCsvValue(c.occupation || ''),
          escapeCsvValue(c.companyName || ''),
          escapeCsvValue(c.address || ''),
          escapeCsvValue(c.hostname || ''),
          escapeCsvValue(c.malwareInstallationPath || ''),
          escapeCsvValue(c.hardwareId || ''),
          escapeCsvValue(c.stealerFamily || ''),
          escapeCsvValue(c.ctiNote || '')
        ].join(',');
      });

      const csvContent = '\uFEFF' + [headers.map(escapeCsvValue).join(','), ...rows].join('\r\n');
      const blob = new Blob([csvContent], { type: 'text/csv;charset=utf-8;' });
      const url = URL.createObjectURL(blob);
      const link = document.createElement('a');
      link.href = url;
      const now = new Date();
      const pad = (n: number) => String(n).padStart(2, '0');
      const timestampStr = `${now.getFullYear()}-${pad(now.getMonth() + 1)}-${pad(now.getDate())}_${pad(now.getHours())}-${pad(now.getMinutes())}-${pad(now.getSeconds())}`;
      const downloadName = onlySelected ? `sieve_credenciais_selecionadas_${timestampStr}.csv` : `sieve_credenciais_filtradas_${timestampStr}.csv`;
      link.download = downloadName;
      link.setAttribute('download', downloadName);
      document.body.appendChild(link);
      link.click();
      document.body.removeChild(link);
      URL.revokeObjectURL(url);
    } finally {
      setIsExporting(false);
    }
  };

  const handleExportN8N = (onlySelected: boolean = false) => {
    setIsExportingN8N(true);
    try {
      const targetCredentials = onlySelected
        ? credentials.filter(c => selectedIdsSet.has(c.id))
        : sortedCredentials;

      if (targetCredentials.length === 0) {
        return;
      }

      const n8nItems = targetCredentials.map((c, index) => {
        const passwordVal = revealedPasswords[c.id] || c.password || '';
        const contextVal = c.internal === 'internal' ? 'Interno' : c.internal === 'external' ? 'Externo' : 'Indefinido';
        const complianceVal = c.complianceStatus === 'compliant' ? 'Conforme' : c.complianceStatus === 'non_compliant' ? 'Desconforme' : (c.complianceStatus || 'Não Analisado');
        let testStatusVal = 'Não Testado';
        if (c.testStatus === 'valid') testStatusVal = 'Ativa (Válida)';
        else if (c.testStatus === 'invalid') testStatusVal = 'Inativa (Inválida)';
        else if (c.testStatus === 'error') testStatusVal = 'Erro de Conexão';
        else if (c.testStatus) testStatusVal = String(c.testStatus);

        return {
          json: {
            id: c.id,
            index: index + 1,
            login: c.username || c.email || '',
            username: c.username || '',
            email: c.email || '',
            password: passwordVal,
            passwordHash: c.passwordHash || '',
            cpf: c.cpf || '',
            cnpj: c.cnpj || '',
            url: c.url || '',
            domain: c.mailDomain || (c.url ? c.url.replace(/^https?:\/\//i, '').split('/')[0] : ''),
            context: contextVal,
            isCorporate: Boolean(c.isCorporate),
            complianceStatus: complianceVal,
            failedRules: c.failedRules || [],
            matchedRules: c.matchedRules || [],
            isIrrelevant: Boolean(c.isIrrelevant),
            testStatus: testStatusVal,
            testedAt: c.testedAt || null,
            testResponse: c.testResponse || null,
            isReset: Boolean(c.isReset),
            resetAt: c.resetAt || null,
            source: c.source || '',
            breachDate: c.breachDate || '',
            infectionDate: c.infectionDate || '',
            uploadedAt: c.uploadedAt || '',
            stealerFamily: c.stealerFamily || '',
            ipAddress: c.ipAddress || '',
            userAgent: c.userAgent || '',
            hostname: c.hostname || '',
            ctiNote: c.ctiNote || '',
            exportedAt: new Date().toISOString()
          }
        };
      });

      const jsonStr = JSON.stringify(n8nItems, null, 2);
      const blob = new Blob([jsonStr], { type: 'application/json;charset=utf-8;' });
      const url = URL.createObjectURL(blob);
      const link = document.createElement('a');
      link.href = url;
      const now = new Date();
      const pad = (n: number) => String(n).padStart(2, '0');
      const timestampStr = `${now.getFullYear()}-${pad(now.getMonth() + 1)}-${pad(now.getDate())}_${pad(now.getHours())}-${pad(now.getMinutes())}-${pad(now.getSeconds())}`;
      const downloadName = onlySelected
        ? `sieve_n8n_selecionadas_${timestampStr}.json`
        : `sieve_n8n_filtradas_${timestampStr}.json`;
      link.download = downloadName;
      link.setAttribute('download', downloadName);
      document.body.appendChild(link);
      link.click();
      document.body.removeChild(link);
      URL.revokeObjectURL(url);
    } finally {
      setIsExportingN8N(false);
    }
  };

  const renderSortHeader = (label: string, field: string, alignCenter: boolean = false, extraClass: string = '') => {
    const isSorted = sortField === field;
    const ariaSort: 'ascending' | 'descending' | 'none' = isSorted
      ? (sortDirection === 'asc' ? 'ascending' : 'descending')
      : 'none';
    return (
      <th
        aria-sort={ariaSort}
        className={`py-4 px-3 hover:text-zinc-300 transition duration-150 group ${alignCenter ? 'text-center' : ''} ${extraClass}`}
      >
        <button
          type="button"
          onClick={() => handleSort(field)}
          className={`w-full flex items-center gap-1.5 cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-500 rounded ${alignCenter ? 'justify-center' : ''}`}
        >
          <span className="font-mono text-[10px] tracking-widest text-zinc-500 uppercase font-bold truncate">{label}</span>
          <span className="shrink-0 text-zinc-600 group-hover:text-zinc-400 transition duration-150">
            {isSorted ? (
              sortDirection === 'asc' ? <ChevronUp className="w-3.5 h-3.5 text-cyan-400" /> : <ChevronDown className="w-3.5 h-3.5 text-cyan-400" />
            ) : (
              <ArrowUpDown className="w-3 h-3 text-zinc-600 opacity-50 group-hover:opacity-100" />
            )}
          </span>
        </button>
      </th>
    );
  };

  return (
    <div className="space-y-8 animate-fade-in">
      
      {/* 1. CSV DRAG DROP PORTAL / PREVIEW */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6 font-sans">
        
        {/* CSV Drop Zone */}
        <div className="lg:col-span-2 bg-[#0E0E11] border border-zinc-800/80 rounded-xl p-6 flex flex-col justify-between whitespace-normal">
          <div>
            <h2 className="text-xs font-mono uppercase tracking-widest font-bold text-zinc-200 flex items-center gap-2 mb-2">
              <Upload className="w-4 h-4 text-cyan-500" />
              Carregar Logs de Stealers ou Combolists (.CSV, .TXT)
            </h2>
            <p className="text-xs text-zinc-400 leading-relaxed">
              Arraste ou selecione arquivos estruturados de combos ou logs de stealers para indexar e avaliar na plataforma. Suporta correspondência de padrões <code className="text-cyan-500 text-[10px] font-mono">usuário:senha</code>, <code className="text-cyan-500 text-[10px] font-mono">email:senha</code> e arquivos CSV delimitadores tradicionais.
            </p>
          </div>

          <div className="mt-4">
            <div
              role="button"
              tabIndex={isSubmittingCsv || isProcessingCsv ? -1 : 0}
              aria-label="Selecionar ou arrastar arquivos CSV ou TXT"
              aria-disabled={isSubmittingCsv || isProcessingCsv}
              onDragEnter={handleDrag}
              onDragOver={handleDrag}
              onDragLeave={handleDrag}
              onDrop={handleDrop}
              onClick={() => {
                if (!isSubmittingCsv && !isProcessingCsv) {
                  fileInputRef.current?.click();
                }
              }}
              onKeyDown={(e) => {
                if ((e.key === 'Enter' || e.key === ' ') && !isSubmittingCsv && !isProcessingCsv) {
                  e.preventDefault();
                  fileInputRef.current?.click();
                }
              }}
              className={`border border-dashed rounded-lg p-8 text-center transition flex flex-col items-center justify-center min-h-[140px] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-500 ${
                isSubmittingCsv || isProcessingCsv
                  ? 'border-zinc-800 bg-zinc-950/60 opacity-40 cursor-not-allowed pointer-events-none'
                  : dragActive 
                  ? 'border-cyan-500 bg-cyan-950/10 cursor-pointer' 
                  : 'border-zinc-800 hover:border-zinc-700 bg-[#0A0A0B] cursor-pointer'
              }`}
            >
              <input
                ref={fileInputRef}
                type="file"
                multiple
                accept=".csv,.txt"
                disabled={isSubmittingCsv || isProcessingCsv}
                onChange={handleFileChange}
                className="hidden"
              />
              {isSubmittingCsv || isProcessingCsv ? (
                <div className="w-full max-w-md py-2 px-4 space-y-3">
                  <div className="flex items-center justify-between text-xs font-mono">
                    <span className={isSubmittingCsv ? 'text-cyan-400 font-bold' : 'text-amber-400 font-bold'}>
                      {isSubmittingCsv ? 'IMPORTANDO CREDENCIAIS' : 'LENDO ARQUIVOS'}
                    </span>
                    <span className="text-zinc-300 font-bold">
                      {uploadProgress.percent}%
                    </span>
                  </div>

                  {/* Progress Bar Container */}
                  <div className="w-full bg-[#141418] rounded-full h-2.5 overflow-hidden border border-zinc-800 shadow-inner relative">
                    <div 
                      className={`h-full transition-all duration-300 rounded-full ${
                        isSubmittingCsv
                          ? 'bg-gradient-to-r from-cyan-600 via-cyan-400 to-teal-300 shadow-[0_0_12px_rgba(6,182,212,0.5)]'
                          : 'bg-gradient-to-r from-amber-600 via-amber-500 to-yellow-300 shadow-[0_0_12px_rgba(245,158,11,0.5)]'
                      }`}
                      style={{ width: `${Math.max(4, uploadProgress.percent)}%` }}
                    />
                  </div>

                  <div className="flex items-center justify-between text-[11px] font-mono text-zinc-400">
                    <span className="truncate max-w-[260px] text-left">
                      {uploadProgress.label || (isSubmittingCsv ? 'Gravando no banco local e remoto...' : 'Analisando delimitadores e colunas...')}
                    </span>
                    {uploadProgress.total > 0 && (
                      <span className="text-zinc-500 text-[10px] shrink-0 font-bold">
                        {uploadProgress.current}/{uploadProgress.total}
                      </span>
                    )}
                  </div>

                  <p className="text-[10px] text-zinc-500 font-mono mt-1 italic">
                    {isSubmittingCsv 
                      ? 'O upload de outros arquivos está temporariamente bloqueado para garantir a integridade' 
                      : 'Lendo múltiplos arquivos em lote...'}
                  </p>
                </div>
              ) : (
                <>
                  <Upload className="w-6 h-6 text-zinc-600 mb-2" />
                  <p className="text-xs font-mono font-medium text-zinc-300">
                    Arraste um ou mais arquivos de logs para cá ou clique para pesquisar
                  </p>
                  <p className="text-[10px] text-zinc-500 font-mono mt-1">
                    Suporta seleção múltipla de arquivos (.CSV, .TXT) simultaneamente • Máx: 32MB
                  </p>
                </>
              )}
            </div>
            
            {csvError && (
              <p className="text-xs text-red-400 mt-2 font-mono flex items-center gap-1.5">
                <AlertTriangle className="w-3.5 h-3.5" />
                {csvError}
              </p>
            )}
          </div>
        </div>

        {/* Upload summary / quick action preview */}
        <div className="bg-[#0E0E11] border border-zinc-800/80 rounded-xl p-6 flex flex-col justify-between">
          <div>
            <h3 className="text-xs font-mono uppercase tracking-widest font-bold text-zinc-400 flex items-center gap-1.5 mb-2">
              <Sparkles className="w-3.5 h-3.5 text-amber-500" />
              Relatório de Filtro
            </h3>
            <p className="text-xs text-zinc-500 leading-relaxed">
              Revise a amostragem das credenciais mapeadas antes de aplicar as políticas de tratamento ativas sobre o novo lote.
            </p>
          </div>

          <div className="bg-[#0A0A0B] border border-zinc-900 rounded-lg p-4 my-4 flex-1 flex flex-col items-center justify-center min-h-[100px]">
            {previewRows.length > 0 ? (
              <div className="text-center space-y-2 w-full">
                <p className="text-4xl font-black text-cyan-400 tracking-tight font-mono">{previewRows.length}</p>
                <p className="text-[11px] text-zinc-300 font-mono">Credenciais extraídas</p>
                
                {uploadedFiles.length > 1 && (
                  <div className="text-[9.5px] font-mono text-zinc-400 max-h-[50px] overflow-y-auto bg-[#141418] p-1.5 rounded border border-zinc-800/60 text-left">
                    <span className="text-cyan-400 font-bold block mb-0.5">{uploadedFiles.length} arquivos combinados:</span>
                    {uploadedFiles.map((f, i) => (
                      <div key={i} className="truncate text-zinc-400">
                        • {f.name} <span className="text-zinc-500">({f.count})</span>
                      </div>
                    ))}
                  </div>
                )}

                {/* Micro preview of first 2 rows */}
                <div className="text-[10px] text-zinc-500 font-mono text-left max-w-[240px] bg-[#141418] p-2 rounded border border-zinc-800/55 mx-auto max-h-[80px] overflow-hidden truncate">
                  <div>• {previewRows[0]?.email || previewRows[0]?.username} : {previewRows[0]?.password ? '******' : ''}</div>
                  {previewRows[1] && <div>• {previewRows[1]?.email || previewRows[1]?.username} : {previewRows[1]?.password ? '******' : ''}</div>}
                  {previewRows.length > 2 && <div className="text-center mt-1 text-[8px] text-zinc-600">mais {previewRows.length - 2} registros...</div>}
                </div>
              </div>
            ) : (
              <div className="text-center space-y-1">
                <p className="text-[11px] text-zinc-600 font-mono">Nenhum arquivo processado.</p>
                <p className="text-[9px] text-zinc-700 max-w-[180px] mx-auto font-mono">Solte um ou mais arquivos .csv de credenciais para visualizar.</p>
              </div>
            )}
          </div>

          <div className="flex gap-2">
            {previewRows.length > 0 && (
              <>
                <button
                  onClick={() => {
                    setPreviewRows([]);
                    setUploadedFiles([]);
                    if (fileInputRef.current) fileInputRef.current.value = '';
                  }}
                  disabled={isSubmittingCsv}
                  className="flex-1 text-xs border border-zinc-800 hover:bg-[#141418] text-zinc-400 py-2 rounded-lg cursor-pointer transition font-mono uppercase font-bold disabled:opacity-40 disabled:cursor-not-allowed"
                >
                  Cancelar
                </button>
                <button
                  type="button"
                  onClick={executeCsvUpload}
                  disabled={isSubmittingCsv}
                  aria-label="Confirmar importação de registros do CSV"
                  className="flex-1 text-xs bg-cyan-950/40 hover:bg-cyan-900/45 border border-cyan-800 text-cyan-300 py-2 rounded-lg cursor-pointer transition font-mono uppercase font-bold flex items-center justify-center gap-1.5 disabled:opacity-50 disabled:cursor-not-allowed shadow-[0_0_12px_rgba(6,182,212,0.15)] active:scale-95"
                >
                  {isSubmittingCsv ? (
                    <>
                      <Loader2 className="w-3.5 h-3.5 animate-spin text-cyan-400" />
                      <span>Importando...</span>
                    </>
                  ) : (
                    <>
                      <Check className="w-3.5 h-3.5 text-cyan-400" />
                      <span>Confirmar ({previewRows.length})</span>
                    </>
                  )}
                </button>
              </>
            )}
          </div>
        </div>
      </div>

      {/* 2. FILTERS ACTION RIBBON */}
      <div className="bg-[#0E0E11] border border-zinc-800/80 rounded-xl p-5 space-y-4">
        {/* Search Bar - Full Width & Highly Prominent */}
        <div className="relative">
          <Search className="w-4 h-4 text-zinc-500 absolute left-3.5 top-1/2 -translate-y-1/2" />
          <input
            type="text"
            aria-label="Pesquisar credenciais"
            placeholder="Pesquisar por usuário, e-mail, url, fonte, CPF ou senha..."
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === 'Escape') setSearch('');
            }}
            className={`w-full bg-[#0A0A0B] border border-zinc-800 focus:border-cyan-500/70 rounded-lg pl-10 ${search ? 'pr-10' : 'pr-4'} py-3 text-xs text-zinc-200 placeholder-zinc-600 focus:outline-none transition-all duration-150 shadow-[inset_0_1px_3px_rgba(0,0,0,0.5)] focus:shadow-[0_0_12px_rgba(34,211,238,0.06)] animate-fadeIn`}
          />
          {search && (
            <button
              type="button"
              onClick={() => setSearch('')}
              aria-label="Limpar pesquisa"
              title="Limpar pesquisa"
              className="absolute right-3 top-1/2 -translate-y-1/2 p-1 text-zinc-500 hover:text-zinc-200 hover:bg-zinc-800/60 rounded-md transition cursor-pointer"
            >
              <X className="w-3.5 h-3.5" />
            </button>
          )}
        </div>

        {/* Filters and Controls Area */}
        <div className="flex flex-col xl:flex-row xl:items-center justify-between gap-4 pt-3 border-t border-zinc-800/40">
          {/* Left Block: Interactive Select Filters */}
          <div className="flex flex-wrap items-center gap-2">
            {/* Filter 1: Leak Source */}
            <div className="flex items-center bg-[#0A0A0B] border border-zinc-800 rounded-lg px-2 py-1.5">
              <Filter className="w-3.5 h-3.5 text-zinc-600 mr-2" />
              <select
                value={selectedSource}
                onChange={(e) => setSelectedSource(e.target.value)}
                aria-label="Filtrar por fonte de vazamento"
                className="bg-transparent border-none text-xs text-zinc-300 focus:outline-none focus:ring-0"
              >
                <option value="">Todas as Fontes</option>
                {sources.map(src => (
                  <option key={src} value={src}>{src}</option>
                ))}
              </select>
            </div>

            {/* Filter 2: Test Status */}
            <div className="flex items-center bg-[#0A0A0B] border border-zinc-800 rounded-lg px-2 py-1.5">
              <select
                value={selectedStatus}
                onChange={(e) => setSelectedStatus(e.target.value)}
                aria-label="Filtrar por status de teste"
                className="bg-transparent border-none text-xs text-zinc-300 focus:outline-none focus:ring-0"
              >
                <option value="">Todos os Status de Teste</option>
                <option value="untested">Não Testado</option>
                <option value="valid">Ativa (Válida)</option>
                <option value="invalid">Inativa (Inválida)</option>
                <option value="error">Erro de Conexão</option>
              </select>
            </div>

            {/* Filter 3: Compliance Status */}
            <div className="flex items-center bg-[#0A0A0B] border border-zinc-800 rounded-lg px-2 py-1.5">
              <select
                value={selectedCompliance}
                onChange={(e) => setSelectedCompliance(e.target.value)}
                aria-label="Filtrar por conformidade"
                className="bg-transparent border-none text-xs text-zinc-300 focus:outline-none focus:ring-0 cursor-pointer"
              >
                <option value="">Todas Conformidades</option>
                <option value="compliant">Seguro / Conforme</option>
                <option value="non_compliant">Desconforme (ALERTA)</option>
              </select>
            </div>

            {/* Filter 4: Context / Internal status */}
            <div className="flex items-center bg-[#0A0A0B] border border-zinc-800 rounded-lg px-2 py-1.5">
              <select
                value={selectedContext}
                onChange={(e) => setSelectedContext(e.target.value)}
                aria-label="Filtrar por contexto"
                className="bg-transparent border-none text-xs text-zinc-300 focus:outline-none focus:ring-0 cursor-pointer"
              >
                <option value="">Todos Contextos</option>
                <option value="internal">Apenas Interno</option>
                <option value="external">Apenas Externo</option>
                <option value="undefined">Apenas Indefinido</option>
                <option value="corporate">Domínio da Organização</option>
              </select>
            </div>

            {/* Filter 5: Relevance (Relevant vs Irrelevant) */}
            <div className="flex items-center bg-[#0A0A0B] border border-zinc-800 rounded-lg px-2 py-1.5 gap-1">
              <select
                value={selectedRelevance}
                onChange={(e) => setSelectedRelevance(e.target.value as 'all' | 'relevant' | 'irrelevant')}
                aria-label="Filtrar por relevância"
                className="bg-transparent border-none text-xs text-zinc-300 focus:outline-none focus:ring-0 cursor-pointer select-none"
              >
                <option value="all">Todas Relevâncias (Tudo)</option>
                <option value="relevant">Apenas Relevantes</option>
                <option value="irrelevant">Apenas Irrelevantes (Excluídos)</option>
              </select>
            </div>

            {/* Filter 6: CTI Note Filter */}
            <div className="flex items-center bg-[#0A0A0B] border border-zinc-800 rounded-lg px-2 py-1.5 gap-1.5">
              <FileText className="w-3.5 h-3.5 text-cyan-500 shrink-0" />
              <select
                value={selectedCtiNoteFilter}
                onChange={(e) => setSelectedCtiNoteFilter(e.target.value as 'all' | 'with_note' | 'without_note')}
                aria-label="Filtrar por nota de CTI"
                className="bg-transparent border-none text-xs text-zinc-300 focus:outline-none focus:ring-0 cursor-pointer select-none"
              >
                <option value="all">Todas as Notas CTI ({credentials.length})</option>
                <option value="with_note">Com Nota de CTI ({withCtiNoteCount})</option>
                <option value="without_note">Sem Nota de CTI ({withoutCtiNoteCount})</option>
              </select>
            </div>

            {/* Filter: Período/Data */}
            <div className="flex items-center bg-[#0A0A0B] border border-zinc-800 rounded-lg px-3 py-1.5 gap-2 shrink-0">
              <Calendar className="w-3.5 h-3.5 text-zinc-500" />
              <input
                type="date"
                value={startDate}
                onChange={(e) => setStartDate(e.target.value)}
                aria-label="Data Inicial"
                className="bg-transparent border-none text-[11px] text-zinc-300 focus:outline-none focus:ring-0 p-0 cursor-pointer w-24 [color-scheme:dark]"
                title="Data Inicial"
              />
              <span className="text-zinc-600 text-[11px] font-mono shrink-0">-</span>
              <input
                type="date"
                value={endDate}
                onChange={(e) => setEndDate(e.target.value)}
                aria-label="Data Final"
                className="bg-[#0A0A0B] border-none text-[11px] text-zinc-300 focus:outline-none focus:ring-0 p-0 cursor-pointer w-24 [color-scheme:dark]"
                title="Data Final"
              />
              {(startDate || endDate) && (
                <button
                  type="button"
                  onClick={() => { setStartDate(''); setEndDate(''); }}
                  aria-label="Limpar período de datas"
                  title="Limpar período de datas"
                  className="text-red-400 hover:text-red-300 text-[10px] font-mono uppercase bg-red-950/20 px-1.5 py-0.5 rounded cursor-pointer transition"
                >
                  X
                </button>
              )}
            </div>
          </div>

          {/* Right Block: View Preferences */}
          <div className="flex flex-wrap items-center gap-2">
            {/* Filter 5: Hide duplicates toggle */}
            <button
              onClick={() => setHideDuplicates(prev => !prev)}
              type="button"
              className={`flex items-center gap-1.5 px-3 py-1.5 rounded-lg border text-xs cursor-pointer transition-all duration-150 font-mono ${
                hideDuplicates 
                  ? 'bg-cyan-950/40 border-cyan-800 text-cyan-300 font-bold shadow-[0_0_12px_rgba(34,211,238,0.1)]' 
                  : 'bg-[#0A0A0B] border-zinc-800 text-zinc-400 hover:text-zinc-200 hover:bg-[#141418]'
              }`}
            >
              <EyeOff className="w-3.5 h-3.5" />
              <span>Ocultar Duplicadas ({duplicateCount})</span>
            </button>

            {/* Column Visibility Selection */}
            <div className="relative shrink-0 border-l border-zinc-800/80 pl-2 ml-1" ref={colDropdownRef}>
              <button
                onClick={() => setIsColDropdownOpen(prev => !prev)}
                type="button"
                className={`flex items-center gap-1.5 px-3 py-1.5 rounded-lg border text-xs cursor-pointer transition-all duration-150 font-mono ${
                  isColDropdownOpen 
                    ? 'bg-cyan-950/40 border-cyan-800 text-cyan-300 font-bold shadow-[0_0_12px_rgba(34,211,238,0.1)]' 
                    : 'bg-[#0A0A0B] border-zinc-800 text-zinc-400 hover:text-zinc-200 hover:bg-[#141418]'
                }`}
              >
                <Sliders className="w-3.5 h-3.5 text-zinc-500" />
                <span>Colunas</span>
              </button>
              
              {isColDropdownOpen && (
                <div className="absolute right-0 mt-2 w-64 bg-[#0E0E11] border border-zinc-800 rounded-lg shadow-2xl z-50 p-3.5 font-mono text-zinc-300 space-y-2">
                  <div className="text-[10px] uppercase text-zinc-500 tracking-widest font-bold border-b border-zinc-800 pb-2 mb-2 flex justify-between items-center">
                    <span>Exibir Colunas</span>
                    <span className="text-[9px] text-cyan-500 font-normal lowercase">vazamento</span>
                  </div>
                  
                  {/* Identity placeholder: shown as unchecked-disabled or checked-marked but clearly always visible */}
                  <div className="flex items-center justify-between text-[11px] px-2 py-1.5 rounded bg-zinc-950/40 opacity-70 border border-zinc-900/30">
                    <span className="text-zinc-400">Login</span>
                    <span className="text-[8px] bg-cyan-950/40 text-cyan-400 border border-cyan-800/40 px-1.5 py-0.5 rounded font-sans uppercase tracking-wider font-semibold">Fixo</span>
                  </div>

                  {([
                    { key: "password", label: "Senha" },
                    { key: "context", label: "Contexto (Int/Ext)" },
                    { key: "url", label: "URL de Destino" },
                    { key: "breachDate", label: "Data do Vazamento" },
                    { key: "source", label: "Fonte / Origem" },
                    { key: "compliance", label: "Conformidade" },
                    { key: "activation", label: "Status" }
                  ] as { key: string; label: string }[]).map(({ key, label }) => (
                    <label key={key} className="flex items-center gap-2.5 text-[11px] w-full cursor-pointer hover:bg-zinc-900/50 hover:text-zinc-100 select-none px-2 py-1.5 rounded transition">
                      <input
                        type="checkbox"
                        checked={visibleColumns[key]}
                        onChange={(e) => setVisibleColumns(prev => ({ ...prev, [key]: e.target.checked }))}
                        className="rounded border-zinc-800 bg-[#0A0A0B] text-cyan-500 focus:ring-cyan-500 cursor-pointer w-3.5 h-3.5"
                      />
                      <span>{label}</span>
                    </label>
                  ))}
                </div>
              )}
            </div>
          </div>
        </div>

        {/* Mass Actions */}
        <div className="flex flex-col sm:flex-row sm:items-center justify-between border-t border-zinc-800/60 pt-4 gap-4 font-mono">
          <div className="flex items-center gap-2">
            <span className="text-[11px] text-zinc-500 uppercase tracking-wider">{selectedIds.length} selecionados</span>
            
            {selectedIds.length > 0 && (
              <div className="flex items-center gap-1.5">
                <button
                  onClick={handleTriggerTest}
                  disabled={isTesting}
                  className="bg-emerald-950/40 hover:bg-emerald-900/50 border border-emerald-800 text-emerald-300 px-3 py-1.5 rounded-lg text-xs transition inline-flex items-center gap-1 cursor-pointer"
                >
                  <Play className="w-3 h-3" />
                  {isTesting ? 'Verificando...' : 'Testar Selecionados'}
                </button>
                {resetApiConfig && resetApiConfig.enabled && onResetSelected && (
                  <button
                    onClick={handleTriggerReset}
                    disabled={isTesting}
                    className="bg-amber-950/30 hover:bg-amber-900/40 border border-amber-900/50 hover:border-amber-700 text-amber-400 px-3 py-1.5 rounded-lg text-xs transition inline-flex items-center gap-1 cursor-pointer font-bold"
                  >
                    <KeyRound className="w-3 h-3" />
                    Resetar Senhas
                  </button>
                )}
                <button
                  onClick={() => handleExportCsv(true)}
                  disabled={isExporting}
                  className="bg-cyan-950/30 hover:bg-cyan-900/40 border border-cyan-800 text-cyan-300 px-3 py-1.5 rounded-lg text-xs transition inline-flex items-center gap-1 cursor-pointer font-mono disabled:opacity-40"
                  title="Exportar apenas as credenciais selecionadas para CSV"
                >
                  {isExporting ? <Loader2 className="w-3 h-3 animate-spin text-cyan-400" /> : <Download className="w-3 h-3 text-cyan-400" />}
                  {isExporting ? 'Exportando...' : 'Exportar CSV'}
                </button>
                <button
                  onClick={() => handleExportN8N(true)}
                  disabled={isExportingN8N}
                  className="bg-indigo-950/40 hover:bg-indigo-900/50 border border-indigo-700/70 text-indigo-300 px-3 py-1.5 rounded-lg text-xs transition inline-flex items-center gap-1 cursor-pointer font-mono disabled:opacity-40"
                  title="Exportar credenciais selecionadas no formato n8n JSON"
                >
                  {isExportingN8N ? <Loader2 className="w-3 h-3 animate-spin text-indigo-400" /> : <Layers className="w-3 h-3 text-indigo-400" />}
                  {isExportingN8N ? 'Exportando...' : 'n8n JSON'}
                </button>
                <button
                  onClick={handleMassDelete}
                  className="bg-red-950/20 hover:bg-red-900/40 border border-red-900/55 text-red-200 px-3 py-1.5 rounded-lg text-xs transition inline-flex items-center gap-1 cursor-pointer"
                >
                  <Trash2 className="w-3 h-3" />
                  Excluir
                </button>

                {/* Batch Context Switcher */}
                <div className="flex items-center gap-1 border-l border-zinc-800/80 pl-2">
                  <span className="text-[10px] text-zinc-500 uppercase tracking-wider hidden sm:inline">Contexto:</span>
                  <button
                    type="button"
                    onClick={() => handleBatchContextChange('internal')}
                    disabled={isUpdatingBatchContext}
                    className="bg-cyan-950/40 hover:bg-cyan-900/50 border border-cyan-800 text-cyan-300 px-2.5 py-1.5 rounded-lg text-xs transition inline-flex items-center gap-1 cursor-pointer font-bold disabled:opacity-40"
                    title="Definir todas as credenciais selecionadas como Contexto Interno"
                  >
                    <ShieldCheck className="w-3 h-3 text-cyan-400" />
                    <span>Interno</span>
                  </button>
                  <button
                    type="button"
                    onClick={() => handleBatchContextChange('external')}
                    disabled={isUpdatingBatchContext}
                    className="bg-amber-950/30 hover:bg-amber-900/50 border border-amber-900/50 text-amber-300 px-2.5 py-1.5 rounded-lg text-xs transition inline-flex items-center gap-1 cursor-pointer font-bold disabled:opacity-40"
                    title="Definir todas as credenciais selecionadas como Contexto Externo"
                  >
                    <Globe className="w-3 h-3 text-amber-400" />
                    <span>Externo</span>
                  </button>
                  <button
                    type="button"
                    onClick={() => handleBatchContextChange('')}
                    disabled={isUpdatingBatchContext}
                    className="bg-zinc-800 hover:bg-zinc-800 border border-zinc-700 text-zinc-400 px-2.5 py-1.5 rounded-lg text-xs transition inline-flex items-center gap-1 cursor-pointer disabled:opacity-40"
                    title="Remover classificação de contexto das selecionadas (Indefinido)"
                  >
                    <X className="w-3 h-3 text-zinc-400" />
                    <span className="hidden lg:inline">Limpar</span>
                  </button>
                </div>
              </div>
            )}
          </div>

          <div className="flex items-center gap-1.5">
            <button
              onClick={() => handleExportCsv(false)}
              disabled={sortedCredentials.length === 0 || isExporting}
              title="Exportar todas as credenciais listadas e filtradas atualmente para arquivo CSV"
              className="bg-cyan-950/40 hover:bg-cyan-900/50 border border-cyan-800 text-cyan-300 px-3.5 py-1.5 rounded-lg text-xs transition inline-flex items-center gap-1.5 cursor-pointer disabled:opacity-40 font-mono font-bold shadow-sm"
            >
              {isExporting ? <Loader2 className="w-3.5 h-3.5 animate-spin text-cyan-400" /> : <Download className="w-3.5 h-3.5 text-cyan-400" />}
              <span>{isExporting ? 'Exportando...' : 'Exportar CSV'}</span>
              <span className="text-[10px] text-cyan-400/80 font-normal">({sortedCredentials.length})</span>
            </button>
            <button
              onClick={() => handleExportN8N(false)}
              disabled={sortedCredentials.length === 0 || isExportingN8N}
              title="Exportar credenciais filtradas no formato padrão para workflows do n8n (JSON)"
              className="bg-indigo-950/40 hover:bg-indigo-900/50 border border-indigo-700/70 text-indigo-300 px-3.5 py-1.5 rounded-lg text-xs transition inline-flex items-center gap-1.5 cursor-pointer disabled:opacity-40 font-mono font-bold shadow-sm"
            >
              {isExportingN8N ? <Loader2 className="w-3.5 h-3.5 animate-spin text-indigo-400" /> : <Layers className="w-3.5 h-3.5 text-indigo-400" />}
              <span>n8n JSON</span>
            </button>
            <button
              onClick={handleTriggerTestAll}
              disabled={isTesting || filteredCredentials.length === 0}
              className="bg-cyan-950/40 hover:bg-cyan-900/50 border border-cyan-800 text-cyan-300 px-3 py-1.5 rounded-lg text-xs transition inline-flex items-center gap-1 cursor-pointer disabled:opacity-40"
            >
              {isTesting ? <Loader2 className="w-3 h-3 animate-spin text-cyan-400" /> : <Play className="w-3 h-3" />}
              {isTesting ? 'Verificando...' : 'Testar Todos Filtrados'}
            </button>
            <button
              onClick={() => {
                setConfirmModal({
                  isOpen: true,
                  title: 'Limpar Banco Sieve',
                  description: 'Atenção extrema: Confirma a limpeza COMPLETA e remoção permanente de todas as credenciais cadastradas no Sieve? Esta ação não pode ser desfeita.',
                  confirmText: 'Limpar Banco Sieve',
                  cancelText: 'Cancelar',
                  isDestructive: true,
                  onConfirm: () => {
                    onClearAll();
                    setConfirmModal(prev => ({ ...prev, isOpen: false }));
                  }
                });
              }}
              disabled={credentials.length === 0}
              className="text-zinc-400 hover:text-zinc-200 border border-zinc-800 hover:bg-[#141418] px-3 py-1.5 rounded-lg text-xs transition inline-flex items-center gap-1 cursor-pointer disabled:opacity-40 font-mono"
            >
              <Trash2 className="w-3 h-3 text-zinc-500" />
              Limpar Banco Sieve
            </button>
          </div>
        </div>
      </div>

      {/* 3. DATATABLE RENDER */}
      <div className="bg-[#0E0E11] border border-zinc-800/80 rounded-xl overflow-hidden shadow-xl">
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse table-fixed">
            <thead>
              <tr className="bg-[#141418] border-b border-zinc-800/80 text-[10px] font-mono tracking-widest text-zinc-500 uppercase">
                <th className="py-4 px-3 w-10">
                  <input
                    type="checkbox"
                    checked={sortedCredentials.length > 0 && selectedIds.length === sortedCredentials.length}
                    onChange={(e) => handleSelectAll(e.target.checked)}
                    className="rounded border-zinc-800 bg-[#0A0A0B] text-cyan-500 focus:ring-cyan-500 cursor-pointer"
                  />
                </th>
                {renderSortHeader('Login', 'identity', false, 'w-[180px]')}
                {visibleColumns.password && (
                  <th className="py-4 px-3 w-[170px] font-mono text-[10px] tracking-widest text-zinc-500 uppercase font-bold select-none">
                    <div className="flex items-center gap-1.5">
                      <span>Senha</span>
                      <button
                        type="button"
                        onClick={handleToggleRevealAll}
                        disabled={isRevealingAll || sortedCredentials.length === 0}
                        title={revealedAll ? "Ocultar todas as senhas" : "Exibir todas as senhas"}
                        aria-label={revealedAll ? "Ocultar todas as senhas" : "Exibir todas as senhas"}
                        className="p-1 rounded hover:bg-zinc-800 text-zinc-400 hover:text-cyan-400 transition cursor-pointer disabled:opacity-40"
                      >
                        {isRevealingAll ? (
                          <Loader2 className="w-3.5 h-3.5 animate-spin text-cyan-400" />
                        ) : revealedAll ? (
                          <EyeOff className="w-3.5 h-3.5 text-cyan-400" />
                        ) : (
                          <Eye className="w-3.5 h-3.5 text-zinc-500 hover:text-cyan-400" />
                        )}
                      </button>
                    </div>
                  </th>
                )}
                {visibleColumns.context && renderSortHeader('Contexto', 'context', false, 'w-[110px]')}
                {visibleColumns.url && renderSortHeader('URL de Destino', 'url', false, 'w-[200px]')}
                {visibleColumns.breachDate && renderSortHeader('Data Vazamento', 'breachDate', false, 'w-[130px]')}
                {visibleColumns.source && renderSortHeader('Fonte / Origem', 'source', false, 'w-[150px]')}
                {visibleColumns.compliance && renderSortHeader('Conformidade', 'complianceStatus', true, 'w-[120px]')}
                {visibleColumns.activation && renderSortHeader('Status', 'testStatus', true, 'w-[120px]')}
              </tr>
            </thead>
            <tbody className="divide-y divide-zinc-800/40 text-xs text-zinc-300">
              {sortedCredentials.length === 0 ? (
                <tr>
                  <td colSpan={2 + Object.values(visibleColumns).filter(Boolean).length} className="py-12 text-center text-zinc-500 font-mono text-xs">
                    Nenhuma credencial catalogada atende aos filtros de pesquisa.
                  </td>
                </tr>
              ) : (
                paginatedCredentials.map(cred => {
                  const isSelected = selectedIdsSet.has(cred.id);
                  const rawPlain = revealedPasswords[cred.id] || ((cred.password && !cred.password.includes('Masked')) ? cred.password : '');
                  const isRevealed = !!revealedPasswords[cred.id] || (revealedAll && !!rawPlain);
                  const plainPassword = rawPlain || (isRevealed ? '(sem senha)' : '');
                  const matchedRules = cred.matchedRules || [];
                  const loginDisplay = (cred.username && cred.username.trim() !== '')
                    ? cred.username.trim()
                    : (cred.email || 'unknown');
                  const identityCount = frequencies.identities[getCredentialIdentityKey(cred)] || 0;
                  const irrelevantTitle = matchedRules.length > 0
                    ? `Irrelevante via regra(s):\n${matchedRules.map(r => `• ${r}`).join('\n')}`
                    : 'Marcado como irrelevante pelas regras de exclusão organizacionais';

                  return (
                    <tr 
                      key={cred.id} 
                      className={`hover:bg-[#141418]/60 transition ${isSelected ? 'bg-cyan-950/10' : ''} ${cred.isIrrelevant ? 'opacity-50 select-none bg-zinc-950/25 border-dashed border-zinc-900/40' : ''}`}
                    >
                      <td className="py-3 px-3 w-10">
                        <input
                          type="checkbox"
                          checked={isSelected}
                          onChange={(e) => handleToggleSelectRow(cred.id, e.target.checked)}
                          className="rounded border-zinc-800 bg-[#0A0A0B] text-cyan-500 focus:ring-cyan-500"
                        />
                      </td>
                      <td className="py-3 px-3 max-w-[180px] overflow-hidden">
                        <div className="flex items-center gap-1.5 min-w-0" title={loginDisplay}>
                          <span className={`font-medium text-zinc-200 truncate max-w-[120px] shrink ${cred.isIrrelevant ? 'line-through text-zinc-500' : ''}`}>
                            {loginDisplay}
                          </span>
                          <button
                            onClick={() => setViewingDetailsCred(cred)}
                            className="p-1 text-zinc-500 hover:text-cyan-400 hover:bg-zinc-800/50 rounded transition cursor-pointer shrink-0"
                            title="Visualizar ficha de vazamento completa"
                          >
                            <Info className="w-3.5 h-3.5" />
                          </button>
                          {cred.ctiNote && (
                            <button
                              onClick={() => setViewingDetailsCred(cred)}
                              className="bg-cyan-950/60 hover:bg-cyan-900/70 border border-cyan-800/80 text-cyan-300 text-[8.5px] uppercase font-mono px-1.5 py-0.5 rounded font-bold shrink-0 inline-flex items-center gap-1 cursor-pointer transition shadow-sm"
                              title={`Nota de CTI: ${cred.ctiNote}`}
                            >
                              <FileText className="w-2.5 h-2.5 text-cyan-400" />
                              CTI
                            </button>
                          )}
                          {cred.isCorporate && (
                            <span 
                              className="bg-cyan-950/40 border border-cyan-800 text-cyan-300 text-[8px] uppercase font-mono tracking-wider px-1.5 py-0.5 rounded font-black shrink-0" 
                              title="Usuário ou URL pertence ao domínio corporativo legítimo"
                            >
                              Org
                            </span>
                          )}
                          {cred.isIrrelevant && (
                            <span 
                              className="bg-amber-950/40 border border-amber-900 text-amber-500 text-[8px] uppercase font-mono tracking-wider px-1.5 py-0.5 rounded font-black shrink-0 animate-pulse cursor-help" 
                              title={irrelevantTitle}
                            >
                              IRR
                            </span>
                          )}
                          <span className={`${identityCount > 1 ? 'text-cyan-400 font-bold bg-cyan-950/40 border border-cyan-800/40 px-1 py-0.2 rounded' : 'text-zinc-600'} font-mono text-[10px] shrink-0`}>
                            ({identityCount})
                          </span>
                        </div>
                        {(cred.userAgent || cred.ipAddress || cred.infectionDate) && (
                          <div className="text-[9px] text-zinc-500 font-mono mt-0.5 space-y-0.5 leading-tight overflow-hidden">
                            {cred.ipAddress && <div className="truncate max-w-[170px]" title={`IP: ${cred.ipAddress}`}><span className="text-zinc-600 font-bold">IP:</span> <span className="text-zinc-400">{cred.ipAddress}</span></div>}
                            {cred.userAgent && <div className="truncate max-w-[170px]" title={`UA: ${cred.userAgent}`}><span className="text-zinc-600 font-bold">UA:</span> <span className="text-zinc-400">{cred.userAgent}</span></div>}
                            {cred.infectionDate && <div className="truncate max-w-[170px]" title={`Infectado: ${cred.infectionDate}`}><span className="text-zinc-600 font-bold">INF:</span> <span className="text-zinc-400">{cred.infectionDate}</span></div>}
                          </div>
                        )}
                      </td>
                      {visibleColumns.password && (
                        <td className="py-3 px-3 max-w-[170px] overflow-hidden">
                          <div className="flex items-center gap-1.5 font-mono min-w-0">
                            {isRevealed ? (
                              <span 
                                className="text-yellow-400 font-bold tracking-normal truncate max-w-[110px] shrink inline-block"
                                title={plainPassword}
                              >
                                {plainPassword}
                              </span>
                            ) : (
                              <span className="text-zinc-600 tracking-wider">••••••••</span>
                            )}
                            <span className={`${(cred.passwordCount || 0) > 1 ? 'text-cyan-400 font-bold bg-cyan-950/40 border border-cyan-800/40 px-1 py-0.5 rounded' : 'text-zinc-600'} text-[10px] shrink-0`} title="Repetições desta senha idêntica na lista">
                              ({cred.passwordCount || 0})
                            </span>
                            <button
                              onClick={() => handleRevealPassword(cred.id)}
                              disabled={revealingId === cred.id}
                              className="text-zinc-500 hover:text-zinc-300 transition shrink-0 cursor-pointer"
                              title={isRevealed ? 'Mascarar Senha' : 'Revelar Senha do Banco'}
                            >
                              {isRevealed ? <EyeOff className="w-3.5 h-3.5 text-cyan-400" /> : <Eye className="w-3.5 h-3.5" />}
                            </button>
                          </div>
                        </td>
                      )}
                      {visibleColumns.context && (
                        <td className="py-3 px-3 w-[110px] whitespace-nowrap">
                          <div className="relative inline-block">
                            <button
                              type="button"
                              onClick={(e) => {
                                e.stopPropagation();
                                setOpenContextDropdownId(openContextDropdownId === cred.id ? null : cred.id);
                              }}
                              className={`inline-flex items-center gap-1 px-2 py-0.5 rounded text-[10px] font-mono font-medium transition cursor-pointer border select-none ${
                                cred.internal === 'internal'
                                  ? 'bg-cyan-950/40 border-cyan-800 text-cyan-300 hover:bg-cyan-900/60'
                                  : cred.internal === 'external'
                                  ? 'bg-amber-950/20 border-amber-900/45 text-amber-400 hover:bg-amber-900/40'
                                  : 'bg-zinc-800/80 border-zinc-700/60 text-zinc-400 hover:bg-zinc-800 hover:text-zinc-200'
                              }`}
                              title="Clique para alterar manualmente o contexto (Interno / Externo / Indefinido)"
                            >
                              <span>
                                {cred.internal === 'internal'
                                  ? 'Interno'
                                  : cred.internal === 'external'
                                  ? 'Externo'
                                  : 'Indefinido'}
                              </span>
                              <ChevronDown className="w-2.5 h-2.5 opacity-60" />
                            </button>

                            {openContextDropdownId === cred.id && (
                              <div
                                ref={contextDropdownRef}
                                className="absolute z-50 left-0 top-full mt-1 bg-[#141418] border border-zinc-700 rounded-lg shadow-2xl py-1 min-w-[110px] font-mono text-[10px] animate-fadeIn"
                                onClick={(e) => e.stopPropagation()}
                              >
                                <button
                                  type="button"
                                  onClick={() => {
                                    handleRowContextChange(cred, 'internal');
                                    setOpenContextDropdownId(null);
                                  }}
                                  className={`w-full text-left px-2.5 py-1.5 flex items-center gap-1.5 transition cursor-pointer hover:bg-cyan-950/50 ${
                                    cred.internal === 'internal' ? 'text-cyan-300 font-bold bg-cyan-950/30' : 'text-zinc-300'
                                  }`}
                                >
                                  <span className="w-2 h-2 rounded-full bg-cyan-400 shrink-0" />
                                  <span>Interno</span>
                                </button>
                                <button
                                  type="button"
                                  onClick={() => {
                                    handleRowContextChange(cred, 'external');
                                    setOpenContextDropdownId(null);
                                  }}
                                  className={`w-full text-left px-2.5 py-1.5 flex items-center gap-1.5 transition cursor-pointer hover:bg-amber-950/50 ${
                                    cred.internal === 'external' ? 'text-amber-300 font-bold bg-amber-950/30' : 'text-zinc-300'
                                  }`}
                                >
                                  <span className="w-2 h-2 rounded-full bg-amber-400 shrink-0" />
                                  <span>Externo</span>
                                </button>
                                <button
                                  type="button"
                                  onClick={() => {
                                    handleRowContextChange(cred, '');
                                    setOpenContextDropdownId(null);
                                  }}
                                  className={`w-full text-left px-2.5 py-1.5 flex items-center gap-1.5 transition cursor-pointer hover:bg-zinc-800 border-t border-zinc-800/80 ${
                                    !cred.internal ? 'text-zinc-200 font-bold bg-zinc-800/40' : 'text-zinc-400'
                                  }`}
                                >
                                  <span className="w-2 h-2 rounded-full bg-zinc-600 shrink-0" />
                                  <span>Indefinido</span>
                                </button>
                              </div>
                            )}
                          </div>
                        </td>
                      )}
                      {visibleColumns.url && (
                        <td className="py-3 px-3 max-w-[200px] overflow-hidden">
                          {cred.url ? (
                            <div className="flex items-center gap-1.5 min-w-0">
                              <div 
                                className="text-zinc-400 truncate max-w-[150px] font-mono text-[11px] shrink" 
                                title={cred.url}
                              >
                                {cred.url.replace(/^https?:\/\//, '')}
                              </div>
                              <span className={`${(frequencies.destinations[cred.url] || 0) > 1 ? 'text-cyan-400 font-bold bg-cyan-950/40 border border-cyan-800/40 px-1 py-0.5 rounded' : 'text-zinc-600'} font-mono text-[10px] shrink-0`}>
                                ({frequencies.destinations[cred.url] || 0})
                              </span>
                            </div>
                          ) : (
                            <span className="text-zinc-600 font-mono">-</span>
                          )}
                        </td>
                      )}
                      {visibleColumns.breachDate && (
                        <td className="py-3 px-3 w-[130px] font-mono text-[11px] text-zinc-400 whitespace-nowrap">
                          {cred.breachDate ? (
                            <div className="flex items-center gap-1.5 min-w-0">
                              <span className="text-cyan-400/90 truncate max-w-[90px] inline-block" title={cred.breachDate}>{cred.breachDate}</span>
                              <span className={`${(frequencies.breachDates[cred.breachDate] || 0) > 1 ? 'text-cyan-400 font-bold bg-cyan-950/40 border border-cyan-800/40 px-1 py-0.5 rounded' : 'text-zinc-600'} text-[10px] shrink-0`}>
                                ({frequencies.breachDates[cred.breachDate] || 0})
                              </span>
                            </div>
                          ) : (
                            <span className="text-zinc-600">-</span>
                          )}
                        </td>
                      )}
                      {visibleColumns.source && (
                        <td className="py-3 px-3 max-w-[150px] overflow-hidden">
                          <div className="flex items-center gap-1.5 min-w-0">
                            {cred.source ? (
                              <>
                                <span 
                                  className="bg-[#141418] text-zinc-400 border border-zinc-800/80 px-2 py-0.5 rounded text-[10px] font-mono truncate max-w-[100px] shrink inline-block"
                                  title={cred.source}
                                >
                                  {cred.source}
                                </span>
                                <span className={`${(frequencies.sourcesMap[cred.source] || 0) > 1 ? 'text-cyan-400 font-bold bg-cyan-950/40 border border-cyan-800/40 px-1 py-0.5 rounded' : 'text-zinc-600'} font-mono text-[10px] shrink-0`}>
                                  ({frequencies.sourcesMap[cred.source] || 0})
                                </span>
                              </>
                            ) : (
                              <span className="text-zinc-600 font-mono text-[10px]">-</span>
                            )}
                          </div>
                        </td>
                      )}
                      {visibleColumns.compliance && (
                        <td className="py-3 px-4 text-center">
                          {cred.complianceStatus === 'compliant' ? (
                            <span className="inline-flex items-center gap-1 bg-emerald-950/30 border border-emerald-900/50 text-emerald-400 px-2.5 py-0.5 rounded-full text-[10px] font-medium">
                              <ShieldCheck className="w-3 h-3" />
                              Segura
                            </span>
                          ) : (
                            <span 
                              className="inline-flex items-center gap-1 bg-rose-950/30 border border-rose-900/55 text-rose-400 px-2.5 py-0.5 rounded-full text-[10px] font-medium hover:bg-rose-900/50 cursor-help"
                              title={`Regras violadas: ${(cred.failedRules || []).join(', ')}`}
                            >
                              <ShieldAlert className="w-3 h-3" />
                              ALERTA
                            </span>
                          )}
                        </td>
                      )}
                      {visibleColumns.activation && (
                        <td className="py-3 px-4 text-center whitespace-nowrap">
                          <div className="flex items-center justify-center gap-1.5">
                            {cred.isReset ? (
                              <span 
                                className="inline-flex items-center gap-1 bg-amber-950/30 border border-amber-900/60 text-amber-400 px-2 py-0.5 rounded text-[10px] font-mono uppercase font-black cursor-help shadow-[0_0_8px_rgba(245,158,11,0.15)]"
                                title={`Reset de senha forçado com sucesso em: ${cred.resetAt ? new Date(cred.resetAt).toLocaleString() : 'Instante registrado'}`}
                              >
                                <KeyRound className="w-3 h-3 text-amber-400" />
                                Senha Alterada
                              </span>
                            ) : (
                              <>
                                {cred.testStatus === 'untested' && (
                                  <span className="inline-flex items-center gap-1 bg-[#141418] border border-zinc-800/60 text-zinc-500 px-2 py-0.5 rounded text-[10px] font-mono">
                                    <HelpCircle className="w-3 h-3" />
                                    não verificada
                                  </span>
                                )}
                                {cred.testStatus === 'valid' && (
                                  <span className="inline-flex items-center gap-1 bg-emerald-950/30 border border-emerald-900 text-emerald-400 px-2 py-0.5 rounded text-[10px] font-mono shadow-[0_0_8px_rgba(16,185,129,0.15)]">
                                    <CheckCircle className="w-3 h-3" />
                                    VÁLIDA (Ativa)
                                  </span>
                                )}
                                {cred.testStatus === 'invalid' && (
                                  <span className="inline-flex items-center gap-1 bg-[#0A0A0B] border border-zinc-800 text-zinc-500 px-2 py-0.5 rounded text-[10px] font-mono">
                                    <XCircle className="w-3 h-3" />
                                    Inativa
                                  </span>
                                )}
                                {cred.testStatus === 'error' && (
                                  <button
                                    onClick={() => inspectResponsePayload(cred)}
                                    className="inline-flex items-center gap-1 bg-amber-950/40 hover:bg-amber-900/20 border border-amber-900/60 text-amber-500 px-2 py-0.5 rounded text-[10px] font-mono transition cursor-pointer font-bold"
                                    title="Clique para ver log de erro"
                                  >
                                    <Terminal className="w-3 h-3" />
                                    Falha API 
                                    <ChevronRight className="w-2.5 h-2.5" />
                                  </button>
                                )}

                                {resetApiConfig && resetApiConfig.enabled && onResetSelected && (
                                  <button
                                    onClick={(e) => {
                                      e.stopPropagation();
                                      setConfirmModal({
                                        isOpen: true,
                                        title: 'Reset Remoto de Senha',
                                        description: `Atenção: Confirma a solicitação de reset remota de senha para "${cred.email || cred.username}" no Active Directory corporativo?`,
                                        confirmText: 'Resetar Senha',
                                        cancelText: 'Cancelar',
                                        isDestructive: true,
                                        onConfirm: () => {
                                          onResetSelected([cred.id]);
                                          setConfirmModal(prev => ({ ...prev, isOpen: false }));
                                        }
                                      });
                                    }}
                                    disabled={isTesting}
                                    className="p-1 hover:bg-amber-950/40 bg-[#0A0A0B] border border-zinc-800 hover:border-amber-900/50 text-zinc-500 hover:text-amber-400 rounded transition shrink-0 cursor-pointer"
                                    title="Efetuar Reset de Senha Remoto"
                                  >
                                    <KeyRound className="w-3.5 h-3.5" />
                                  </button>
                                )}
                              </>
                            )}
                          </div>
                        </td>
                      )}
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>

        {/* PAGINATION FOOTER CONTROL BAR */}
        {(sortedCredentials.length > 0 || (serverTotal !== undefined && serverTotal > 0)) && (
          <div className="border-t border-zinc-800/60 bg-[#101014] px-4 py-3.5 flex flex-col gap-3 font-mono text-[11px] text-zinc-400">
            {onServerQueryChange && serverTotal !== undefined && (serverTotal > serverPageSize || serverPage > 1) && (
              <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 pb-2.5 border-b border-zinc-800/50 text-[10px]">
                <div className="flex items-center gap-2 flex-wrap">
                  <span className="px-2 py-0.5 rounded bg-cyan-950/40 border border-cyan-800/60 text-cyan-300 font-bold uppercase tracking-wider">
                    Paginação Server-Side
                  </span>
                  <span className="text-zinc-400">
                    Lote <b className="text-white">{serverPage}</b> de{' '}
                    <b className="text-white">{Math.max(1, Math.ceil(serverTotal / serverPageSize))}</b> ·{' '}
                    <b className="text-cyan-400">{serverTotal.toLocaleString('pt-BR')}</b> credenciais no servidor
                  </span>
                  {isLoadingServerPage && (
                    <span className="inline-flex items-center gap-1 text-cyan-400">
                      <Loader2 className="w-3 h-3 animate-spin" />
                      Carregando lote...
                    </span>
                  )}
                </div>
                <div className="flex items-center gap-1.5 shrink-0">
                  <button
                    type="button"
                    disabled={serverPage <= 1 || isLoadingServerPage}
                    onClick={() => {
                      setCurrentPage(1);
                      onServerQueryChange({
                        page: Math.max(1, serverPage - 1),
                        limit: serverPageSize,
                        search,
                        source: selectedSource,
                        status: selectedStatus,
                        compliance: selectedCompliance,
                      });
                    }}
                    className="px-2.5 py-1 bg-[#141418] border border-zinc-800 text-zinc-300 hover:text-white rounded disabled:opacity-25 hover:border-cyan-700 transition cursor-pointer font-bold"
                  >
                    ← Lote Anterior
                  </button>
                  <button
                    type="button"
                    disabled={serverPage >= Math.max(1, Math.ceil(serverTotal / serverPageSize)) || isLoadingServerPage}
                    onClick={() => {
                      setCurrentPage(1);
                      onServerQueryChange({
                        page: serverPage + 1,
                        limit: serverPageSize,
                        search,
                        source: selectedSource,
                        status: selectedStatus,
                        compliance: selectedCompliance,
                      });
                    }}
                    className="px-2.5 py-1 bg-[#141418] border border-zinc-800 text-zinc-300 hover:text-white rounded disabled:opacity-25 hover:border-cyan-700 transition cursor-pointer font-bold"
                  >
                    Próximo Lote →
                  </button>
                </div>
              </div>
            )}

            <div className="flex flex-col sm:flex-row items-center justify-between gap-4">
              <div className="flex items-center gap-1.5 flex-wrap">
                <span className="text-zinc-500">Exibindo</span>
                <span className="text-white font-bold select-all">
                  {totalItems === 0 ? '0-0' : `${Math.min((safePage - 1) * itemsPerPage + 1, totalItems)}-${Math.min(safePage * itemsPerPage, totalItems)}`}
                </span>
                <span className="text-zinc-500">de</span>
                <span className="text-cyan-400 font-bold select-all">{totalItems}</span>
                <span className="text-zinc-500">credenciais encontradas</span>
              </div>

              <div className="flex flex-col sm:flex-row items-center gap-4">
                {/* Items Per Page Selector */}
                <div className="flex items-center gap-2 shrink-0">
                  <span className="text-zinc-500">Por página:</span>
                  <select
                    value={itemsPerPage}
                    onChange={(e) => {
                      setItemsPerPage(Number(e.target.value));
                      setCurrentPage(1);
                    }}
                    aria-label="Credenciais por página"
                    className="bg-[#0A0A0B] border border-zinc-800 hover:border-zinc-800 text-[11px] text-zinc-300 rounded px-2.5 py-1 focus:outline-none focus:border-cyan-500 cursor-pointer text-center"
                  >
                    <option value={50}>50</option>
                    <option value={100}>100</option>
                    <option value={200}>200</option>
                    <option value={500}>500</option>
                    <option value={1000}>1000</option>
                  </select>
                </div>

                {/* Navigation Actions */}
                <div className="flex items-center gap-1.5 shrink-0">
                  <button
                    type="button"
                    disabled={safePage === 1}
                    onClick={() => setCurrentPage(1)}
                    className="px-2 py-1 bg-[#141418] border border-zinc-800 text-zinc-400 hover:text-white rounded disabled:opacity-20 hover:border-zinc-700 transition cursor-pointer select-none font-bold"
                    title="Primeira Página"
                  >
                    &lt;&lt;
                  </button>
                  <button
                    type="button"
                    disabled={safePage === 1}
                    onClick={() => setCurrentPage(prev => Math.max(prev - 1, 1))}
                    className="px-2.5 py-1 bg-[#141418] border border-zinc-800 text-zinc-400 hover:text-white rounded disabled:opacity-20 hover:border-zinc-700 transition cursor-pointer select-none font-extrabold"
                    title="Página Anterior"
                  >
                    Anterior
                  </button>

                  <div className="px-3 py-1 bg-cyan-950/25 border border-cyan-900/50 text-cyan-400 rounded font-bold shrink-0">
                    {safePage} / {totalPages}
                  </div>

                  <button
                    type="button"
                    disabled={safePage === totalPages}
                    onClick={() => setCurrentPage(prev => Math.min(prev + 1, totalPages))}
                    className="px-2.5 py-1 bg-[#141418] border border-zinc-800 text-zinc-400 hover:text-white rounded disabled:opacity-20 hover:border-zinc-700 transition cursor-pointer select-none font-extrabold"
                    title="Próxima Página"
                  >
                    Próxima
                  </button>
                  <button
                    type="button"
                    disabled={safePage === totalPages}
                    onClick={() => setCurrentPage(totalPages)}
                    className="px-2 py-1 bg-[#141418] border border-zinc-800 text-zinc-400 hover:text-white rounded disabled:opacity-20 hover:border-zinc-700 transition cursor-pointer select-none font-bold"
                    title="Última Página"
                  >
                    &gt;&gt;
                  </button>
                </div>
              </div>
            </div>
          </div>
        )}
      </div>

      {/* 4. SERVER TERMINAL LOGS DRAWER PANEL */}
      {inspectingResponse && inspectingCredential && (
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
                onClick={() => { setInspectingResponse(null); setInspectingCredential(null); }}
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
      )}

      {/* 5. PORTABLE CUSTOM CONFIRMATION OVERLAY MODAL */}
      {confirmModal.isOpen && (
        <div id="confirm-dialog-overlay" className="fixed inset-0 bg-black/85 z-[100] flex items-center justify-center p-4 backdrop-blur-sm">
          <motion.div 
            role="dialog"
            aria-modal="true"
            aria-label={confirmModal.title || "Diálogo de Confirmação"}
            initial={{ opacity: 0, scale: 0.95 }}
            animate={{ opacity: 1, scale: 1 }}
            className="w-full max-w-md bg-[#0E0E11] border border-zinc-800/80 rounded-xl shadow-2xl p-6 relative overflow-hidden"
          >
            {/* Ambient indicator */}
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
                onClick={() => setConfirmModal(prev => ({ ...prev, isOpen: false }))}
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
      )}

      {/* 6. CREDENTIAL LEAK METADATA SPECIFICATION MODAL */}
      {viewingDetailsCred && (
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
                onClick={() => setViewingDetailsCred(null)}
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
                    onChange={(e) => setCtiNoteInput(e.target.value)}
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
                      onClick={handleSaveCtiNote}
                      disabled={isSavingCtiNote || ctiNoteInput === (viewingDetailsCred.ctiNote || '')}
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
                <span className="font-mono text-zinc-900 dark:text-zinc-100 break-all text-sm font-bold">{viewingDetailsCred.email || "-"}</span>
              </div>

              <div className="bg-zinc-50 dark:bg-[#121216] border border-zinc-200 dark:border-zinc-800/50 p-3 rounded-lg space-y-1 shadow-sm">
                <span className="text-[10px] text-zinc-500 dark:text-zinc-400 font-mono block uppercase">Usuário / Login</span>
                <span className="font-mono text-zinc-900 dark:text-zinc-100 break-all text-sm">{viewingDetailsCred.username || "-"}</span>
              </div>

              <div className="bg-zinc-50 dark:bg-[#121216] border border-zinc-200 dark:border-zinc-800/50 p-3 rounded-lg space-y-1 shadow-sm">
                <span className="text-[10px] text-zinc-500 dark:text-zinc-400 font-mono block uppercase">Senha</span>
                <div className="flex items-center justify-between gap-2">
                  <span className="font-mono text-amber-600 dark:text-yellow-400 break-all text-sm font-bold">
                    {revealedPasswords[viewingDetailsCred.id]
                      ? revealedPasswords[viewingDetailsCred.id]
                      : '••••••••'}
                  </span>
                  <button
                    type="button"
                    onClick={() => handleRevealPassword(viewingDetailsCred.id)}
                    disabled={revealingId === viewingDetailsCred.id}
                    aria-label={revealedPasswords[viewingDetailsCred.id] ? 'Ocultar senha' : 'Revelar senha'}
                    className="p-1 text-zinc-500 hover:text-zinc-200 transition cursor-pointer shrink-0"
                    title={revealedPasswords[viewingDetailsCred.id] ? 'Mascarar Senha' : 'Revelar Senha do Banco'}
                  >
                    {revealedPasswords[viewingDetailsCred.id]
                      ? <EyeOff className="w-3.5 h-3.5 text-cyan-400" />
                      : <Eye className="w-3.5 h-3.5" />}
                  </button>
                </div>
              </div>

              <div className="bg-zinc-50 dark:bg-[#121216] border border-zinc-200 dark:border-zinc-800/50 p-3 rounded-lg space-y-1 shadow-sm">
                <span className="text-[10px] text-zinc-500 dark:text-zinc-400 font-mono block uppercase">Hash de Senha (MD5/SHA/etc)</span>
                <span className="font-mono text-zinc-800 dark:text-zinc-300 break-all">{viewingDetailsCred.passwordHash || "-"}</span>
              </div>

              <div className="bg-zinc-50 dark:bg-[#121216] border border-zinc-200 dark:border-zinc-800/50 p-3 rounded-lg space-y-1 shadow-sm">
                <span className="text-[10px] text-zinc-500 dark:text-zinc-400 font-mono block uppercase">Domínio de E-mail</span>
                <span className="font-mono text-zinc-800 dark:text-zinc-300 break-all">{viewingDetailsCred.mailDomain || "-"}</span>
              </div>

              {/* Personal Info */}
              <div className="bg-zinc-50 dark:bg-[#121216] border border-zinc-200 dark:border-zinc-800/50 p-3 rounded-lg space-y-1 shadow-sm">
                <span className="text-[10px] text-zinc-500 dark:text-zinc-400 font-mono block uppercase">Nome Completo</span>
                <span className="font-sans text-zinc-900 dark:text-zinc-100 font-bold block">{viewingDetailsCred.name || "-"}</span>
              </div>

              <div className="bg-zinc-50 dark:bg-[#121216] border border-zinc-200 dark:border-zinc-800/50 p-3 rounded-lg space-y-1 shadow-sm">
                <span className="text-[10px] text-zinc-500 dark:text-zinc-400 font-mono block uppercase">CPF</span>
                <span className="font-mono text-zinc-900 dark:text-zinc-100 font-bold">{viewingDetailsCred.cpf || "-"}</span>
              </div>

              <div className="bg-zinc-50 dark:bg-[#121216] border border-zinc-200 dark:border-zinc-800/50 p-3 rounded-lg space-y-1 shadow-sm">
                <span className="text-[10px] text-zinc-500 dark:text-zinc-400 font-mono block uppercase">CNPJ</span>
                <span className="font-mono text-zinc-800 dark:text-zinc-200">{viewingDetailsCred.cnpj || "-"}</span>
              </div>

              <div className="bg-zinc-50 dark:bg-[#121216] border border-zinc-200 dark:border-zinc-800/50 p-3 rounded-lg space-y-1 shadow-sm">
                <span className="text-[10px] text-zinc-500 dark:text-zinc-400 font-mono block uppercase">RG</span>
                <span className="font-mono text-zinc-800 dark:text-zinc-300">{viewingDetailsCred.rg || "-"}</span>
              </div>

              <div className="bg-zinc-50 dark:bg-[#121216] border border-zinc-200 dark:border-zinc-800/50 p-3 rounded-lg space-y-1 shadow-sm">
                <span className="text-[10px] text-zinc-500 dark:text-zinc-400 font-mono block uppercase">RG ou Inscrição Estadual</span>
                <span className="font-mono text-zinc-800 dark:text-zinc-300">{viewingDetailsCred.rgOrIe || "-"}</span>
              </div>

              <div className="bg-zinc-50 dark:bg-[#121216] border border-zinc-200 dark:border-zinc-800/50 p-3 rounded-lg space-y-1 shadow-sm">
                <span className="text-[10px] text-zinc-500 dark:text-zinc-400 font-mono block uppercase">Gênero</span>
                <span className="font-sans text-zinc-800 dark:text-zinc-300 capitalize">{viewingDetailsCred.gender || "-"}</span>
              </div>

              <div className="bg-zinc-50 dark:bg-[#121216] border border-zinc-200 dark:border-zinc-800/50 p-3 rounded-lg space-y-1 shadow-sm">
                <span className="text-[10px] text-zinc-500 dark:text-zinc-400 font-mono block uppercase">Nome da Mãe</span>
                <span className="font-sans text-zinc-800 dark:text-zinc-300">{viewingDetailsCred.motherName || "-"}</span>
              </div>

              <div className="bg-zinc-50 dark:bg-[#121216] border border-zinc-200 dark:border-zinc-800/50 p-3 rounded-lg space-y-1 shadow-sm">
                <span className="text-[10px] text-zinc-500 dark:text-zinc-400 font-mono block uppercase">Telefone / Contato</span>
                <span className="font-mono text-zinc-900 dark:text-zinc-200">{viewingDetailsCred.phone || "-"}</span>
              </div>

              <div className="bg-zinc-50 dark:bg-[#121216] border border-zinc-200 dark:border-zinc-800/50 p-3 rounded-lg space-y-1 md:col-span-2 shadow-sm">
                <span className="text-[10px] text-zinc-500 dark:text-zinc-400 font-mono block uppercase">Endereço Cadastrado</span>
                <span className="font-sans text-zinc-700 dark:text-zinc-300">{viewingDetailsCred.address || "-"}</span>
              </div>

              {/* Professional Context */}
              <div className="bg-zinc-50 dark:bg-[#121216] border border-zinc-200 dark:border-zinc-800/50 p-3 rounded-lg space-y-1 shadow-sm">
                <span className="text-[10px] text-zinc-500 dark:text-zinc-400 font-mono block uppercase">Cargo / Ocupação</span>
                <span className="font-sans text-zinc-800 dark:text-zinc-300">{viewingDetailsCred.occupation || "-"}</span>
              </div>

              <div className="bg-zinc-50 dark:bg-[#121216] border border-zinc-200 dark:border-zinc-800/50 p-3 rounded-lg space-y-1 shadow-sm">
                <span className="text-[10px] text-zinc-500 dark:text-zinc-400 font-mono block uppercase">Empresa Vinculada</span>
                <span className="font-sans text-zinc-900 dark:text-zinc-200 font-bold">{viewingDetailsCred.companyName || "-"}</span>
              </div>

              <div className="bg-zinc-50 dark:bg-[#121216] border border-zinc-200 dark:border-zinc-800/50 p-3 rounded-lg space-y-1.5 shadow-sm">
                <span className="text-[10px] text-zinc-500 dark:text-zinc-400 font-mono block uppercase">Classificação de Contexto</span>
                <div className="flex items-center gap-1.5 pt-0.5">
                  <button
                    type="button"
                    onClick={() => handleRowContextChange(viewingDetailsCred, 'internal')}
                    className={`px-2.5 py-1 rounded text-[10px] font-mono font-medium transition cursor-pointer border ${
                      viewingDetailsCred.internal === 'internal'
                        ? 'bg-cyan-950/60 border-cyan-700 text-cyan-300 ring-1 ring-cyan-500/50 font-bold'
                        : 'bg-zinc-800/60 border-zinc-700/60 text-zinc-400 hover:text-zinc-200 hover:bg-zinc-800'
                    }`}
                  >
                    Interno
                  </button>
                  <button
                    type="button"
                    onClick={() => handleRowContextChange(viewingDetailsCred, 'external')}
                    className={`px-2.5 py-1 rounded text-[10px] font-mono font-medium transition cursor-pointer border ${
                      viewingDetailsCred.internal === 'external'
                        ? 'bg-amber-950/60 border-amber-700 text-amber-300 ring-1 ring-amber-500/50 font-bold'
                        : 'bg-zinc-800/60 border-zinc-700/60 text-zinc-400 hover:text-zinc-200 hover:bg-zinc-800'
                    }`}
                  >
                    Externo
                  </button>
                  <button
                    type="button"
                    onClick={() => handleRowContextChange(viewingDetailsCred, '')}
                    className={`px-2.5 py-1 rounded text-[10px] font-mono font-medium transition cursor-pointer border ${
                      !viewingDetailsCred.internal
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
                <span className="font-mono text-zinc-800 dark:text-zinc-200">{viewingDetailsCred.ipAddress || "-"}</span>
              </div>

              <div className="bg-zinc-50 dark:bg-[#121216] border border-zinc-200 dark:border-zinc-800/50 p-3 rounded-lg space-y-1 shadow-sm">
                <span className="text-[10px] text-zinc-500 dark:text-zinc-400 font-mono block uppercase">Nome do Host (Machine Name)</span>
                <span className="font-mono text-zinc-800 dark:text-zinc-300 break-all">{viewingDetailsCred.hostname || "-"}</span>
              </div>

              <div className="bg-zinc-50 dark:bg-[#121216] border border-zinc-200 dark:border-zinc-800/50 p-3 rounded-lg space-y-1 shadow-sm">
                <span className="text-[10px] text-zinc-500 dark:text-zinc-400 font-mono block uppercase">Data de Infecção</span>
                <span className="font-mono text-zinc-800 dark:text-zinc-300">{viewingDetailsCred.infectionDate || "-"}</span>
              </div>

              <div className="bg-zinc-50 dark:bg-[#121216] border border-zinc-200 dark:border-zinc-800/50 p-3 rounded-lg space-y-1 shadow-sm">
                <span className="text-[10px] text-zinc-500 dark:text-zinc-400 font-mono block uppercase">Família do Malware (Stealer)</span>
                <span className="font-mono text-rose-700 dark:text-rose-400 uppercase font-black bg-rose-100 dark:bg-rose-950/20 border border-rose-300 dark:border-rose-900/40 px-1.5 py-0.5 rounded text-[10.5px] inline-block mt-0.5">
                  {viewingDetailsCred.stealerFamily || "-"}
                </span>
              </div>

              <div className="bg-zinc-50 dark:bg-[#121216] border border-zinc-200 dark:border-zinc-800/50 p-3 rounded-lg space-y-1 shadow-sm">
                <span className="text-[10px] text-zinc-500 dark:text-zinc-400 font-mono block uppercase">Hardware ID (HWID)</span>
                <span className="font-mono text-zinc-700 dark:text-zinc-400 break-all text-[11px]">{viewingDetailsCred.hardwareId || "-"}</span>
              </div>

              <div className="bg-zinc-50 dark:bg-[#121216] border border-zinc-200 dark:border-zinc-800/50 p-3 rounded-lg space-y-1 shadow-sm">
                <span className="text-[10px] text-zinc-500 dark:text-zinc-400 font-mono block uppercase">Nome do Pacote (Package OS)</span>
                <span className="font-mono text-zinc-700 dark:text-zinc-300 break-all">{viewingDetailsCred.packageName || "-"}</span>
              </div>

              <div className="bg-zinc-50 dark:bg-[#121216] border border-zinc-200 dark:border-zinc-800/50 p-3 rounded-lg space-y-1 md:col-span-2 shadow-sm">
                <span className="text-[10px] text-zinc-500 dark:text-zinc-400 font-mono block uppercase">Caminho de Instalação do Malware</span>
                <span className="font-mono text-zinc-700 dark:text-zinc-400 break-all text-[11px] block">{viewingDetailsCred.malwareInstallationPath || "-"}</span>
              </div>

              {/* Target / Destination */}
              <div className="bg-zinc-50 dark:bg-[#121216] border border-zinc-200 dark:border-zinc-800/50 p-3 rounded-lg space-y-1 md:col-span-3 shadow-sm">
                <span className="text-[10px] text-zinc-500 dark:text-zinc-400 font-mono block uppercase">Endereço de Destino / URL Alvo</span>
                <span className="font-mono text-zinc-800 dark:text-zinc-300 break-all text-sm block">{viewingDetailsCred.url || "-"}</span>
              </div>

              {/* Metadata log info */}
              <div className="bg-zinc-50 dark:bg-[#121216] border border-zinc-200 dark:border-zinc-800/50 p-3 rounded-lg space-y-1 shadow-sm">
                <span className="text-[10px] text-zinc-500 dark:text-zinc-400 font-mono block uppercase">Fonte / Origem do Vazamento</span>
                <span className="font-sans text-zinc-800 dark:text-zinc-300 block">{viewingDetailsCred.source || "-"}</span>
              </div>

              <div className="bg-zinc-50 dark:bg-[#121216] border border-zinc-200 dark:border-zinc-800/50 p-3 rounded-lg space-y-1 shadow-sm">
                <span className="text-[10px] text-zinc-500 dark:text-zinc-400 font-mono block uppercase">Data Registrada do Vazamento</span>
                <span className="font-mono text-zinc-800 dark:text-zinc-300 block">{viewingDetailsCred.breachDate || "-"}</span>
              </div>

              <div className="bg-zinc-50 dark:bg-[#121216] border border-zinc-200 dark:border-zinc-800/50 p-3 rounded-lg space-y-1 shadow-sm">
                <span className="text-[10px] text-zinc-500 dark:text-zinc-400 font-mono block uppercase">Status de Testagem</span>
                <span className="font-mono text-zinc-800 dark:text-zinc-300 capitalize block">{viewingDetailsCred.testStatus || "Não verificado"}</span>
              </div>

              {/* Related collections */}
              <div className="bg-zinc-50 dark:bg-[#121216] border border-zinc-200 dark:border-zinc-800/50 p-3 rounded-lg space-y-1 md:col-span-3 shadow-sm">
                <span className="text-[10px] text-zinc-500 dark:text-zinc-400 font-mono block uppercase">E-mails Correlacionados na Entrada</span>
                <span className="font-mono text-zinc-700 dark:text-zinc-300 block break-words max-h-24 overflow-y-auto">{viewingDetailsCred.entryEmails || "-"}</span>
              </div>

              <div className="bg-zinc-50 dark:bg-[#121216] border border-zinc-200 dark:border-zinc-800/50 p-3 rounded-lg space-y-1 md:col-span-3 shadow-sm">
                <span className="text-[10px] text-zinc-500 dark:text-zinc-400 font-mono block uppercase">Telefones Correlacionados na Entrada</span>
                <span className="font-mono text-zinc-700 dark:text-zinc-300 block break-words max-h-24 overflow-y-auto">{viewingDetailsCred.entryPhones || "-"}</span>
              </div>

              <div className="bg-zinc-50 dark:bg-[#121216] border border-zinc-200 dark:border-zinc-800/50 p-3 rounded-lg space-y-1 md:col-span-3 shadow-sm">
                <span className="text-[10px] text-zinc-500 dark:text-zinc-400 font-mono block uppercase">User Agent (Browser fingerprint)</span>
                <span className="font-mono text-zinc-700 dark:text-zinc-400 block break-all text-[11px]">{viewingDetailsCred.userAgent || "-"}</span>
              </div>

            </div>

            <p className="text-[10.5px] text-zinc-500 dark:text-zinc-400 italic mt-4 border-t border-zinc-200 dark:border-zinc-900/80 pt-3">
              Ficha cadastral completa e unificada gerada conforme estrutura de colunas mapeada na importação do Sieve.
            </p>
          </motion.div>
        </div>
      )}

    </div>
  );
}
