import { ComplianceRule, Credential, DashboardStats } from '../types';
import { belongsToOrganization, getSystemHostname } from './complianceEngine';
import { getBaseDomain } from './getBaseDomain';
import { resolveStealerFamily } from './stealerInference';

const MONTH_NAMES_FULL = [
  'Janeiro', 'Fevereiro', 'Março', 'Abril', 'Maio', 'Junho',
  'Julho', 'Agosto', 'Setembro', 'Outubro', 'Novembro', 'Dezembro',
];

const MONTH_NAMES_SHORT = [
  'Jan', 'Fev', 'Mar', 'Abr', 'Mai', 'Jun',
  'Jul', 'Ago', 'Set', 'Out', 'Nov', 'Dez',
];

function incMap(map: Map<string, number>, key: string): void {
  map.set(key, (map.get(key) ?? 0) + 1);
}

function getTopList(map: Map<string, number>, limit: number = 5): { name: string; count: number }[] {
  return Array.from(map.entries())
    .map(([name, count]) => ({ name, count }))
    .sort((a, b) => b.count - a.count)
    .slice(0, limit);
}

/**
 * Extracts a normalized YYYY-MM month key from a credential's breachDate or uploadedAt.
 * Handles YYYY-MM-DD, YYYY-M-DD, DD/MM/YYYY, and MM/YYYY consistently.
 */
export function extractCredentialMonthKey(
  cred: Partial<Pick<Credential, 'breachDate' | 'uploadedAt'>>
): string | null {
  const rawDate = (cred.breachDate || (cred.uploadedAt ? cred.uploadedAt.split('T')[0] : '') || '').trim();
  if (!rawDate) return null;

  if (rawDate.includes('-')) {
    const parts = rawDate.split('-');
    if (parts.length >= 2) {
      const year = parts[0].trim();
      const monthNum = parseInt(parts[1], 10);
      if (year.length === 4 && monthNum >= 1 && monthNum <= 12) {
        return `${year}-${String(monthNum).padStart(2, '0')}`;
      }
    }
  } else if (rawDate.includes('/')) {
    const parts = rawDate.split('/');
    if (parts.length === 3) {
      const monthNum = parseInt(parts[1], 10);
      const year = parts[2].trim();
      if (year.length === 4 && monthNum >= 1 && monthNum <= 12) {
        return `${year}-${String(monthNum).padStart(2, '0')}`;
      }
    } else if (parts.length === 2) {
      const monthNum = parseInt(parts[0], 10);
      const year = parts[1].trim();
      if (year.length === 4 && monthNum >= 1 && monthNum <= 12) {
        return `${year}-${String(monthNum).padStart(2, '0')}`;
      }
    }
  }

  return null;
}

/**
 * Unified, prototype-pollution-safe dashboard statistics calculator shared by
 * server.ts, offlineStorage.ts, and Dashboard.tsx month zoom.
 */
export function calculateDashboardStats(
  credentials: readonly Partial<Credential>[],
  rules: readonly ComplianceRule[] = [],
  domains: readonly string[] = []
): DashboardStats {
  const totalCount = credentials.length;
  let untestedCount = 0;
  let validCount = 0;
  let invalidCount = 0;
  let errorCount = 0;
  let compliantCount = 0;
  let nonCompliantCount = 0;
  let internalCount = 0;
  let externalCount = 0;
  let corporateCount = 0;
  let resetCount = 0;
  let ctiNotesCount = 0;
  let piiExposedCount = 0;

  const sourceMap = new Map<string, number>();
  const userFrequency = new Map<string, number>();
  const colabFrequency = new Map<string, number>();
  const clienteFrequency = new Map<string, number>();
  const pwdFrequency = new Map<string, number>();
  const domainFrequency = new Map<string, number>();
  const systemFrequency = new Map<string, number>();
  const stealerFrequency = new Map<string, number>();
  const endpointFrequency = new Map<string, number>();
  const dateMap = new Map<string, number>();
  const monthMap = new Map<string, number>();
  const monthYearMap = new Map<string, { count: number; key: string }>();
  const yearMap = new Map<string, number>();
  const monthlyTimelineMap = new Map<string, number>();
  const uniqueUsersSet = new Set<string>();
  const identityDates = new Map<string, { min: string; max: string }>();

  // Only active (enabled !== false) rules participate in broken rules stats
  const disabledRuleSet = new Set<string>();
  const ruleNameToId = new Map<string, string>();
  const brokenRulesMap = new Map<string, { name: string; count: number }>();
  for (const r of rules || []) {
    if (!r) continue;
    if (r.enabled === false) {
      if (r.name) disabledRuleSet.add(r.name.trim().toLowerCase());
      if (r.id) disabledRuleSet.add(r.id.trim().toLowerCase());
      continue;
    }
    brokenRulesMap.set(r.id, { name: r.name, count: 0 });
    ruleNameToId.set(r.name, r.id);
  }

  const normalizedOrgDomains = (domains || [])
    .map((d) => String(d || '').trim().toLowerCase())
    .filter(Boolean);

  for (let i = 0; i < credentials.length; i++) {
    const c = credentials[i];
    if (!c) continue;

    // 1. Status counters
    if (c.testStatus === 'untested') untestedCount++;
    else if (c.testStatus === 'valid') validCount++;
    else if (c.testStatus === 'invalid') invalidCount++;
    else if (c.testStatus === 'error') errorCount++;

    if (c.complianceStatus === 'compliant') compliantCount++;
    else if (c.complianceStatus === 'non_compliant') nonCompliantCount++;

    if (c.isReset) resetCount++;
    if (c.ctiNote && String(c.ctiNote).trim()) ctiNotesCount++;
    if (c.cpf || c.cnpj || c.phone || c.motherName || c.rg || c.address) {
      piiExposedCount++;
    }

    const stealer = resolveStealerFamily(c);
    if (stealer && stealer !== 'Desconhecido' && stealer !== 'Nenhum') {
      incMap(stealerFrequency, stealer);
    }

    const ep = String(c.hostname || c.hardwareId || '').trim();
    if (ep && ep !== 'Nenhum') {
      incMap(endpointFrequency, ep);
    }

    // 2. Scope counters
    if (c.internal === 'internal') {
      internalCount++;
    } else if (c.internal === 'external') {
      externalCount++;
    } else if (c.source === 'Vazamento Interno') {
      internalCount++;
    } else {
      externalCount++;
    }

    const isCorp =
      normalizedOrgDomains.length > 0
        ? belongsToOrganization(c, normalizedOrgDomains)
        : Boolean(c.isCorporate);
    if (isCorp) corporateCount++;

    // 3. Sources
    const src = c.source || 'Desconhecido';
    incMap(sourceMap, src);

    // 4. Failed rules (skip explicitly disabled rules)
    if (Array.isArray(c.failedRules)) {
      for (const ruleName of c.failedRules) {
        if (!ruleName) continue;
        const normalizedRule = ruleName.trim().toLowerCase();
        if (disabledRuleSet.has(normalizedRule)) continue;
        const ruleId = ruleNameToId.get(ruleName) || ruleName;
        const entry = brokenRulesMap.get(ruleId);
        if (entry) {
          entry.count++;
        } else {
          brokenRulesMap.set(ruleId, { name: ruleName, count: 1 });
        }
      }
    }

    // 5. User identity tracking
    const userIdentifier = String(c.email || c.username || '').trim();
    if (userIdentifier) {
      incMap(userFrequency, userIdentifier);
      if (isCorp) {
        incMap(colabFrequency, userIdentifier);
      } else {
        incMap(clienteFrequency, userIdentifier);
      }
    }

    const rawUser = String(
      c.username && String(c.username).trim() !== '' && String(c.username).trim() !== '-'
        ? c.username
        : c.email || ''
    )
      .trim()
      .toLowerCase();
    if (rawUser && rawUser !== '-') {
      uniqueUsersSet.add(rawUser);
    }

    // 6. Password tracking (ignore masked markers)
    const pwd = String(c.password || '').trim();
    if (pwd && !pwd.includes('Masked') && !pwd.includes('🕵️')) {
      incMap(pwdFrequency, pwd);
    }

    // 7. Base domain & system tracking
    const baseDom = getBaseDomain(c.url || c.mailDomain || '', c.email);
    if (baseDom && baseDom !== 'Não especificado') {
      incMap(domainFrequency, baseDom);
    }

    const sys = getSystemHostname(c.url || '');
    if (sys && sys !== 'Não especificado') {
      incMap(systemFrequency, sys);
    }

    // 8. Temporal dates mapping & min/max tracking
    const rawDate = c.breachDate || (c.uploadedAt ? c.uploadedAt.split('T')[0] : null);
    if (rawDate) {
      incMap(dateMap, rawDate);
      const timelineKey = extractCredentialMonthKey(c);

      if (timelineKey) {
        const [year, monthStr] = timelineKey.split('-');
        const monthIndex = parseInt(monthStr, 10) - 1;
        if (monthIndex >= 0 && monthIndex < 12) {
          incMap(monthMap, `${MONTH_NAMES_FULL[monthIndex]} de ${year}`);
        }
        incMap(yearMap, year);
        incMap(monthlyTimelineMap, timelineKey);

        const mmAaaa = `${monthStr}/${year}`;
        const existingMonth = monthYearMap.get(mmAaaa);
        if (existingMonth) {
          existingMonth.count++;
        } else {
          monthYearMap.set(mmAaaa, { count: 1, key: timelineKey });
        }
      }

      if (rawDate.includes('-') && userIdentifier) {
        const range = identityDates.get(userIdentifier);
        if (!range) {
          identityDates.set(userIdentifier, { min: rawDate, max: rawDate });
        } else {
          if (rawDate < range.min) range.min = rawDate;
          if (rawDate > range.max) range.max = rawDate;
        }
      }
    }
  }

  const sources = Array.from(sourceMap.entries()).map(([name, count]) => ({ name, count }));

  const brokenRules = Array.from(brokenRulesMap.entries())
    .map(([ruleId, data]) => ({ ruleId, name: data.name, count: data.count }))
    .filter((item) => item.count > 0);

  const topColaboradores = getTopList(
    colabFrequency.size > 0 ? colabFrequency : userFrequency,
    5
  );
  const topClientes = getTopList(clienteFrequency, 5);
  const topFontes = getTopList(sourceMap, 5);
  const topUrls = getTopList(systemFrequency, 5);
  const topDomains = getTopList(domainFrequency, 5);
  const topPasswords = getTopList(pwdFrequency, 5);
  const topDates = getTopList(dateMap, 5);
  const topStealers = getTopList(stealerFrequency, 5);
  const topEndpoints = getTopList(endpointFrequency, 5);

  const topMeses = Array.from(monthYearMap.entries())
    .map(([name, data]) => ({ name, count: data.count, key: data.key }))
    .sort((a, b) => b.count - a.count)
    .slice(0, 5);

  let topMonthName = 'Nenhum';
  let topMonthCount = 0;
  for (const [m, count] of monthMap.entries()) {
    if (count > topMonthCount) {
      topMonthName = m;
      topMonthCount = count;
    }
  }

  let topYearName = 'Nenhum';
  let topYearCount = 0;
  for (const [y, count] of yearMap.entries()) {
    if (count > topYearCount) {
      topYearName = y;
      topYearCount = count;
    }
  }

  let newestFirstSeenUser = { user: 'Nenhum', date: 'Nenhum' };
  let oldestLastSeenUser = { user: 'Nenhum', date: 'Nenhum' };
  for (const [user, range] of identityDates.entries()) {
    if (newestFirstSeenUser.date === 'Nenhum' || range.min > newestFirstSeenUser.date) {
      newestFirstSeenUser = { user, date: range.min };
    }
    if (oldestLastSeenUser.date === 'Nenhum' || range.max < oldestLastSeenUser.date) {
      oldestLastSeenUser = { user, date: range.max };
    }
  }

  const monthlyTimeline = Array.from(monthlyTimelineMap.entries())
    .map(([key, count]) => {
      const [year, monthStr] = key.split('-');
      const monthIndex = parseInt(monthStr, 10) - 1;
      const label =
        monthIndex >= 0 && monthIndex < 12
          ? `${MONTH_NAMES_SHORT[monthIndex]} / ${year}`
          : `${monthStr}/${year}`;
      return { key, month: label, vazamentos: count };
    })
    .sort((a, b) => a.key.localeCompare(b.key));

  return {
    totalCount,
    untestedCount,
    validCount,
    invalidCount,
    errorCount,
    compliantCount,
    nonCompliantCount,
    sources,
    brokenRules,
    topUser: topColaboradores[0]?.name || 'Nenhum',
    topUserCount: topColaboradores[0]?.count || 0,
    topPassword: topPasswords[0]?.name || 'Nenhuma',
    topPasswordCount: topPasswords[0]?.count || 0,
    topDomain: topDomains[0]?.name || 'Nenhum',
    topDomainCount: topDomains[0]?.count || 0,
    topSystem: topUrls[0]?.name || 'Nenhum',
    topSystemCount: topUrls[0]?.count || 0,
    corporateCount,
    topColaboradores,
    topClientes,
    topFontes,
    topUrls,
    topDomains,
    topPasswords,
    topDates,
    topMeses,
    topMonthName,
    topMonthCount,
    topYearName,
    topYearCount,
    internalCount,
    externalCount,
    newestFirstSeenUser,
    oldestLastSeenUser,
    monthlyTimeline,
    stealerFamilyCount: stealerFrequency.size,
    topStealers,
    resetCount,
    resetRate:
      validCount + resetCount > 0
        ? ((resetCount / (validCount + resetCount)) * 100).toFixed(1)
        : resetCount > 0
          ? '100'
          : '0',
    ctiNotesCount,
    ctiCoverageRate: totalCount > 0 ? ((ctiNotesCount / totalCount) * 100).toFixed(1) : '0',
    piiExposedCount,
    piiExposureRate: totalCount > 0 ? ((piiExposedCount / totalCount) * 100).toFixed(1) : '0',
    distinctEndpointsCount: endpointFrequency.size,
    topEndpoints,
    uniqueUsersCount: uniqueUsersSet.size,
  };
}
