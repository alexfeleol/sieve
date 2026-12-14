import { Credential, ComplianceRule, IrrelevantRule, ParsedIrrelevantRule } from '../types';

export const NO_SPECIAL_CHAR_REGEX = /^[a-zA-Z0-9_\-.@]+$/;
export const REQUIRED_SPECIAL_CHAR_REGEX = /[!@#$%^&*(),.?":{}|<>]/;
export const MAX_USER_REGEX_LENGTH = 250;

/**
 * Heuristic static ReDoS detector for user-supplied regex patterns.
 * Rejects patterns with nested quantifiers, quantified backreferences,
 * quantified overlapping alternations, or excessive quantifier chains.
 */
export function isSafeRegexPattern(pattern: string): boolean {
  if (typeof pattern !== 'string' || pattern.length === 0 || pattern.length > MAX_USER_REGEX_LENGTH) {
    return false;
  }

  // Must compile cleanly first
  try {
    new RegExp(pattern, 'i');
  } catch {
    return false;
  }

  // Disallow backreferences (\1..\9) which can cause exponential backtracking
  if (/\\[1-9]/.test(pattern)) {
    return false;
  }

  // Disallow quantified lookarounds
  if (/\(\?[=!<][^)]*\)[+*?]|\(\?[=!<][^)]*\)\{\d+,\}/.test(pattern)) {
    return false;
  }

  // Track group stack to detect nested quantifiers like (a+)+, ([a-z]*)*, (a|aa)+, (a{1,5}){2,}
  let inCharClass = false;
  let escaped = false;
  const groupHasQuantifierStack: boolean[] = [];
  const groupHasAlternationStack: boolean[] = [];
  let totalQuantifiers = 0;

  const isQuantifierAt = (idx: number): boolean => {
    const ch = pattern[idx];
    if (ch === '+' || ch === '*') return true;
    if (ch === '{') {
      const rest = pattern.slice(idx);
      return /^\{\d+,\d*\}/.test(rest);
    }
    return false;
  };

  for (let i = 0; i < pattern.length; i++) {
    const ch = pattern[i];

    if (escaped) {
      escaped = false;
      continue;
    }
    if (ch === '\\') {
      escaped = true;
      continue;
    }
    if (ch === '[' && !inCharClass) {
      inCharClass = true;
      continue;
    }
    if (ch === ']' && inCharClass) {
      inCharClass = false;
      continue;
    }
    if (inCharClass) continue;

    if (ch === '(') {
      groupHasQuantifierStack.push(false);
      groupHasAlternationStack.push(false);
    } else if (ch === '|') {
      if (groupHasAlternationStack.length > 0) {
        groupHasAlternationStack[groupHasAlternationStack.length - 1] = true;
      }
    } else if (ch === ')') {
      const innerQuant = groupHasQuantifierStack.pop() ?? false;
      const innerAlt = groupHasAlternationStack.pop() ?? false;
      const nextIsQuant = i + 1 < pattern.length && isQuantifierAt(i + 1);
      if (nextIsQuant) {
        totalQuantifiers++;
        // Nested quantifier: ( ...+ )+ or ( ...* )+ or quantified alternation (a|aa)+
        if (innerQuant || innerAlt) {
          return false;
        }
        // Propagate quantifier presence to parent group
        if (groupHasQuantifierStack.length > 0) {
          groupHasQuantifierStack[groupHasQuantifierStack.length - 1] = true;
        }
      } else if (innerQuant && groupHasQuantifierStack.length > 0) {
        groupHasQuantifierStack[groupHasQuantifierStack.length - 1] = true;
      }
    } else if (isQuantifierAt(i)) {
      totalQuantifiers++;
      // Adjacent quantifiers like a++ or a**
      if (i > 0 && (pattern[i - 1] === '+' || pattern[i - 1] === '*')) {
        return false;
      }
      if (groupHasQuantifierStack.length > 0) {
        groupHasQuantifierStack[groupHasQuantifierStack.length - 1] = true;
      }
    }
  }

  // Cap total unbounded quantifiers to avoid polynomial blowups like .*.*.*.*.*x
  if (totalQuantifiers > 15) {
    return false;
  }

  return true;
}

function compileSafeRegex(pattern: unknown): RegExp | null {
  if (typeof pattern !== 'string' || !isSafeRegexPattern(pattern)) {
    return null;
  }
  try {
    return new RegExp(pattern, 'i');
  } catch {
    return null;
  }
}

function attachNonEnumerable<T extends object>(target: T, props: Record<string, unknown>): T {
  for (const [key, value] of Object.entries(props)) {
    Object.defineProperty(target, key, {
      value,
      enumerable: false,
      writable: true,
      configurable: true,
    });
  }
  return target;
}

/**
 * Pre-parses compliance rules to avoid parsing regex/integers inside high-throughput loops.
 * Stores precomputed values in non-enumerable properties to preserve clean JSON serialization.
 */
export function preParseRules(rules: readonly ComplianceRule[]): ComplianceRule[] {
  if (!rules || !Array.isArray(rules)) return [];
  return rules.map((rule: ComplianceRule) => {
    if (
      rule._parsedValues !== undefined ||
      rule._parsedInt !== undefined ||
      rule._cachedRegex !== undefined
    ) {
      return rule;
    }

    const cloned: ComplianceRule = { ...rule };
    let parsedValues: string[] | undefined = undefined;
    let parsedInt: number | undefined = undefined;
    let cachedRegex: RegExp | null | undefined = undefined;

    if (rule.type === 'min_length') {
      parsedInt = parseInt(rule.value, 10) || 0;
    } else if (rule.type === 'max_length') {
      parsedInt = parseInt(rule.value, 10) || 128;
    } else if (rule.type === 'forbidden_pattern') {
      parsedValues = (rule.value || '')
        .split(',')
        .map((p: string) => p.trim().toLowerCase())
        .filter(Boolean);
    } else if (rule.type === 'regex_match') {
      cachedRegex = rule.value ? compileSafeRegex(rule.value) : null;
    }

    return attachNonEnumerable(cloned, {
      _parsedInt: parsedInt,
      _parsedValues: parsedValues,
      _cachedRegex: cachedRegex,
    });
  });
}

/**
 * Evaluates a credential against compliance rules.
 */
export function evaluateCredential(
  cred: Partial<Credential> | null | undefined,
  rules: readonly ComplianceRule[]
): {
  complianceStatus: 'compliant' | 'non_compliant';
  failedRules: string[];
} {
  const failedRules: string[] = [];
  const pwd = String(cred?.password || '');
  const user = String(cred?.username || '');
  const email = String(cred?.email || '');

  for (const rule of rules) {
    if (!rule.enabled) continue;

    switch (rule.type) {
      case 'min_length': {
        let minL = rule._parsedInt;
        if (minL === undefined) {
          minL = parseInt(rule.value, 10) || 0;
          attachNonEnumerable(rule, { _parsedInt: minL });
        }
        if (pwd.length < minL) {
          failedRules.push(rule.name);
        }
        break;
      }
      case 'max_length': {
        let maxL = rule._parsedInt;
        if (maxL === undefined) {
          maxL = parseInt(rule.value, 10) || 128;
          attachNonEnumerable(rule, { _parsedInt: maxL });
        }
        if (pwd.length > maxL) {
          failedRules.push(rule.name);
        }
        break;
      }
      case 'forbidden_pattern': {
        let list = rule._parsedValues;
        if (list === undefined) {
          list = (rule.value || '')
            .split(',')
            .map((p: string) => p.trim().toLowerCase())
            .filter(Boolean);
          attachNonEnumerable(rule, { _parsedValues: list });
        }
        const pwdLower = pwd.toLowerCase();
        for (const pattern of list) {
          if (pattern && pwdLower.includes(pattern)) {
            failedRules.push(rule.name);
            break;
          }
        }
        break;
      }
      case 'no_special_char': {
        if (user && !NO_SPECIAL_CHAR_REGEX.test(user)) {
          failedRules.push(rule.name);
        }
        break;
      }
      case 'required_special_char': {
        if (!REQUIRED_SPECIAL_CHAR_REGEX.test(pwd)) {
          failedRules.push(rule.name);
        }
        break;
      }
      case 'regex_match': {
        let reqExp = rule._cachedRegex;
        if (reqExp === undefined) {
          reqExp = compileSafeRegex(rule.value);
          attachNonEnumerable(rule, { _cachedRegex: reqExp });
        }
        if (reqExp) {
          if (reqExp.test(user) || reqExp.test(email) || reqExp.test(pwd)) {
            failedRules.push(rule.name);
          }
        }
        break;
      }
    }
  }

  return {
    complianceStatus: failedRules.length > 0 ? 'non_compliant' : 'compliant',
    failedRules,
  };
}

/**
 * Pre-parses irrelevant rules to cache comma-separated values and regexes as non-enumerable properties.
 */
export function preParseIrrelevantRules(
  irrelevantRules: readonly (IrrelevantRule | ParsedIrrelevantRule)[]
): ParsedIrrelevantRule[] {
  if (!irrelevantRules || !Array.isArray(irrelevantRules)) return [];
  return irrelevantRules.map((rule: IrrelevantRule | ParsedIrrelevantRule): ParsedIrrelevantRule => {
    const parsedRule = rule as ParsedIrrelevantRule;
    if (parsedRule._parsedValues !== undefined && (rule.type !== 'regex_match' || parsedRule._cachedRegex !== undefined)) {
      return parsedRule;
    }

    const cloned: ParsedIrrelevantRule = { ...rule };
    const valueStr = (rule.value || '').toLowerCase();
    const values = valueStr
      .split(',')
      .map((v: string) => v.trim())
      .filter(Boolean);
    const cachedRegex = rule.type === 'regex_match' && rule.value ? compileSafeRegex(rule.value) : null;

    return attachNonEnumerable(cloned, {
      _parsedValues: values,
      _cachedRegex: cachedRegex,
    });
  });
}

/**
 * Evaluates a credential against irrelevant rules.
 */
export function getMatchedIrrelevantRules(
  cred: Partial<Credential> | null | undefined,
  irrelevantRules: readonly (IrrelevantRule | ParsedIrrelevantRule)[]
): string[] {
  if (!cred || !irrelevantRules || !Array.isArray(irrelevantRules)) return [];

  const email = String(cred.email || '').toLowerCase().trim();
  const username = String(cred.username || '').toLowerCase().trim();
  const url = String(cred.url || '').toLowerCase().trim();
  const ipAddress = String(cred.ipAddress || '').toLowerCase().trim();
  const source = String(cred.source || '').toLowerCase().trim();

  const matched: string[] = [];
  for (const rule of irrelevantRules) {
    if (!rule.enabled) continue;

    const mutableRule = rule as ParsedIrrelevantRule;
    let parsedValues: string[];
    if (mutableRule._parsedValues !== undefined) {
      parsedValues = mutableRule._parsedValues;
    } else {
      const valueStr = (rule.value || '').toLowerCase();
      parsedValues = valueStr
        .split(',')
        .map((v: string) => v.trim())
        .filter(Boolean);
      attachNonEnumerable(mutableRule, { _parsedValues: parsedValues });
    }
    const values = parsedValues;
    if (values.length === 0 && rule.type !== 'regex_match') continue;

    let isMatch = false;
    switch (rule.type) {
      case 'email_contains':
        if (values.some((val: string) => email.includes(val))) isMatch = true;
        break;
      case 'email_ends':
        if (values.some((val: string) => email.endsWith(val) || email.endsWith('@' + val))) isMatch = true;
        break;
      case 'url_contains':
        if (values.some((val: string) => url.includes(val))) isMatch = true;
        break;
      case 'username_contains':
        if (values.some((val: string) => username.includes(val))) isMatch = true;
        break;
      case 'ip_equals':
        if (values.some((val: string) => ipAddress === val || ipAddress.includes(val))) isMatch = true;
        break;
      case 'any_contains':
        if (
          values.some(
            (val: string) =>
              email.includes(val) ||
              username.includes(val) ||
              url.includes(val) ||
              source.includes(val) ||
              ipAddress.includes(val)
          )
        ) {
          isMatch = true;
        }
        break;
      case 'regex_match': {
        let reqExp = mutableRule._cachedRegex;
        if (reqExp === undefined) {
          reqExp = compileSafeRegex(rule.value);
          attachNonEnumerable(mutableRule, { _cachedRegex: reqExp });
        }
        if (
          reqExp &&
          (reqExp.test(email) || reqExp.test(username) || reqExp.test(url) || reqExp.test(source) || reqExp.test(ipAddress))
        ) {
          isMatch = true;
        }
        break;
      }
    }

    if (isMatch) {
      matched.push(rule.name || rule.value || rule.id || '');
    }
  }

  return matched;
}

/**
 * Checks whether a credential belongs to any registered organization domain.
 */
export function belongsToOrganization(
  cred: Partial<Credential> | null | undefined,
  domains: readonly string[]
): boolean {
  if (!cred || !domains || domains.length === 0) return false;

  const user = String(cred.username || '').trim().toLowerCase();
  const email = String(cred.email || '').trim().toLowerCase();
  const url = String(cred.url || '').trim().toLowerCase();

  let host: string | null = null;

  for (let i = 0; i < domains.length; i++) {
    const domain = domains[i];
    if (!domain) continue;
    let dLower = domain;
    if (dLower.includes(' ') || dLower !== dLower.toLowerCase()) {
      dLower = dLower.trim().toLowerCase();
    }
    if (!dLower) continue;

    // Check email
    if (email.endsWith('@' + dLower) || email === dLower) return true;

    // Check username
    if (user.endsWith('@' + dLower) || user === dLower) return true;

    // Check URL (lazily parse hostname once if reached)
    if (host === null) {
      host = url.replace(/^(https?:\/\/)?(www\.)?/, '');
      const slashIdx = host.indexOf('/');
      if (slashIdx !== -1) {
        host = host.slice(0, slashIdx);
      }
      const colonIdx = host.indexOf(':');
      if (colonIdx !== -1) {
        host = host.slice(0, colonIdx);
      }
    }

    if (host === dLower || host.endsWith('.' + dLower)) return true;
  }

  return false;
}

/**
 * Extracts the clean hostname from a URL string safely.
 */
export function getSystemHostname(inputUrl: string): string {
  if (!inputUrl) return 'Não especificado';
  try {
    const trimmed = inputUrl.trim();
    const cleanUrl = trimmed.startsWith('http') ? trimmed : 'https://' + trimmed;
    const parsed = new URL(cleanUrl);
    return parsed.hostname;
  } catch {
    return inputUrl.trim();
  }
}

/**
 * Matches CSV/delimited header aliases without collision.
 */
export function matchAliases(headerText: string, aliasesStr: string): boolean {
  if (!headerText || !aliasesStr) return false;
  const normHeader = headerText.toLowerCase().normalize('NFD').replace(/[\u0300-\u036f]/g, '').trim();
  const list = aliasesStr
    .split(',')
    .map((a) => a.toLowerCase().normalize('NFD').replace(/[\u0300-\u036f]/g, '').trim())
    .filter(Boolean);

  if (list.includes(normHeader)) return true;

  const cleanNorm = normHeader.replace(/[^a-z0-9]/g, '');
  if (list.map((a) => a.replace(/[^a-z0-9]/g, '')).includes(cleanNorm)) return true;

  return list.some((alias) => {
    // Prevent "user_agent", "useragent" etc matching the simple alias "user"
    if (alias === 'user' && (normHeader.includes('agent') || normHeader.includes('navegador') || normHeader.includes('browser'))) {
      return false;
    }
    if (alias.length <= 3) {
      return normHeader === alias || cleanNorm === alias.replace(/[^a-z0-9]/g, '');
    }
    return normHeader.includes(alias) || alias.includes(normHeader);
  });
}
