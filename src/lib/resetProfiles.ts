import type {
  DomainResetProfile,
  HttpResetMethod,
  ResetProfilePreset,
} from '../types';

export const HTTP_RESET_METHODS: readonly HttpResetMethod[] = ['GET', 'POST', 'PUT', 'PATCH'] as const;

export interface ResetProfilePresetDefinition {
  id: ResetProfilePreset;
  label: string;
  shortLabel: string;
  description: string;
  defaultMethod: HttpResetMethod;
  defaultUrlPlaceholder: string;
  defaultHeaders: Record<string, string>;
  defaultBodyTemplate: string;
  defaultSuccessCondition: 'status_code' | 'contains_string' | 'json_property';
  defaultSuccessValue: string;
}

export const RESET_PROFILE_PRESETS: Record<ResetProfilePreset, ResetProfilePresetDefinition> = {
  custom_rest: {
    id: 'custom_rest',
    label: 'API Administrativa REST',
    shortLabel: 'API REST',
    description: 'Aciona um endpoint administrativo próprio do sistema web para forçar troca ou bloqueio de senha.',
    defaultMethod: 'POST',
    defaultUrlPlaceholder: 'https://erp.empresa.com.br/api/v1/admin/users/force-reset',
    defaultHeaders: {
      'Content-Type': 'application/json',
      Authorization: '',
    },
    defaultBodyTemplate:
      '{\n  "username": "{{username}}",\n  "email": "{{email}}",\n  "domain": "{{domain}}",\n  "forcePasswordReset": true\n}',
    defaultSuccessCondition: 'status_code',
    defaultSuccessValue: '200,202,204',
  },
  forgot_password: {
    id: 'forgot_password',
    label: 'Fluxo "Esqueci Minha Senha"',
    shortLabel: 'Esqueci Senha',
    description: 'Dispara o endpoint autorizado de recuperação de senha do próprio sistema web (gera token/link por e-mail).',
    defaultMethod: 'POST',
    defaultUrlPlaceholder: 'https://portal.empresa.com.br/api/auth/forgot-password',
    defaultHeaders: {
      'Content-Type': 'application/json',
    },
    defaultBodyTemplate: '{\n  "email": "{{email}}",\n  "username": "{{username}}"\n}',
    defaultSuccessCondition: 'status_code',
    defaultSuccessValue: '200,202,204',
  },
  scim_2: {
    id: 'scim_2',
    label: 'SCIM 2.0 (Provisionamento)',
    shortLabel: 'SCIM 2.0',
    description: 'Desativa a conta ou aplica patch SCIM 2.0 em sistemas SaaS/web sem SSO corporativo.',
    defaultMethod: 'PATCH',
    defaultUrlPlaceholder: 'https://app.empresa.com.br/scim/v2/Users/{{username}}',
    defaultHeaders: {
      'Content-Type': 'application/scim+json',
      Authorization: '',
    },
    defaultBodyTemplate:
      '{\n  "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],\n  "Operations": [\n    {\n      "op": "replace",\n      "path": "active",\n      "value": false\n    }\n  ]\n}',
    defaultSuccessCondition: 'status_code',
    defaultSuccessValue: '200,204',
  },
  webhook_orchestrator: {
    id: 'webhook_orchestrator',
    label: 'Webhook / n8n / SOAR / ITSM',
    shortLabel: 'Webhook / n8n',
    description: 'Envia o evento de reset para um fluxo n8n, SOAR, script interno ou abertura de chamado (GLPI/Jira/ServiceNow) em sistemas legados sem API.',
    defaultMethod: 'POST',
    defaultUrlPlaceholder: 'https://n8n.empresa.com.br/webhook/sieve-reset-web',
    defaultHeaders: {
      'Content-Type': 'application/json',
      Authorization: '',
    },
    defaultBodyTemplate:
      '{\n  "event": "sieve.credential.reset_requested",\n  "credentialId": "{{credentialId}}",\n  "username": "{{username}}",\n  "email": "{{email}}",\n  "domain": "{{domain}}",\n  "url": "{{url}}",\n  "source": "{{source}}",\n  "requestedAt": "{{requestedAt}}"\n}',
    defaultSuccessCondition: 'status_code',
    defaultSuccessValue: '200,201,202',
  },
};

const LABEL_REGEX = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;

/**
 * Normalizes a single domain pattern (e.g. "https://ERP.Empresa.com.br/login" -> "erp.empresa.com.br",
 * "*.portal.empresa.com.br" -> "*.portal.empresa.com.br"). Returns "" if invalid.
 */
export function normalizeDomainPattern(raw: string): string {
  if (typeof raw !== 'string') return '';
  let value = raw.trim().toLowerCase();
  if (!value) return '';

  // Reject non-HTTP(S) schemes if explicitly provided
  if (value.includes('://')) {
    if (!value.startsWith('http://') && !value.startsWith('https://')) {
      return '';
    }
    value = value.replace(/^https?:\/\//, '');
  }

  // Strip path, query, hash, credentials, port
  const slashIdx = value.search(/[/?#]/);
  if (slashIdx !== -1) {
    value = value.slice(0, slashIdx);
  }
  const atIdx = value.lastIndexOf('@');
  if (atIdx !== -1) {
    value = value.slice(atIdx + 1);
  }
  const colonIdx = value.indexOf(':');
  if (colonIdx !== -1) {
    value = value.slice(0, colonIdx);
  }
  value = value.replace(/\.$/, '').trim();

  if (!value || value.length > 253) return '';

  const isWildcard = value.startsWith('*.');
  const hostPart = isWildcard ? value.slice(2) : value;
  if (!hostPart || hostPart.includes('*') || hostPart.includes('..')) return '';

  const labels = hostPart.split('.');
  // Wildcards require at least two labels (e.g. "*.empresa.com") to prevent overly broad "*.com"
  if (isWildcard && labels.length < 2) return '';

  for (const label of labels) {
    if (!LABEL_REGEX.test(label)) return '';
  }

  return isWildcard ? `*.${hostPart}` : hostPart;
}

/**
 * Parses a comma/newline/semicolon-separated domain list into deduplicated normalized patterns.
 */
export function parseDomainPatternsInput(raw: string | string[]): string[] {
  const items = Array.isArray(raw) ? raw : String(raw || '').split(/[\n,;]+/);
  const seen = new Set<string>();
  const result: string[] = [];
  for (const item of items) {
    const normalized = normalizeDomainPattern(item);
    if (normalized && !seen.has(normalized)) {
      seen.add(normalized);
      result.push(normalized);
    }
  }
  return result;
}

/**
 * Safely extracts the normalized hostname from a credential's URL field.
 * Never returns hostnames for non-web schemes (e.g. android://, javascript:, file:).
 */
export function extractHostnameFromCredentialUrl(rawUrl: string): string {
  if (typeof rawUrl !== 'string') return '';
  const trimmed = rawUrl.trim();
  if (!trimmed) return '';

  // If a scheme is present, only accept http:// or https://
  if (/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(trimmed)) {
    if (!/^https?:\/\//i.test(trimmed)) {
      return '';
    }
    try {
      const parsed = new URL(trimmed);
      return parsed.hostname.toLowerCase().replace(/\.$/, '');
    } catch {
      return '';
    }
  }

  // Bare domain or host/path without scheme (common in stealer logs)
  try {
    const parsed = new URL(`https://${trimmed}`);
    const host = parsed.hostname.toLowerCase().replace(/\.$/, '');
    return host.includes('.') || LABEL_REGEX.test(host) ? host : '';
  } catch {
    return '';
  }
}

/**
 * Pure ReDoS-free matcher supporting exact hostnames and strict subdomain wildcards (*.domain.tld).
 */
export function matchesDomainPattern(hostname: string, pattern: string): boolean {
  const host = hostname.trim().toLowerCase().replace(/\.$/, '');
  const normalizedPattern = normalizeDomainPattern(pattern);
  if (!host || !normalizedPattern) return false;

  if (normalizedPattern.startsWith('*.')) {
    const suffix = normalizedPattern.slice(2);
    return host.length > suffix.length + 1 && host.endsWith(`.${suffix}`);
  }
  return host === normalizedPattern;
}

export interface DomainProfileMatch {
  profile: DomainResetProfile;
  matchedPattern: string;
  hostname: string;
}

/**
 * Finds the best enabled DomainResetProfile matching a credential URL.
 * Exact hostname matches always take precedence over wildcard matches;
 * among wildcards, longer (more specific) suffixes win.
 */
export function resolveDomainResetProfile(
  credentialUrl: string,
  profiles?: DomainResetProfile[]
): DomainProfileMatch | null {
  if (!Array.isArray(profiles) || profiles.length === 0) return null;
  const hostname = extractHostnameFromCredentialUrl(credentialUrl);
  if (!hostname) return null;

  let best: (DomainProfileMatch & { score: number }) | null = null;

  for (const profile of profiles) {
    if (!profile || !profile.enabled || !profile.url?.trim()) continue;
    const patterns = Array.isArray(profile.domainPatterns) ? profile.domainPatterns : [];
    for (const rawPattern of patterns) {
      const normalized = normalizeDomainPattern(rawPattern);
      if (!normalized) continue;
      if (matchesDomainPattern(hostname, normalized)) {
        const isExact = !normalized.startsWith('*.');
        const score = (isExact ? 10000 : 0) + normalized.length;
        if (!best || score > best.score) {
          best = { profile, matchedPattern: normalized, hostname, score };
        }
      }
    }
  }

  if (!best) return null;
  return {
    profile: best.profile,
    matchedPattern: best.matchedPattern,
    hostname: best.hostname,
  };
}

const PLACEHOLDER_SENTINEL = 'sieveplaceholdervalue';

/**
 * Safely interpolates {{username}}, {{email}}, {{domain}}, {{url}}, {{source}}, {{credentialId}}
 * into an admin-configured HTTP endpoint URL template.
 *
 * Security invariants:
 * 1. Placeholders are strictly forbidden in protocol, host, port, or URL credentials (origin invariance).
 * 2. Every interpolated value is URI-component encoded so untrusted breach fields cannot inject
 *    path separators (`/`), query params (`?`, `&`), fragments (`#`), or userinfo (`@`).
 * 3. Literal "." and ".." placeholder values in URL path segments are blocked to prevent path traversal.
 */
export function renderSafeUrlTemplate(
  urlTemplate: string,
  values: Record<string, string>
): { url: string; error?: string } {
  const trimmed = String(urlTemplate || '').trim();
  if (!trimmed) {
    return { url: '', error: 'URL de endpoint de reset não configurada.' };
  }

  const placeholderRegex = /\{\{([a-zA-Z0-9_]+)\}\}/g;
  const baselineStr = trimmed.replace(placeholderRegex, PLACEHOLDER_SENTINEL);

  let baselineUrl: URL;
  try {
    baselineUrl = new URL(baselineStr);
  } catch {
    return { url: '', error: 'Template de URL inválido ou malformado.' };
  }

  if (baselineUrl.protocol !== 'http:' && baselineUrl.protocol !== 'https:') {
    return { url: '', error: 'Apenas protocolos HTTP e HTTPS são permitidos na URL de reset.' };
  }

  if (
    baselineUrl.hostname.includes(PLACEHOLDER_SENTINEL) ||
    baselineUrl.username.includes(PLACEHOLDER_SENTINEL) ||
    baselineUrl.password.includes(PLACEHOLDER_SENTINEL) ||
    baselineUrl.port.includes(PLACEHOLDER_SENTINEL)
  ) {
    return {
      url: '',
      error:
        'Placeholders {{...}} só são permitidos no caminho (path) ou query string da URL, nunca no domínio/host.',
    };
  }

  const queryStart = trimmed.indexOf('?');
  const hashStart = trimmed.indexOf('#');
  const pathBoundary =
    queryStart !== -1 && hashStart !== -1
      ? Math.min(queryStart, hashStart)
      : queryStart !== -1
        ? queryStart
        : hashStart;

  let pathTraversalBlocked = false;
  const rendered = trimmed.replace(placeholderRegex, (_match, key: string, offset: number) => {
    const rawVal = Object.prototype.hasOwnProperty.call(values, key) ? String(values[key] ?? '') : '';
    const inPath = pathBoundary === -1 || offset < pathBoundary;
    if (inPath && (rawVal === '.' || rawVal === '..')) {
      pathTraversalBlocked = true;
      return '';
    }
    return encodeURIComponent(rawVal);
  });

  if (pathTraversalBlocked) {
    return {
      url: '',
      error: 'Valor de placeholder inválido para segmento de URL (proteção contra path traversal).',
    };
  }

  let finalUrl: URL;
  try {
    finalUrl = new URL(rendered);
  } catch {
    return { url: '', error: 'URL final renderizada é inválida.' };
  }

  if (finalUrl.origin !== baselineUrl.origin || finalUrl.protocol !== baselineUrl.protocol) {
    return {
      url: '',
      error: 'A interpolação de parâmetros alterou a origem da URL e foi bloqueada por segurança.',
    };
  }

  return { url: finalUrl.toString() };
}

/**
 * Evaluates whether an HTTP reset response satisfies the configured success condition.
 * Supports single status code ("200"), comma-separated list ("200,202,204"), or "2xx".
 */
export function evaluateHttpResetSuccess(
  status: number,
  responseText: string,
  condition: 'status_code' | 'contains_string' | 'json_property',
  expectedValue: string
): boolean {
  const expected = String(expectedValue || '').trim();

  if (condition === 'status_code') {
    const rawRule = expected || '200';
    const tokens = rawRule
      .split(',')
      .map((t) => t.trim().toLowerCase())
      .filter(Boolean);
    return tokens.some((token) => {
      if (token === '2xx') return status >= 200 && status < 300;
      return String(status) === token;
    });
  }

  if (condition === 'contains_string') {
    if (!expected) return false;
    return responseText.includes(expected);
  }

  if (condition === 'json_property') {
    if (!expected) return false;
    try {
      const parsed = JSON.parse(responseText) as unknown;
      const eqIdx = expected.indexOf('=');
      const pathStr = (eqIdx !== -1 ? expected.slice(0, eqIdx) : expected).trim();
      const targetVal = eqIdx !== -1 ? expected.slice(eqIdx + 1).trim() : null;
      if (!pathStr) return false;

      const segments = pathStr.split('.').map((s) => s.trim()).filter(Boolean);
      let cursor: unknown = parsed;
      for (const seg of segments) {
        if (seg === '__proto__' || seg === 'constructor' || seg === 'prototype') {
          return false;
        }
        if (cursor === null || typeof cursor !== 'object' || !Object.prototype.hasOwnProperty.call(cursor, seg)) {
          return false;
        }
        cursor = (cursor as Record<string, unknown>)[seg];
      }

      if (targetVal !== null) {
        return String(cursor) === targetVal;
      }
      return Boolean(cursor);
    } catch {
      return false;
    }
  }

  return false;
}
