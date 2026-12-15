import crypto from 'crypto';
import dns from 'dns';
import net from 'net';
import type { ApiTesterConfig, Credential, N8nConfig, ResetApiConfig, WebhookConfig } from '../src/types';

export const SECRET_MASK_PLACEHOLDER = '••••••••';

/**
 * Helper for bounded concurrency execution.
 */
export function pLimit(concurrency: number) {
  const queue: (() => void)[] = [];
  let activeCount = 0;

  const next = () => {
    activeCount--;
    if (queue.length > 0) {
      const fn = queue.shift();
      if (fn) fn();
    }
  };

  return async <T>(fn: () => Promise<T>): Promise<T> => {
    if (activeCount >= concurrency) {
      await new Promise<void>((resolve) => queue.push(resolve));
    }
    activeCount++;
    try {
      return await fn();
    } finally {
      next();
    }
  };
}

/**
 * Constant-time string comparison via SHA-256 + timingSafeEqual.
 */
export function safeCompare(a: string, b: string): boolean {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  const bufA = crypto.createHash('sha256').update(a).digest();
  const bufB = crypto.createHash('sha256').update(b).digest();
  return crypto.timingSafeEqual(bufA, bufB);
}

/**
 * Escapes HTML special characters to prevent XSS.
 */
export function escapeHtml(str: string): string {
  if (typeof str !== 'string') return '';
  return str
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

/**
 * Generates a cryptographically secure session ID using Node.js CSPRNG.
 */
export function generateSecureSessionId(prefix: string = 'sess_'): string {
  return prefix + crypto.randomBytes(16).toString('hex');
}

/**
 * Fast, non-blocking keyed HMAC-SHA256 fingerprint for leaked credentials.
 * (Replaces event-loop-blocking bcrypt.hashSync on bulk breach ingestion.)
 */
const LEAK_FINGERPRINT_KEY =
  process.env.SIEVE_FINGERPRINT_KEY || 'sieve-internal-credential-fingerprint-v1';

export function hashLeakedPassword(password: string): string {
  if (!password) return '';
  return 'sha256:' + crypto.createHmac('sha256', LEAK_FINGERPRINT_KEY).update(password).digest('hex');
}

/**
 * Checks whether an IPv4 address belongs to a private, loopback, link-local, or reserved range.
 */
export function isPrivateIPv4(ip: string): boolean {
  if (!net.isIPv4(ip)) return false;

  const parts = ip.split('.').map(Number);
  const [p0, p1, p2] = parts;

  if (p0 === 127) return true; // 127.0.0.0/8 Loopback
  if (p0 === 10) return true; // 10.0.0.0/8 Private
  if (p0 === 172 && p1 >= 16 && p1 <= 31) return true; // 172.16.0.0/12 Private
  if (p0 === 192 && p1 === 168) return true; // 192.168.0.0/16 Private
  if (p0 === 169 && p1 === 254) return true; // 169.254.0.0/16 Link-local / Cloud Metadata
  if (p0 === 0) return true; // 0.0.0.0/8 Unspecified
  if (p0 === 100 && p1 >= 64 && p1 <= 127) return true; // 100.64.0.0/10 CGNAT
  if (p0 === 192 && p1 === 0 && p2 === 0) return true; // 192.0.0.0/24 IETF Protocol
  if (p0 === 192 && p1 === 0 && p2 === 2) return true; // 192.0.2.0/24 TEST-NET-1
  if (p0 === 198 && (p1 === 18 || p1 === 19)) return true; // 198.18.0.0/15 Benchmark
  if (p0 === 198 && p1 === 51 && p2 >= 100 && p2 <= 103) return true; // 198.51.100.0/22 TEST-NET-2
  if (p0 === 203 && p1 === 0 && p2 === 113) return true; // 203.0.113.0/24 TEST-NET-3
  if (p0 >= 224) return true; // 224.0.0.0/4 Multicast / Reserved

  return false;
}

/**
 * Expands a valid IPv6 address (including embedded IPv4) into 8 16-bit numeric hextets.
 */
function expandIPv6ToHextets(ip: string): number[] | null {
  let addr = ip.toLowerCase().trim();
  const zoneIdx = addr.indexOf('%');
  if (zoneIdx !== -1) addr = addr.slice(0, zoneIdx);

  // Convert embedded IPv4 suffix (e.g. ::ffff:127.0.0.1 or 64:ff9b::10.0.0.1) to two hex groups
  const lastColon = addr.lastIndexOf(':');
  if (lastColon !== -1 && addr.slice(lastColon + 1).includes('.')) {
    const ipv4Part = addr.slice(lastColon + 1);
    if (!net.isIPv4(ipv4Part)) return null;
    const octets = ipv4Part.split('.').map(Number);
    const high = ((octets[0] << 8) | octets[1]).toString(16);
    const low = ((octets[2] << 8) | octets[3]).toString(16);
    addr = `${addr.slice(0, lastColon + 1)}${high}:${low}`;
  }

  const doubleColonParts = addr.split('::');
  if (doubleColonParts.length > 2) return null;

  const left = doubleColonParts[0] ? doubleColonParts[0].split(':') : [];
  const right = doubleColonParts.length === 2 && doubleColonParts[1] ? doubleColonParts[1].split(':') : [];

  const missing = 8 - (left.length + right.length);
  if (doubleColonParts.length === 1 && missing !== 0) return null;
  if (doubleColonParts.length === 2 && missing < 0) return null;

  const groups = [...left, ...Array<string>(Math.max(0, missing)).fill('0'), ...right];
  if (groups.length !== 8) return null;

  const hextets: number[] = [];
  for (const g of groups) {
    const val = parseInt(g, 16);
    if (Number.isNaN(val) || val < 0 || val > 0xffff) return null;
    hextets.push(val);
  }
  return hextets;
}

/**
 * Full 128-bit IPv6 private/reserved range check:
 * blocks loopback (::1 including padded ::0001), unspecified (::), ULA (fc00::/7),
 * link-local (fe80::/10), site-local (fec0::/10), multicast (ff00::/8),
 * IPv4-mapped (::ffff:0:0/96 including expanded forms), NAT64 (64:ff9b::/96),
 * 6to4 (2002::/16), Teredo (2001:0::/32), and documentation (2001:db8::/32).
 */
export function isPrivateIPv6(ip: string): boolean {
  if (typeof ip !== 'string') return false;
  let normalized = ip.toLowerCase().trim();
  if (normalized.startsWith('[') && normalized.endsWith(']')) {
    normalized = normalized.slice(1, -1);
  }

  const zoneIdx = normalized.indexOf('%');
  const bareIp = zoneIdx !== -1 ? normalized.slice(0, zoneIdx) : normalized;
  if (!net.isIPv6(bareIp)) return false;

  const h = expandIPv6ToHextets(bareIp);
  if (!h) return true;

  const allZeroFirst6 = h[0] === 0 && h[1] === 0 && h[2] === 0 && h[3] === 0 && h[4] === 0 && h[5] === 0;
  const allZeroFirst5 = h[0] === 0 && h[1] === 0 && h[2] === 0 && h[3] === 0 && h[4] === 0;

  // Unspecified (::) and Loopback (::1)
  if (allZeroFirst6 && h[6] === 0 && (h[7] === 0 || h[7] === 1)) return true;

  // IPv4-mapped (::ffff:a.b.c.d) & IPv4-compatible (::a.b.c.d)
  if ((allZeroFirst5 && h[5] === 0xffff) || allZeroFirst6) {
    const ip4 = `${(h[6] >> 8) & 0xff}.${h[6] & 0xff}.${(h[7] >> 8) & 0xff}.${h[7] & 0xff}`;
    return isPrivateIPv4(ip4);
  }

  // NAT64 well-known prefix 64:ff9b::/96 (embedded IPv4 in h[6..7])
  if (h[0] === 0x0064 && h[1] === 0xff9b && h[2] === 0 && h[3] === 0 && h[4] === 0 && h[5] === 0) {
    const ip4 = `${(h[6] >> 8) & 0xff}.${h[6] & 0xff}.${(h[7] >> 8) & 0xff}.${h[7] & 0xff}`;
    return isPrivateIPv4(ip4);
  }

  // Unique Local Address (fc00::/7)
  if ((h[0] & 0xfe00) === 0xfc00) return true;

  // Link-Local (fe80::/10) and deprecated Site-Local (fec0::/10)
  if ((h[0] & 0xffc0) === 0xfe80 || (h[0] & 0xffc0) === 0xfec0) return true;

  // Multicast (ff00::/8)
  if ((h[0] & 0xff00) === 0xff00) return true;

  // 6to4 (2002::/16 — check embedded IPv4 in h[1..2])
  if (h[0] === 0x2002) {
    const ip4 = `${(h[1] >> 8) & 0xff}.${h[1] & 0xff}.${(h[2] >> 8) & 0xff}.${h[2] & 0xff}`;
    if (isPrivateIPv4(ip4)) return true;
  }

  // Teredo (2001:0000::/32) & Documentation (2001:0db8::/32)
  if (h[0] === 0x2001 && (h[1] === 0x0000 || h[1] === 0x0db8)) return true;

  return false;
}

export function isServerPrivateNetworkAllowed(): boolean {
  return process.env.ALLOW_PRIVATE_NETWORK_TESTS === 'true';
}

/**
 * Validates HTTP(S) URLs against SSRF (protocol, direct IPs, and DNS resolution).
 */
export async function isSafeUrl(
  urlString: string,
  allowPrivate: boolean = false
): Promise<{ safe: boolean; error?: string; resolvedAddresses?: string[] }> {
  try {
    const parsedUrl = new URL(urlString);

    if (parsedUrl.protocol !== 'http:' && parsedUrl.protocol !== 'https:') {
      return { safe: false, error: 'Apenas os protocolos HTTP e HTTPS são permitidos.' };
    }

    const hostname = parsedUrl.hostname.trim();
    if (!hostname) {
      return { safe: false, error: 'A URL informada possui um domínio inválido.' };
    }

    let unbracketedHost = hostname;
    if (unbracketedHost.startsWith('[') && unbracketedHost.endsWith(']')) {
      unbracketedHost = unbracketedHost.slice(1, -1);
    }

    if (net.isIP(unbracketedHost)) {
      if (!allowPrivate && (isPrivateIPv4(unbracketedHost) || isPrivateIPv6(unbracketedHost))) {
        return {
          safe: false,
          error: 'Conexões para endereços de rede privada ou local não são permitidas.',
        };
      }
      return { safe: true, resolvedAddresses: [unbracketedHost] };
    }

    let addresses: dns.LookupAddress[] = [];
    try {
      addresses = await dns.promises.lookup(hostname, { all: true });
    } catch {
      return { safe: false, error: `Não foi possível resolver o domínio informado: ${hostname}` };
    }

    const resolvedList: string[] = [];
    for (const addr of addresses) {
      const ip = addr.address;
      resolvedList.push(ip);
      if (!allowPrivate && (isPrivateIPv4(ip) || isPrivateIPv6(ip))) {
        return {
          safe: false,
          error: 'O domínio aponta para uma faixa de IP privado ou local não permitida.',
        };
      }
    }

    return { safe: true, resolvedAddresses: resolvedList };
  } catch {
    return { safe: false, error: 'URL inválida ou malformada.' };
  }
}

/**
 * Validates LDAP/LDAPS URLs against SSRF and invalid protocols.
 */
export async function isSafeLdapUrl(
  ldapUrlString: string,
  allowPrivate: boolean = false
): Promise<{ safe: boolean; error?: string }> {
  try {
    const parsed = new URL(ldapUrlString.trim());
    if (parsed.protocol !== 'ldap:' && parsed.protocol !== 'ldaps:') {
      return { safe: false, error: 'Apenas os protocolos ldap:// e ldaps:// são permitidos.' };
    }
    const hostname = parsed.hostname.trim();
    if (!hostname) {
      return { safe: false, error: 'Hostname LDAP inválido.' };
    }

    const allowInternal = allowPrivate && isServerPrivateNetworkAllowed();
    let unbracketed = hostname;
    if (unbracketed.startsWith('[') && unbracketed.endsWith(']')) {
      unbracketed = unbracketed.slice(1, -1);
    }

    if (net.isIP(unbracketed)) {
      if (!allowInternal && (isPrivateIPv4(unbracketed) || isPrivateIPv6(unbracketed))) {
        return {
          safe: false,
          error:
            'Conexões LDAP para redes privadas exigem ALLOW_PRIVATE_NETWORK_TESTS=true no servidor.',
        };
      }
      return { safe: true };
    }

    let addresses: dns.LookupAddress[] = [];
    try {
      addresses = await dns.promises.lookup(hostname, { all: true });
    } catch {
      return { safe: false, error: `Não foi possível resolver o servidor LDAP: ${hostname}` };
    }

    for (const addr of addresses) {
      if (!allowInternal && (isPrivateIPv4(addr.address) || isPrivateIPv6(addr.address))) {
        return {
          safe: false,
          error:
            'O servidor LDAP aponta para IP privado. Habilite ALLOW_PRIVATE_NETWORK_TESTS=true no servidor se autorizado.',
        };
      }
    }

    return { safe: true };
  } catch {
    return { safe: false, error: 'URL LDAP inválida ou malformada.' };
  }
}

/**
 * Outbound fetch wrapper enforcing real AbortSignal.timeout, SSRF validation on every 3xx redirect hop,
 * HTTPS downgrade blocking, cross-origin sensitive header stripping, and Fetch-spec POST->GET on 301/302/303.
 */
export async function safeFetch(
  url: string,
  init: RequestInit = {},
  options: { allowPrivate?: boolean; timeoutMs?: number; maxRedirects?: number; skipSsrfCheck?: boolean } = {}
): Promise<Response> {
  const { allowPrivate = false, timeoutMs = 8000, maxRedirects = 5, skipSsrfCheck = false } = options;
  let currentUrl = url;
  let currentMethod = (init.method || 'GET').toUpperCase();
  let currentBody = init.body;
  let currentHeaders = new Headers(init.headers);

  for (let hop = 0; hop <= maxRedirects; hop++) {
    if (!skipSsrfCheck) {
      const check = await isSafeUrl(currentUrl, allowPrivate);
      if (!check.safe) {
        throw new Error(`SSRF Prevention: ${check.error || 'URL insegura bloqueada.'}`);
      }
    }

    const signal = init.signal ?? AbortSignal.timeout(timeoutMs);
    const hopInit: RequestInit = {
      ...init,
      method: currentMethod,
      headers: new Headers(currentHeaders),
      redirect: 'manual',
      signal,
    };
    if (currentBody === undefined) {
      delete hopInit.body;
    } else {
      hopInit.body = currentBody;
    }

    const res = await fetch(currentUrl, hopInit);

    if (res.status >= 300 && res.status < 400) {
      const location = res.headers.get('location');
      // Drain/cancel redirect body to avoid socket leaks
      try {
        await res.body?.cancel();
      } catch {
        // ignore
      }
      if (!location) {
        return res;
      }
      if (hop === maxRedirects) {
        throw new Error('Limite máximo de redirecionamentos HTTP excedido.');
      }

      const prevUrl = new URL(currentUrl);
      const nextUrl = new URL(location, currentUrl);

      if (prevUrl.protocol === 'https:' && nextUrl.protocol !== 'https:') {
        throw new Error(
          'Redirecionamento inseguro bloqueado: downgrade de HTTPS para HTTP não é permitido.'
        );
      }

      const nextHeaders = new Headers(currentHeaders);
      if (nextUrl.origin !== prevUrl.origin) {
        for (const key of Array.from(nextHeaders.keys())) {
          const lower = key.toLowerCase();
          if (
            lower === 'authorization' ||
            lower === 'cookie' ||
            lower === 'proxy-authorization' ||
            /(token|key|secret|auth)/i.test(lower)
          ) {
            nextHeaders.delete(key);
          }
        }
      }

      if (
        ((res.status === 301 || res.status === 302) && currentMethod === 'POST') ||
        (res.status === 303 && currentMethod !== 'GET' && currentMethod !== 'HEAD')
      ) {
        currentMethod = 'GET';
        currentBody = undefined;
        nextHeaders.delete('content-type');
        nextHeaders.delete('content-length');
      }

      currentHeaders = nextHeaders;
      currentUrl = nextUrl.toString();
      continue;
    }

    return res;
  }

  throw new Error('Falha ao concluir requisição HTTP.');
}

/**
 * Safely interpolates template placeholders ({{username}}, {{email}}, {{password}}, {{url}}, {{source}})
 * into HTTP request bodies without JSON syntax injection or JS String.replace `$`-pattern corruption.
 */
export function renderSafeBodyTemplate(
  template: string,
  values: Record<string, string>,
  isJsonContent: boolean = true
): string {
  const escapeVal = (raw: string): string => {
    if (!isJsonContent) return raw;
    // JSON.stringify escapes quotes, backslashes, and control characters safely
    return JSON.stringify(raw).slice(1, -1);
  };

  let output = template || '';
  for (const [key, rawVal] of Object.entries(values)) {
    const escaped = escapeVal(rawVal ?? '');
    const tokenRegex = new RegExp(`\\{\\{${key}\\}\\}`, 'g');
    // Replacer function guarantees `$&`, `$$`, `$'` inside passwords are treated literally
    output = output.replace(tokenRegex, () => escaped);
  }
  return output;
}

/**
 * Masks password fields on credential objects returned to clients (outside explicit reveal endpoints).
 */
export function sanitizeCredentialForResponse(
  cred: Credential,
  extras?: { passwordCount?: number; isCorporate?: boolean }
): Record<string, unknown> {
  return {
    ...cred,
    password: cred.password ? '🕵️ Masked [Sieve]' : undefined,
    hasPassword: Boolean(cred.password),
    ...(extras?.passwordCount !== undefined ? { passwordCount: extras.passwordCount } : {}),
    ...(extras?.isCorporate !== undefined ? { isCorporate: extras.isCorporate } : {}),
  };
}

function redactHeaderRecord(headers?: Record<string, string>): Record<string, string> {
  if (!headers || typeof headers !== 'object') return {};
  const result: Record<string, string> = {};
  for (const [k, v] of Object.entries(headers)) {
    const lower = k.toLowerCase();
    const isSensitive =
      lower.includes('authorization') ||
      lower.includes('token') ||
      lower.includes('secret') ||
      lower.includes('api-key') ||
      lower.includes('apikey');
    result[k] = isSensitive && v ? SECRET_MASK_PLACEHOLDER : v;
  }
  return result;
}

export function mergePreservingMaskedHeaders(
  incoming: Record<string, string> | undefined,
  existing: Record<string, string> | undefined
): Record<string, string> {
  if (!incoming || typeof incoming !== 'object') return existing ? { ...existing } : {};
  const merged: Record<string, string> = {};
  for (const [k, v] of Object.entries(incoming)) {
    if (v === SECRET_MASK_PLACEHOLDER && existing && Object.prototype.hasOwnProperty.call(existing, k)) {
      merged[k] = existing[k];
    } else {
      merged[k] = String(v ?? '');
    }
  }
  return merged;
}

export function redactApiConfigSecrets(config: ApiTesterConfig): ApiTesterConfig & {
  hasLdapBindPassword?: boolean;
  hasAzureClientSecret?: boolean;
  hasSsoClientSecret?: boolean;
} {
  return {
    ...config,
    ldapBindPassword: config.ldapBindPassword ? SECRET_MASK_PLACEHOLDER : '',
    azureClientSecret: config.azureClientSecret ? SECRET_MASK_PLACEHOLDER : '',
    ssoClientSecret: config.ssoClientSecret ? SECRET_MASK_PLACEHOLDER : '',
    headers: redactHeaderRecord(config.headers),
    hasLdapBindPassword: Boolean(config.ldapBindPassword),
    hasAzureClientSecret: Boolean(config.azureClientSecret),
    hasSsoClientSecret: Boolean(config.ssoClientSecret),
  };
}

export function redactResetConfigSecrets(config: ResetApiConfig): ResetApiConfig {
  return {
    ...config,
    headers: redactHeaderRecord(config.headers),
    domainProfiles: Array.isArray(config.domainProfiles)
      ? config.domainProfiles.map((profile) => ({
          ...profile,
          headers: redactHeaderRecord(profile.headers),
        }))
      : [],
  };
}

export function redactWebhookConfigSecrets(config: WebhookConfig): WebhookConfig & { hasSecretToken?: boolean } {
  return {
    ...config,
    secretToken: config.secretToken ? SECRET_MASK_PLACEHOLDER : undefined,
    hasSecretToken: Boolean(config.secretToken),
  };
}

export function redactN8nConfigSecrets(config: N8nConfig): N8nConfig & { hasAuthToken?: boolean } {
  return {
    ...config,
    authToken: config.authToken ? SECRET_MASK_PLACEHOLDER : '',
    hasAuthToken: Boolean(config.authToken),
  };
}

// ----------------------------------------------------------------------------
// BOUNDED LOGIN RATE LIMITER (prevents memory exhaustion & brute force)
// ----------------------------------------------------------------------------

interface LoginAttemptRecord {
  count: number;
  lockedUntil: number;
  lastAttempt: number;
}

const MAX_RATE_LIMIT_ENTRIES = 5000;
const LOGIN_TRACKER_TTL_MS = 60 * 60 * 1000; // 1 hour
const LOCKOUT_DURATION_MS = 15 * 60 * 1000; // 15 minutes
const MAX_FAILED_ATTEMPTS = 5;

const loginFailureTracker = new Map<string, LoginAttemptRecord>();

export function checkLoginRateLimit(key: string): { allowed: boolean; remainingLockMinutes?: number } {
  const now = Date.now();
  const record = loginFailureTracker.get(key);
  if (!record) return { allowed: true };
  if (record.lockedUntil > now) {
    const remainingMinutes = Math.ceil((record.lockedUntil - now) / 60000);
    return { allowed: false, remainingLockMinutes: remainingMinutes };
  }
  if (record.lockedUntil > 0 && now >= record.lockedUntil) {
    loginFailureTracker.delete(key);
    return { allowed: true };
  }
  if (now - record.lastAttempt > LOGIN_TRACKER_TTL_MS) {
    loginFailureTracker.delete(key);
    return { allowed: true };
  }
  return { allowed: true };
}

export function registerFailedLoginAttempt(key: string): void {
  const now = Date.now();

  if (loginFailureTracker.size >= MAX_RATE_LIMIT_ENTRIES) {
    // First evict expired entries
    for (const [trackedKey, rec] of loginFailureTracker.entries()) {
      if (now - rec.lastAttempt > LOGIN_TRACKER_TTL_MS && rec.lockedUntil <= now) {
        loginFailureTracker.delete(trackedKey);
      }
    }
    // Hard FIFO/LRU cap so an attacker rotating IPs cannot grow memory unboundedly
    while (loginFailureTracker.size >= MAX_RATE_LIMIT_ENTRIES) {
      const oldestKey = loginFailureTracker.keys().next().value;
      if (oldestKey === undefined) break;
      loginFailureTracker.delete(oldestKey);
    }
  }

  const existing = loginFailureTracker.get(key);
  const record: LoginAttemptRecord = existing ?? { count: 0, lockedUntil: 0, lastAttempt: now };
  record.count += 1;
  record.lastAttempt = now;
  if (record.count >= MAX_FAILED_ATTEMPTS) {
    record.lockedUntil = now + LOCKOUT_DURATION_MS;
  }
  // Refresh Map insertion order for LRU behavior
  loginFailureTracker.delete(key);
  loginFailureTracker.set(key, record);
}

export function resetFailedLoginAttempts(key: string): void {
  loginFailureTracker.delete(key);
}

export function getLoginRateLimiterSize(): number {
  return loginFailureTracker.size;
}

export function clearLoginRateLimiterForTests(): void {
  loginFailureTracker.clear();
}
