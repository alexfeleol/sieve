import express, { type NextFunction, type Request, type Response } from 'express';
import http from 'http';
import path from 'path';
import fs from 'fs';
import dotenv from 'dotenv';
import crypto from 'crypto';
import bcrypt from 'bcryptjs';

dotenv.config();

import type { ApiTesterConfig, ComplianceRule, Credential, IrrelevantRule, ResetApiConfig } from './src/types';
import {
  INITIAL_API_COLLECTOR_CONFIG,
  INITIAL_API_CONFIG,
  INITIAL_CSV_HEADER_MAPPING,
  INITIAL_N8N_CONFIG,
  INITIAL_RESET_API_CONFIG,
  INITIAL_RULES,
  INITIAL_WEBHOOK_CONFIG,
  cloneDefault,
} from './src/lib/defaults';
import {
  preParseRules,
  evaluateCredential,
  preParseIrrelevantRules,
  getMatchedIrrelevantRules,
  belongsToOrganization,
  matchAliases,
  isSafeRegexPattern,
} from './src/lib/complianceEngine';
import { normalizeDate } from './src/lib/dateUtils';
import { normalizeContext } from './src/lib/normalizeContext';
import { isMasterAdmin } from './src/lib/adminAuth';
import { validatePasswordComplexity } from './src/lib/passwordValidation';
import { calculateDashboardStats } from './src/lib/statsEngine';

import {
  SECRET_MASK_PLACEHOLDER,
  checkLoginRateLimit,
  escapeHtml,
  generateSecureSessionId,
  hashLeakedPassword,
  isPrivateIPv4,
  isPrivateIPv6,
  isSafeLdapUrl,
  isSafeUrl,
  isServerPrivateNetworkAllowed,
  mergePreservingMaskedHeaders,
  pLimit,
  redactApiConfigSecrets,
  redactN8nConfigSecrets,
  redactResetConfigSecrets,
  redactWebhookConfigSecrets,
  registerFailedLoginAttempt,
  renderSafeBodyTemplate,
  resetFailedLoginAttempts,
  safeCompare,
  safeFetch,
  sanitizeCredentialForResponse,
} from './server/security';
import {
  SESSION_TTL_MS,
  flushDb,
  getCredentialsIdMap,
  getCredentialsMap,
  getDefaultOrgDomain,
  getDb,
  getUserCredentials,
  invalidateCredentialsCaches,
  isOwnedByUser,
  isSessionExpired,
  pruneExpiredSessions,
  resetDbCacheForTests,
  saveDb,
  writeDbToDiskAtomic,
} from './server/db';
import {
  escapeLdapFilter,
  resetLdapCredential,
  testConnectionLive,
  verifyAzureAdCredential,
  verifyLdapCredential,
  verifySsoCredential,
} from './server/identityProviders';
import {
  mergeOrInsertCredential,
  parseN8NPayload,
  performPullFromGenericApi,
  performPullFromN8N,
  recalculateComplianceRules,
  recalculateIrrelevantRules,
} from './server/ingestion';
import type { AuthenticatedRequest, CredentialInputRow, StoredUser } from './server/types';

// Re-export core functions to preserve full compatibility with tests and external consumers
export {
  INITIAL_API_COLLECTOR_CONFIG,
  SESSION_TTL_MS,
  belongsToOrganization,
  checkLoginRateLimit,
  escapeHtml,
  escapeLdapFilter,
  evaluateCredential,
  flushDb,
  generateSecureSessionId,
  getCredentialsIdMap,
  getCredentialsMap,
  getDb,
  getDefaultOrgDomain,
  getMatchedIrrelevantRules,
  getUserCredentials,
  isMasterAdmin,
  isOwnedByUser,
  isPrivateIPv4,
  isPrivateIPv6,
  isSafeLdapUrl,
  isSafeRegexPattern,
  isSafeUrl,
  matchAliases,
  mergeOrInsertCredential,
  normalizeContext,
  normalizeDate,
  parseN8NPayload,
  performPullFromGenericApi,
  performPullFromN8N,
  preParseIrrelevantRules,
  preParseRules,
  recalculateComplianceRules,
  recalculateIrrelevantRules,
  registerFailedLoginAttempt,
  renderSafeBodyTemplate,
  resetDbCacheForTests,
  resetFailedLoginAttempts,
  resetLdapCredential,
  safeCompare,
  safeFetch,
  saveDb,
  testConnectionLive,
  verifyAzureAdCredential,
  verifyLdapCredential,
  verifySsoCredential,
  writeDbToDiskAtomic,
};

export const app = express();
app.disable('x-powered-by');

if (process.env.TRUST_PROXY === 'true' || process.env.TRUST_PROXY === '1') {
  app.set('trust proxy', 1);
}

const PORT = Number(process.env.PORT) || 3000;
const SESSION_COOKIE = 'sieve_session';
const STATE_CHANGING_METHODS = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);
// Valid bcrypt hash used for constant-time comparison when username is not found (prevents user enumeration)
const DUMMY_BCRYPT_HASH = '$2b$10$CwTycUXWue0Thq9StjUM0uJ8w5J4n6iQ2rE9vP4L5Z1uH6s2W3K9a';

function parseCookies(cookieHeader: string | undefined): Record<string, string> {
  const cookies: Record<string, string> = {};
  if (!cookieHeader) return cookies;
  const pairs = cookieHeader.split(';');
  for (const pair of pairs) {
    const eqIdx = pair.indexOf('=');
    if (eqIdx === -1) continue;
    const key = pair.slice(0, eqIdx).trim();
    const val = pair.slice(eqIdx + 1).trim();
    if (key) {
      try {
        cookies[key] = decodeURIComponent(val);
      } catch {
        cookies[key] = val;
      }
    }
  }
  return cookies;
}

function buildCookieString(
  name: string,
  value: string,
  options: { maxAgeSeconds?: number; isSecure?: boolean; path?: string } = {}
): string {
  const cookiePath = options.path || '/';
  const sameSite = options.isSecure ? 'SameSite=None' : 'SameSite=Lax';
  const parts = [`${name}=${encodeURIComponent(value)}`, `Path=${cookiePath}`, 'HttpOnly', sameSite];
  if (options.maxAgeSeconds !== undefined) {
    parts.push(`Max-Age=${options.maxAgeSeconds}`);
  }
  if (options.isSecure) {
    parts.push('Secure');
  }
  return parts.join('; ');
}

function isRequestSecure(req: Request): boolean {
  return req.secure || req.headers['x-forwarded-proto'] === 'https';
}

function getExpectedOrigin(req: Request): string {
  const appUrl = (process.env.APP_URL || '').trim().replace(/\/+$/, '');
  if (appUrl) {
    try {
      return new URL(appUrl).origin;
    } catch {
      // Fall through to request host
    }
  }
  const proto = isRequestSecure(req) ? 'https' : 'http';
  const host = req.get('host') || 'localhost:3000';
  return `${proto}://${host}`;
}

function isAllowedCookieOrigin(req: Request): boolean {
  const originHeader = typeof req.headers.origin === 'string' ? req.headers.origin.trim() : '';
  if (!originHeader) return false;
  return originHeader === getExpectedOrigin(req);
}

function extractSessionInfo(req: Request): { token: string; viaCookie: boolean } {
  const authHeader = req.headers.authorization;
  if (authHeader && authHeader.startsWith('Bearer ')) {
    const bearerToken = authHeader.substring(7).trim();
    if (bearerToken && bearerToken !== 'null' && bearerToken !== 'undefined') {
      return { token: bearerToken, viaCookie: false };
    }
  }
  const cookies = parseCookies(req.headers.cookie);
  return { token: (cookies[SESSION_COOKIE] || '').trim(), viaCookie: true };
}

function getClientIp(req: Request): string {
  return (req.ip || req.socket.remoteAddress || 'unknown').trim();
}

// Security headers middleware
app.use((req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  if (req.path.startsWith('/api')) {
    res.setHeader('X-Frame-Options', 'DENY');
    res.setHeader('Content-Security-Policy', "default-src 'none'; frame-ancestors 'none'");
  }
  res.setHeader('X-XSS-Protection', '1; mode=block');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  if (isRequestSecure(req)) {
    res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
  }
  next();
});

// Tight default body limit (1mb globally); 50mb reserved exclusively for authenticated bulk upload & restore
const largeJsonParser = express.json({ limit: '50mb' });
const defaultJsonParser = express.json({ limit: '1mb' });
const defaultUrlEncodedParser = express.urlencoded({ limit: '1mb', extended: true });

app.use((req, res, next) => {
  if (req.path === '/api/credentials/upload' || req.path === '/api/database/restore') {
    return largeJsonParser(req, res, next);
  }
  return defaultJsonParser(req, res, next);
});
app.use(defaultUrlEncodedParser);

// ----------------------------------------------------------------------------
// AUTHENTICATION & AUTHORIZATION MIDDLEWARES
// ----------------------------------------------------------------------------

async function requireAuth(req: AuthenticatedRequest, res: Response, next: NextFunction) {
  const { token, viaCookie } = extractSessionInfo(req);
  if (!token) {
    return res.status(401).json({ error: 'Unauthorized access' });
  }
  if (token.length > 256) {
    return res.status(401).json({ error: 'Session expired or invalid' });
  }

  // CSRF protection: enforce exact Origin header on SameSite=None cookie-authenticated state-changing requests
  if (viaCookie && STATE_CHANGING_METHODS.has(req.method.toUpperCase()) && !isAllowedCookieOrigin(req)) {
    return res.status(403).json({ error: 'Forbidden origin' });
  }

  const db = await getDb();
  const session = Object.prototype.hasOwnProperty.call(db.sessions, token) ? db.sessions[token] : null;

  if (!session) {
    return res.status(401).json({ error: 'Session expired or invalid' });
  }

  if (isSessionExpired(session)) {
    delete db.sessions[token];
    saveDb(db);
    return res.status(401).json({ error: 'Session expired or invalid' });
  }

  req.session = session;
  req.sessionToken = token;
  next();
}

function isAdminUser(
  user: { role?: string; email?: string; username?: string; isMaster?: boolean } | null | undefined
): boolean {
  if (!user) return false;
  return user.role === 'admin' || isMasterAdmin(user);
}

function requireAdmin(req: AuthenticatedRequest, res: Response, next: NextFunction) {
  const user = req.session?.user;
  if (!isAdminUser(user)) {
    return res.status(403).json({ error: 'Acesso restrito a administradores.' });
  }
  next();
}

export const PROTECTED_API_PREFIXES = [
  '/api/credentials',
  '/api/rules',
  '/api/irrelevant-rules',
  '/api/tester',
  '/api/webhook',
  '/api/organization-domains',
  '/api/csv-header-mapping',
  '/api/database',
  '/api/n8n',
  '/api/collector',
  '/api/user',
];

// Systematic defense-in-depth authentication check for sensitive API prefixes
app.use(async (req: AuthenticatedRequest, res: Response, next: NextFunction) => {
  const pathLower = (req.path || '').toLowerCase();
  const isProtected = PROTECTED_API_PREFIXES.some(
    (prefix) => pathLower === prefix || pathLower.startsWith(prefix + '/')
  );
  if (isProtected) {
    return requireAuth(req, res, next);
  }
  next();
});

// ----------------------------------------------------------------------------
// API AUTH ROUTES (Local First-Run Setup & Local Username/Password Auth)
// ----------------------------------------------------------------------------

const VALID_USERNAME_REGEX = /^[a-z0-9._@-]{3,64}$/;

app.get('/api/auth/status', async (_req: Request, res: Response) => {
  const db = await getDb();
  const hasUsers = Array.isArray(db.users) && db.users.length > 0;
  res.json({ needsSetup: !hasUsers });
});

app.post('/api/auth/setup', async (req: Request, res: Response) => {
  try {
    const db = await getDb();
    if (!Array.isArray(db.users)) db.users = [];

    if (db.users.length > 0) {
      return res.status(403).json({
        error: 'A configuração inicial já foi concluída. Faça login com seu usuário e senha.',
      });
    }

    const body = (req.body || {}) as Record<string, unknown>;
    const rawUsername = String(body.username || body.email || '').trim().toLowerCase();
    const rawPassword = typeof body.password === 'string' ? body.password.trim() : '';
    const rawName = typeof body.name === 'string' ? body.name.trim() : '';
    const rawEmail = typeof body.email === 'string' ? body.email.trim().toLowerCase() : '';

    if (!rawUsername || !VALID_USERNAME_REGEX.test(rawUsername)) {
      return res.status(400).json({
        error:
          'Informe um usuário válido (3 a 64 caracteres: letras, números, ponto, traço, sublinhado ou e-mail).',
      });
    }

    if (!rawPassword) {
      return res.status(400).json({ error: 'A senha de acesso é obrigatória.' });
    }

    const complexity = validatePasswordComplexity(rawPassword);
    if (!complexity.valid) {
      return res.status(400).json({
        error: `A senha não atende aos critérios de segurança: ${complexity.errors.join(', ')}.`,
      });
    }

    const passwordHash = await bcrypt.hash(rawPassword, 10);

    // Atomic re-check after async hash to prevent concurrent first-run race conditions
    if (db.users.length > 0) {
      return res.status(403).json({
        error: 'A configuração inicial já foi concluída. Faça login com seu usuário e senha.',
      });
    }

    const resolvedEmail = rawUsername.includes('@')
      ? rawUsername
      : rawEmail && rawEmail.includes('@')
        ? rawEmail
        : `${rawUsername}@local.sieve`;

    const basePrefix = (rawUsername.includes('@') ? rawUsername.split('@')[0] : rawUsername) || 'admin';
    const defaultName = basePrefix.charAt(0).toUpperCase() + basePrefix.slice(1);
    const resolvedName = rawName.length >= 2 ? rawName : defaultName;

    const masterUser: StoredUser = {
      id: `usr_${crypto.randomBytes(8).toString('hex')}`,
      username: rawUsername,
      name: resolvedName,
      email: resolvedEmail,
      role: 'admin',
      isMaster: true,
      createdAt: new Date().toISOString(),
      passwordHash,
    };

    db.users.push(masterUser);

    const sessionId = generateSecureSessionId('sess_usr_');
    const sessionUser = {
      id: masterUser.id,
      username: masterUser.username,
      email: masterUser.email,
      name: masterUser.name,
      role: masterUser.role,
      isMaster: true,
      createdAt: masterUser.createdAt,
    };

    db.sessions[sessionId] = {
      user: sessionUser,
      createdAt: new Date().toISOString(),
    };
    saveDb(db);

    res.setHeader(
      'Set-Cookie',
      buildCookieString(SESSION_COOKIE, sessionId, {
        maxAgeSeconds: Math.floor(SESSION_TTL_MS / 1000),
        isSecure: isRequestSecure(req),
      })
    );

    res.status(201).json({ success: true, sessionId, user: sessionUser });
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : String(err);
    res.status(500).json({ error: 'Falha ao concluir a configuração inicial: ' + msg });
  }
});

app.post('/api/auth/login', async (req: Request, res: Response) => {
  const clientIp = getClientIp(req);
  const ipRateLimit = checkLoginRateLimit(clientIp);
  if (!ipRateLimit.allowed) {
    return res.status(429).json({
      error: `Muitas tentativas inválidas. Acesso temporariamente bloqueado por ${ipRateLimit.remainingLockMinutes} minuto(s).`,
    });
  }

  const body = (req.body || {}) as Record<string, unknown>;
  const identifier = String(body.username || body.email || '').toLowerCase().trim();
  const providedPassword = typeof body.password === 'string' ? body.password.trim() : '';

  const accountKey = identifier ? `acct:${identifier}` : '';
  if (accountKey) {
    const acctRateLimit = checkLoginRateLimit(accountKey);
    if (!acctRateLimit.allowed) {
      return res.status(429).json({
        error: `Muitas tentativas inválidas. Acesso temporariamente bloqueado por ${acctRateLimit.remainingLockMinutes} minuto(s).`,
      });
    }
  }

  const db = await getDb();
  if (!Array.isArray(db.users) || db.users.length === 0) {
    return res.status(409).json({
      error: 'Nenhum usuário cadastrado ainda. Conclua a configuração inicial primeiro.',
      needsSetup: true,
    });
  }

  if (!identifier || !providedPassword) {
    registerFailedLoginAttempt(clientIp);
    if (accountKey) registerFailedLoginAttempt(accountKey);
    return res.status(401).json({ error: 'Usuário ou senha inválidos.' });
  }

  const dbUser = db.users.find(
    (u) =>
      (u.username && u.username.toLowerCase().trim() === identifier) ||
      (u.email && u.email.toLowerCase().trim() === identifier)
  );

  let isPasswordValid: boolean;
  try {
    const hashToCompare = dbUser?.passwordHash || DUMMY_BCRYPT_HASH;
    const matched = await bcrypt.compare(providedPassword, hashToCompare);
    isPasswordValid = Boolean(dbUser?.passwordHash && matched);
  } catch {
    isPasswordValid = false;
  }

  if (!dbUser || !isPasswordValid) {
    registerFailedLoginAttempt(clientIp);
    if (accountKey) registerFailedLoginAttempt(accountKey);
    return res.status(401).json({ error: 'Usuário ou senha inválidos.' });
  }

  resetFailedLoginAttempts(clientIp);
  if (accountKey) resetFailedLoginAttempts(accountKey);

  const sessionId = generateSecureSessionId('sess_usr_');
  const sessionUser = {
    id: dbUser.id,
    username: dbUser.username || dbUser.email,
    email: dbUser.email,
    name: dbUser.name,
    picture: dbUser.picture,
    role: 'admin' as const,
    isMaster: true,
    createdAt: dbUser.createdAt,
  };

  db.sessions[sessionId] = {
    user: sessionUser,
    createdAt: new Date().toISOString(),
  };
  saveDb(db);

  res.setHeader(
    'Set-Cookie',
    buildCookieString(SESSION_COOKIE, sessionId, {
      maxAgeSeconds: Math.floor(SESSION_TTL_MS / 1000),
      isSecure: isRequestSecure(req),
    })
  );

  res.json({ success: true, sessionId, user: sessionUser });
});

// Legacy bypass endpoint permanently disabled
app.post('/api/auth/bypass', (_req: Request, res: Response) => {
  return res.status(410).json({
    error: 'Endpoint descontinuado. Utilize o login local (/api/auth/login).',
  });
});

app.get('/api/auth/me', async (req: Request, res: Response) => {
  const { token } = extractSessionInfo(req);
  if (!token) {
    return res.status(401).json({ error: 'Unauthorized access' });
  }
  if (token.length > 256) {
    return res.status(401).json({ error: 'Session expired or invalid' });
  }

  const db = await getDb();
  const session = Object.prototype.hasOwnProperty.call(db.sessions, token) ? db.sessions[token] : null;

  if (!session || isSessionExpired(session)) {
    if (session) {
      delete db.sessions[token];
      saveDb(db);
    }
    return res.status(401).json({ error: 'Session expired or invalid' });
  }

  res.json({ user: session.user });
});

app.post('/api/auth/logout', async (req: Request, res: Response) => {
  const { token, viaCookie } = extractSessionInfo(req);
  if (viaCookie && token && !isAllowedCookieOrigin(req)) {
    return res.status(403).json({ error: 'Forbidden origin' });
  }
  if (token && token.length <= 256) {
    const db = await getDb();
    if (Object.prototype.hasOwnProperty.call(db.sessions, token)) {
      delete db.sessions[token];
      saveDb(db);
    }
  }
  res.setHeader('Set-Cookie', buildCookieString(SESSION_COOKIE, '', { maxAgeSeconds: 0, isSecure: isRequestSecure(req) }));
  res.json({ success: true });
});

// ----------------------------------------------------------------------------
// SINGLE ADMINISTRATOR PROFILE CONTROLLERS
// ----------------------------------------------------------------------------

async function verifyUserPasswordAsync(
  user: StoredUser | undefined,
  passwordAttempt: string
): Promise<boolean> {
  if (!passwordAttempt || typeof passwordAttempt !== 'string') return false;
  const trimmed = passwordAttempt.trim();
  if (!trimmed || !user?.passwordHash) return false;
  try {
    return await bcrypt.compare(trimmed, user.passwordHash);
  } catch {
    return false;
  }
}

app.get('/api/user/profile', requireAuth, async (req: AuthenticatedRequest, res: Response) => {
  try {
    const sessionUser = req.session?.user;
    if (!sessionUser) {
      return res.status(401).json({ error: 'Sessão não autenticada.' });
    }

    const db = await getDb();
    if (!db.users) db.users = [];

    const userEmail = (sessionUser.email || '').toLowerCase().trim();
    const userUsername = (sessionUser.username || '').toLowerCase().trim();
    const userId = sessionUser.id;

    let dbUser = db.users.find(
      (u) =>
        u.id === userId ||
        (userUsername && u.username && u.username.toLowerCase().trim() === userUsername) ||
        (userEmail && u.email && u.email.toLowerCase().trim() === userEmail)
    );

    if (!dbUser) {
      const derivedUsername = userUsername || (userEmail ? userEmail.split('@')[0] : 'admin');
      dbUser = {
        id: userId || `usr_${crypto.randomBytes(8).toString('hex')}`,
        username: derivedUsername,
        name: sessionUser.name || 'Administrador',
        email: userEmail || `${derivedUsername}@local.sieve`,
        role: 'admin',
        isMaster: true,
        createdAt: new Date().toISOString(),
        picture: sessionUser.picture,
      };
      db.users.push(dbUser);
      saveDb(db);
    }

    res.json({
      user: {
        id: dbUser.id,
        username: dbUser.username || (dbUser.email ? dbUser.email.split('@')[0] : 'admin'),
        name: dbUser.name,
        email: dbUser.email,
        role: 'admin',
        createdAt: dbUser.createdAt,
        picture: dbUser.picture,
        hasPassword: Boolean(dbUser.passwordHash),
        isMaster: true,
      },
    });
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : String(err);
    res.status(500).json({ error: 'Falha ao carregar perfil: ' + msg });
  }
});

app.post('/api/user/verify-password', requireAuth, async (req: AuthenticatedRequest, res: Response) => {
  try {
    const sessionUser = req.session?.user;
    if (!sessionUser) {
      return res.status(401).json({ error: 'Sessão não autenticada.' });
    }

    const userEmail = (sessionUser.email || '').toLowerCase().trim();
    const userUsername = (sessionUser.username || '').toLowerCase().trim();
    const userId = sessionUser.id;
    const ipRateKey = `pwd-check:ip:${getClientIp(req)}`;
    const acctRateKey = `pwd-check:acct:${userUsername || userEmail || userId}`;

    const ipLimit = checkLoginRateLimit(ipRateKey);
    if (!ipLimit.allowed) {
      return res.status(429).json({
        valid: false,
        error: `Muitas tentativas inválidas. Acesso temporariamente bloqueado por ${ipLimit.remainingLockMinutes} minuto(s).`,
      });
    }
    const acctLimit = checkLoginRateLimit(acctRateKey);
    if (!acctLimit.allowed) {
      return res.status(429).json({
        valid: false,
        error: `Muitas tentativas inválidas. Acesso temporariamente bloqueado por ${acctLimit.remainingLockMinutes} minuto(s).`,
      });
    }

    const { currentPassword } = (req.body || {}) as { currentPassword?: unknown };
    if (!currentPassword || typeof currentPassword !== 'string' || !currentPassword.trim()) {
      return res.status(400).json({ valid: false, error: 'A senha atual é obrigatória.' });
    }

    const db = await getDb();
    const dbUser = (db.users || []).find(
      (u) =>
        u.id === userId ||
        (userUsername && u.username && u.username.toLowerCase().trim() === userUsername) ||
        (userEmail && u.email && u.email.toLowerCase().trim() === userEmail)
    );
    const isValid = await verifyUserPasswordAsync(dbUser, currentPassword);
    if (!isValid) {
      registerFailedLoginAttempt(ipRateKey);
      registerFailedLoginAttempt(acctRateKey);
      return res.status(400).json({ valid: false, error: 'A senha atual informada está incorreta.' });
    }

    resetFailedLoginAttempts(ipRateKey);
    resetFailedLoginAttempts(acctRateKey);
    res.json({ valid: true, message: 'Senha atual verificada com sucesso.' });
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : String(err);
    res.status(500).json({ valid: false, error: 'Falha ao verificar senha: ' + msg });
  }
});

app.put('/api/user/profile', requireAuth, async (req: AuthenticatedRequest, res: Response) => {
  try {
    const sessionUser = req.session?.user;
    if (!sessionUser) {
      return res.status(401).json({ error: 'Sessão não autenticada.' });
    }

    const { name, username, currentPassword, newPassword } = (req.body || {}) as Record<string, unknown>;

    if (!name || typeof name !== 'string' || name.trim().length < 2) {
      return res.status(400).json({ error: 'Nome de exibição é obrigatório (mínimo de 2 caracteres).' });
    }

    const trimmedName = name.trim();
    const db = await getDb();
    if (!db.users) db.users = [];

    const userEmail = (sessionUser.email || '').toLowerCase().trim();
    const userUsername = (sessionUser.username || '').toLowerCase().trim();
    const userId = sessionUser.id;
    const ipRateKey = `pwd-check:ip:${getClientIp(req)}`;
    const acctRateKey = `pwd-check:acct:${userUsername || userEmail || userId}`;

    let dbUser = db.users.find(
      (u) =>
        u.id === userId ||
        (userUsername && u.username && u.username.toLowerCase().trim() === userUsername) ||
        (userEmail && u.email && u.email.toLowerCase().trim() === userEmail)
    );

    const existingUsername = (dbUser?.username || userUsername || (userEmail ? userEmail.split('@')[0] : 'admin')).toLowerCase().trim();
    let targetUsername = existingUsername;

    if (username !== undefined && username !== null && String(username).trim() !== '') {
      const normalized = String(username).toLowerCase().trim();
      if (!/^[a-z0-9._@-]{3,64}$/.test(normalized)) {
        return res.status(400).json({
          error: 'Usuário inválido (use entre 3 e 64 caracteres: letras, números, ponto, hífen ou sublinhado).',
        });
      }
      targetUsername = normalized;
    }

    if (!dbUser) {
      dbUser = {
        id: userId || `usr_${crypto.randomBytes(8).toString('hex')}`,
        username: targetUsername,
        name: trimmedName,
        email: userEmail || `${targetUsername}@local.sieve`,
        role: 'admin',
        isMaster: true,
        createdAt: new Date().toISOString(),
      };
      db.users.push(dbUser);
    }

    const currentPassStr = String(currentPassword || '').trim();

    const checkAndVerifyProfilePassword = async (
      missingMessage: string
    ): Promise<{ ok: true } | { ok: false; status: number; error: string }> => {
      const ipLimit = checkLoginRateLimit(ipRateKey);
      if (!ipLimit.allowed) {
        return {
          ok: false,
          status: 429,
          error: `Muitas tentativas inválidas. Acesso temporariamente bloqueado por ${ipLimit.remainingLockMinutes} minuto(s).`,
        };
      }
      const acctLimit = checkLoginRateLimit(acctRateKey);
      if (!acctLimit.allowed) {
        return {
          ok: false,
          status: 429,
          error: `Muitas tentativas inválidas. Acesso temporariamente bloqueado por ${acctLimit.remainingLockMinutes} minuto(s).`,
        };
      }
      if (!currentPassStr) {
        return { ok: false, status: 400, error: missingMessage };
      }
      const isValid = await verifyUserPasswordAsync(dbUser, currentPassStr);
      if (!isValid) {
        registerFailedLoginAttempt(ipRateKey);
        registerFailedLoginAttempt(acctRateKey);
        return { ok: false, status: 400, error: 'A senha atual informada está incorreta.' };
      }
      resetFailedLoginAttempts(ipRateKey);
      resetFailedLoginAttempts(acctRateKey);
      return { ok: true };
    };

    let currentPasswordVerified = false;

    if (targetUsername !== existingUsername && dbUser.passwordHash) {
      const usernameCheck = await checkAndVerifyProfilePassword(
        'Informe a senha atual para confirmar a alteração do usuário de acesso.'
      );
      if (!usernameCheck.ok) {
        return res.status(usernameCheck.status).json({ error: usernameCheck.error });
      }
      currentPasswordVerified = true;
    }

    let passwordChanged = false;

    if (newPassword !== undefined && newPassword !== null && String(newPassword).length > 0) {
      const passStr = String(newPassword).trim();

      if (dbUser.passwordHash) {
        if (!currentPasswordVerified) {
          const passCheck = await checkAndVerifyProfilePassword(
            'A senha atual é necessária para autorizar a alteração de senha.'
          );
          if (!passCheck.ok) {
            return res.status(passCheck.status).json({ error: passCheck.error });
          }
          currentPasswordVerified = true;
        }
        if (passStr === currentPassStr) {
          return res.status(400).json({ error: 'A nova senha deve ser diferente da senha atual.' });
        }
      }

      const complexity = validatePasswordComplexity(passStr);
      if (!complexity.valid) {
        return res.status(400).json({
          error: `A nova senha deve ser complexa: ${complexity.errors.join(', ')}.`,
        });
      }

      dbUser.passwordHash = await bcrypt.hash(passStr, 10);
      passwordChanged = true;
    }

    dbUser.name = trimmedName;
    dbUser.username = targetUsername;
    dbUser.role = 'admin';
    dbUser.isMaster = true;

    sessionUser.name = trimmedName;
    sessionUser.username = targetUsername;
    sessionUser.role = 'admin';
    sessionUser.isMaster = true;

    if (db.sessions) {
      for (const sessKey of Object.keys(db.sessions)) {
        const sess = db.sessions[sessKey];
        const belongsToUser =
          sess?.user?.id === dbUser.id ||
          (userUsername && sess?.user?.username?.toLowerCase().trim() === userUsername) ||
          (userEmail && sess?.user?.email?.toLowerCase().trim() === userEmail);
        if (!belongsToUser) continue;

        if (passwordChanged && sessKey !== req.sessionToken) {
          delete db.sessions[sessKey];
        } else {
          sess.user.name = trimmedName;
          sess.user.username = targetUsername;
          sess.user.role = 'admin';
          sess.user.isMaster = true;
        }
      }
    }

    saveDb(db);

    res.json({
      success: true,
      user: {
        id: dbUser.id,
        username: dbUser.username,
        name: dbUser.name,
        email: dbUser.email,
        role: 'admin',
        picture: dbUser.picture,
        hasPassword: Boolean(dbUser.passwordHash),
        isMaster: true,
      },
    });
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : String(err);
    res.status(500).json({ error: 'Falha ao atualizar perfil: ' + msg });
  }
});

app.delete('/api/user/profile', requireAuth, async (req: AuthenticatedRequest, res: Response) => {
  const sessionUser = req.session?.user;
  if (!sessionUser) {
    return res.status(401).json({ error: 'Sessão não autenticada.' });
  }

  const adminIdentifier = sessionUser.username || sessionUser.name || 'administrador';
  return res.status(403).json({
    error: `A conta única de administrador (${adminIdentifier}) não pode ser excluída.`,
  });
});

// ----------------------------------------------------------------------------
// CREDENTIAL AUDITING CONTROLLERS
// ----------------------------------------------------------------------------

app.get('/api/credentials', requireAuth, async (req: AuthenticatedRequest, res: Response) => {
  const db = await getDb();
  const sessionUser = req.session?.user;
  const currentEmail = (sessionUser?.email || '').toLowerCase().trim();
  const currentUserId = sessionUser?.id || '';

  const userCredentials = getUserCredentials(db, currentEmail, currentUserId);

  const search = String(req.query.search || '').toLowerCase();
  const source = String(req.query.source || '');
  const status = String(req.query.status || '');
  const compliance = String(req.query.compliance || '');
  const hasSearch = search.length > 0;

  // Prototype-safe Map for password frequency counting
  const pwdFreq = new Map<string, number>();
  const list: Credential[] = [];

  for (let i = 0; i < userCredentials.length; i++) {
    const c = userCredentials[i];

    const pwd = (c.password || '').trim();
    if (pwd) {
      pwdFreq.set(pwd, (pwdFreq.get(pwd) ?? 0) + 1);
    }

    if (source && c.source !== source) continue;
    if (status && c.testStatus !== status) continue;
    if (compliance && c.complianceStatus !== compliance) continue;

    if (hasSearch) {
      const uMatch = String(c.username || '').toLowerCase().includes(search);
      const eMatch = String(c.email || '').toLowerCase().includes(search);
      const urlMatch = String(c.url || '').toLowerCase().includes(search);
      if (!uMatch && !eMatch && !urlMatch) continue;
    }

    list.push(c);
  }

  const total = list.length;
  const pageParam = req.query.page !== undefined ? Number(req.query.page) : undefined;
  const limitParam = req.query.limit !== undefined ? Number(req.query.limit) : undefined;
  let slicedList = list;
  let page = 1;
  let limit = total;

  if (
    pageParam !== undefined &&
    limitParam !== undefined &&
    Number.isFinite(pageParam) &&
    Number.isFinite(limitParam) &&
    pageParam >= 1 &&
    limitParam >= 1
  ) {
    page = Math.floor(pageParam);
    limit = Math.min(2000, Math.floor(limitParam));
    const start = (page - 1) * limit;
    slicedList = list.slice(start, start + limit);
  }

  const domains = db.organizationDomains || [];
  const normalizedDomains = domains.map((d) => d.trim().toLowerCase()).filter(Boolean);

  const cleanList = slicedList.map((c) => {
    const trimmedPwd = (c.password || '').trim();
    const isLegacyUnsaltedSha256 =
      typeof c.passwordHash === 'string' && /^[a-f0-9]{64}$/i.test(c.passwordHash);
    let pwdHash = c.passwordHash || '';
    if ((!pwdHash || isLegacyUnsaltedSha256) && trimmedPwd) {
      pwdHash = hashLeakedPassword(trimmedPwd);
      c.passwordHash = pwdHash;
    }
    return {
      ...sanitizeCredentialForResponse(c, {
        passwordCount: trimmedPwd ? pwdFreq.get(trimmedPwd) ?? 0 : 0,
        isCorporate: belongsToOrganization(c, normalizedDomains),
      }),
      passwordHash: pwdHash,
    };
  });

  res.json({
    credentials: cleanList,
    organizationDomains: domains,
    total,
    page,
    limit,
    pagination: { total, page, limit },
  });
});

async function handleSearchPasswords(req: AuthenticatedRequest, res: Response, queryText: string) {
  const db = await getDb();
  const sessionUser = req.session?.user;
  const currentEmail = (sessionUser?.email || '').toLowerCase().trim();
  const currentUserId = sessionUser?.id || '';
  const q = queryText.toLowerCase().trim();

  if (!q) {
    return res.json({ ids: [] });
  }

  const userCredentials = getUserCredentials(db, currentEmail, currentUserId);
  const matchingIds: string[] = [];
  for (let i = 0; i < userCredentials.length; i++) {
    const c = userCredentials[i];
    if (c.password && String(c.password).toLowerCase().includes(q)) {
      matchingIds.push(c.id);
    }
  }

  res.json({ ids: matchingIds });
}

// Preferred POST route keeps searched passwords out of URLs / proxy logs
app.post('/api/credentials/search-passwords', requireAuth, (req: AuthenticatedRequest, res: Response) => {
  const q = typeof req.body?.q === 'string' ? req.body.q : '';
  return handleSearchPasswords(req, res, q);
});

// Legacy GET alias retained for backward compatibility
app.get('/api/credentials/search-passwords', requireAuth, (req: AuthenticatedRequest, res: Response) => {
  const q = typeof req.query.q === 'string' ? req.query.q : '';
  return handleSearchPasswords(req, res, q);
});

app.post('/api/credentials/reveal', requireAuth, async (req: AuthenticatedRequest, res: Response) => {
  const { id } = (req.body || {}) as { id?: string };
  if (!id) {
    return res.status(400).json({ error: 'ID da credencial não informado.' });
  }
  const db = await getDb();
  const sessionUser = req.session?.user;
  const currentEmail = (sessionUser?.email || '').toLowerCase().trim();
  const currentUserId = sessionUser?.id || '';

  const credMap = getCredentialsIdMap(db);
  const credIndex = credMap.get(id);
  if (credIndex === undefined) {
    return res.status(404).json({ error: 'Credencial não encontrada.' });
  }
  const cred = db.credentials[credIndex];
  if (!isOwnedByUser(cred, currentEmail, currentUserId)) {
    return res.status(403).json({ error: 'Acesso negado a esta credencial.' });
  }
  res.json({ password: cred.password || '' });
});

app.post('/api/credentials/reveal-all', requireAuth, async (req: AuthenticatedRequest, res: Response) => {
  const { ids } = (req.body || {}) as { ids?: unknown };
  if (!Array.isArray(ids)) {
    return res.status(400).json({ error: 'Lista de IDs inválida.' });
  }
  const db = await getDb();
  const sessionUser = req.session?.user;
  const currentEmail = (sessionUser?.email || '').toLowerCase().trim();
  const currentUserId = sessionUser?.id || '';

  const credMap = getCredentialsIdMap(db);
  const passwords: Record<string, string> = {};
  for (const id of ids) {
    if (typeof id !== 'string') continue;
    const credIndex = credMap.get(id);
    if (credIndex !== undefined) {
      const cred = db.credentials[credIndex];
      if (isOwnedByUser(cred, currentEmail, currentUserId)) {
        passwords[id] = cred.password || '';
      }
    }
  }
  res.json({ passwords });
});

app.post('/api/credentials/delete-many', requireAuth, async (req: AuthenticatedRequest, res: Response) => {
  const { ids } = (req.body || {}) as { ids?: unknown };
  if (!Array.isArray(ids)) {
    return res.status(400).json({ error: 'Nenhum ID fornecido' });
  }
  const db = await getDb();
  const sessionUser = req.session?.user;
  const currentEmail = (sessionUser?.email || '').toLowerCase().trim();
  const currentUserId = sessionUser?.id || '';
  const allowUnowned = isAdminUser(sessionUser);

  const idsSet = new Set(ids.filter((x): x is string => typeof x === 'string'));
  const initialCount = db.credentials.length;
  db.credentials = db.credentials.filter((c) => {
    if (!idsSet.has(c.id)) return true;
    if (!isOwnedByUser(c, currentEmail, currentUserId, { allowUnowned })) return true;
    return false;
  });
  const deletedCount = initialCount - db.credentials.length;
  invalidateCredentialsCaches();
  saveDb(db);
  res.json({ success: true, count: deletedCount, deletedCount });
});

app.post('/api/credentials/clear-all', requireAuth, async (req: AuthenticatedRequest, res: Response) => {
  const db = await getDb();
  const sessionUser = req.session?.user;
  const currentEmail = (sessionUser?.email || '').toLowerCase().trim();
  const currentUserId = sessionUser?.id || '';
  // Non-admins only clear credentials explicitly owned by them, preserving global/collector-ingested data
  const allowUnowned = isAdminUser(sessionUser);

  db.credentials = db.credentials.filter(
    (c) => !isOwnedByUser(c, currentEmail, currentUserId, { allowUnowned })
  );
  invalidateCredentialsCaches();
  saveDb(db);
  res.json({ success: true });
});

app.patch('/api/credentials/:id', requireAuth, async (req: AuthenticatedRequest, res: Response) => {
  const { id } = req.params;
  const { internal, ctiNote } = (req.body || {}) as { internal?: unknown; ctiNote?: unknown };
  const db = await getDb();
  const sessionUser = req.session?.user;
  const currentEmail = (sessionUser?.email || '').toLowerCase().trim();
  const currentUserId = sessionUser?.id || '';

  const credMap = getCredentialsIdMap(db);
  const credIndex = credMap.get(id);
  if (credIndex === undefined) {
    return res.status(404).json({ error: 'Credencial não encontrada' });
  }
  const cred = db.credentials[credIndex];
  if (!isOwnedByUser(cred, currentEmail, currentUserId)) {
    return res.status(403).json({ error: 'Acesso negado a esta credencial.' });
  }
  if (internal !== undefined) {
    cred.internal = normalizeContext(internal);
  }
  if (ctiNote !== undefined) {
    cred.ctiNote = String(ctiNote || '').trim();
  }
  saveDb(db);
  // Never leak plaintext password in PATCH response
  res.json({ success: true, credential: sanitizeCredentialForResponse(cred) });
});

app.post('/api/credentials/update-context-batch', requireAuth, async (req: AuthenticatedRequest, res: Response) => {
  const { ids, internal, context } = (req.body || {}) as { ids?: unknown; internal?: unknown; context?: unknown };
  if (!Array.isArray(ids)) {
    return res.status(400).json({ error: 'Lista de IDs inválida.' });
  }
  const db = await getDb();
  const sessionUser = req.session?.user;
  const currentEmail = (sessionUser?.email || '').toLowerCase().trim();
  const currentUserId = sessionUser?.id || '';
  const allowUnowned = isAdminUser(sessionUser);

  const normalizedInternal = normalizeContext(context !== undefined ? context : internal);
  const idSet = new Set(ids.filter((x): x is string => typeof x === 'string'));
  let updatedCount = 0;

  db.credentials.forEach((c) => {
    if (idSet.has(c.id) && isOwnedByUser(c, currentEmail, currentUserId, { allowUnowned })) {
      c.internal = normalizedInternal;
      updatedCount++;
    }
  });

  if (updatedCount > 0) {
    saveDb(db);
  }
  res.json({ success: true, updatedCount, context: normalizedInternal });
});

app.post('/api/credentials/upload', requireAuth, async (req: AuthenticatedRequest, res: Response) => {
  const body = (req.body || {}) as { rows?: unknown; credentials?: unknown };
  const credentials = Array.isArray(body.rows) ? body.rows : body.credentials;
  if (!Array.isArray(credentials)) {
    return res.status(400).json({ error: 'Formato inválido. Esperado array de credenciais.' });
  }

  const db = await getDb();
  const sessionUser = req.session?.user;
  const currentEmail = (sessionUser?.email || '').toLowerCase().trim();
  const currentUserId = sessionUser?.id || '';

  const now = new Date().toISOString();
  let added = 0;
  let updated = 0;

  const credentialsMap = getCredentialsMap(db);
  const parsedRules = preParseRules(db.rules);
  const parsedIrrRules = preParseIrrelevantRules(db.irrelevantRules);

  for (const row of credentials as CredentialInputRow[]) {
    if (!row || typeof row !== 'object') continue;
    const { isNew } = mergeOrInsertCredential(
      db,
      row,
      parsedRules,
      parsedIrrRules,
      credentialsMap,
      'Importação Manual',
      '',
      now,
      currentUserId,
      currentEmail
    );
    if (isNew) added++;
    else updated++;
  }

  saveDb(db);
  res.json({ success: true, added, updated, total: db.credentials.length });
});

// ----------------------------------------------------------------------------
// RULES & IRRELEVANT RULES CONTROLLERS
// ----------------------------------------------------------------------------

function validateRuleRegexIfNeeded(type: unknown, value: unknown): string | null {
  if (type === 'regex_match') {
    const valStr = typeof value === 'string' ? value.trim() : '';
    if (!valStr) {
      return 'Expressão regular não pode ser vazia para regras do tipo regex_match.';
    }
    if (!isSafeRegexPattern(valStr)) {
      return 'Expressão regular inválida, muito longa (>250 chars) ou suscetível a ReDoS (quantificadores aninhados).';
    }
  }
  return null;
}

app.get('/api/rules', requireAuth, async (_req: AuthenticatedRequest, res: Response) => {
  const db = await getDb();
  res.json({ rules: db.rules });
});

app.post('/api/rules/restore-defaults', requireAuth, requireAdmin, async (_req: AuthenticatedRequest, res: Response) => {
  const db = await getDb();
  db.rules = cloneDefault(INITIAL_RULES).map((r) => ({ ...r, enabled: false }));
  recalculateComplianceRules(db);
  saveDb(db);
  res.json({ success: true, rules: db.rules });
});

app.post('/api/rules/update', requireAuth, requireAdmin, async (req: AuthenticatedRequest, res: Response) => {
  const { id, enabled, value, name, description, type } = (req.body || {}) as Partial<ComplianceRule>;
  const db = await getDb();
  const rule = db.rules.find((r) => r.id === id);

  if (!rule) {
    return res.status(404).json({ error: 'Regra não encontrada' });
  }

  const nextType = type ?? rule.type;
  const nextValue = value !== undefined ? value : rule.value;
  const regexErr = validateRuleRegexIfNeeded(nextType, nextValue);
  if (regexErr) {
    return res.status(400).json({ error: regexErr });
  }

  if (enabled !== undefined) rule.enabled = Boolean(enabled);
  if (value !== undefined) rule.value = String(value);
  if (name !== undefined) rule.name = String(name);
  if (description !== undefined) rule.description = String(description);
  if (type !== undefined) rule.type = type;

  // Clear stale cached pre-parsed properties so rule recompiles cleanly
  delete rule._parsedInt;
  delete rule._parsedValues;
  delete rule._cachedRegex;

  recalculateComplianceRules(db);
  saveDb(db);
  res.json({ success: true, rule, rules: db.rules });
});

app.post('/api/rules/create', requireAuth, requireAdmin, async (req: AuthenticatedRequest, res: Response) => {
  const { name, description, type, value, enabled } = (req.body || {}) as Partial<ComplianceRule>;
  if (!name || !type) {
    return res.status(400).json({ error: 'Nome e tipo da regra são obrigatórios' });
  }

  const regexErr = validateRuleRegexIfNeeded(type, value);
  if (regexErr) {
    return res.status(400).json({ error: regexErr });
  }

  const db = await getDb();
  const newRule: ComplianceRule = {
    id: 'rule_' + crypto.randomBytes(6).toString('hex'),
    name: String(name),
    description: String(description || ''),
    type,
    value: String(value || ''),
    enabled: enabled !== undefined ? Boolean(enabled) : true,
  };
  db.rules.push(newRule);
  recalculateComplianceRules(db);
  saveDb(db);
  res.json({ success: true, rule: newRule, rules: db.rules });
});

app.delete('/api/rules/:id', requireAuth, requireAdmin, async (req: AuthenticatedRequest, res: Response) => {
  const { id } = req.params;
  const db = await getDb();
  db.rules = db.rules.filter((r) => r.id !== id);
  recalculateComplianceRules(db);
  saveDb(db);
  res.json({ success: true, rules: db.rules });
});

app.get('/api/irrelevant-rules', requireAuth, async (_req: AuthenticatedRequest, res: Response) => {
  const db = await getDb();
  res.json({ irrelevantRules: db.irrelevantRules || [] });
});

app.post('/api/irrelevant-rules/update', requireAuth, requireAdmin, async (req: AuthenticatedRequest, res: Response) => {
  const { id, enabled, value, name, description, type } = (req.body || {}) as Partial<IrrelevantRule>;
  const db = await getDb();
  if (!db.irrelevantRules) db.irrelevantRules = [];
  const rule = db.irrelevantRules.find((r) => r.id === id);

  if (!rule) {
    return res.status(404).json({ error: 'Regra de irrelevância não encontrada' });
  }

  const nextType = type ?? rule.type;
  const nextValue = value !== undefined ? value : rule.value;
  const regexErr = validateRuleRegexIfNeeded(nextType, nextValue);
  if (regexErr) {
    return res.status(400).json({ error: regexErr });
  }

  if (enabled !== undefined) rule.enabled = Boolean(enabled);
  if (value !== undefined) rule.value = String(value);
  if (name !== undefined) rule.name = String(name);
  if (description !== undefined) rule.description = String(description);
  if (type !== undefined) rule.type = type;

  recalculateIrrelevantRules(db);
  saveDb(db);
  res.json({ success: true, irrelevantRules: db.irrelevantRules });
});

app.post('/api/irrelevant-rules/create', requireAuth, requireAdmin, async (req: AuthenticatedRequest, res: Response) => {
  const { name, description, type, value, enabled } = (req.body || {}) as Partial<IrrelevantRule>;
  if (!name || !type || !value) {
    return res.status(400).json({ error: 'Nome, tipo e valor da regra de irrelevância são obrigatórios' });
  }

  const regexErr = validateRuleRegexIfNeeded(type, value);
  if (regexErr) {
    return res.status(400).json({ error: regexErr });
  }

  const db = await getDb();
  if (!db.irrelevantRules) db.irrelevantRules = [];

  const newRule: IrrelevantRule = {
    id: 'irr_' + crypto.randomBytes(6).toString('hex'),
    name: String(name),
    description: String(description || ''),
    type,
    value: String(value),
    enabled: enabled !== undefined ? Boolean(enabled) : true,
  };
  db.irrelevantRules.push(newRule);
  recalculateIrrelevantRules(db);
  saveDb(db);
  res.json({ success: true, rule: newRule, irrelevantRules: db.irrelevantRules });
});

app.delete('/api/irrelevant-rules/:id', requireAuth, requireAdmin, async (req: AuthenticatedRequest, res: Response) => {
  const { id } = req.params;
  const db = await getDb();
  if (!db.irrelevantRules) db.irrelevantRules = [];
  db.irrelevantRules = db.irrelevantRules.filter((r) => r.id !== id);
  recalculateIrrelevantRules(db);
  saveDb(db);
  res.json({ success: true });
});

// ----------------------------------------------------------------------------
// ENTERPRISE IDENTITY PROVIDERS, WEBHOOK, ORG DOMAINS & CSV CONFIG CONTROLLERS
// ----------------------------------------------------------------------------

function pickAllowedApiConfig(
  incoming: Record<string, unknown>,
  current: ApiTesterConfig
): ApiTesterConfig {
  const resolveSecret = (rawVal: unknown, existing: string | undefined): string => {
    if (rawVal === undefined) return existing || '';
    const str = String(rawVal);
    if (str === SECRET_MASK_PLACEHOLDER) return existing || '';
    return str;
  };

  const validProviders = ['active_directory', 'ldap', 'sso', 'custom_api'] as const;
  const providerType =
    typeof incoming.providerType === 'string' &&
    (validProviders as readonly string[]).includes(incoming.providerType)
      ? (incoming.providerType as ApiTesterConfig['providerType'])
      : current.providerType;

  return {
    enabled: incoming.enabled !== undefined ? Boolean(incoming.enabled) : current.enabled ?? false,
    providerType,
    ldapUrl: incoming.ldapUrl !== undefined ? String(incoming.ldapUrl) : current.ldapUrl,
    ldapBaseDn: incoming.ldapBaseDn !== undefined ? String(incoming.ldapBaseDn) : current.ldapBaseDn,
    ldapBindDn: incoming.ldapBindDn !== undefined ? String(incoming.ldapBindDn) : current.ldapBindDn,
    ldapBindPassword: resolveSecret(incoming.ldapBindPassword, current.ldapBindPassword),
    ldapUserFilter:
      incoming.ldapUserFilter !== undefined ? String(incoming.ldapUserFilter) : current.ldapUserFilter,
    ldapTlsRejectUnauthorized:
      incoming.ldapTlsRejectUnauthorized !== undefined
        ? Boolean(incoming.ldapTlsRejectUnauthorized)
        : current.ldapTlsRejectUnauthorized ?? true,
    allowInternalNetwork:
      incoming.allowInternalNetwork !== undefined
        ? Boolean(incoming.allowInternalNetwork) && isServerPrivateNetworkAllowed()
        : Boolean(current.allowInternalNetwork) && isServerPrivateNetworkAllowed(),
    azureTenantId:
      incoming.azureTenantId !== undefined ? String(incoming.azureTenantId) : current.azureTenantId,
    azureClientId:
      incoming.azureClientId !== undefined ? String(incoming.azureClientId) : current.azureClientId,
    azureClientSecret: resolveSecret(incoming.azureClientSecret, current.azureClientSecret),
    azureAuthMode:
      incoming.azureAuthMode === 'graph_search' || incoming.azureAuthMode === 'ropc'
        ? incoming.azureAuthMode
        : current.azureAuthMode,
    ssoType:
      incoming.ssoType === 'okta' || incoming.ssoType === 'keycloak' || incoming.ssoType === 'generic_oidc'
        ? incoming.ssoType
        : current.ssoType,
    ssoTokenUrl: incoming.ssoTokenUrl !== undefined ? String(incoming.ssoTokenUrl) : current.ssoTokenUrl,
    ssoClientId: incoming.ssoClientId !== undefined ? String(incoming.ssoClientId) : current.ssoClientId,
    ssoClientSecret: resolveSecret(incoming.ssoClientSecret, current.ssoClientSecret),
    ssoScope: incoming.ssoScope !== undefined ? String(incoming.ssoScope) : current.ssoScope,
    url: incoming.url !== undefined ? String(incoming.url) : current.url || '',
    method: incoming.method === 'GET' ? 'GET' : 'POST',
    headers: mergePreservingMaskedHeaders(
      incoming.headers as Record<string, string> | undefined,
      current.headers
    ),
    bodyTemplate:
      incoming.bodyTemplate !== undefined ? String(incoming.bodyTemplate) : current.bodyTemplate,
    successCondition:
      incoming.successCondition === 'contains_string' ||
      incoming.successCondition === 'json_property' ||
      incoming.successCondition === 'status_code'
        ? incoming.successCondition
        : current.successCondition || 'status_code',
    successValue:
      incoming.successValue !== undefined ? String(incoming.successValue) : current.successValue,
  };
}

function pickAllowedResetConfig(
  incoming: Record<string, unknown>,
  current: ResetApiConfig
): ResetApiConfig {
  const validProviders = ['active_directory', 'ldap', 'azure_ad', 'custom_api'] as const;
  const providerType =
    typeof incoming.providerType === 'string' &&
    (validProviders as readonly string[]).includes(incoming.providerType)
      ? (incoming.providerType as ResetApiConfig['providerType'])
      : current.providerType;

  return {
    providerType,
    ldapResetMode:
      incoming.ldapResetMode === 'userAccountControl_disable' ||
      incoming.ldapResetMode === 'pwdLastSet_zero' ||
      incoming.ldapResetMode === 'modify_password'
        ? incoming.ldapResetMode
        : current.ldapResetMode,
    azureResetMode:
      incoming.azureResetMode === 'force_password_change' ||
      incoming.azureResetMode === 'disable_account' ||
      incoming.azureResetMode === 'revoke_sessions'
        ? incoming.azureResetMode
        : current.azureResetMode,
    url: incoming.url !== undefined ? String(incoming.url) : current.url || '',
    method: incoming.method === 'GET' ? 'GET' : 'POST',
    headers: mergePreservingMaskedHeaders(
      incoming.headers as Record<string, string> | undefined,
      current.headers
    ),
    bodyTemplate:
      incoming.bodyTemplate !== undefined ? String(incoming.bodyTemplate) : current.bodyTemplate,
    successCondition:
      incoming.successCondition === 'contains_string' ||
      incoming.successCondition === 'json_property' ||
      incoming.successCondition === 'status_code'
        ? incoming.successCondition
        : current.successCondition || 'status_code',
    successValue:
      incoming.successValue !== undefined ? String(incoming.successValue) : current.successValue || '200',
    enabled: incoming.enabled !== undefined ? Boolean(incoming.enabled) : current.enabled ?? false,
  };
}

app.get('/api/tester/config', requireAuth, requireAdmin, async (_req: AuthenticatedRequest, res: Response) => {
  const db = await getDb();
  res.json({ apiConfig: redactApiConfigSecrets(db.apiConfig || cloneDefault(INITIAL_API_CONFIG)) });
});

app.post('/api/tester/config', requireAuth, requireAdmin, async (req: AuthenticatedRequest, res: Response) => {
  const db = await getDb();
  const current = db.apiConfig || cloneDefault(INITIAL_API_CONFIG);
  db.apiConfig = pickAllowedApiConfig((req.body || {}) as Record<string, unknown>, current);
  saveDb(db);
  res.json({ success: true, apiConfig: redactApiConfigSecrets(db.apiConfig) });
});

app.post('/api/tester/test-connection', requireAuth, requireAdmin, async (req: AuthenticatedRequest, res: Response) => {
  const db = await getDb();
  const current = db.apiConfig || cloneDefault(INITIAL_API_CONFIG);
  const sanitizedConfig = pickAllowedApiConfig((req.body || {}) as Record<string, unknown>, current);
  const result = await testConnectionLive(sanitizedConfig);
  res.json(result);
});

app.get('/api/webhook/config', requireAuth, requireAdmin, async (_req: AuthenticatedRequest, res: Response) => {
  const db = await getDb();
  res.json({ webhookConfig: redactWebhookConfigSecrets(db.webhookConfig || cloneDefault(INITIAL_WEBHOOK_CONFIG)) });
});

app.post('/api/webhook/config', requireAuth, requireAdmin, async (req: AuthenticatedRequest, res: Response) => {
  const { url, enabled, alertOnValid, alertOnNonCompliant, secretToken } = (req.body || {}) as Record<string, unknown>;
  const db = await getDb();

  const isEnabled = enabled !== undefined ? Boolean(enabled) : false;
  const trimmedUrl = String(url || '').trim();

  if (isEnabled && trimmedUrl) {
    const urlCheck = await isSafeUrl(trimmedUrl);
    if (!urlCheck.safe) {
      return res.status(400).json({ error: `URL de Webhook inválida ou insegura: ${urlCheck.error}` });
    }
  }

  const existingSecret = db.webhookConfig?.secretToken;
  const resolvedSecret =
    secretToken === undefined
      ? existingSecret
      : String(secretToken) === SECRET_MASK_PLACEHOLDER
        ? existingSecret
        : String(secretToken).trim() || undefined;

  db.webhookConfig = {
    url: trimmedUrl,
    enabled: isEnabled,
    alertOnValid: alertOnValid !== undefined ? Boolean(alertOnValid) : true,
    alertOnNonCompliant: alertOnNonCompliant !== undefined ? Boolean(alertOnNonCompliant) : false,
    ...(resolvedSecret ? { secretToken: resolvedSecret } : {}),
  };

  saveDb(db);
  res.json({ success: true, webhookConfig: redactWebhookConfigSecrets(db.webhookConfig) });
});

app.get('/api/tester/reset-config', requireAuth, requireAdmin, async (_req: AuthenticatedRequest, res: Response) => {
  const db = await getDb();
  res.json({ resetApiConfig: redactResetConfigSecrets(db.resetApiConfig || cloneDefault(INITIAL_RESET_API_CONFIG)) });
});

app.post('/api/tester/reset-config', requireAuth, requireAdmin, async (req: AuthenticatedRequest, res: Response) => {
  const db = await getDb();
  const current = db.resetApiConfig || cloneDefault(INITIAL_RESET_API_CONFIG);
  db.resetApiConfig = pickAllowedResetConfig((req.body || {}) as Record<string, unknown>, current);
  saveDb(db);
  res.json({ success: true, resetApiConfig: redactResetConfigSecrets(db.resetApiConfig) });
});

app.post(
  '/api/tester/test-reset-connection',
  requireAuth,
  requireAdmin,
  async (req: AuthenticatedRequest, res: Response) => {
    const db = await getDb();
    const baseApi = db.apiConfig || cloneDefault(INITIAL_API_CONFIG);
    const mergedReset = pickAllowedResetConfig(
      (req.body || {}) as Record<string, unknown>,
      db.resetApiConfig || cloneDefault(INITIAL_RESET_API_CONFIG)
    );
    const effectiveConfig: Partial<ApiTesterConfig> = {
      ...baseApi,
      url: mergedReset.url || baseApi.url,
      method: mergedReset.method,
      headers: mergedReset.headers,
      providerType:
        mergedReset.providerType === 'azure_ad' ? 'active_directory' : mergedReset.providerType || baseApi.providerType,
      allowInternalNetwork: Boolean(baseApi.allowInternalNetwork) && isServerPrivateNetworkAllowed(),
    };
    const result = await testConnectionLive(effectiveConfig);
    res.json(result);
  }
);

app.get('/api/organization-domains', requireAuth, async (_req: AuthenticatedRequest, res: Response) => {
  const db = await getDb();
  res.json({ domains: db.organizationDomains || [] });
});

app.post('/api/organization-domains', requireAuth, requireAdmin, async (req: AuthenticatedRequest, res: Response) => {
  const { domain } = (req.body || {}) as { domain?: unknown };
  if (!domain || typeof domain !== 'string' || !domain.trim()) {
    return res.status(400).json({ error: 'Domínio inválido.' });
  }

  let cleanDomain = domain.trim().toLowerCase();
  cleanDomain = cleanDomain.replace(/^https?:\/\//, '').replace(/\/.*$/, '').trim();

  const domainRegex = /^([a-z0-9]+(-[a-z0-9]+)*\.)+[a-z0-9]{2,}$/i;
  if (!cleanDomain || !domainRegex.test(cleanDomain)) {
    return res.status(400).json({ error: 'Formato de domínio inválido (ex: empresa.com.br ou corp.local).' });
  }

  const db = await getDb();
  if (!db.organizationDomains) db.organizationDomains = [];
  if (!db.organizationDomains.includes(cleanDomain)) {
    db.organizationDomains.push(cleanDomain);
    saveDb(db);
  }
  res.json({ success: true, domains: db.organizationDomains });
});

app.post(
  '/api/organization-domains/delete',
  requireAuth,
  requireAdmin,
  async (req: AuthenticatedRequest, res: Response) => {
    const { domain } = (req.body || {}) as { domain?: unknown };
    if (!domain || typeof domain !== 'string') {
      return res.status(400).json({ error: 'Domínio não fornecido.' });
    }
    const db = await getDb();
    if (!db.organizationDomains) db.organizationDomains = [];
    const cleanDomain = domain.trim().toLowerCase();
    db.organizationDomains = db.organizationDomains.filter((d) => d !== cleanDomain);
    saveDb(db);
    res.json({ success: true, domains: db.organizationDomains });
  }
);

app.get('/api/csv-header-mapping', requireAuth, async (_req: AuthenticatedRequest, res: Response) => {
  const db = await getDb();
  res.json({ success: true, mapping: db.csvHeaderMapping || cloneDefault(INITIAL_CSV_HEADER_MAPPING) });
});

app.post('/api/csv-header-mapping', requireAuth, requireAdmin, async (req: AuthenticatedRequest, res: Response) => {
  const body = (req.body || {}) as Record<string, unknown>;
  const mapping = (body.mapping && typeof body.mapping === 'object' ? body.mapping : body) as Record<string, unknown>;
  if (!mapping || typeof mapping !== 'object' || Object.keys(mapping).length === 0) {
    return res.status(400).json({ error: 'Mapeamento inválido.' });
  }
  const db = await getDb();
  const base = db.csvHeaderMapping || cloneDefault(INITIAL_CSV_HEADER_MAPPING);
  const updated: Record<string, string> = {};
  for (const key of Object.keys(INITIAL_CSV_HEADER_MAPPING)) {
    const val = mapping[key];
    updated[key] = val !== undefined ? String(val).trim() : base[key] || INITIAL_CSV_HEADER_MAPPING[key];
  }
  db.csvHeaderMapping = updated;
  saveDb(db);
  res.json({ success: true, mapping: db.csvHeaderMapping });
});

// ----------------------------------------------------------------------------
// N8N & GENERIC API COLLECTOR CONTROLLERS
// ----------------------------------------------------------------------------

app.get('/api/n8n/config', requireAuth, requireAdmin, async (_req: AuthenticatedRequest, res: Response) => {
  const db = await getDb();
  const redacted = redactN8nConfigSecrets(db.n8nConfig || cloneDefault(INITIAL_N8N_CONFIG));
  res.json({ success: true, config: redacted, n8nConfig: redacted });
});

app.post('/api/n8n/config/update', requireAuth, requireAdmin, async (req: AuthenticatedRequest, res: Response) => {
  const { enabled, webhookUrl, fetchInterval, authToken } = (req.body || {}) as Record<string, unknown>;
  const db = await getDb();
  if (!db.n8nConfig) db.n8nConfig = cloneDefault(INITIAL_N8N_CONFIG);

  const isEnabled = enabled !== undefined ? Boolean(enabled) : db.n8nConfig.enabled;
  const trimmedUrl = webhookUrl !== undefined ? String(webhookUrl).trim() : db.n8nConfig.webhookUrl;

  if (isEnabled && trimmedUrl) {
    const urlCheck = await isSafeUrl(trimmedUrl);
    if (!urlCheck.safe) {
      return res.status(400).json({ error: `URL de Webhook do n8n inválida ou insegura: ${urlCheck.error}` });
    }
  }

  if (fetchInterval !== undefined) {
    const parsedInterval = Number(fetchInterval);
    if (!Number.isFinite(parsedInterval) || parsedInterval < 1 || parsedInterval > 720) {
      return res.status(400).json({ error: 'Intervalo de busca do n8n deve estar entre 1 e 720 horas.' });
    }
    db.n8nConfig.fetchInterval = parsedInterval;
  }

  db.n8nConfig.enabled = isEnabled;
  db.n8nConfig.webhookUrl = trimmedUrl;
  if (authToken !== undefined && String(authToken) !== SECRET_MASK_PLACEHOLDER) {
    db.n8nConfig.authToken = String(authToken).trim();
  }

  saveDb(db);
  res.json({ success: true, n8nConfig: redactN8nConfigSecrets(db.n8nConfig) });
});

app.post('/api/n8n/sync', requireAuth, requireAdmin, async (_req: AuthenticatedRequest, res: Response) => {
  const db = await getDb();
  if (!db.n8nConfig) db.n8nConfig = cloneDefault(INITIAL_N8N_CONFIG);
  try {
    const stats = await performPullFromN8N(db);
    res.json({ success: true, stats, message: 'Sincronização com n8n concluída com sucesso!' });
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : String(err);
    db.n8nConfig.lastRunStatus = 'error';
    db.n8nConfig.lastRunMessage = `Erro na busca: ${msg}`;
    db.n8nConfig.lastRunAt = new Date().toISOString();
    saveDb(db);
    res.status(500).json({ error: 'Falha ao sincronizar com n8n: ' + msg });
  }
});

// Inbound push receiver URL endpoint for n8n Webhook node (FAIL-CLOSED!)
app.post('/api/integration/n8n/webhook', async (req: Request, res: Response) => {
  const db = await getDb();
  const n8nConfig = db.n8nConfig;

  if (!n8nConfig || !n8nConfig.enabled || !n8nConfig.authToken || !n8nConfig.authToken.trim()) {
    return res.status(403).json({
      error:
        'Webhook de entrada do n8n está desabilitado ou sem token de autenticação configurado.',
    });
  }

  const expectedToken = n8nConfig.authToken.trim();
  const rawAuth = String(req.headers['authorization'] || '').trim();
  const bearerToken = rawAuth.startsWith('Bearer ') ? rawAuth.substring(7).trim() : rawAuth;
  const customHeaderToken = String(req.headers['x-webhook-token'] || '').trim();

  if (!safeCompare(bearerToken, expectedToken) && !safeCompare(customHeaderToken, expectedToken)) {
    return res.status(401).json({
      error: 'Acesso não autorizado: token de webhook do n8n inválido ou ausente.',
    });
  }

  let text: string;
  if (typeof req.body === 'string') {
    text = req.body;
  } else if (typeof req.body === 'object' && req.body !== null) {
    text = JSON.stringify(req.body);
  } else {
    return res.status(400).json({ error: 'Payload inválido ou vazio.' });
  }

  try {
    const rows = parseN8NPayload(text, db);
    if (rows.length === 0) {
      return res.json({
        success: true,
        message: 'Enviado com sucesso, porém nenhum registro legível foi extraído.',
      });
    }

    const now = new Date().toISOString();
    let added = 0;
    let updated = 0;

    const credentialsMap = getCredentialsMap(db);
    const parsedRules = preParseRules(db.rules);
    const parsedIrrRules = preParseIrrelevantRules(db.irrelevantRules);

    for (const row of rows) {
      if (!row.username && !row.email) continue;
      const { isNew } = mergeOrInsertCredential(
        db,
        row,
        parsedRules,
        parsedIrrRules,
        credentialsMap,
        'Webhook n8n',
        'n8n-webhook-push',
        now
      );
      if (isNew) added++;
      else updated++;
    }

    n8nConfig.lastRunStatus = 'success';
    n8nConfig.lastRunMessage = `Push recebido via Webhook: ${added} inseridas, ${updated} atualizadas.`;
    n8nConfig.lastRunAt = now;
    saveDb(db);

    res.json({ success: true, added, updated, totalProcessed: rows.length });
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : String(err);
    res.status(500).json({ error: 'Erro ao processar payload do n8n: ' + msg });
  }
});

function buildN8nExportPayload(credentials: Credential[], domains: string[]) {
  const exportedAt = new Date().toISOString();
  return credentials.map((c) => ({
    json: {
      id: c.id,
      username: c.username || '',
      email: c.email || '',
      password: c.password || '',
      url: c.url || '',
      source: c.source || '',
      complianceStatus: c.complianceStatus || 'untested',
      failedRules: c.failedRules || [],
      testStatus: c.testStatus || 'untested',
      isCorporate: belongsToOrganization(c, domains),
      internal: c.internal || 'external',
      breachDate: c.breachDate || '',
      cpf: c.cpf || '',
      name: c.name || '',
      phone: c.phone || '',
      stealerFamily: c.stealerFamily || '',
      hostname: c.hostname || '',
      exportedAt,
    },
  }));
}

app.post('/api/n8n/export', requireAuth, requireAdmin, async (req: AuthenticatedRequest, res: Response) => {
  const db = await getDb();
  const sessionUser = req.session?.user;
  const currentEmail = (sessionUser?.email || '').toLowerCase().trim();
  const currentUserId = sessionUser?.id || '';

  const { webhookUrl, authToken, filter, selectedIds } = (req.body || {}) as Record<string, unknown>;
  const config = db.n8nConfig || cloneDefault(INITIAL_N8N_CONFIG);
  const savedWebhookUrl = (config.webhookUrl || '').trim();
  const targetUrl = String(webhookUrl || savedWebhookUrl).trim();

  if (!targetUrl) {
    return res.status(400).json({ error: 'URL de Webhook do n8n não fornecida nem configurada.' });
  }

  const urlCheck = await isSafeUrl(targetUrl);
  if (!urlCheck.safe) {
    return res.status(400).json({ error: `URL do Webhook do n8n inválida ou insegura: ${urlCheck.error}` });
  }

  const domains = (db.organizationDomains || []).map((d) => d.trim().toLowerCase()).filter(Boolean);
  let credentials = getUserCredentials(db, currentEmail, currentUserId);

  if (Array.isArray(selectedIds) && selectedIds.length > 0) {
    const idSet = new Set(selectedIds.filter((x): x is string => typeof x === 'string'));
    credentials = credentials.filter((c) => idSet.has(c.id));
  } else if (filter === 'corporate') {
    credentials = credentials.filter((c) => belongsToOrganization(c, domains));
  } else if (filter === 'non_compliant') {
    credentials = credentials.filter((c) => c.complianceStatus === 'non_compliant');
  }

  const n8nPayload = buildN8nExportPayload(credentials, domains);
  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
    Accept: 'application/json, text/plain, */*',
    'User-Agent': 'Sieve-CTI-Exporter/1.0',
  };

  const isSavedWebhookTarget = Boolean(savedWebhookUrl) && targetUrl === savedWebhookUrl;
  const providedAuthToken = typeof authToken === 'string' ? authToken.trim() : '';
  const resolvedToken =
    authToken === undefined || providedAuthToken === SECRET_MASK_PLACEHOLDER
      ? isSavedWebhookTarget
        ? (config.authToken || '').trim()
        : ''
      : providedAuthToken;

  if (resolvedToken && resolvedToken !== SECRET_MASK_PLACEHOLDER) {
    headers['Authorization'] =
      resolvedToken.toLowerCase().startsWith('bearer ') || resolvedToken.toLowerCase().startsWith('basic ')
        ? resolvedToken
        : `Bearer ${resolvedToken}`;
  }

  try {
    const response = await safeFetch(
      targetUrl,
      { method: 'POST', headers, body: JSON.stringify(n8nPayload) },
      { timeoutMs: 15000 }
    );

    const responseText = await response.text();
    if (!response.ok) {
      return res.status(502).json({
        error: `O n8n respondeu com erro HTTP ${response.status}`,
        details: responseText.slice(0, 500),
      });
    }

    res.json({
      success: true,
      count: n8nPayload.length,
      status: response.status,
      message: `Exportadas ${n8nPayload.length} credenciais com sucesso para o n8n!`,
    });
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : String(err);
    res.status(500).json({ error: `Falha na conexão com webhook do n8n: ${msg}` });
  }
});

app.get('/api/n8n/export-json', requireAuth, async (req: AuthenticatedRequest, res: Response) => {
  const db = await getDb();
  const sessionUser = req.session?.user;
  const currentEmail = (sessionUser?.email || '').toLowerCase().trim();
  const currentUserId = sessionUser?.id || '';

  const filter = typeof req.query.filter === 'string' ? req.query.filter : '';
  const domains = (db.organizationDomains || []).map((d) => d.trim().toLowerCase()).filter(Boolean);
  let credentials = getUserCredentials(db, currentEmail, currentUserId);

  if (filter === 'corporate') {
    credentials = credentials.filter((c) => belongsToOrganization(c, domains));
  } else if (filter === 'non_compliant') {
    credentials = credentials.filter((c) => c.complianceStatus === 'non_compliant');
  }

  const n8nPayload = buildN8nExportPayload(credentials, domains);
  res.setHeader(
    'Content-Disposition',
    `attachment; filename=sieve_n8n_export_${new Date().toISOString().split('T')[0]}.json`
  );
  res.setHeader('Content-Type', 'application/json');
  res.json(n8nPayload);
});

app.get('/api/collector/config', requireAuth, requireAdmin, async (_req: AuthenticatedRequest, res: Response) => {
  const db = await getDb();
  res.json({ success: true, config: db.apiCollectorConfig || cloneDefault(INITIAL_API_COLLECTOR_CONFIG) });
});

app.post('/api/collector/config', requireAuth, requireAdmin, async (req: AuthenticatedRequest, res: Response) => {
  const { enabled, url, method, headers, bodyTemplate, jsonPath, intervalMinutes } = (req.body || {}) as Record<
    string,
    unknown
  >;
  const db = await getDb();
  if (!db.apiCollectorConfig) db.apiCollectorConfig = cloneDefault(INITIAL_API_COLLECTOR_CONFIG);

  const isEnabled = enabled !== undefined ? Boolean(enabled) : db.apiCollectorConfig.enabled;
  const trimmedUrl = url !== undefined ? String(url).trim() : db.apiCollectorConfig.url;

  if (isEnabled && trimmedUrl) {
    const urlCheck = await isSafeUrl(trimmedUrl);
    if (!urlCheck.safe) {
      return res.status(400).json({ error: `URL do endpoint de coleta inválida ou bloqueada: ${urlCheck.error}` });
    }
  }

  if (intervalMinutes !== undefined) {
    const parsedMinutes = Number(intervalMinutes);
    if (!Number.isFinite(parsedMinutes) || parsedMinutes < 1 || parsedMinutes > 43200) {
      return res.status(400).json({ error: 'Intervalo do coletor deve estar entre 1 e 43200 minutos.' });
    }
    db.apiCollectorConfig.intervalMinutes = Math.floor(parsedMinutes);
  }

  db.apiCollectorConfig.enabled = isEnabled;
  db.apiCollectorConfig.url = trimmedUrl;
  db.apiCollectorConfig.method = method === 'POST' ? 'POST' : 'GET';
  db.apiCollectorConfig.headers = headers !== undefined ? String(headers) : db.apiCollectorConfig.headers;
  db.apiCollectorConfig.bodyTemplate =
    bodyTemplate !== undefined ? String(bodyTemplate) : db.apiCollectorConfig.bodyTemplate;
  db.apiCollectorConfig.jsonPath = jsonPath !== undefined ? String(jsonPath).trim() : db.apiCollectorConfig.jsonPath;

  saveDb(db);
  res.json({ success: true, config: db.apiCollectorConfig });
});

app.post('/api/collector/sync', requireAuth, requireAdmin, async (_req: AuthenticatedRequest, res: Response) => {
  const db = await getDb();
  if (!db.apiCollectorConfig) db.apiCollectorConfig = cloneDefault(INITIAL_API_COLLECTOR_CONFIG);
  try {
    const stats = await performPullFromGenericApi(db);
    res.json({ success: true, stats, message: 'Download de credenciais via API executado com sucesso!' });
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : String(err);
    db.apiCollectorConfig.lastRunStatus = 'error';
    db.apiCollectorConfig.lastRunMessage = `Falha na coleta de credenciais: ${msg}`;
    db.apiCollectorConfig.lastRunAt = new Date().toISOString();
    saveDb(db);
    res.status(500).json({ error: 'Falha na comunicação com a API: ' + msg });
  }
});

// ----------------------------------------------------------------------------
// DATABASE BACKUP & RESTORE (Admin Only)
// ----------------------------------------------------------------------------

app.get('/api/database/backup', requireAuth, requireAdmin, async (_req: AuthenticatedRequest, res: Response) => {
  try {
    const db = await getDb();
    const sanitizedDb = {
      ...db,
      sessions: {},
    };
    res.setHeader('Content-Disposition', 'attachment; filename=sieve_db_backup.json');
    res.setHeader('Content-Type', 'application/json');
    res.json(sanitizedDb);
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : String(err);
    res.status(500).json({ error: 'Falha ao gerar backup: ' + msg });
  }
});

app.post('/api/database/restore', requireAuth, requireAdmin, async (req: AuthenticatedRequest, res: Response) => {
  try {
    const importedDb = req.body as Record<string, unknown> | null;
    if (!importedDb || typeof importedDb !== 'object') {
      return res.status(400).json({ error: 'O conteúdo para restauração deve ser um objeto JSON válido.' });
    }

    if (!importedDb.credentials || !Array.isArray(importedDb.credentials)) {
      return res.status(400).json({ error: "Arquivo inválido ou incompleto. Falta a lista 'credentials'." });
    }

    // Validate restored outbound URLs to prevent SSRF injection via backup restore
    const checkOptionalUrl = async (cfg: unknown, field: string, label: string): Promise<string | null> => {
      if (cfg && typeof cfg === 'object') {
        const record = cfg as Record<string, unknown>;
        const raw = typeof record[field] === 'string' ? record[field].trim() : '';
        if (raw && record.enabled !== false) {
          const check = await isSafeUrl(raw);
          if (!check.safe) {
            return `Backup rejeitado (${label}): ${check.error}`;
          }
        }
      }
      return null;
    };

    const urlErrors = await Promise.all([
      checkOptionalUrl(importedDb.webhookConfig, 'url', 'webhookConfig'),
      checkOptionalUrl(importedDb.n8nConfig, 'webhookUrl', 'n8nConfig'),
      checkOptionalUrl(importedDb.apiCollectorConfig, 'url', 'apiCollectorConfig'),
    ]);
    const firstUrlErr = urlErrors.find(Boolean);
    if (firstUrlErr) {
      return res.status(400).json({ error: firstUrlErr });
    }

    const db = await getDb();

    const existingPwdMap = new Map<string, string>();
    if (db.credentials) {
      db.credentials.forEach((c) => {
        if (c.id && c.password && !c.password.includes('Masked') && !c.password.includes('🕵️')) {
          existingPwdMap.set(c.id, c.password);
        }
      });
    }

    db.credentials = (importedDb.credentials as Credential[]).map((c) => {
      if (c.password && (c.password.includes('Masked') || c.password.includes('🕵️'))) {
        const existing = existingPwdMap.get(c.id);
        return { ...c, password: existing || '' };
      }
      return c;
    });

    if (Array.isArray(importedDb.rules)) {
      db.rules = (importedDb.rules as ComplianceRule[]).filter(
        (r) => r.type !== 'regex_match' || !r.value || isSafeRegexPattern(r.value)
      );
    }
    if (Array.isArray(importedDb.irrelevantRules)) {
      const safeIrr = (importedDb.irrelevantRules as IrrelevantRule[]).filter(
        (r) => r.type !== 'regex_match' || !r.value || isSafeRegexPattern(r.value)
      );
      db.irrelevantRules = preParseIrrelevantRules(safeIrr);
    }
    if (importedDb.csvHeaderMapping && typeof importedDb.csvHeaderMapping === 'object') {
      db.csvHeaderMapping = {
        ...cloneDefault(INITIAL_CSV_HEADER_MAPPING),
        ...(importedDb.csvHeaderMapping as Record<string, string>),
      };
    }
    if (importedDb.apiConfig && typeof importedDb.apiConfig === 'object') {
      db.apiConfig = pickAllowedApiConfig(
        importedDb.apiConfig as Record<string, unknown>,
        cloneDefault(INITIAL_API_CONFIG)
      );
    }
    if (importedDb.resetApiConfig && typeof importedDb.resetApiConfig === 'object') {
      db.resetApiConfig = pickAllowedResetConfig(
        importedDb.resetApiConfig as Record<string, unknown>,
        cloneDefault(INITIAL_RESET_API_CONFIG)
      );
    }
    if (importedDb.webhookConfig && typeof importedDb.webhookConfig === 'object') {
      db.webhookConfig = importedDb.webhookConfig as typeof db.webhookConfig;
    }
    if (Array.isArray(importedDb.organizationDomains)) {
      db.organizationDomains = importedDb.organizationDomains.map((d) => String(d));
    }
    if (Array.isArray(importedDb.sampleLegitBase)) {
      db.sampleLegitBase = importedDb.sampleLegitBase as typeof db.sampleLegitBase;
    }
    if (importedDb.n8nConfig && typeof importedDb.n8nConfig === 'object') {
      db.n8nConfig = importedDb.n8nConfig as typeof db.n8nConfig;
    }
    // Only the Master Admin may overwrite db.users during a restore
    if (Array.isArray(importedDb.users) && isMasterAdmin(req.session?.user)) {
      db.users = importedDb.users as StoredUser[];
    }

    invalidateCredentialsCaches();
    saveDb(db);
    res.json({ success: true, message: 'Backup restaurado com sucesso no Sieve!' });
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : String(err);
    res.status(500).json({ error: 'Falha ao processar restauração: ' + msg });
  }
});

// ----------------------------------------------------------------------------
// WEBHOOK TEST & LIVE CREDENTIAL TESTING / RESET CONTROLLERS
// ----------------------------------------------------------------------------

app.post('/api/webhook/test', requireAuth, requireAdmin, async (req: AuthenticatedRequest, res: Response) => {
  const { url } = (req.body || {}) as { url?: unknown };
  if (!url || typeof url !== 'string') {
    return res.status(400).json({ error: 'URL de Webhook não fornecida.' });
  }

  const urlCheck = await isSafeUrl(url);
  if (!urlCheck.safe) {
    return res.status(400).json({ error: `URL de Webhook inválida ou insegura: ${urlCheck.error}` });
  }

  const payload = {
    content: '📢 **[Sieve - Teste de Integração]** Seu webhook foi configurado e testado com sucesso!',
    embeds: [
      {
        title: 'Sieve Webhook Audit',
        description:
          'Este é um disparo de validação para as notificações em tempo real de credenciais ativas nos logs de vazamento.',
        color: 3447003,
        fields: [
          { name: 'Versão do Sistema', value: 'Sieve v1.0 Enterprise', inline: true },
          { name: 'Status do Teste', value: 'SUCESSO (Válido)', inline: true },
        ],
        timestamp: new Date().toISOString(),
      },
    ],
  };

  try {
    const response = await safeFetch(
      url,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
      },
      { timeoutMs: 8000 }
    );

    if (response.ok) {
      await response.body?.cancel().catch(() => {});
      res.json({ success: true });
    } else {
      res.status(400).json({ error: `O webhook retornou status ${response.status}: ${await response.text()}` });
    }
  } catch (error: unknown) {
    const msg = error instanceof Error ? error.message : String(error);
    res.status(500).json({ error: `Erro de conexão: ${msg}` });
  }
});

async function triggerWebhookAlert(credential: Credential, reason: string): Promise<void> {
  const db = await getDb();
  if (!db.webhookConfig.enabled || !db.webhookConfig.url) return;

  const urlCheck = await isSafeUrl(db.webhookConfig.url);
  if (!urlCheck.safe) {
    console.error(`SSRF Prevention: Bloqueado disparo de webhook para URL insegura: ${db.webhookConfig.url}`);
    return;
  }

  const failedList = Array.isArray(credential.failedRules) ? credential.failedRules : [];
  const alertPayload = {
    content: '🚨 **[Sieve Alert] Credencial VAZADA e ATIVA Detectada!**',
    embeds: [
      {
        title: 'Alerta Sieve - Identidade Operacional Comprometida',
        description:
          'Durante a varredura automática, uma credencial de log de stealer/combolist foi testada com sucesso e está **ATIVA** nos sistemas corporativos.',
        color: 16259084,
        fields: [
          {
            name: 'Identificação',
            value: `📧 \`${credential.email || 'Não informado'}\`\n👤 \`${credential.username || 'Não informado'}\``,
            inline: false,
          },
          {
            name: 'Origem & Link do Vazamento',
            value: `📁 Fonte: **${credential.source}**\n🔗 Dominio/URL: _${credential.url || 'N/A'}_`,
            inline: false,
          },
          {
            name: 'Conformidade',
            value: `${credential.complianceStatus === 'compliant' ? '✅ Em Conformidade do Padrão' : '❌ Não-Complacente'}\n${failedList.length > 0 ? `Regras Violadas: ${failedList.join(', ')}` : 'Nenhum problema nos padrões corporativos.'}`,
            inline: false,
          },
          {
            name: 'Resultado da API',
            value: `\`${reason}\``,
            inline: true,
          },
        ],
        timestamp: new Date().toISOString(),
        footer: { text: 'Sieve Leak Security Analytics Engine' },
      },
    ],
  };

  try {
    const res = await safeFetch(
      db.webhookConfig.url,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(alertPayload),
      },
      { timeoutMs: 8000 }
    );
    await res.body?.cancel().catch(() => {});
  } catch (err) {
    console.error('Failed to send webhook alert:', err);
  }
}

function findCredentialById(db: { credentials: Credential[] }, id: string): Credential | undefined {
  const map = getCredentialsIdMap(db);
  const idx = map.get(id);
  if (idx !== undefined && db.credentials[idx]?.id === id) {
    return db.credentials[idx];
  }
  return db.credentials.find((c) => c.id === id);
}

app.post('/api/tester/run', requireAuth, async (req: AuthenticatedRequest, res: Response) => {
  const { ids } = (req.body || {}) as { ids?: unknown };
  if (!Array.isArray(ids)) {
    return res.status(400).json({ error: 'Nenhum id selecionado para teste' });
  }

  const db = await getDb();
  const sessionUser = req.session?.user;
  const currentEmail = (sessionUser?.email || '').toLowerCase().trim();
  const currentUserId = sessionUser?.id || '';

  const tester = db.apiConfig || cloneDefault(INITIAL_API_CONFIG);
  if (tester.enabled === false) {
    return res.status(400).json({
      error:
        "O módulo de Conexão Corporativa de Autenticação (Seção 1) está inativado. Ative-o na aba 'AD / LDAP / SSO' para testar as credenciais em produção.",
    });
  }

  let processed = 0;
  let validsCount = 0;
  const limit = pLimit(50);

  const sampleBase = db.sampleLegitBase || [];
  const legitByEmail = new Map<string, (typeof sampleBase)[number]>();
  const legitByUser = new Map<string, (typeof sampleBase)[number]>();
  for (const b of sampleBase) {
    const bEmail = (b.email || '').toLowerCase().trim();
    const bUser = (b.username || '').toLowerCase().trim();
    if (bEmail) {
      legitByEmail.set(bEmail, b);
      const prefix = bEmail.split('@')[0];
      if (prefix) legitByUser.set(prefix, b);
    }
    if (bUser) legitByUser.set(bUser, b);
  }

  const providerType =
    tester.providerType ||
    (tester.ldapUrl ? 'ldap' : tester.azureTenantId ? 'active_directory' : 'custom_api');

  const allowPrivate = Boolean(tester.allowInternalNetwork) && isServerPrivateNetworkAllowed();
  let urlSafe = true;
  let ssrfError = '';
  if (providerType === 'custom_api' && tester.url) {
    const urlCheck = await isSafeUrl(tester.url, allowPrivate);
    if (!urlCheck.safe) {
      urlSafe = false;
      ssrfError = `SSRF Prevention: URL de Teste de Credencial insegura: ${urlCheck.error}`;
    }
  }

  await Promise.all(
    ids.map((rawId) =>
      limit(async () => {
        if (typeof rawId !== 'string') return;
        const initialCred = findCredentialById(db, rawId);
        if (!initialCred || !isOwnedByUser(initialCred, currentEmail, currentUserId)) return;

        // Snapshot inputs before async network call
        const snapUsername = initialCred.username || '';
        const snapEmail = initialCred.email || '';
        const snapPassword = initialCred.password || '';
        const snapUrl = initialCred.url || '';
        const snapSource = initialCred.source || '';
        processed++;

        // 1. Legitimate employee base match
        if (sampleBase.length > 0) {
          const credEmail = snapEmail.toLowerCase().trim();
          const credUser = snapUsername.toLowerCase().trim();
          const credPrefix = credEmail ? credEmail.split('@')[0] : '';

          const matched =
            (credEmail && legitByEmail.get(credEmail)) ||
            (credUser && legitByUser.get(credUser)) ||
            (credPrefix && legitByUser.get(credPrefix)) ||
            null;

          if (matched && matched.password && matched.password === snapPassword) {
            const target = findCredentialById(db, rawId);
            if (!target) return;
            target.testStatus = 'valid';
            target.testedAt = new Date().toISOString();
            target.testResponse = JSON.stringify(
              {
                status: 'active_compromised',
                valid: true,
                code: 'REAL_ACCOUNT_COMPROMISED',
                message:
                  'CONTA REAL COMPROMETIDA: Credencial ativa localizada na Base Corporativa com senha idêntica ao vazamento',
              },
              null,
              2
            );
            validsCount++;
            await triggerWebhookAlert(
              target,
              'Conta corporativa real confirmada comprometida (Validação via Base Real)'
            );
            return;
          }
        }

        // 2. LDAP / Active Directory
        if (providerType === 'ldap' || (providerType === 'active_directory' && tester.ldapUrl)) {
          const ldapRes = await verifyLdapCredential(tester, snapUsername, snapEmail, snapPassword);
          const target = findCredentialById(db, rawId);
          if (!target) return;
          target.testStatus = ldapRes.status;
          target.testedAt = new Date().toISOString();
          target.testResponse = JSON.stringify(
            {
              provider: 'Active Directory / LDAP',
              status: ldapRes.status,
              message: ldapRes.message,
              details: ldapRes.details,
              timestamp: new Date().toISOString(),
            },
            null,
            2
          );
          if (ldapRes.status === 'valid') {
            validsCount++;
            await triggerWebhookAlert(target, `Validado no Active Directory / LDAP (${ldapRes.message})`);
          }
          return;
        }

        // 3. Microsoft Entra ID
        if (providerType === 'active_directory' && (tester.azureTenantId || tester.azureClientId)) {
          const azureRes = await verifyAzureAdCredential(tester, snapUsername, snapEmail, snapPassword);
          const target = findCredentialById(db, rawId);
          if (!target) return;
          target.testStatus = azureRes.status;
          target.testedAt = new Date().toISOString();
          target.testResponse = JSON.stringify(
            {
              provider: 'Microsoft Entra ID (Azure AD)',
              status: azureRes.status,
              message: azureRes.message,
              details: azureRes.details,
              timestamp: new Date().toISOString(),
            },
            null,
            2
          );
          if (azureRes.status === 'valid') {
            validsCount++;
            await triggerWebhookAlert(target, `Validado no Microsoft Entra ID (${azureRes.message})`);
          }
          return;
        }

        // 4. SSO / OIDC
        if (providerType === 'sso') {
          const ssoRes = await verifySsoCredential(tester, snapUsername, snapEmail, snapPassword);
          const target = findCredentialById(db, rawId);
          if (!target) return;
          target.testStatus = ssoRes.status;
          target.testedAt = new Date().toISOString();
          target.testResponse = JSON.stringify(
            {
              provider: 'SSO / Identity Provider',
              status: ssoRes.status,
              message: ssoRes.message,
              details: ssoRes.details,
              timestamp: new Date().toISOString(),
            },
            null,
            2
          );
          if (ssoRes.status === 'valid') {
            validsCount++;
            await triggerWebhookAlert(target, `Validado via Provedor SSO (${ssoRes.message})`);
          }
          return;
        }

        // 5. Custom Corporate API
        if (tester.url) {
          if (!urlSafe) {
            const target = findCredentialById(db, rawId);
            if (!target) return;
            target.testStatus = 'error';
            target.testedAt = new Date().toISOString();
            target.testResponse = ssrfError;
            return;
          }

          try {
            const formattedHeaders: Record<string, string> = { ...tester.headers };
            const contentType = Object.entries(formattedHeaders)
              .find(([k]) => k.toLowerCase() === 'content-type')?.[1]
              ?.toLowerCase();
            const isJson = !contentType || contentType.includes('json');

            const bodyToSend = renderSafeBodyTemplate(
              tester.bodyTemplate || '',
              {
                username: snapUsername,
                email: snapEmail,
                password: snapPassword,
                url: snapUrl,
                source: snapSource,
              },
              isJson
            );

            const testResponse = await safeFetch(
              tester.url,
              {
                method: tester.method,
                headers: formattedHeaders,
                body: tester.method === 'POST' ? bodyToSend : undefined,
              },
              { allowPrivate, timeoutMs: 6000 }
            );

            const responseText = await testResponse.text();
            let isSuccess = false;

            if (tester.successCondition === 'status_code') {
              isSuccess = String(testResponse.status) === (tester.successValue || '200').trim();
            } else if (tester.successCondition === 'contains_string') {
              isSuccess = responseText.includes(tester.successValue.trim());
            } else if (tester.successCondition === 'json_property') {
              try {
                const parsed = JSON.parse(responseText) as Record<string, unknown>;
                const parts = tester.successValue.split('=');
                if (parts.length === 2) {
                  const prop = parts[0].trim();
                  const val = parts[1].trim();
                  isSuccess = Object.prototype.hasOwnProperty.call(parsed, prop) && String(parsed[prop]) === val;
                } else {
                  const prop = tester.successValue.trim();
                  isSuccess = Object.prototype.hasOwnProperty.call(parsed, prop) && Boolean(parsed[prop]);
                }
              } catch {
                isSuccess = false;
              }
            }

            const target = findCredentialById(db, rawId);
            if (!target) return;
            const calculatedStatus = isSuccess ? 'valid' : 'invalid';
            target.testStatus = calculatedStatus;
            target.testedAt = new Date().toISOString();
            target.testResponse = `Status Code: ${testResponse.status}\n\nResponse Content:\n${responseText.substring(0, 1000)}`;

            if (calculatedStatus === 'valid') {
              validsCount++;
              await triggerWebhookAlert(
                target,
                `Validado via Endpoint API de Produção (Success Match: ${tester.successValue})`
              );
            }
          } catch (err: unknown) {
            const target = findCredentialById(db, rawId);
            if (!target) return;
            const msg = err instanceof Error ? err.message : String(err);
            target.testStatus = 'error';
            target.testedAt = new Date().toISOString();
            target.testResponse = `Conexão falhou ao testar API do Sieve:\n${msg}`;
          }
          return;
        }

        // 6. No provider configured
        const target = findCredentialById(db, rawId);
        if (!target) return;
        target.testStatus = 'untested';
        target.testedAt = new Date().toISOString();
        target.testResponse =
          'Nenhum sistema corporativo (Active Directory, LDAP, SSO ou API de IAM) foi configurado para validação em produção.';
      })
    )
  );

  saveDb(db);
  res.json({ success: true, processed, validsCount });
});

app.post('/api/tester/run-reset', requireAuth, requireAdmin, async (req: AuthenticatedRequest, res: Response) => {
  const { ids } = (req.body || {}) as { ids?: unknown };
  if (!Array.isArray(ids)) {
    return res.status(400).json({ error: 'Nenhum id selecionado para reset' });
  }

  const db = await getDb();
  const sessionUser = req.session?.user;
  const currentEmail = (sessionUser?.email || '').toLowerCase().trim();
  const currentUserId = sessionUser?.id || '';

  const resetConfig = db.resetApiConfig || cloneDefault(INITIAL_RESET_API_CONFIG);
  if (resetConfig.enabled === false) {
    return res.status(400).json({
      error:
        "O módulo de Reset de Senha / Bloqueio Automático está inativado. Ative-o na aba 'AD / LDAP / SSO' para executar resets em produção.",
    });
  }
  const apiConfig = db.apiConfig || cloneDefault(INITIAL_API_CONFIG);

  let processed = 0;
  let successCount = 0;
  const touchedIds = new Set<string>();
  const limit = pLimit(50);

  const buildSanitizedResetResponse = () => {
    const affected = Array.from(touchedIds)
      .map((id) => findCredentialById(db, id))
      .filter((c): c is Credential => Boolean(c) && isOwnedByUser(c, currentEmail, currentUserId))
      .map((c) => sanitizeCredentialForResponse(c));
    return { success: true, processed, successCount, credentials: affected };
  };

  const resetProvider =
    resetConfig.providerType || (resetConfig.ldapResetMode ? 'active_directory' : 'custom_api');

  // 1. Legacy simulation mode (used by automated tests)
  if (resetConfig.url === 'MOCK_PASSWORD_RESET_API') {
    for (const rawId of ids) {
      if (typeof rawId !== 'string') continue;
      const cred = findCredentialById(db, rawId);
      if (!cred || !isOwnedByUser(cred, currentEmail, currentUserId)) continue;

      cred.isReset = true;
      cred.resetAt = new Date().toISOString();
      cred.testStatus = 'invalid';
      cred.testedAt = new Date().toISOString();
      cred.testResponse = JSON.stringify({
        status: 'success',
        reset: true,
        message: 'Senha resetada no modo de teste automatizado. Credencial inativada.',
      });
      touchedIds.add(cred.id);
      processed++;
      successCount++;
    }
    saveDb(db);
    return res.json(buildSanitizedResetResponse());
  }

  // 2. Real LDAP / Active Directory Reset
  if (resetProvider === 'ldap' || resetProvider === 'active_directory') {
    const mergedLdapConfig = {
      ldapUrl: resetConfig.url?.startsWith('ldap') ? resetConfig.url : apiConfig.ldapUrl,
      ldapBaseDn: apiConfig.ldapBaseDn,
      ldapBindDn: apiConfig.ldapBindDn,
      ldapBindPassword: apiConfig.ldapBindPassword,
      ldapUserFilter: apiConfig.ldapUserFilter,
      ldapResetMode: resetConfig.ldapResetMode || 'pwdLastSet_zero',
      ldapTlsRejectUnauthorized: apiConfig.ldapTlsRejectUnauthorized,
      allowInternalNetwork: apiConfig.allowInternalNetwork,
    };

    if (mergedLdapConfig.ldapUrl && mergedLdapConfig.ldapBindDn) {
      await Promise.all(
        ids.map((rawId) =>
          limit(async () => {
            if (typeof rawId !== 'string') return;
            const cred = findCredentialById(db, rawId);
            if (!cred || !isOwnedByUser(cred, currentEmail, currentUserId)) return;

            const snapUsername = cred.username || '';
            const snapEmail = cred.email || '';
            processed++;
            touchedIds.add(cred.id);

            const resetResult = await resetLdapCredential(mergedLdapConfig, snapUsername, snapEmail);
            const target = findCredentialById(db, rawId);
            if (!target) return;

            if (resetResult.success) {
              target.isReset = true;
              target.resetAt = new Date().toISOString();
              target.testStatus = 'invalid';
              target.testedAt = new Date().toISOString();
              target.testResponse = resetResult.message;
              successCount++;
            } else {
              target.testResponse = resetResult.message;
            }
          })
        )
      );

      saveDb(db);
      return res.json(buildSanitizedResetResponse());
    }
  }

  // 3. Real HTTP / IAM Reset Endpoint
  const allowPrivate = Boolean(apiConfig.allowInternalNetwork) && isServerPrivateNetworkAllowed();
  let urlSafe = true;
  let ssrfError = '';
  if (resetConfig.url) {
    const urlCheck = await isSafeUrl(resetConfig.url, allowPrivate);
    if (!urlCheck.safe) {
      urlSafe = false;
      ssrfError = `SSRF Prevention: URL de Reset de Senha insegura: ${urlCheck.error}`;
    }
  }

  await Promise.all(
    ids.map((rawId) =>
      limit(async () => {
        if (typeof rawId !== 'string') return;
        const cred = findCredentialById(db, rawId);
        if (!cred || !isOwnedByUser(cred, currentEmail, currentUserId)) return;

        const snapUsername = cred.username || '';
        const snapEmail = cred.email || '';
        const snapUrl = cred.url || '';
        const snapSource = cred.source || '';
        processed++;
        touchedIds.add(cred.id);

        if (!resetConfig.url) {
          cred.testResponse = 'Nenhum endpoint de reset de senha (AD/LDAP ou API IAM) foi configurado.';
          return;
        }
        if (!urlSafe) {
          cred.testResponse = ssrfError;
          return;
        }

        try {
          const formattedHeaders: Record<string, string> = { ...resetConfig.headers };
          const contentType = Object.entries(formattedHeaders)
            .find(([k]) => k.toLowerCase() === 'content-type')?.[1]
            ?.toLowerCase();
          const isJson = !contentType || contentType.includes('json');

          const bodyToSend = renderSafeBodyTemplate(
            resetConfig.bodyTemplate || '',
            {
              username: snapUsername,
              email: snapEmail,
              url: snapUrl,
              source: snapSource,
            },
            isJson
          );

          const resetResponse = await safeFetch(
            resetConfig.url,
            {
              method: resetConfig.method || 'POST',
              headers: formattedHeaders,
              body: (resetConfig.method || 'POST') === 'POST' ? bodyToSend : undefined,
            },
            { allowPrivate, timeoutMs: 6000 }
          );

          const responseText = await resetResponse.text();
          let isSuccess = false;

          if (resetConfig.successCondition === 'status_code') {
            isSuccess = String(resetResponse.status) === (resetConfig.successValue || '200').trim();
          } else if (resetConfig.successCondition === 'contains_string') {
            isSuccess = responseText.includes(resetConfig.successValue.trim());
          } else if (resetConfig.successCondition === 'json_property') {
            try {
              const parsed = JSON.parse(responseText) as Record<string, unknown>;
              const parts = resetConfig.successValue.split('=');
              if (parts.length === 2) {
                const prop = parts[0].trim();
                const val = parts[1].trim();
                isSuccess = Object.prototype.hasOwnProperty.call(parsed, prop) && String(parsed[prop]) === val;
              } else {
                const prop = resetConfig.successValue.trim();
                isSuccess = Object.prototype.hasOwnProperty.call(parsed, prop) && Boolean(parsed[prop]);
              }
            } catch {
              isSuccess = false;
            }
          }

          const target = findCredentialById(db, rawId);
          if (!target) return;

          if (isSuccess) {
            target.isReset = true;
            target.resetAt = new Date().toISOString();
            target.testStatus = 'invalid';
            target.testedAt = new Date().toISOString();
            target.testResponse = `Reset de Senha EFETUADO (HTTP ${resetResponse.status}):\n${responseText.substring(0, 1000)}`;
            successCount++;
          } else {
            target.testResponse = `Reset de Senha RECUSADO (HTTP ${resetResponse.status}):\n${responseText.substring(0, 1000)}`;
          }
        } catch (err: unknown) {
          const target = findCredentialById(db, rawId);
          if (!target) return;
          const msg = err instanceof Error ? err.message : String(err);
          target.testResponse = `Erro na chamada de Reset de Senha: ${msg}`;
        }
      })
    )
  );

  saveDb(db);
  return res.json(buildSanitizedResetResponse());
});

// ----------------------------------------------------------------------------
// HEALTH & UNIFIED DASHBOARD STATS
// ----------------------------------------------------------------------------

app.get('/api/health', async (_req: Request, res: Response) => {
  res.json({ status: 'ok', system: 'Sieve', timestamp: new Date().toISOString() });
});

app.get('/api/tester/stats', requireAuth, async (req: AuthenticatedRequest, res: Response) => {
  const sessionUser = req.session?.user;
  const currentEmail = (sessionUser?.email || '').toLowerCase().trim();
  const currentUserId = sessionUser?.id || '';

  try {
    const db = await getDb();
    const credentials = getUserCredentials(db, currentEmail, currentUserId);
    const stats = calculateDashboardStats(credentials, db.rules || [], db.organizationDomains || []);
    res.json({ stats });
  } catch (err: unknown) {
    console.error('Error computing /api/tester/stats:', err);
    try {
      const db = await getDb();
      const userCreds = getUserCredentials(db, currentEmail, currentUserId);
      const totalCount = userCreds.length;
      const validCount = userCreds.filter((c) => c.testStatus === 'valid').length;
      const invalidCount = userCreds.filter((c) => c.testStatus === 'invalid').length;
      const untestedCount = userCreds.filter((c) => !c.testStatus || c.testStatus === 'untested').length;
      const errorCount = userCreds.filter((c) => c.testStatus === 'error').length;
      const compliantCount = userCreds.filter((c) => c.complianceStatus === 'compliant').length;
      const nonCompliantCount = userCreds.filter((c) => c.complianceStatus === 'non_compliant').length;

      res.json({
        stats: {
          totalCount,
          untestedCount,
          validCount,
          invalidCount,
          errorCount,
          compliantCount,
          nonCompliantCount,
          sources: [],
          brokenRules: [],
          topUser: 'Nenhum',
          topUserCount: 0,
          topPassword: 'Nenhuma',
          topPasswordCount: 0,
          topDomain: 'Nenhum',
          topDomainCount: 0,
          topSystem: 'Nenhum',
          topSystemCount: 0,
          corporateCount: 0,
          topColaboradores: [],
          topClientes: [],
          topFontes: [],
          topUrls: [],
          topDomains: [],
          topPasswords: [],
          topDates: [],
          topMeses: [],
          topMonthName: 'Nenhum',
          topMonthCount: 0,
          topYearName: 'Nenhum',
          topYearCount: 0,
          internalCount: 0,
          externalCount: totalCount,
          newestFirstSeenUser: { user: 'Nenhum', date: 'Nenhum' },
          oldestLastSeenUser: { user: 'Nenhum', date: 'Nenhum' },
          monthlyTimeline: [],
          stealerFamilyCount: 0,
          topStealers: [],
          resetCount: 0,
          resetRate: '0',
          ctiNotesCount: 0,
          ctiCoverageRate: '0',
          piiExposedCount: 0,
          piiExposureRate: '0',
          distinctEndpointsCount: 0,
          topEndpoints: [],
          uniqueUsersCount: 0,
        },
      });
    } catch {
      res.status(500).json({ error: 'Erro interno ao calcular estatísticas.' });
    }
  }
});

// ----------------------------------------------------------------------------
// SERVER BOOTSTRAP, BACKGROUND SCHEDULER & GRACEFUL SHUTDOWN
// ----------------------------------------------------------------------------

let isSchedulerRunning = false;

function startBackgroundScheduler(): NodeJS.Timeout {
  const timer = setInterval(async () => {
    if (isSchedulerRunning) return;
    isSchedulerRunning = true;
    try {
      const db = await getDb();

      // Periodically prune expired sessions
      if (pruneExpiredSessions(db) > 0) {
        saveDb(db);
      }

      // 1. n8n scheduled pull
      const config = db.n8nConfig;
      if (config && config.enabled && config.webhookUrl) {
        const intervalMs = Math.max(1, Number(config.fetchInterval) || 6) * 60 * 60 * 1000;
        const lastRunMs = config.lastRunAt ? new Date(config.lastRunAt).getTime() : 0;
        if (Date.now() - lastRunMs >= intervalMs) {
          console.log('[n8n Scheduler] Executing scheduled credential pull from n8n...');
          try {
            await performPullFromN8N(db);
          } catch (err: unknown) {
            const msg = err instanceof Error ? err.message : String(err);
            console.error('[n8n Scheduler] Scheduled sync failed:', msg);
            config.lastRunStatus = 'error';
            config.lastRunMessage = `Erro no agendamento automático: ${msg}`;
            config.lastRunAt = new Date().toISOString();
            saveDb(db);
          }
        }
      }

      // 2. Generic API collector scheduled pull
      const colConfig = db.apiCollectorConfig;
      if (colConfig && colConfig.enabled && colConfig.url) {
        const intervalMs = Math.max(1, Number(colConfig.intervalMinutes) || 60) * 60 * 1000;
        const lastRunMs = colConfig.lastRunAt ? new Date(colConfig.lastRunAt).getTime() : 0;
        if (Date.now() - lastRunMs >= intervalMs) {
          console.log(`[API Collector] Executing scheduled credential pull from ${colConfig.url}...`);
          try {
            await performPullFromGenericApi(db);
          } catch (err: unknown) {
            const msg = err instanceof Error ? err.message : String(err);
            console.error('[API Collector] Scheduled sync failed:', msg);
            colConfig.lastRunStatus = 'error';
            colConfig.lastRunMessage = `Erro na coleta automática: ${msg}`;
            colConfig.lastRunAt = new Date().toISOString();
            saveDb(db);
          }
        }
      }
    } catch (e) {
      console.error('[Background Scheduler] Error running periodic task check:', e);
    } finally {
      isSchedulerRunning = false;
    }
  }, 10 * 60 * 1000);

  if (typeof timer.unref === 'function') {
    timer.unref();
  }
  return timer;
}

const BLOCKED_STATIC_PREFIXES = ['/data/', '/server/', '/src/', '/scripts/', '/.git', '/.env', '/.jules'];
const BLOCKED_STATIC_FILES = new Set([
  '/server.ts',
  '/server.js',
  '/package.json',
  '/package-lock.json',
  '/tsconfig.json',
  '/vite.config.ts',
]);

async function startServer() {
  const httpServer = http.createServer(app);

  if (process.env.NODE_ENV !== 'production') {
    const { createServer: createViteServer } = await import('vite');
    const hmrDisabled = process.env.DISABLE_HMR === 'true';
    const vite = await createViteServer({
      server: {
        middlewareMode: true,
        hmr: hmrDisabled ? false : { server: httpServer },
      },
      plugins: hmrDisabled
        ? [
            {
              name: 'disable-hmr-client-connect',
              transform(code, id) {
                if (id.includes('vite/dist/client/client.mjs')) {
                  return code.replace(
                    'transport.connect(createHMRHandler(handleMessage));',
                    '/* HMR WebSocket connection disabled via DISABLE_HMR=true */'
                  );
                }
              },
            },
          ]
        : [],
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distPath = path.join(process.cwd(), 'dist');
    const indexHtmlPath = path.join(distPath, 'index.html');

    app.use((req, res, next) => {
      const lower = (req.path || '').toLowerCase();
      if (
        BLOCKED_STATIC_FILES.has(lower) ||
        BLOCKED_STATIC_PREFIXES.some((prefix) => lower === prefix || lower.startsWith(prefix)) ||
        lower.endsWith('.ts') ||
        lower.endsWith('.env')
      ) {
        return res.status(403).send('Forbidden');
      }
      next();
    });

    app.use(express.static(distPath));

    app.get('*', async (_req, res) => {
      try {
        await fs.promises.access(indexHtmlPath);
        res.sendFile(indexHtmlPath);
      } catch {
        res.status(404).send('Production build not found. Run npm run build first.');
      }
    });
  }

  const schedulerTimer = startBackgroundScheduler();

  const HOST = (process.env.HOST || '127.0.0.1').trim() || '127.0.0.1';
  const server = httpServer.listen(PORT, HOST, () => {
    console.log(`Server running on http://${HOST}:${PORT}`);
  });

  const gracefulShutdown = async (signal: string) => {
    console.log(`[Sieve] Received ${signal}. Flushing database and closing server...`);
    clearInterval(schedulerTimer);
    server.close();
    try {
      await flushDb();
    } catch (err) {
      console.error('[Sieve] Error flushing DB on shutdown:', err);
    }
    process.exit(0);
  };

  process.on('SIGTERM', () => {
    void gracefulShutdown('SIGTERM');
  });
  process.on('SIGINT', () => {
    void gracefulShutdown('SIGINT');
  });
}

if (!process.env.VITEST) {
  void startServer();
}
