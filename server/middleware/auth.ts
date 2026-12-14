import type { NextFunction, Request, Response } from 'express';
import { isMasterAdmin } from '../../src/lib/adminAuth';
import { getDb, isSessionExpired, saveDb } from '../db';
import type { AuthenticatedRequest } from '../types';

export const SESSION_COOKIE = 'sieve_session';
export const STATE_CHANGING_METHODS = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);
// Valid bcrypt hash used for constant-time comparison when username is not found (prevents user enumeration)
export const DUMMY_BCRYPT_HASH = '$2b$10$CwTycUXWue0Thq9StjUM0uJ8w5J4n6iQ2rE9vP4L5Z1uH6s2W3K9a';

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

export function parseCookies(cookieHeader: string | undefined): Record<string, string> {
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

export function buildCookieString(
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

export function isRequestSecure(req: Request): boolean {
  return req.secure || req.headers['x-forwarded-proto'] === 'https';
}

export function getExpectedOrigin(req: Request): string {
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

export function isAllowedCookieOrigin(req: Request): boolean {
  const originHeader = typeof req.headers.origin === 'string' ? req.headers.origin.trim() : '';
  if (!originHeader) return false;
  return originHeader === getExpectedOrigin(req);
}

export function extractSessionInfo(req: Request): { token: string; viaCookie: boolean } {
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

export function getClientIp(req: Request): string {
  return (req.ip || req.socket.remoteAddress || 'unknown').trim();
}

export async function requireAuth(req: AuthenticatedRequest, res: Response, next: NextFunction) {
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

export function isAdminUser(
  user: { role?: string; email?: string; username?: string; isMaster?: boolean } | null | undefined
): boolean {
  if (!user) return false;
  return user.role === 'admin' || isMasterAdmin(user);
}

export function requireAdmin(req: AuthenticatedRequest, res: Response, next: NextFunction) {
  const user = req.session?.user;
  if (!isAdminUser(user)) {
    return res.status(403).json({ error: 'Acesso restrito a administradores.' });
  }
  next();
}
