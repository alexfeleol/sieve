import { Router, type Request, type Response } from 'express';
import crypto from 'crypto';
import bcrypt from 'bcryptjs';
import { validatePasswordComplexity } from '../../src/lib/passwordValidation';
import {
  checkLoginRateLimit,
  generateSecureSessionId,
  registerFailedLoginAttempt,
  resetFailedLoginAttempts,
} from '../security';
import {
  SESSION_TTL_MS,
  getDb,
  isSessionExpired,
  saveDb,
} from '../db';
import type { AuthenticatedRequest, StoredUser } from '../types';
import {
  DUMMY_BCRYPT_HASH,
  SESSION_COOKIE,
  buildCookieString,
  extractSessionInfo,
  getClientIp,
  isAllowedCookieOrigin,
  isRequestSecure,
  requireAuth,
} from '../middleware/auth';

export const authRouter = Router();
const router = authRouter;

// ----------------------------------------------------------------------------
// API AUTH ROUTES (Local First-Run Setup & Local Username/Password Auth)
// ----------------------------------------------------------------------------

const VALID_USERNAME_REGEX = /^[a-z0-9._@-]{3,64}$/;

router.get('/api/auth/status', async (_req: Request, res: Response) => {
  const db = await getDb();
  const hasUsers = Array.isArray(db.users) && db.users.length > 0;
  res.json({ needsSetup: !hasUsers });
});

router.post('/api/auth/setup', async (req: Request, res: Response) => {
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

router.post('/api/auth/login', async (req: Request, res: Response) => {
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
router.post('/api/auth/bypass', (_req: Request, res: Response) => {
  return res.status(410).json({
    error: 'Endpoint descontinuado. Utilize o login local (/api/auth/login).',
  });
});

router.get('/api/auth/me', async (req: Request, res: Response) => {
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

router.post('/api/auth/logout', async (req: Request, res: Response) => {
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

router.get('/api/user/profile', requireAuth, async (req: AuthenticatedRequest, res: Response) => {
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

router.post('/api/user/verify-password', requireAuth, async (req: AuthenticatedRequest, res: Response) => {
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

router.put('/api/user/profile', requireAuth, async (req: AuthenticatedRequest, res: Response) => {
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

router.delete('/api/user/profile', requireAuth, async (req: AuthenticatedRequest, res: Response) => {
  const sessionUser = req.session?.user;
  if (!sessionUser) {
    return res.status(401).json({ error: 'Sessão não autenticada.' });
  }

  const adminIdentifier = sessionUser.username || sessionUser.name || 'administrador';
  return res.status(403).json({
    error: `A conta única de administrador (${adminIdentifier}) não pode ser excluída.`,
  });
});

