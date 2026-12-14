import { User } from '../types';

/**
 * Resolves an optional master administrator email override from environment variables.
 * For open-source local deployments, returns empty string when not explicitly set
 * (the first account created during Setup Inicial is automatically flagged with `isMaster: true`).
 */
export function getMasterAdminEmail(): string {
  const fromNode =
    typeof process !== 'undefined' && process.env && process.env.MASTER_ADMIN_EMAIL
      ? process.env.MASTER_ADMIN_EMAIL
      : '';

  return fromNode.toLowerCase().trim();
}

export function isMasterAdmin(
  user: Partial<Pick<User, 'email' | 'username' | 'isMaster'>> | null | undefined
): boolean {
  if (!user) return false;
  if (user.isMaster === true) return true;

  const masterEmail = getMasterAdminEmail();
  if (!masterEmail) return false;

  const email = String(user.email || '').toLowerCase().trim();
  const username = String(user.username || '').toLowerCase().trim();
  const masterPrefix = masterEmail.includes('@') ? masterEmail.split('@')[0] : masterEmail;

  return (
    (Boolean(email) && (email === masterEmail || email === masterPrefix)) ||
    (Boolean(username) && (username === masterEmail || username === masterPrefix))
  );
}
