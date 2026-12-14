import type { User } from '../types';

/**
 * Checks whether the frontend was compiled in static client-only mode
 * (`VITE_STATIC_MODE=true`), where all data stays exclusively in the
 * visitor's browser (IndexedDB + localStorage) without a Sieve backend.
 */
export function isStaticMode(): boolean {
  return import.meta.env.VITE_STATIC_MODE === 'true';
}

export const STATIC_MODE_REPO_URL = 'https://github.com/alexfeleol/sieve';

export const STATIC_LOCAL_USER: User = {
  id: 'browser_local_admin',
  username: 'local',
  name: 'Sessão Local',
  role: 'admin',
  isMaster: true,
};
