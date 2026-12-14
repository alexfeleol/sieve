// @vitest-environment jsdom
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, screen, fireEvent, waitFor, cleanup } from '@testing-library/react';
import React from 'react';
import { isStaticMode } from './runtimeMode';
import { buildDemoCredentials, DEMO_ORG_DOMAINS } from './demoDataset';
import {
  INITIAL_OFFLINE_RULES,
  buildLocalBackupSnapshot,
  restoreLocalBackupSnapshot,
  loadOfflineCredentials,
  loadOfflineOrgDomains,
  loadOfflineCsvHeaderMapping,
} from './offlineStorage';
import App from '../App';

// Mock Recharts ResponsiveContainer for jsdom
vi.mock('recharts', async () => {
  const actual = await vi.importActual<typeof import('recharts')>('recharts');
  return {
    ...actual,
    ResponsiveContainer: ({ children }: { children: React.ReactNode }) => (
      <div style={{ width: 800, height: 400 }}>{children}</div>
    ),
  };
});

describe('Static Browser-Only Mode (VITE_STATIC_MODE=true)', () => {
  const originalFetch = global.fetch;

  beforeEach(() => {
    localStorage.clear();
    sessionStorage.clear();
    vi.unstubAllEnvs();
  });

  afterEach(() => {
    cleanup();
    vi.unstubAllEnvs();
    global.fetch = originalFetch;
  });

  it('defaults isStaticMode() to false and enables it only when VITE_STATIC_MODE is "true"', () => {
    expect(isStaticMode()).toBe(false);
    vi.stubEnv('VITE_STATIC_MODE', 'true');
    expect(isStaticMode()).toBe(true);
    vi.stubEnv('VITE_STATIC_MODE', 'false');
    expect(isStaticMode()).toBe(false);
  });

  it('builds synthetic @acme.corp demo credentials and evaluates compliance rules', () => {
    const enabledRules = INITIAL_OFFLINE_RULES.map((r) => ({ ...r, enabled: true }));
    const demoCreds = buildDemoCredentials(enabledRules);

    expect(demoCreds.length).toBeGreaterThanOrEqual(15);
    expect(DEMO_ORG_DOMAINS).toEqual(['acme.corp']);
    expect(demoCreds.some((c) => c.email.endsWith('@acme.corp'))).toBe(true);
    expect(demoCreds.some((c) => c.complianceStatus === 'non_compliant')).toBe(true);
    expect(demoCreds.some((c) => c.complianceStatus === 'compliant')).toBe(true);
  });

  it('round-trips local backup snapshots without a backend server', async () => {
    const demoCreds = buildDemoCredentials(INITIAL_OFFLINE_RULES);
    await restoreLocalBackupSnapshot({
      credentials: demoCreds,
      rules: INITIAL_OFFLINE_RULES,
      irrelevantRules: [],
      organizationDomains: ['acme.corp', 'empresa.com.br'],
      csvHeaderMapping: { username: 'custom_login' },
    });

    expect(loadOfflineCredentials().length).toBe(demoCreds.length);
    expect(loadOfflineOrgDomains()).toEqual(['acme.corp', 'empresa.com.br']);
    expect(loadOfflineCsvHeaderMapping().username).toBe('custom_login');

    const snapshot = await buildLocalBackupSnapshot();
    expect(snapshot.credentials.length).toBe(demoCreds.length);
    expect(snapshot.organizationDomains).toEqual(['acme.corp', 'empresa.com.br']);
    expect(snapshot.csvHeaderMapping.username).toBe('custom_login');
    expect(snapshot.sessions).toEqual({});
  });

  it('boots App directly into Dashboard with zero /api calls, loads demo data locally, and blocks backend-only Automation tab', async () => {
    vi.stubEnv('VITE_STATIC_MODE', 'true');
    const fetchSpy = vi.fn(() => Promise.reject(new Error('Unexpected backend fetch in static mode')));
    global.fetch = fetchSpy as unknown as typeof fetch;

    // Seed all rules as disabled (e.g. state after clearing local session)
    localStorage.setItem(
      'sieve_rules',
      JSON.stringify(INITIAL_OFFLINE_RULES.map((r) => ({ ...r, enabled: false })))
    );

    render(<App />);

    // Skips login and renders Local Browser Mode indicators immediately
    await waitFor(() => {
      expect(screen.getAllByText(/Modo Navegador Local/i).length).toBeGreaterThanOrEqual(2);
      expect(screen.getByText(/Sessão Local/i)).toBeDefined();
    });

    // Profile tab is hidden in static mode
    expect(screen.queryByRole('button', { name: /^Perfil$/i })).toBeNull();

    // Load 1-click @acme.corp demo dataset locally and verify rules are re-enabled for evaluation
    const demoBtn = screen.getByRole('button', { name: /Carregar Demo \(@acme\.corp\)/i });
    fireEvent.click(demoBtn);

    await waitFor(() => {
      const creds = loadOfflineCredentials();
      expect(creds.length).toBeGreaterThanOrEqual(15);
      expect(creds.some((c) => c.complianceStatus === 'non_compliant')).toBe(true);
      expect(loadOfflineOrgDomains()).toContain('acme.corp');
    });

    // Navigate to AUTOMAÇÃO tab and verify self-hosted notice renders cleanly
    const automationTab = screen.getByRole('button', { name: /AUTOMAÇÃO/i });
    fireEvent.click(automationTab);

    await waitFor(() => {
      expect(screen.getByText(/Integrações Ativas Requerem Execução Self-Hosted/i)).toBeDefined();
    });

    // Zero backend API requests made throughout the entire static mode session
    expect(fetchSpy).not.toHaveBeenCalled();
  });
});
