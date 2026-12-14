// @vitest-environment jsdom
import { describe, it, expect, beforeEach } from 'vitest';
import {
  evaluateCredentialOffline,
  calculateStatsOffline,
  belongsToOrg,
  loadOfflineCredentials,
  saveOfflineCredentials,
  loadOfflineCredentialsAsync,
  loadOfflineRules,
  saveOfflineRules,
  loadOfflineStats,
  saveOfflineStats,
  INITIAL_OFFLINE_RULES,
  DEFAULT_OFFLINE_USER
} from './offlineStorage';
import { Credential } from '../types';

describe('offlineStorage and evaluation', () => {
  beforeEach(() => {
    localStorage.clear();
  });

  it('correctly matches belongsToOrg', () => {
    expect(belongsToOrg({ email: 'user@corp.com' }, ['corp.com'])).toBe(true);
    expect(belongsToOrg({ email: 'user@other.com' }, ['corp.com'])).toBe(false);
    expect(belongsToOrg({ url: 'https://vpn.corp.com/login' }, ['corp.com'])).toBe(true);
  });

  it('has initial sample rules disabled by default', () => {
    expect(INITIAL_OFFLINE_RULES.every(r => r.enabled === false)).toBe(true);
  });

  it('evaluates credential compliance offline with active rules', () => {
    const activeRules = INITIAL_OFFLINE_RULES.map(r => ({ ...r, enabled: true }));
    const res = evaluateCredentialOffline({ password: '123' }, activeRules);
    expect(res.complianceStatus).toBe('non_compliant');
    expect(res.failedRules).toContain('Senha muito curta (< 8)');

    const resValid = evaluateCredentialOffline({ username: 'safeuser', password: 'SuperSafe#Key2026!' }, activeRules);
    expect(resValid.complianceStatus).toBe('compliant');
  });

  it('computes stats offline accurately', () => {
    const creds: Credential[] = [
      {
        id: '1',
        username: 'user1',
        email: 'user1@corp.com',
        password: '123',
        url: 'https://vpn.corp.com',
        source: 'Vazamento Interno',
        uploadedAt: '2026-05-10T10:00:00Z',
        complianceStatus: 'non_compliant',
        failedRules: ['Senha muito curta (< 8)'],
        testStatus: 'valid'
      },
      {
        id: '2',
        username: 'user2',
        email: 'user2@external.com',
        password: 'ValidPassword!2026',
        url: 'https://external.com',
        source: 'Breach_External',
        uploadedAt: '2026-05-11T10:00:00Z',
        complianceStatus: 'compliant',
        failedRules: [],
        testStatus: 'untested'
      }
    ];

    const stats = calculateStatsOffline(creds, INITIAL_OFFLINE_RULES, ['corp.com']);
    expect(stats.totalCount).toBe(2);
    expect(stats.validCount).toBe(1);
    expect(stats.untestedCount).toBe(1);
    expect(stats.corporateCount).toBe(1);
    expect(stats.compliantCount).toBe(1);
    expect(stats.nonCompliantCount).toBe(1);
    expect(stats.sources.length).toBe(2);
    expect(stats.topMeses).toBeDefined();
    expect(stats.topMeses?.[0]?.name).toBe('05/2026');
  });

  it('persists and loads credentials in localStorage', () => {
    expect(loadOfflineCredentials()).toEqual([]);

    const creds: Credential[] = [
      {
        id: 'c1',
        username: 'alice',
        email: 'alice@corp.com',
        url: 'https://corp.com',
        source: 'Leak1',
        uploadedAt: '2026-01-01',
        complianceStatus: 'compliant',
        failedRules: [],
        testStatus: 'untested'
      }
    ];

    saveOfflineCredentials(creds);
    expect(loadOfflineCredentials()).toHaveLength(1);
    expect(loadOfflineCredentials()[0].username).toBe('alice');
  });

  it('persists rules and stats in localStorage', () => {
    const rules = loadOfflineRules();
    expect(rules.length).toBeGreaterThan(0);

    const customRules = [{ id: '99', name: 'Custom', description: '', type: 'min_length' as const, value: '10', enabled: true }];
    saveOfflineRules(customRules);
    expect(loadOfflineRules()).toEqual(customRules);

    const stats = calculateStatsOffline([], customRules, []);
    saveOfflineStats(stats);
    expect(loadOfflineStats()?.totalCount).toBe(0);
  });

  it('groups ww8 and ww7 subdomains into the same base domain in topDomains', () => {
    const creds: Credential[] = [
      {
        id: '1',
        username: 'user1',
        email: 'user1@sample.com',
        url: 'https://ww8.banksample.com.br/login',
        source: 'BreachA',
        uploadedAt: '2026-01-01',
        complianceStatus: 'compliant',
        failedRules: [],
        testStatus: 'untested'
      },
      {
        id: '2',
        username: 'user2',
        email: 'user2@sample.com',
        url: 'https://ww7.banksample.com.br/portal',
        source: 'BreachB',
        uploadedAt: '2026-01-01',
        complianceStatus: 'compliant',
        failedRules: [],
        testStatus: 'untested'
      }
    ];

    const stats = calculateStatsOffline(creds, [], []);
    expect(stats.topDomains).toBeDefined();
    expect(stats.topDomains?.length).toBe(1);
    expect(stats.topDomains?.[0].name).toBe('banksample.com.br');
    expect(stats.topDomains?.[0].count).toBe(2);
    expect(stats.topDomainCount).toBe(2);
  });

  it('loads offline credentials asynchronously with fallback', async () => {
    const creds: Credential[] = [
      {
        id: 'c-async-1',
        username: 'async_user',
        email: 'async_user@corp.com',
        url: 'https://corp.com',
        source: 'LeakAsync',
        uploadedAt: '2026-01-01',
        complianceStatus: 'compliant',
        failedRules: [],
        testStatus: 'untested'
      }
    ];

    saveOfflineCredentials(creds);
    const loaded = await loadOfflineCredentialsAsync();
    expect(loaded).toHaveLength(1);
    expect(loaded[0].username).toBe('async_user');
  });
});
