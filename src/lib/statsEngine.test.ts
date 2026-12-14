import { describe, it, expect } from 'vitest';
import { calculateDashboardStats, extractCredentialMonthKey } from './statsEngine';
import { ComplianceRule, Credential } from '../types';

describe('statsEngine', () => {
  describe('extractCredentialMonthKey', () => {
    it('parses YYYY-MM-DD, DD/MM/YYYY, MM/YYYY, and uploadedAt ISO timestamps', () => {
      expect(extractCredentialMonthKey({ breachDate: '2025-04-12' })).toBe('2025-04');
      expect(extractCredentialMonthKey({ breachDate: '2025-4-01' })).toBe('2025-04');
      expect(extractCredentialMonthKey({ breachDate: '15/09/2024' })).toBe('2024-09');
      expect(extractCredentialMonthKey({ breachDate: '07/2023' })).toBe('2023-07');
      expect(extractCredentialMonthKey({ uploadedAt: '2026-11-02T14:00:00Z' })).toBe('2026-11');
      expect(extractCredentialMonthKey({})).toBeNull();
    });
  });

  describe('calculateDashboardStats', () => {
    it('safely handles Object.prototype keys like constructor, toString, __proto__ without crashing', () => {
      const hostileCreds: Partial<Credential>[] = [
        {
          id: '1',
          username: 'constructor',
          email: 'toString@corp.com',
          password: 'valueOf',
          url: 'https://__proto__.corp.com/login',
          source: 'hasOwnProperty',
          breachDate: '2026-01-15',
          complianceStatus: 'non_compliant',
          failedRules: ['toString'],
          testStatus: 'valid',
          internal: 'internal',
          isCorporate: true,
        },
      ];

      const stats = calculateDashboardStats(hostileCreds, [], ['corp.com']);
      expect(stats.totalCount).toBe(1);
      expect(stats.validCount).toBe(1);
      expect(stats.internalCount).toBe(1);
      expect(stats.topUser).toBe('toString@corp.com');
      expect(stats.topPassword).toBe('valueOf');
      expect(stats.sources).toEqual([{ name: 'hasOwnProperty', count: 1 }]);
    });

    it('excludes disabled rules from brokenRules counts and ignores masked passwords', () => {
      const rules: ComplianceRule[] = [
        { id: 'r1', name: 'Active Rule', description: '', type: 'min_length', value: '8', enabled: true },
        { id: 'r2', name: 'Disabled Rule', description: '', type: 'min_length', value: '12', enabled: false },
      ];
      const creds: Partial<Credential>[] = [
        {
          id: 'c1',
          username: 'alice',
          email: 'alice@empresa.com',
          password: '🕵️ Masked [Sieve]',
          url: 'https://vpn.empresa.com',
          source: 'Lumma Stealer',
          breachDate: '10/03/2026',
          complianceStatus: 'non_compliant',
          failedRules: ['Active Rule', 'Disabled Rule'],
          testStatus: 'untested',
          internal: 'external',
        },
      ];

      const stats = calculateDashboardStats(creds, rules, ['empresa.com']);
      expect(stats.brokenRules).toEqual([{ ruleId: 'r1', name: 'Active Rule', count: 1 }]);
      expect(stats.topPasswords).toEqual([]);
      expect(stats.topMeses).toEqual([{ name: '03/2026', count: 1, key: '2026-03' }]);
      expect(stats.corporateCount).toBe(1);
      expect(stats.externalCount).toBe(1);
    });
  });
});
