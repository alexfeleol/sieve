import { describe, it, expect } from 'vitest';
import { calculateStatsOffline } from './lib/offlineStorage';
import { Credential } from './types';

describe('Dashboard CTI & Threat Mitigation Analytics', () => {
  const sampleCredentials: Credential[] = [
    {
      id: 'c1',
      username: 'alice.corp',
      email: 'alice@empresa.com.br',
      password: 'Password123!',
      url: 'https://vpn.empresa.com.br',
      source: 'RedLine Stealer',
      uploadedAt: '2026-10-15T10:00:00Z',
      complianceStatus: 'compliant',
      failedRules: [],
      testStatus: 'valid',
      stealerFamily: 'RedLine',
      hostname: 'DESKTOP-CORP-01',
      hardwareId: 'HWID-999-AAA',
      ctiNote: 'Acesso VPN corporativo de alto privilégio',
      isReset: true,
      cpf: '123.456.789-00',
      phone: '+551199999999'
    },
    {
      id: 'c2',
      username: 'bob.sales',
      email: 'bob@empresa.com.br',
      password: '123',
      url: 'https://mail.empresa.com.br',
      source: 'Lumma Stealer',
      uploadedAt: '2026-10-16T11:00:00Z',
      complianceStatus: 'non_compliant',
      failedRules: ['Senha muito curta (< 8)'],
      testStatus: 'invalid',
      stealerFamily: 'Lumma',
      hostname: 'DESKTOP-CORP-01',
      ctiNote: '',
      isReset: false
    },
    {
      id: 'c3',
      username: 'carol.support',
      email: 'carol@empresa.com.br',
      password: 'ComplexPass#2026',
      url: 'https://portal.empresa.com.br',
      source: 'RedLine Stealer',
      uploadedAt: '2026-10-20T12:00:00Z',
      complianceStatus: 'compliant',
      failedRules: [],
      testStatus: 'valid',
      stealerFamily: 'RedLine',
      hostname: 'DESKTOP-CORP-02',
      ctiNote: 'Identificada em log stealer recente',
      isReset: false
    }
  ];

  it('correctly computes stealer families and identifies dominant stealer', () => {
    const stats = calculateStatsOffline(sampleCredentials, [], ['empresa.com.br']);
    expect(stats.stealerFamilyCount).toBe(2);
    expect(stats.topStealers).toBeDefined();
    expect(stats.topStealers?.length).toBe(2);
    expect(stats.topStealers?.[0].name).toBe('RedLine');
    expect(stats.topStealers?.[0].count).toBe(2);
    expect(stats.topStealers?.[1].name).toBe('Lumma');
    expect(stats.topStealers?.[1].count).toBe(1);
  });

  it('correctly tracks incident response resets and containment rate', () => {
    const stats = calculateStatsOffline(sampleCredentials, [], ['empresa.com.br']);
    expect(stats.resetCount).toBe(1);
    // 2 valid + 1 reset = 3 total considered; resetRate = 1/3 * 100 = 33.3%
    expect(Number(stats.resetRate)).toBeGreaterThan(0);
  });

  it('correctly measures CTI triage note coverage', () => {
    const stats = calculateStatsOffline(sampleCredentials, [], ['empresa.com.br']);
    // 2 out of 3 credentials have ctiNote
    expect(stats.ctiNotesCount).toBe(2);
    expect(stats.ctiCoverageRate).toBe('66.7');
  });

  it('correctly computes PII exposure (LGPD) indicators', () => {
    const stats = calculateStatsOffline(sampleCredentials, [], ['empresa.com.br']);
    // c1 has cpf and phone
    expect(stats.piiExposedCount).toBe(1);
    expect(stats.piiExposureRate).toBe('33.3');
  });

  it('correctly clusters compromised endpoints and hostnames', () => {
    const stats = calculateStatsOffline(sampleCredentials, [], ['empresa.com.br']);
    expect(stats.distinctEndpointsCount).toBe(2);
    expect(stats.topEndpoints?.[0].name).toBe('DESKTOP-CORP-01');
    expect(stats.topEndpoints?.[0].count).toBe(2);
    expect(stats.topEndpoints?.[1].name).toBe('DESKTOP-CORP-02');
    expect(stats.topEndpoints?.[1].count).toBe(1);
  });

  it('correctly infers stealer family when stealerFamily is omitted but source contains RedLine Stealer', () => {
    const credsWithoutExplicitStealer: Credential[] = [
      {
        id: 'inf1',
        username: 'user1',
        email: 'user1@empresa.com.br',
        password: 'Password123',
        url: '',
        source: 'RedLine Stealer', // source has the stealer name!
        uploadedAt: '2026-10-21T10:00:00Z',
        complianceStatus: 'compliant',
        failedRules: [],
        testStatus: 'untested'
      },
      {
        id: 'inf2',
        username: 'user2',
        email: 'user2@empresa.com.br',
        password: 'Password123',
        url: '',
        source: 'RedLine Stealer',
        uploadedAt: '2026-10-21T10:00:00Z',
        complianceStatus: 'compliant',
        failedRules: [],
        testStatus: 'untested'
      },
      {
        id: 'inf3',
        username: 'user3',
        email: 'user3@empresa.com.br',
        password: 'Password123',
        url: '',
        source: 'Vidar Stealer v2',
        uploadedAt: '2026-10-21T10:00:00Z',
        complianceStatus: 'compliant',
        failedRules: [],
        testStatus: 'untested'
      },
      {
        id: 'inf4',
        username: 'user4',
        email: 'user4@empresa.com.br',
        password: 'Password123',
        url: '',
        source: 'Vazamento Interno',
        uploadedAt: '2026-10-21T10:00:00Z',
        complianceStatus: 'compliant',
        failedRules: [],
        testStatus: 'untested'
      }
    ];

    const stats = calculateStatsOffline(credsWithoutExplicitStealer, [], ['empresa.com.br']);
    expect(stats.stealerFamilyCount).toBe(2);
    expect(stats.topStealers?.[0].name).toBe('RedLine');
    expect(stats.topStealers?.[0].count).toBe(2);
    expect(stats.topStealers?.[1].name).toBe('Vidar');
    expect(stats.topStealers?.[1].count).toBe(1);

    // And verify TOP 5 FONTES still contains the exact source strings
    expect(stats.topFontes?.find(f => f.name === 'RedLine Stealer')?.count).toBe(2);
  });

  it('correctly calculates "Usuários Únicos" deduplicating repeated usernames (e.g. 3 alex and 2 pedro => 2 unique users)', () => {
    const credsWithDuplicates: Credential[] = [
      {
        id: '1',
        username: 'alex',
        email: 'alex@empresa.com.br',
        url: 'https://login.empresa.com.br',
        source: 'Stealer A',
        uploadedAt: '2026-10-21T10:00:00Z',
        complianceStatus: 'compliant',
        failedRules: [],
        testStatus: 'untested'
      },
      {
        id: '2',
        username: 'alex',
        email: 'alex.personal@gmail.com',
        url: 'https://vpn.empresa.com.br',
        source: 'Stealer B',
        uploadedAt: '2026-10-21T10:00:00Z',
        complianceStatus: 'compliant',
        failedRules: [],
        testStatus: 'untested'
      },
      {
        id: '3',
        username: 'Alex', // Case variation
        email: 'alex.corp@empresa.com.br',
        url: 'https://portal.empresa.com.br',
        source: 'Stealer C',
        uploadedAt: '2026-10-21T10:00:00Z',
        complianceStatus: 'compliant',
        failedRules: [],
        testStatus: 'untested'
      },
      {
        id: '4',
        username: 'pedro',
        email: 'pedro@empresa.com.br',
        url: 'https://erp.empresa.com.br',
        source: 'Stealer A',
        uploadedAt: '2026-10-21T10:00:00Z',
        complianceStatus: 'compliant',
        failedRules: [],
        testStatus: 'untested'
      },
      {
        id: '5',
        username: 'pedro',
        email: 'pedro.backup@empresa.com.br',
        url: 'https://mail.empresa.com.br',
        source: 'Stealer B',
        uploadedAt: '2026-10-21T10:00:00Z',
        complianceStatus: 'compliant',
        failedRules: [],
        testStatus: 'untested'
      }
    ];

    const stats = calculateStatsOffline(credsWithDuplicates, [], ['empresa.com.br']);
    expect(stats.totalCount).toBe(5);
    expect(stats.uniqueUsersCount).toBe(2);
  });
});

