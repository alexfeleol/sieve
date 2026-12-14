import { describe, it, expect, vi, beforeEach } from 'vitest';
import fs from 'fs';
import path from 'path';
import dns from 'dns';
import { performPullFromGenericApi, INITIAL_API_COLLECTOR_CONFIG } from '../server';

describe('Generic API Credential Collector & CTI Note Filters', () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  describe('performPullFromGenericApi', () => {
    it('throws error when URL is missing', async () => {
      const mockDb = {
        credentials: [] as any[],
        rules: [] as any[],
        irrelevantRules: [] as any[],
        apiCollectorConfig: { ...INITIAL_API_COLLECTOR_CONFIG, url: '' }
      };
      await expect(performPullFromGenericApi(mockDb)).rejects.toThrow(
        'A URL do endpoint da API de coleta não está configurada.'
      );
    });

    it('rejects unsafe SSRF URLs like 127.0.0.1 or localhost', async () => {
      const mockDb = {
        credentials: [] as any[],
        rules: [] as any[],
        irrelevantRules: [] as any[],
        apiCollectorConfig: {
          ...INITIAL_API_COLLECTOR_CONFIG,
          url: 'http://127.0.0.1:8080/creds'
        }
      };
      await expect(performPullFromGenericApi(mockDb)).rejects.toThrow(
        /bloqueada por segurança/
      );
    });

    it('successfully fetches and parses credentials from JSON array with CTI notes', async () => {
      vi.spyOn(dns.promises, 'lookup').mockResolvedValue([
        { address: '93.184.216.34', family: 4 } as any
      ] as any);

      const mockResponseData = [
        {
          username: 'analyst@acme.corp',
          password: 'Password123!',
          url: 'https://vpn.acme.corp',
          source: 'DarkWeb Stealer Feed',
          breachDate: '2026-10-15',
          ctiNote: 'Identificado no canal Telegram RedLine leaks'
        },
        {
          usuario: 'financeiro@acme.corp',
          senha: 'SecretPassword987!',
          site: 'https://erp.acme.corp',
          origem: 'Lumma Stealer C2',
          data: '2026-10-20',
          nota: 'Incidente INC-9901 - Máquina de dev comprometida'
        }
      ];

      // Mock global fetch
      const fetchSpy = vi.spyOn(global, 'fetch').mockResolvedValueOnce({
        ok: true,
        status: 200,
        statusText: 'OK',
        headers: {
          get: (header: string) => header.toLowerCase() === 'content-type' ? 'application/json' : null
        },
        text: async () => JSON.stringify(mockResponseData)
      } as any);

      const mockDb = {
        credentials: [] as any[],
        rules: [] as any[],
        irrelevantRules: [] as any[],
        apiCollectorConfig: {
          ...INITIAL_API_COLLECTOR_CONFIG,
          enabled: true,
          url: 'https://threat-intel.corp.example.com/api/v1/feed',
          method: 'GET' as const
        }
      };

      const result = await performPullFromGenericApi(mockDb);

      expect(fetchSpy).toHaveBeenCalledTimes(1);
      expect(result.count).toBe(2);
      expect(result.added).toBe(2);
      expect(mockDb.credentials.length).toBe(2);
      expect(mockDb.credentials[0].username).toBe('analyst@acme.corp');
      expect(mockDb.credentials[0].ctiNote).toBe('Identificado no canal Telegram RedLine leaks');
      expect(mockDb.credentials[1].username).toBe('financeiro@acme.corp');
      expect(mockDb.credentials[1].ctiNote).toBe('Incidente INC-9901 - Máquina de dev comprometida');
      expect(mockDb.apiCollectorConfig.lastRunStatus).toBe('success');
      expect(mockDb.apiCollectorConfig.lastImportedCount).toBe(2);
    });

    it('supports custom jsonPath extraction like data.credentials', async () => {
      vi.spyOn(dns.promises, 'lookup').mockResolvedValue([
        { address: '93.184.216.34', family: 4 } as any
      ] as any);

      const nestedResponse = {
        meta: { page: 1, total: 1 },
        data: {
          credentials: [
            {
              login: 'root_admin',
              pass: 'SuperSecret2026!',
              url: 'https://ssh.banksample.com.br',
              cti_note: 'Acesso SSH corporativo comprometido'
            }
          ]
        }
      };

      vi.spyOn(global, 'fetch').mockResolvedValueOnce({
        ok: true,
        status: 200,
        statusText: 'OK',
        headers: {
          get: (h: string) => h.toLowerCase() === 'content-type' ? 'application/json' : null
        },
        text: async () => JSON.stringify(nestedResponse)
      } as any);

      const mockDb = {
        credentials: [] as any[],
        rules: [] as any[],
        irrelevantRules: [] as any[],
        apiCollectorConfig: {
          ...INITIAL_API_COLLECTOR_CONFIG,
          enabled: true,
          url: 'https://threat-intel.corp.example.com/api/v1/nested-feed',
          method: 'GET' as const,
          jsonPath: 'data.credentials'
        }
      };

      const result = await performPullFromGenericApi(mockDb);
      expect(result.count).toBe(1);
      expect(mockDb.credentials[0].username).toBe('root_admin');
      expect(mockDb.credentials[0].ctiNote).toBe('Acesso SSH corporativo comprometido');
    });
  });

  describe('CTI Note filtering logic', () => {
    const sampleCredentials = [
      { id: '1', username: 'user1', ctiNote: 'Nota importante de CTI' },
      { id: '2', username: 'user2', ctiNote: '' },
      { id: '3', username: 'user3', ctiNote: '   ' },
      { id: '4', username: 'user4' },
      { id: '5', username: 'user5', ctiNote: 'Incidente sob investigação' }
    ];

    it('filters credentials having non-empty CTI notes', () => {
      const withNote = sampleCredentials.filter(c => Boolean(c.ctiNote && c.ctiNote.trim().length > 0));
      expect(withNote.map(c => c.id)).toEqual(['1', '5']);
      expect(withNote.length).toBe(2);
    });

    it('filters credentials without CTI notes', () => {
      const withoutNote = sampleCredentials.filter(c => !c.ctiNote || c.ctiNote.trim().length === 0);
      expect(withoutNote.map(c => c.id)).toEqual(['2', '3', '4']);
      expect(withoutNote.length).toBe(3);
    });
  });

  describe('Theme Specification Documentation', () => {
    it('verifies THEME_SPEC.md exists and documents modal and light theme rules', () => {
      const specPath = path.join(process.cwd(), 'docs', 'THEME_SPEC.md');
      expect(fs.existsSync(specPath)).toBe(true);
      const content = fs.readFileSync(specPath, 'utf-8');
      expect(content).toContain('Ficha de Vazamento Detalhada');
      expect(content).toContain('Executive Light');
      expect(content).toContain('Cyber Threat Dark');
      expect(content).toContain('bg-white');
    });
  });
});
