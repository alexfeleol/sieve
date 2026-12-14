// @vitest-environment jsdom
import React from 'react';
import { render, screen, waitFor, cleanup } from '@testing-library/react';
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import SettingsPage from './SettingsPage';

describe('SettingsPage Component', () => {
  const defaultProps = {
    domains: ['example.com'],
    sessionId: 'test-session-id',
    onUpdateDomains: vi.fn(),
    webhookConfig: {
      url: 'https://discord.com/api/webhooks/123/abc',
      enabled: true,
      alertOnValid: true,
      alertOnNonCompliant: false
    },
    onUpdateWebhookConfig: vi.fn(),
    onDatabaseRestored: vi.fn(),
    theme: 'dark' as const,
    onThemeChange: vi.fn()
  };

  beforeEach(() => {
    vi.clearAllMocks();
  });

  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
  });

  it('renders page header and section titles correctly', async () => {
    vi.stubGlobal('fetch', vi.fn().mockImplementation((url: string) => {
      if (url === '/api/csv-header-mapping') {
        return Promise.resolve({
          ok: true,
          json: () => Promise.resolve({ success: true, mapping: {} })
        });
      }
      return Promise.reject(new Error('Unknown endpoint'));
    }));

    render(<SettingsPage {...defaultProps} />);

    expect(screen.getByText('Preferências do Sistema & Webhooks')).toBeTruthy();
    expect(screen.getByText(/1\. Domínios Corporativos Legítimos/i)).toBeTruthy();
    expect(screen.getByText(/2\. Notificações Estruturadas & Alertas/i)).toBeTruthy();
    expect(screen.getByText(/3\. Salvaguarda de Dados/i)).toBeTruthy();
    expect(screen.getByText(/4\. Paleta de Cores & Apresentação/i)).toBeTruthy();
    expect(screen.getByText(/5\. Mapeamento de Cabeçalhos para Importação de CSV/i)).toBeTruthy();
    expect(screen.queryByText(/Gestão de Base Corporativa Real/i)).toBeNull();
  });

  it('fetches CSV mapping on mount and renders data', async () => {
    const mockMapping = {
      username: 'usuario',
      email: 'e-mail',
      password: 'senha',
      url: 'link',
      source: 'origem',
      cpf: 'cpf',
      internal: 'interno',
      breachDate: 'data',
      userAgent: 'navegador',
      ipAddress: 'ip',
      infectionDate: 'data_infeccao'
    };

    vi.stubGlobal('fetch', vi.fn().mockImplementation((url: string) => {
      if (url === '/api/csv-header-mapping') {
        return Promise.resolve({
          ok: true,
          json: () => Promise.resolve({ success: true, mapping: mockMapping })
        });
      }
      return Promise.reject(new Error('Unknown endpoint'));
    }));

    render(<SettingsPage {...defaultProps} />);

    await waitFor(() => {
      const usernameInput = screen.getByLabelText(/Mapeamento de Cabeçalho CSV para Usuário/i) as HTMLInputElement;
      expect(usernameInput.value).toBe('usuario');
    });
  });

  it('displays UI error message when fetchCsvMapping fails with non-ok status', async () => {
    vi.stubGlobal('fetch', vi.fn().mockImplementation((url: string) => {
      if (url === '/api/csv-header-mapping') {
        return Promise.resolve({
          ok: false,
          status: 500
        });
      }
      return Promise.reject(new Error('Unknown endpoint'));
    }));

    render(<SettingsPage {...defaultProps} />);

    await waitFor(() => {
      expect(screen.getByText('Falha ao obter o mapeamento de campos CSV do servidor.')).toBeTruthy();
    });
  });

  it('displays UI error message when fetchCsvMapping throws network error', async () => {
    vi.stubGlobal('fetch', vi.fn().mockImplementation((url: string) => {
      if (url === '/api/csv-header-mapping') {
        return Promise.reject(new Error('Network offline'));
      }
      return Promise.reject(new Error('Unknown endpoint'));
    }));

    render(<SettingsPage {...defaultProps} />);

    await waitFor(() => {
      expect(screen.getByText(/Erro ao buscar o mapeamento de campos CSV: Network offline/i)).toBeTruthy();
    });
  });
});
