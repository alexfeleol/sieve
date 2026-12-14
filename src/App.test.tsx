// @vitest-environment jsdom
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, screen, fireEvent, waitFor, cleanup } from '@testing-library/react';
import App from './App';
import Login from './components/Login';

describe('App component', () => {
  const mockUser = {
    id: 'local_auditor',
    name: 'Auditor Local',
    email: 'auditor@sieve.internal',
    role: 'admin'
  };

  const mockStats = {
    totalCredentials: 10,
    validCount: 2,
    testedCount: 5,
    brokenRulesCount: { rule_1: 1 },
    severityLevel: 'CRÍTICO'
  };

  const mockCredentials = [
    {
      id: 'cred_1',
      username: 'usuario1@exemplo.com',
      password: 'Senha123!Password',
      domain: 'exemplo.com',
      source: 'Vazamento_2024',
      tested: true,
      valid: true,
      failedRules: ['rule_1'],
      complianceStatus: 'non_compliant' as const
    }
  ];

  const mockRules = [
    {
      id: 'rule_1',
      name: 'Comprimento Mínimo',
      type: 'min_length',
      value: '8',
      enabled: true
    }
  ];

  const setupFetchMock = (authMeOk = true) => {
    global.fetch = vi.fn().mockImplementation((input: RequestInfo | URL) => {
      const urlStr = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;

      if (urlStr.includes('/api/auth/status')) {
        return Promise.resolve({
          ok: true,
          json: () => Promise.resolve({ needsSetup: false })
        });
      }

      if (urlStr.includes('/api/auth/me')) {
        if (!authMeOk) {
          return Promise.resolve({
            ok: false,
            status: 401,
            json: () => Promise.resolve({ error: 'Unauthorized' })
          });
        }
        return Promise.resolve({
          ok: true,
          status: 200,
          json: () => Promise.resolve({ user: mockUser })
        });
      }

      if (urlStr.includes('/api/auth/logout')) {
        return Promise.resolve({ ok: true, json: () => Promise.resolve({}) });
      }

      if (urlStr.includes('/api/credentials/upload') ||
          urlStr.includes('/api/credentials/delete-many') ||
          urlStr.includes('/api/credentials/clear-all')) {
        return Promise.resolve({ ok: true, json: () => Promise.resolve({}) });
      }

      if (urlStr.includes('/api/credentials')) {
        return Promise.resolve({
          ok: true,
          json: () => Promise.resolve({ credentials: mockCredentials, organizationDomains: ['exemplo.com'] })
        });
      }

      if (urlStr.includes('/api/rules')) {
        return Promise.resolve({
          ok: true,
          json: () => Promise.resolve({ rules: mockRules })
        });
      }

      if (urlStr.includes('/api/irrelevant-rules')) {
        return Promise.resolve({
          ok: true,
          json: () => Promise.resolve({ irrelevantRules: [] })
        });
      }

      if (urlStr.includes('/api/tester/config')) {
        return Promise.resolve({
          ok: true,
          json: () => Promise.resolve({ apiConfig: { endpoint: 'https://api.test', method: 'POST', bodyTemplate: '{}', expectedStatus: 200 } })
        });
      }

      if (urlStr.includes('/api/tester/reset-config')) {
        return Promise.resolve({
          ok: true,
          json: () => Promise.resolve({ resetApiConfig: { endpoint: 'https://reset.test', method: 'POST', bodyTemplate: '{}', expectedStatus: 200 } })
        });
      }

      if (urlStr.includes('/api/tester/stats')) {
        return Promise.resolve({
          ok: true,
          json: () => Promise.resolve({ stats: mockStats })
        });
      }

      if (urlStr.includes('/api/tester/run')) {
        return Promise.resolve({ ok: true, json: () => Promise.resolve({}) });
      }

      if (urlStr.includes('/api/webhook/config')) {
        return Promise.resolve({
          ok: true,
          json: () => Promise.resolve({ webhookConfig: { enabled: true, url: 'https://webhook.test', events: [] } })
        });
      }

      return Promise.resolve({
        ok: true,
        json: () => Promise.resolve({
          credentials: mockCredentials,
          rules: mockRules,
          irrelevantRules: [],
          apiConfig: { endpoint: 'https://api.test' },
          resetApiConfig: { endpoint: 'https://reset.test' },
          webhookConfig: { enabled: true },
          stats: mockStats
        })
      });
    }) as any;
  };

  beforeEach(() => {
    localStorage.clear();
    setupFetchMock(true);
  });

  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
  });

  it('renders login screen when no active session exists', async () => {
    setupFetchMock(false);
    render(<App />);

    await waitFor(() => {
      expect(screen.queryByText(/Verificando autenticação.../i)).toBeNull();
      expect(screen.getByLabelText(/Usuário/i)).toBeDefined();
    });

    expect(screen.getAllByText(/SIEVE/i).length).toBeGreaterThan(0);
    expect(screen.getByText(/Tratamento de Credenciais/i)).toBeDefined();
    expect(screen.getByLabelText(/^Senha$/i)).toBeDefined();

    const submitBtn = screen.getByRole('button', { name: /^Entrar$/i });
    expect(submitBtn).toBeDefined();
    expect(submitBtn.className).toContain('focus-visible:ring-2');
  });

  it('authenticates user with valid session and renders dashboard', async () => {
    localStorage.setItem('sieve_sess_id', 'valid_token');

    render(<App />);

    await waitFor(() => {
      expect(screen.getByText(/Auditor Local/i)).toBeDefined();
      expect(screen.getByText(/^Administrador$/i)).toBeDefined();
    });

    expect(screen.getByText(/Menu de Tratamento/i)).toBeDefined();
    expect(screen.getByText(/^Dashboard$/i)).toBeDefined();
    expect(screen.getByText(/^Credenciais$/i)).toBeDefined();
  });

  it('clears session and shows login screen when session token is invalid', async () => {
    setupFetchMock(false);
    localStorage.setItem('sieve_sess_id', 'invalid_token');

    render(<App />);

    await waitFor(() => {
      expect(localStorage.getItem('sieve_sess_id')).toBeNull();
      expect(screen.getByRole('button', { name: /Entrar/i })).toBeDefined();
    });
  });

  it('allows navigation between application tabs when authenticated', async () => {
    localStorage.setItem('sieve_sess_id', 'valid_token');

    render(<App />);

    await waitFor(() => {
      expect(screen.getByText(/Auditor Local/i)).toBeDefined();
    });

    const rulesTabBtn = screen.getByRole('button', { name: /Políticas|Controle Político/i });
    fireEvent.click(rulesTabBtn);

    await waitFor(() => {
      expect(screen.getByRole('button', { name: /Políticas|Controle Político/i }).className).toContain('text-cyan-400');
    });

    const settingsTabBtn = screen.getByRole('button', { name: /Configurações/i });
    fireEvent.click(settingsTabBtn);

    await waitFor(() => {
      expect(screen.getByRole('button', { name: /Configurações/i }).className).toContain('text-cyan-400');
    });
  });

  it('handles user logout correctly', async () => {
    localStorage.setItem('sieve_sess_id', 'valid_token');

    render(<App />);

    await waitFor(() => {
      expect(screen.getByText(/Auditor Local/i)).toBeDefined();
    });

    const logoutBtn = screen.getByRole('button', { name: /Sair do sistema/i });
    fireEvent.click(logoutBtn);

    await waitFor(() => {
      expect(localStorage.getItem('sieve_sess_id')).toBeNull();
      expect(screen.getByRole('button', { name: /Entrar/i })).toBeDefined();
    });
  });

  it('allows manual database synchronization when authenticated', async () => {
    localStorage.setItem('sieve_sess_id', 'valid_token');

    render(<App />);

    await waitFor(() => {
      expect(screen.getByText(/Auditor Local/i)).toBeDefined();
    });

    const syncBtn = screen.getByRole('button', { name: /Sincronizar banco de dados/i });
    await waitFor(() => {
      expect(syncBtn.querySelector('.animate-spin')).toBeNull();
    });

    fireEvent.click(syncBtn);

    await waitFor(() => {
      expect(global.fetch).toHaveBeenCalledWith('/api/credentials?page=1&limit=2000', expect.anything());
    });
  });

  it('displays NÃO CONFIGURADO when webhook has no URL and safely terminates sync without loop', async () => {
    localStorage.setItem('sieve_sess_id', 'valid_token');
    const originalFetch = global.fetch;
    try {
      global.fetch = vi.fn().mockImplementation((url: string, opts?: any) => {
        const urlStr = String(url);
        if (urlStr.includes('/api/webhook/config')) {
          return Promise.resolve({
            ok: true,
            json: () => Promise.resolve({ webhookConfig: { url: '', enabled: false } })
          });
        }
        return (originalFetch as any)(url, opts);
      });

      render(<App />);

      await waitFor(() => {
        expect(screen.getByText(/NÃO CONFIGURADO/i)).toBeDefined();
      });

      const syncBtn = screen.getByRole('button', { name: /Sincronizar banco de dados/i });
      fireEvent.click(syncBtn);

      await waitFor(() => {
        expect(screen.getByText(/NÃO CONFIGURADO/i)).toBeDefined();
        expect(syncBtn.querySelector('.animate-spin')).toBeNull();
      });
    } finally {
      global.fetch = originalFetch;
    }
  });

  it('renders accessible Webhook notifier button and opens settings tab when clicked', async () => {
    localStorage.setItem('sieve_sess_id', 'valid_token');

    render(<App />);

    await waitFor(() => {
      expect(screen.getByText(/Auditor Local/i)).toBeDefined();
    });

    const webhookBtn = screen.getByRole('button', { name: /Configurar Notificador Webhook/i });
    expect(webhookBtn).toBeDefined();
    expect(webhookBtn.className).toContain('focus-visible:ring-2');

    fireEvent.click(webhookBtn);

    await waitFor(() => {
      expect(screen.getByRole('button', { name: /^Configurações$/i }).className).toContain('text-cyan-400');
    });
  });

  it('initializes theme from localStorage and toggles document light class', async () => {
    localStorage.setItem('sieve_sess_id', 'valid_token');
    localStorage.setItem('sieve_theme', 'light');

    render(<App />);

    await waitFor(() => {
      expect(document.documentElement.classList.contains('theme-light')).toBe(true);
    });
  });

  it('renders login screen with accessible interactive controls when Login component is used directly', async () => {
    render(<Login onLoginSuccess={vi.fn()} />);

    await waitFor(() => {
      expect(screen.getByLabelText(/Usuário/i)).toBeDefined();
    });

    expect(screen.getAllByText(/SIEVE/i).length).toBeGreaterThan(0);
    expect(screen.getByText(/Tratamento de Credenciais/i)).toBeDefined();
    expect(screen.getByLabelText(/^Senha$/i)).toBeDefined();

    const togglePassBtn = screen.getByRole('button', { name: /Exibir senha/i });
    expect(togglePassBtn).toBeDefined();
    fireEvent.click(togglePassBtn);
    expect(screen.getByRole('button', { name: /Ocultar senha/i })).toBeDefined();

    const submitBtn = screen.getByRole('button', { name: /^Entrar$/i });
    expect(submitBtn).toBeDefined();
    expect(submitBtn.getAttribute('aria-busy')).toBe('false');
    expect(submitBtn.className).toContain('focus-visible:ring-2');
  });

  it('displays alert dialog and logs console.error when handleUploadSuccess encounters an error', async () => {
    localStorage.setItem('sieve_sess_id', 'valid_token');
    const alertSpy = vi.spyOn(window, 'alert').mockImplementation(() => {});
    const consoleErrorSpy = vi.spyOn(console, 'error').mockImplementation(() => {});

    render(<App />);

    await waitFor(() => {
      expect(screen.getByText(/Auditor Local/i)).toBeDefined();
    });

    const credsTabBtn = screen.getByRole('button', { name: /^Credenciais$/i });
    fireEvent.click(credsTabBtn);

    await waitFor(() => {
      expect(document.querySelector('input[type="file"]')).not.toBeNull();
    });

    // Cause window.crypto.getRandomValues to throw an error inside handleUploadSuccess
    const originalGetRandomValues = window.crypto.getRandomValues;
    vi.spyOn(window.crypto, 'getRandomValues').mockImplementation(() => {
      throw new Error('Crypto failure');
    });

    const originalFileReader = global.FileReader;
    class MockFileReader {
      onload: ((e: any) => void) | null = null;
      readAsText() {
        setTimeout(() => {
          if (this.onload) {
            this.onload({ target: { result: 'username,password,email,url,source\nuser@example.com,password123,user@example.com,http://ex.com,leak' } });
          }
        }, 0);
      }
    }
    vi.stubGlobal('FileReader', MockFileReader as any);

    const file = new File(['user@example.com,password123'], 'logs.csv', { type: 'text/csv' });
    const fileInput = document.querySelector('input[type="file"]') as HTMLInputElement;
    fireEvent.change(fileInput, { target: { files: [file] } });

    await waitFor(() => {
      expect(screen.getByRole('button', { name: /Confirmar/i })).toBeDefined();
    });

    const confirmBtn = screen.getByRole('button', { name: /Confirmar/i });
    fireEvent.click(confirmBtn);

    await waitFor(() => {
      expect(consoleErrorSpy).toHaveBeenCalledWith('Upload sync error:', expect.any(Error));
      expect(alertSpy).toHaveBeenCalledWith('Falha ao processar upload de credenciais.');
    });

    window.crypto.getRandomValues = originalGetRandomValues;
    vi.stubGlobal('FileReader', originalFileReader);
  });

  it('displays alert dialog and logs console.error when loadApplicationState encounters an error', async () => {
    localStorage.setItem('sieve_sess_id', 'valid_token');
    const alertSpy = vi.spyOn(window, 'alert').mockImplementation(() => {});
    const consoleErrorSpy = vi.spyOn(console, 'error').mockImplementation(() => {});

    render(<App />);

    await waitFor(() => {
      expect(screen.getByText(/Auditor Local/i)).toBeDefined();
    });

    const syncBtn = screen.getByRole('button', { name: /Sincronizar banco de dados/i });
    await waitFor(() => {
      expect(syncBtn.querySelector('.animate-spin')).toBeNull();
    });

    const offlineStorage = await import('./lib/offlineStorage');
    const saveSpy = vi.spyOn(offlineStorage, 'saveOfflineStats').mockImplementationOnce(() => {
      throw new Error('Storage write error');
    });

    fireEvent.click(syncBtn);

    await waitFor(() => {
      expect(consoleErrorSpy).toHaveBeenCalledWith('Core appstate fetch failure:', expect.any(Error));
      expect(alertSpy).toHaveBeenCalledWith('Falha ao sincronizar o estado da aplicação.');
    });

    saveSpy.mockRestore();
  });

  it('does NOT render Administração multi-user tab in single-administrator mode', async () => {
    localStorage.setItem('sieve_sess_id', 'valid_token');
    render(<App />);

    await waitFor(() => {
      expect(screen.getByText('Auditor Local')).toBeDefined();
    });

    expect(screen.queryByRole('button', { name: 'Administração' })).toBeNull();
  });

  it('allows navigation to Perfil tab and renders single-administrator profile interface', async () => {
    localStorage.setItem('sieve_sess_id', 'valid_token');
    render(<App />);

    await waitFor(() => {
      expect(screen.getByText('Auditor Local')).toBeDefined();
      expect(screen.getByRole('button', { name: 'Perfil' })).toBeDefined();
    });

    fireEvent.click(screen.getByRole('button', { name: 'Perfil' }));

    await waitFor(() => {
      expect(screen.getByText('Perfil do Usuário')).toBeDefined();
      expect(screen.getByText('Dados da Conta')).toBeDefined();
      expect(screen.getByText('Segurança & Senha')).toBeDefined();
    });
  });

  it('reconciles client credentials with server-authoritative IDs after successful CSV upload', async () => {
    localStorage.setItem('sieve_sess_id', 'valid_token');
    let uploaded = false;
    const serverReconciledCred = {
      id: 'cred_a1b2c3d4e5f60708',
      username: 'reconciled@corp.com',
      email: 'reconciled@corp.com',
      password: '🕵️ Masked [Sieve]',
      hasPassword: true,
      url: 'https://corp.com/login',
      source: 'Upload Manual',
      complianceStatus: 'compliant' as const,
      failedRules: [],
    };

    const baseFetch = global.fetch;
    global.fetch = vi.fn().mockImplementation((input: RequestInfo | URL, init?: RequestInit) => {
      const urlStr = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
      if (urlStr.includes('/api/credentials/upload')) {
        uploaded = true;
        return Promise.resolve({
          ok: true,
          status: 200,
          json: () => Promise.resolve({ success: true, added: 1 }),
        });
      }
      if (urlStr === '/api/credentials' || urlStr.endsWith('/api/credentials') || urlStr.startsWith('/api/credentials?')) {
        return Promise.resolve({
          ok: true,
          status: 200,
          json: () =>
            Promise.resolve({
              credentials: uploaded ? [...mockCredentials, serverReconciledCred] : mockCredentials,
              organizationDomains: ['exemplo.com'],
            }),
        });
      }
      return (baseFetch as typeof fetch)(input, init);
    }) as unknown as typeof fetch;

    const originalFileReader = global.FileReader;
    class MockFileReader {
      onload: ((e: { target: { result: string } }) => void) | null = null;
      readAsText() {
        setTimeout(() => {
          if (this.onload) {
            this.onload({
              target: {
                result:
                  'username,password,email,url,source\nreconciled@corp.com,StrongPass#2026,reconciled@corp.com,https://corp.com/login,Upload Manual',
              },
            });
          }
        }, 0);
      }
    }
    vi.stubGlobal('FileReader', MockFileReader as unknown as typeof FileReader);

    try {
      render(<App />);

      await waitFor(() => {
        expect(screen.getByText(/Auditor Local/i)).toBeDefined();
      });

      fireEvent.click(screen.getByRole('button', { name: /^Credenciais$/i }));

      await waitFor(() => {
        expect(document.querySelector('input[type="file"]')).not.toBeNull();
      });

      const file = new File(['reconciled@corp.com,StrongPass#2026'], 'reconcile.csv', { type: 'text/csv' });
      const fileInput = document.querySelector('input[type="file"]') as HTMLInputElement;
      fireEvent.change(fileInput, { target: { files: [file] } });

      await waitFor(() => {
        expect(screen.getByRole('button', { name: /Confirmar/i })).toBeDefined();
      });

      fireEvent.click(screen.getByRole('button', { name: /Confirmar/i }));

      await waitFor(() => {
        expect(uploaded).toBe(true);
        const credFetches = (global.fetch as ReturnType<typeof vi.fn>).mock.calls.filter(
          (call) => String(call[0]) === '/api/credentials' || String(call[0]).startsWith('/api/credentials?')
        );
        expect(credFetches.length).toBeGreaterThanOrEqual(2);
      });

      await waitFor(() => {
        expect(screen.getAllByText(/reconciled@corp\.com/i).length).toBeGreaterThan(0);
      });
    } finally {
      vi.stubGlobal('FileReader', originalFileReader);
    }
  });
});
