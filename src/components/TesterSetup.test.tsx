// @vitest-environment jsdom
import React from 'react';
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, screen, fireEvent, waitFor, cleanup } from '@testing-library/react';
import TesterSetup from './TesterSetup';
import { INITIAL_API_CONFIG, INITIAL_RESET_API_CONFIG } from '../lib/defaults';

describe('TesterSetup component', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    vi.stubGlobal('fetch', vi.fn().mockImplementation((url: string) => {
      if (url.includes('/api/n8n/config/update')) {
        return Promise.resolve({ ok: true, json: () => Promise.resolve({ success: true }) });
      }
      if (url.includes('/api/n8n/config')) {
        return Promise.resolve({ ok: true, json: () => Promise.resolve({ success: true, config: { enabled: false } }) });
      }
      if (url.includes('/api/collector/config')) {
        return Promise.resolve({ ok: true, json: () => Promise.resolve({ success: true, config: { enabled: false } }) });
      }
      if (url.includes('/api/n8n/export-json')) {
        return Promise.resolve({
          ok: true,
          blob: () => Promise.resolve(new Blob(['[]'], { type: 'application/json' })),
        });
      }
      return Promise.resolve({ ok: true, json: () => Promise.resolve({ success: true }) });
    }));

    window.URL.createObjectURL = vi.fn(() => 'blob:mock-n8n');
    window.URL.revokeObjectURL = vi.fn();
  });

  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
  });

  it('defaults to secure TLS verification enabled and internal network disabled', () => {
    const onUpdateApiConfig = vi.fn();
    render(
      <TesterSetup
        apiConfig={{ ...INITIAL_API_CONFIG }}
        onUpdateApiConfig={onUpdateApiConfig}
        resetApiConfig={{ ...INITIAL_RESET_API_CONFIG }}
        onUpdateResetApiConfig={vi.fn()}
        sessionId="sess_admin_1"
      />
    );

    fireEvent.click(screen.getByRole('button', { name: /Salvar Configurações de Conexão/i }));
    expect(onUpdateApiConfig).toHaveBeenCalledWith(
      expect.objectContaining({
        ldapTlsRejectUnauthorized: true,
        allowInternalNetwork: false,
      })
    );
  });

  it('allows saving Reset, n8n, and Collector configs even when disabled (no disable-toggle deadlock)', async () => {
    const onUpdateResetApiConfig = vi.fn();
    render(
      <TesterSetup
        apiConfig={{ ...INITIAL_API_CONFIG, enabled: false }}
        onUpdateApiConfig={vi.fn()}
        resetApiConfig={{ ...INITIAL_RESET_API_CONFIG, enabled: false }}
        onUpdateResetApiConfig={onUpdateResetApiConfig}
        sessionId="sess_admin_1"
      />
    );

    const saveResetBtn = screen.getByRole('button', { name: /Salvar Configurações de Reset/i });
    fireEvent.click(saveResetBtn);
    expect(onUpdateResetApiConfig).toHaveBeenCalledWith(expect.objectContaining({ enabled: false }));

    const saveN8nBtn = screen.getByRole('button', { name: /Salvar Agendamento/i });
    expect((saveN8nBtn as HTMLButtonElement).disabled).toBe(false);
    fireEvent.click(saveN8nBtn);

    const saveCollectorBtn = screen.getByRole('button', { name: /Salvar Configurações da API/i });
    expect((saveCollectorBtn as HTMLButtonElement).disabled).toBe(false);
    fireEvent.click(saveCollectorBtn);

    await waitFor(() => {
      expect(global.fetch).toHaveBeenCalledWith('/api/n8n/config/update', expect.objectContaining({ method: 'POST' }));
      expect(global.fetch).toHaveBeenCalledWith('/api/collector/config', expect.objectContaining({ method: 'POST' }));
    });
  });

  it('fetches n8n export JSON with Bearer Authorization header instead of raw unauthenticated anchor navigation', async () => {
    render(
      <TesterSetup
        apiConfig={{ ...INITIAL_API_CONFIG }}
        onUpdateApiConfig={vi.fn()}
        resetApiConfig={{ ...INITIAL_RESET_API_CONFIG }}
        onUpdateResetApiConfig={vi.fn()}
        sessionId="sess_n8n_dl"
      />
    );

    fireEvent.click(screen.getByRole('button', { name: /Baixar JSON no Formato n8n/i }));

    await waitFor(() => {
      expect(global.fetch).toHaveBeenCalledWith(
        expect.stringContaining('/api/n8n/export-json?filter='),
        expect.objectContaining({
          headers: expect.objectContaining({ Authorization: 'Bearer sess_n8n_dl' }),
        })
      );
    });
  });

  it('hydrates n8n settings even when /api/n8n/config returns legacy { n8nConfig } payload', async () => {
    vi.stubGlobal('fetch', vi.fn().mockImplementation((url: string) => {
      if (url.includes('/api/n8n/config')) {
        return Promise.resolve({
          ok: true,
          json: () => Promise.resolve({
            n8nConfig: { enabled: true, webhookUrl: 'https://n8n.corp.example/hook', fetchInterval: 12 },
          }),
        });
      }
      if (url.includes('/api/collector/config')) {
        return Promise.resolve({ ok: true, json: () => Promise.resolve({ success: true, config: { enabled: false } }) });
      }
      return Promise.resolve({ ok: true, json: () => Promise.resolve({ success: true }) });
    }));

    render(
      <TesterSetup
        apiConfig={{ ...INITIAL_API_CONFIG }}
        onUpdateApiConfig={vi.fn()}
        resetApiConfig={{ ...INITIAL_RESET_API_CONFIG }}
        onUpdateResetApiConfig={vi.fn()}
        sessionId="sess_n8n_hydrate"
      />
    );

    await waitFor(() => {
      const input = screen.getByPlaceholderText(/n8n\.suaempresa\.com\/webhook/i) as HTMLInputElement;
      expect(input.value).toBe('https://n8n.corp.example/hook');
    });
  });
});
