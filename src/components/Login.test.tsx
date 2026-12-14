// @vitest-environment jsdom
import React from 'react';
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, screen, fireEvent, waitFor, cleanup } from '@testing-library/react';
import Login from './Login';

describe('Login & First-Run Setup component', () => {
  const onLoginSuccess = vi.fn();

  beforeEach(() => {
    vi.clearAllMocks();
  });

  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
  });

  it('renders First-Run Setup screen when needsSetup is true and creates master admin account', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn().mockImplementation((url: string) => {
        if (url.includes('/api/auth/status')) {
          return Promise.resolve({
            ok: true,
            json: () => Promise.resolve({ needsSetup: true }),
          });
        }
        if (url.includes('/api/auth/setup')) {
          return Promise.resolve({
            ok: true,
            status: 201,
            json: () =>
              Promise.resolve({
                success: true,
                sessionId: 'sess_setup_123',
                user: {
                  id: 'u_master',
                  username: 'admin',
                  name: 'Admin',
                  email: 'admin@local.sieve',
                  role: 'admin',
                  isMaster: true,
                },
              }),
          });
        }
        return Promise.resolve({ ok: true, json: () => Promise.resolve({}) });
      })
    );

    render(<Login onLoginSuccess={onLoginSuccess} />);

    await waitFor(() => {
      expect(screen.getByText(/Primeiro acesso/i)).toBeDefined();
    });

    fireEvent.change(screen.getByLabelText(/Usuário/i), { target: { value: 'admin' } });
    fireEvent.change(screen.getByLabelText(/^Senha$/i), { target: { value: 'Sieve#2026Strong!' } });
    fireEvent.change(screen.getByLabelText(/Confirmar Senha/i), { target: { value: 'Sieve#2026Strong!' } });
    fireEvent.click(screen.getByRole('button', { name: /Criar Conta e Entrar/i }));

    await waitFor(() => {
      expect(onLoginSuccess).toHaveBeenCalledWith('sess_setup_123', {
        id: 'u_master',
        username: 'admin',
        name: 'Admin',
        email: 'admin@local.sieve',
        role: 'admin',
        isMaster: true,
      });
    });
  });

  it('validates password confirmation mismatch on First-Run Setup', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn().mockImplementation((url: string) => {
        if (url.includes('/api/auth/status')) {
          return Promise.resolve({
            ok: true,
            json: () => Promise.resolve({ needsSetup: true }),
          });
        }
        return Promise.resolve({ ok: true, json: () => Promise.resolve({}) });
      })
    );

    render(<Login onLoginSuccess={onLoginSuccess} />);

    await waitFor(() => {
      expect(screen.getByLabelText(/Confirmar Senha/i)).toBeDefined();
    });

    fireEvent.change(screen.getByLabelText(/Usuário/i), { target: { value: 'admin' } });
    fireEvent.change(screen.getByLabelText(/^Senha$/i), { target: { value: 'Sieve#2026Strong!' } });
    fireEvent.change(screen.getByLabelText(/Confirmar Senha/i), { target: { value: 'Different#2026!' } });
    fireEvent.click(screen.getByRole('button', { name: /Criar Conta e Entrar/i }));

    await waitFor(() => {
      expect(screen.getByRole('alert')).toBeDefined();
      expect(screen.getByText(/não conferem/i)).toBeDefined();
    });
    expect(onLoginSuccess).not.toHaveBeenCalled();
  });

  it('renders local login form when setup is already complete and authenticates via /api/auth/login', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn().mockImplementation((url: string) => {
        if (url.includes('/api/auth/status')) {
          return Promise.resolve({
            ok: true,
            json: () => Promise.resolve({ needsSetup: false }),
          });
        }
        if (url.includes('/api/auth/login')) {
          return Promise.resolve({
            ok: true,
            json: () =>
              Promise.resolve({
                success: true,
                sessionId: 'sess_local_456',
                user: {
                  id: 'u1',
                  username: 'auditor',
                  name: 'Auditor',
                  email: 'auditor@local.sieve',
                  role: 'admin',
                  isMaster: true,
                },
              }),
          });
        }
        return Promise.resolve({ ok: true, json: () => Promise.resolve({}) });
      })
    );

    render(<Login onLoginSuccess={onLoginSuccess} />);

    await waitFor(() => {
      expect(screen.getByRole('button', { name: /^Entrar$/i })).toBeDefined();
    });

    expect(screen.queryByRole('button', { name: /Google/i })).toBeNull();

    fireEvent.change(screen.getByLabelText(/Usuário/i), { target: { value: 'auditor' } });
    fireEvent.change(screen.getByLabelText(/^Senha$/i), { target: { value: 'Sieve#2026Strong!' } });
    fireEvent.click(screen.getByRole('button', { name: /^Entrar$/i }));

    await waitFor(() => {
      expect(onLoginSuccess).toHaveBeenCalledWith('sess_local_456', {
        id: 'u1',
        username: 'auditor',
        name: 'Auditor',
        email: 'auditor@local.sieve',
        role: 'admin',
        isMaster: true,
      });
    });
  });

  it('displays alert banner when local login returns 401', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn().mockImplementation((url: string) => {
        if (url.includes('/api/auth/status')) {
          return Promise.resolve({
            ok: true,
            json: () => Promise.resolve({ needsSetup: false }),
          });
        }
        return Promise.resolve({
          ok: false,
          status: 401,
          json: () => Promise.resolve({ error: 'Usuário ou senha inválidos.' }),
        });
      })
    );

    render(<Login onLoginSuccess={onLoginSuccess} />);

    await waitFor(() => {
      expect(screen.getByLabelText(/Usuário/i)).toBeDefined();
    });

    fireEvent.change(screen.getByLabelText(/Usuário/i), { target: { value: 'wrong' } });
    fireEvent.change(screen.getByLabelText(/^Senha$/i), { target: { value: 'badpass' } });
    fireEvent.click(screen.getByRole('button', { name: /^Entrar$/i }));

    await waitFor(() => {
      expect(screen.getByRole('alert')).toBeDefined();
      expect(screen.getByText('Usuário ou senha inválidos.')).toBeDefined();
    });
  });
});
