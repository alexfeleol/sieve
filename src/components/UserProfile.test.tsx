// @vitest-environment jsdom
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, screen, fireEvent, waitFor, cleanup } from '@testing-library/react';
import UserProfile from './UserProfile';
import { User } from '../types';

describe('UserProfile component (Single Local Administrator)', () => {
  const adminUser: User = {
    id: 'usr_local_admin',
    username: 'admin',
    name: 'Administrador Principal',
    role: 'admin',
    isMaster: true,
    createdAt: '2026-10-30T00:00:00.000Z',
  };

  beforeEach(() => {
    localStorage.clear();
    global.fetch = vi.fn().mockImplementation((input: RequestInfo | URL, init?: RequestInit) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
      const method = init?.method || 'GET';

      if (url.includes('/api/user/profile') && method === 'GET') {
        return Promise.resolve({
          ok: true,
          json: () =>
            Promise.resolve({
              user: {
                id: adminUser.id,
                username: adminUser.username,
                name: adminUser.name,
                role: 'admin',
                hasPassword: true,
                isMaster: true,
              },
            }),
        });
      }

      if (url.includes('/api/user/verify-password') && method === 'POST') {
        const body = JSON.parse((init?.body as string) || '{}');
        if (body.currentPassword === 'SenhaAtual123!') {
          return Promise.resolve({
            ok: true,
            json: () =>
              Promise.resolve({ valid: true, message: 'Senha atual verificada com sucesso.' }),
          });
        }
        return Promise.resolve({
          ok: false,
          status: 400,
          json: () =>
            Promise.resolve({ valid: false, error: 'A senha atual informada está incorreta.' }),
        });
      }

      if (url.includes('/api/user/profile') && method === 'PUT') {
        const body = JSON.parse((init?.body as string) || '{}');
        return Promise.resolve({
          ok: true,
          json: () =>
            Promise.resolve({
              success: true,
              user: {
                id: adminUser.id,
                username: adminUser.username,
                name: body.name || adminUser.name,
                role: 'admin',
                hasPassword: true,
                isMaster: true,
              },
            }),
        });
      }

      return Promise.reject(new Error(`Unhandled mock request: ${method} ${url}`));
    });
  });

  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
  });

  it('renders single administrator profile without email field or multi-role selector', () => {
    render(
      <UserProfile
        sessionId="sess_test_123"
        currentUser={adminUser}
        onUpdateCurrentUser={vi.fn()}
      />
    );

    expect(screen.getAllByText('Perfil do Usuário').length).toBeGreaterThan(0);
    expect(screen.getAllByText('Administrador Principal').length).toBeGreaterThan(0);
    expect(screen.getAllByText('Administrador').length).toBeGreaterThan(0);
    expect(screen.getAllByText('admin').length).toBeGreaterThan(0);
    expect(screen.queryByText(/E-mail de Acesso/i)).toBeNull();
    expect(screen.queryByText(/Nível de Acesso/i)).toBeNull();
    expect(screen.queryByText(/Excluir Minha Conta/i)).toBeNull();
  });

  it('updates display name without requiring an email field', async () => {
    const onUpdateCurrentUser = vi.fn();

    render(
      <UserProfile
        sessionId="sess_test_123"
        currentUser={adminUser}
        onUpdateCurrentUser={onUpdateCurrentUser}
      />
    );

    const nameInput = screen.getByPlaceholderText('Seu nome de exibição');
    fireEvent.change(nameInput, { target: { value: 'Administrador Atualizado' } });

    const submitBtn = screen.getByText('Salvar Alterações de Perfil');
    fireEvent.click(submitBtn);

    await waitFor(() => {
      expect(onUpdateCurrentUser).toHaveBeenCalledWith(
        expect.objectContaining({
          name: 'Administrador Atualizado',
          role: 'admin',
        })
      );
    });

    expect(screen.getByText('Informações de perfil atualizadas com sucesso!')).toBeDefined();
  });

  it('initially locks new password fields until current password is validly verified', async () => {
    render(
      <UserProfile
        sessionId="sess_test_123"
        currentUser={adminUser}
        onUpdateCurrentUser={vi.fn()}
      />
    );

    expect(screen.getByText('Campos de Nova Senha Bloqueados')).toBeDefined();
    const currentPassInput = screen.getByLabelText('Senha Atual');
    const newPassInput = screen.getByLabelText('Nova Senha');
    expect((newPassInput as HTMLInputElement).disabled).toBe(true);

    fireEvent.change(currentPassInput, { target: { value: 'SenhaErrada' } });
    fireEvent.click(screen.getByRole('button', { name: /validar senha/i }));

    await waitFor(() => {
      expect(screen.getByText('A senha atual informada está incorreta.')).toBeDefined();
    });
    expect((newPassInput as HTMLInputElement).disabled).toBe(true);

    fireEvent.change(currentPassInput, { target: { value: 'SenhaAtual123!' } });
    fireEvent.click(screen.getByRole('button', { name: /validar senha/i }));

    await waitFor(() => {
      expect(
        screen.getByText('Senha atual verificada com sucesso! Defina sua nova senha abaixo.')
      ).toBeDefined();
    });

    const unlockedNewPassInput = screen.getByLabelText('Nova Senha');
    expect((unlockedNewPassInput as HTMLInputElement).disabled).toBe(false);
  });

  it('completes password update flow with current password verification and complex password', async () => {
    render(
      <UserProfile
        sessionId="sess_test_123"
        currentUser={adminUser}
        onUpdateCurrentUser={vi.fn()}
      />
    );

    const currentPassInput = screen.getByLabelText('Senha Atual');
    fireEvent.change(currentPassInput, { target: { value: 'SenhaAtual123!' } });
    fireEvent.click(screen.getByRole('button', { name: /validar senha/i }));

    await waitFor(() => {
      expect(
        screen.getByText('Senha atual verificada com sucesso! Defina sua nova senha abaixo.')
      ).toBeDefined();
    });

    const newPassInput = screen.getByLabelText('Nova Senha');
    const confirmPassInput = screen.getByLabelText('Confirmar Nova Senha');
    const updatePassBtn = screen.getByRole('button', {
      name: /atualizar senha de acesso/i,
    }) as HTMLButtonElement;

    fireEvent.change(newPassInput, { target: { value: 'fraca' } });
    fireEvent.change(confirmPassInput, { target: { value: 'fraca' } });
    expect(updatePassBtn.disabled).toBe(true);

    fireEvent.change(newPassInput, { target: { value: 'S1eve#Sec2026!' } });
    fireEvent.change(confirmPassInput, { target: { value: 'S1eve#Sec2026!' } });

    await waitFor(() => {
      expect(screen.getByText('Senhas Conferem')).toBeDefined();
    });

    expect(updatePassBtn.disabled).toBe(false);
    fireEvent.click(updatePassBtn);

    await waitFor(() => {
      expect(screen.getByText('Senha de acesso alterada com sucesso!')).toBeDefined();
    });
  });
});
