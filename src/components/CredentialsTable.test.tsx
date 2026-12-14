// @vitest-environment jsdom
import React from 'react';
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, screen, fireEvent, waitFor, cleanup } from '@testing-library/react';
import CredentialsTable from './CredentialsTable';
import { Credential } from '../types';

const mockCredentials: Credential[] = [
  {
    id: 'cred-1',
    username: 'john.doe',
    email: 'john.doe@company.com',
    password: 'Password123!',
    url: 'https://vpn.company.com',
    source: 'Leak_2023',
    internal: 'internal',
    complianceStatus: 'compliant',
    testStatus: 'untested',
    failedRules: [],
    uploadedAt: '2023-01-01T00:00:00Z',
    isCorporate: true,
  },
  {
    id: 'cred-2',
    username: 'jane.smith',
    email: 'jane.smith@gmail.com',
    password: '123456Password',
    url: 'https://external-service.com',
    source: 'Stealer_Log',
    internal: 'external',
    complianceStatus: 'non_compliant',
    testStatus: 'valid',
    failedRules: ['rule-weak-pass'],
    uploadedAt: '2023-02-01T00:00:00Z',
  },
];

const mockSources = ['Leak_2023', 'Stealer_Log'];

describe('CredentialsTable component', () => {
  const defaultProps = {
    credentials: mockCredentials,
    sources: mockSources,
    onUploadSuccess: vi.fn(),
    onDeleteMany: vi.fn(),
    onClearAll: vi.fn(),
    onTestSelected: vi.fn(),
    isTesting: false,
  };

  beforeEach(() => {
    vi.clearAllMocks();
    vi.stubGlobal('fetch', vi.fn().mockImplementation((url) => {
      if (typeof url === 'string' && url.includes('/api/csv-header-mapping')) {
        return Promise.resolve({
          ok: true,
          json: () => Promise.resolve({ success: true, mapping: {} }),
        });
      }
      if (typeof url === 'string' && url.includes('/api/credentials/search-passwords')) {
        return Promise.resolve({
          ok: true,
          json: () => Promise.resolve({ ids: [] }),
        });
      }
      if (typeof url === 'string' && url.includes('/api/credentials/reveal-all')) {
        return Promise.resolve({
          ok: true,
          json: () => Promise.resolve({
            success: true,
            passwords: { 'cred-1': 'DecryptedPass1', 'cred-2': 'DecryptedPass2' }
          }),
        });
      }
      if (typeof url === 'string' && url.includes('/api/credentials/reveal')) {
        return Promise.resolve({
          ok: true,
          json: () => Promise.resolve({ password: 'DecryptedPassword123' }),
        });
      }
      return Promise.resolve({
        ok: true,
        json: () => Promise.resolve({}),
      });
    }));

    if (!window.URL.createObjectURL) {
      window.URL.createObjectURL = vi.fn();
    } else {
      vi.spyOn(window.URL, 'createObjectURL').mockImplementation(() => 'blob:mock-url');
    }
    if (!window.URL.revokeObjectURL) {
      window.URL.revokeObjectURL = vi.fn();
    } else {
      vi.spyOn(window.URL, 'revokeObjectURL').mockImplementation(() => {});
    }
  });

  afterEach(() => {
    cleanup();
  });

  it('renders credentials correctly in the table', () => {
    render(<CredentialsTable {...defaultProps} />);

    expect(screen.getByText('john.doe')).toBeTruthy();
    expect(screen.getByText('jane.smith')).toBeTruthy();
    expect(screen.getAllByText('Leak_2023').length).toBeGreaterThan(0);
    expect(screen.getAllByText('Stealer_Log').length).toBeGreaterThan(0);
  });

  it('filters credentials by search input', async () => {
    render(<CredentialsTable {...defaultProps} />);

    const searchInput = screen.getByLabelText('Pesquisar credenciais');
    fireEvent.change(searchInput, { target: { value: 'john.doe' } });

    expect(screen.getByText('john.doe')).toBeTruthy();
    expect(screen.queryByText('jane.smith')).toBeNull();
  });

  it('filters credentials by leak source', () => {
    render(<CredentialsTable {...defaultProps} />);

    const sourceSelect = screen.getByLabelText('Filtrar por fonte de vazamento');
    fireEvent.change(sourceSelect, { target: { value: 'Stealer_Log' } });

    expect(screen.queryByText('john.doe')).toBeNull();
    expect(screen.getByText('jane.smith')).toBeTruthy();
  });

  it('filters credentials by test status', () => {
    render(<CredentialsTable {...defaultProps} />);

    const statusSelect = screen.getByLabelText('Filtrar por status de teste');
    fireEvent.change(statusSelect, { target: { value: 'valid' } });

    expect(screen.queryByText('john.doe')).toBeNull();
    expect(screen.getByText('jane.smith')).toBeTruthy();
  });

  it('handles row selection and batch test action', () => {
    render(<CredentialsTable {...defaultProps} />);

    const checkboxes = screen.getAllByRole('checkbox');
    // First checkbox in header is select all, second is cred-1, third is cred-2
    fireEvent.click(checkboxes[1]);

    const testSelectedBtn = screen.getByText('Testar Selecionados');
    expect(testSelectedBtn).toBeTruthy();

    fireEvent.click(testSelectedBtn);
    expect(defaultProps.onTestSelected).toHaveBeenCalledWith(['cred-1']);
  });

  it('handles select all checkbox', () => {
    render(<CredentialsTable {...defaultProps} />);

    const checkboxes = screen.getAllByRole('checkbox');
    fireEvent.click(checkboxes[0]); // Select all

    const testSelectedBtn = screen.getByText('Testar Selecionados');
    fireEvent.click(testSelectedBtn);

    expect(defaultProps.onTestSelected).toHaveBeenCalledWith(['cred-1', 'cred-2']);
  });

  it('triggers reveal password API when eye button is clicked', async () => {
    const maskedCreds = [
      {
        ...mockCredentials[0],
        password: '🕵️ Masked [Sieve]'
      }
    ];
    render(<CredentialsTable {...defaultProps} credentials={maskedCreds} />);

    const revealBtns = screen.getAllByTitle('Revelar Senha do Banco');
    fireEvent.click(revealBtns[0]);

    await waitFor(() => {
      expect(screen.getByText('DecryptedPassword123')).toBeTruthy();
    });
  });

  it('opens details modal when info button is clicked', () => {
    render(<CredentialsTable {...defaultProps} />);

    const infoBtns = screen.getAllByTitle('Visualizar ficha de vazamento completa');
    fireEvent.click(infoBtns[0]);

    expect(screen.getByText('Ficha de Vazamento Detalhada (Sieve DB)')).toBeTruthy();
    expect(screen.getByText('FECHAR FICHA')).toBeTruthy();

    fireEvent.click(screen.getByText('FECHAR FICHA'));
    expect(screen.queryByText('Ficha de Vazamento Detalhada (Sieve DB)')).toBeNull();
  });

  it('opens confirm modal when mass delete is triggered', async () => {
    render(<CredentialsTable {...defaultProps} />);

    const checkboxes = screen.getAllByRole('checkbox');
    fireEvent.click(checkboxes[1]); // select cred-1

    const actionDeleteBtns = screen.getAllByRole('button', { name: 'Excluir' });
    fireEvent.click(actionDeleteBtns[0]);

    expect(screen.getByText('Excluir Credenciais Selecionadas')).toBeTruthy();

    const modalDeleteBtns = screen.getAllByRole('button', { name: 'Excluir' });
    // The second 'Excluir' button is the modal confirm button
    fireEvent.click(modalDeleteBtns[modalDeleteBtns.length - 1]);

    expect(defaultProps.onDeleteMany).toHaveBeenCalledWith(['cred-1']);
  });

  it('dismisses confirm modal and detail modal on Escape key press', () => {
    render(<CredentialsTable {...defaultProps} />);

    // Trigger details modal
    const infoBtns = screen.getAllByTitle('Visualizar ficha de vazamento completa');
    fireEvent.click(infoBtns[0]);

    expect(screen.getByRole('dialog', { name: 'Ficha de Vazamento Detalhada' })).toBeTruthy();

    // Press Escape
    fireEvent.keyDown(document, { key: 'Escape' });
    expect(screen.queryByRole('dialog', { name: 'Ficha de Vazamento Detalhada' })).toBeNull();

    // Select row and open delete confirmation modal
    const checkboxes = screen.getAllByRole('checkbox');
    fireEvent.click(checkboxes[1]);
    const actionDeleteBtns = screen.getAllByRole('button', { name: 'Excluir' });
    fireEvent.click(actionDeleteBtns[0]);

    expect(screen.getByRole('dialog', { name: 'Excluir Credenciais Selecionadas' })).toBeTruthy();

    // Press Escape to dismiss confirm modal
    fireEvent.keyDown(document, { key: 'Escape' });
    expect(screen.queryByRole('dialog', { name: 'Excluir Credenciais Selecionadas' })).toBeNull();
  });

  it('clears search input when Escape key is pressed inside search input', () => {
    render(<CredentialsTable {...defaultProps} />);

    const searchInput = screen.getByLabelText('Pesquisar credenciais');
    fireEvent.change(searchInput, { target: { value: 'john.doe' } });
    expect((searchInput as HTMLInputElement).value).toBe('john.doe');

    fireEvent.keyDown(searchInput, { key: 'Escape' });
    expect((searchInput as HTMLInputElement).value).toBe('');
  });

  it('renders Exportar button with current filtered count and triggers download', async () => {
    let capturedBlob: Blob | null = null;
    window.URL.createObjectURL = vi.fn().mockImplementation((blob: Blob) => {
      capturedBlob = blob;
      return 'blob:mock-csv-url';
    });
    const clickSpy = vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {});

    render(<CredentialsTable {...defaultProps} />);

    const exportBtn = screen.getByTitle('Exportar todas as credenciais listadas e filtradas atualmente para arquivo CSV');
    expect(exportBtn).toBeTruthy();
    expect(exportBtn.textContent).toContain('Exportar');
    expect(exportBtn.textContent).toContain('2'); // 2 mock credentials

    fireEvent.click(exportBtn);

    await waitFor(() => {
      expect(window.URL.createObjectURL).toHaveBeenCalled();
      expect(clickSpy).toHaveBeenCalled();
      expect(capturedBlob).not.toBeNull();
    });
    clickSpy.mockRestore();
  });

  it('exports only filtered credentials when a filter is active', async () => {
    let capturedBlob: Blob | null = null;
    window.URL.createObjectURL = vi.fn().mockImplementation((blob: Blob) => {
      capturedBlob = blob;
      return 'blob:mock-csv-url';
    });
    const clickSpy = vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {});

    render(<CredentialsTable {...defaultProps} />);

    // Filter by source 'Leak_2023' (which only matches cred-1)
    const sourceSelect = screen.getByLabelText('Filtrar por fonte de vazamento');
    fireEvent.change(sourceSelect, { target: { value: 'Leak_2023' } });

    const exportBtn = screen.getByTitle('Exportar todas as credenciais listadas e filtradas atualmente para arquivo CSV');
    expect(exportBtn.textContent).toContain('1'); // Only 1 matched

    fireEvent.click(exportBtn);

    await waitFor(() => {
      expect(window.URL.createObjectURL).toHaveBeenCalled();
      expect(clickSpy).toHaveBeenCalled();
      expect(capturedBlob).not.toBeNull();
    });
    clickSpy.mockRestore();
  });

  it('allows exporting only selected credentials', async () => {
    const clickSpy = vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {});

    render(<CredentialsTable {...defaultProps} />);

    // Select row cred-1
    const checkboxes = screen.getAllByRole('checkbox');
    fireEvent.click(checkboxes[1]);

    const exportSelectedBtn = screen.getByTitle('Exportar apenas as credenciais selecionadas para CSV');
    expect(exportSelectedBtn).toBeTruthy();

    fireEvent.click(exportSelectedBtn);

    await waitFor(() => {
      expect(clickSpy).toHaveBeenCalled();
    });
    clickSpy.mockRestore();
  });

  it('toggles reveal all passwords when eye button in header is clicked', async () => {
    render(<CredentialsTable {...defaultProps} />);

    const revealAllBtn = screen.getByTitle('Exibir todas as senhas');
    expect(revealAllBtn).toBeTruthy();

    fireEvent.click(revealAllBtn);

    await waitFor(() => {
      expect(screen.getByText('DecryptedPass1')).toBeTruthy();
      expect(screen.getByText('DecryptedPass2')).toBeTruthy();
    });

    // Clicking again hides all
    const hideAllBtn = screen.getByTitle('Ocultar todas as senhas');
    fireEvent.click(hideAllBtn);

    await waitFor(() => {
      expect(screen.queryByText('DecryptedPass1')).toBeNull();
      expect(screen.queryByText('DecryptedPass2')).toBeNull();
    });
  });

  it('generates export filename containing both date and time (YYYY-MM-DD_HH-mm-ss)', async () => {
    let generatedFilename = '';
    const clickSpy = vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(function (this: HTMLAnchorElement) {
      generatedFilename = this.download || this.getAttribute('download') || '';
    });

    render(<CredentialsTable {...defaultProps} />);

    const exportBtn = screen.getByTitle('Exportar todas as credenciais listadas e filtradas atualmente para arquivo CSV');
    fireEvent.click(exportBtn);

    await waitFor(() => {
      expect(generatedFilename).toMatch(/^sieve_credenciais_filtradas_\d{4}-\d{2}-\d{2}_\d{2}-\d{2}-\d{2}\.csv$/);
    });
    clickSpy.mockRestore();
  });

  it('renders Indefinido badge for credentials without context and filters by undefined', () => {
    const credsWithUndefined: Credential[] = [
      ...mockCredentials,
      {
        id: 'cred-3',
        username: 'unmapped.user',
        email: 'unmapped@unknown.com',
        password: 'Password999',
        url: 'https://unknown.com',
        source: 'Leak_2023',
        complianceStatus: 'compliant',
        testStatus: 'untested',
        failedRules: [],
        uploadedAt: '2023-03-01T00:00:00Z',
      }
    ];

    render(<CredentialsTable {...defaultProps} credentials={credsWithUndefined} />);

    // Should render Indefinido badge
    expect(screen.getByText('Indefinido')).toBeTruthy();

    // Filter by undefined context
    const contextSelect = screen.getByLabelText('Filtrar por contexto');
    fireEvent.change(contextSelect, { target: { value: 'undefined' } });

    expect(screen.getByText('unmapped.user')).toBeTruthy();
    expect(screen.queryByText('john.doe')).toBeNull();
    expect(screen.queryByText('jane.smith')).toBeNull();
  });

  it('allows adding and saving a NOTA DE CTI in the Ficha de Vazamento Detalhada modal', async () => {
    const onUpdateCredentialMock = vi.fn();
    render(<CredentialsTable {...defaultProps} onUpdateCredential={onUpdateCredentialMock} />);

    // Open details modal
    const infoBtns = screen.getAllByTitle('Visualizar ficha de vazamento completa');
    fireEvent.click(infoBtns[0]);

    // Check CTI Note field exists
    expect(screen.getByText(/Nota de CTI \(Cyber Threat Intelligence\)/i)).toBeTruthy();

    const textarea = screen.getByLabelText('Nota de CTI');
    expect(textarea).toBeTruthy();

    // Type a contextual CTI note
    fireEvent.change(textarea, {
      target: { value: 'Credencial identificada em log do Lumma Stealer. Host isolado.' }
    });

    const saveBtn = screen.getByRole('button', { name: /Salvar Nota de CTI/i });
    expect(saveBtn).toBeTruthy();

    fireEvent.click(saveBtn);

    // Should call onUpdateCredential with the new ctiNote
    expect(onUpdateCredentialMock).toHaveBeenCalledWith(
      expect.objectContaining({
        id: 'cred-1',
        ctiNote: 'Credencial identificada em log do Lumma Stealer. Host isolado.'
      })
    );

    // Feedback message should appear
    expect(screen.getByText(/Nota de CTI salva com sucesso/i)).toBeTruthy();
  });

  it('correctly parses user CSV sample with trailing commas and numeric passwords', async () => {
    const onUploadSuccessMock = vi.fn();
    render(<CredentialsTable {...defaultProps} onUploadSuccess={onUploadSuccessMock} />);

    const userCsvSample = `username,email,password,url,breach_source,breach_date,
96391529000,,86258,https://www.orgsample.org.br/,RedLine Stealer,,
10944100240,,861313,https://www.orgsample.org.br/,RedLine Stealer,,
010.607.490-33,,102814,https://portal.banksampleconsorcio.com.br/autoatendimento.web/alterar-senha,RedLine Stealer,,
546,,270902,https://www.banksampleconsorcio.com.br/bbw/link/BBWW01HW_esqueci_minha_senha.asp,RedLine Stealer,,
666.510.850-34,,dar321banksample,https://promo.banksample.com.br/cadastro/dados,RedLine Stealer,,`;

    const file = new File([userCsvSample], 'user_sample.csv', { type: 'text/csv' });
    const fileInput = document.querySelector('input[type="file"]') as HTMLInputElement;
    expect(fileInput).toBeTruthy();

    fireEvent.change(fileInput, { target: { files: [file] } });

    await waitFor(() => {
      expect(screen.getByText(/Confirmar \(5\)/i)).toBeTruthy();
    });

    const confirmBtn = screen.getByRole('button', { name: /Confirmar importação de registros do CSV/i });
    fireEvent.click(confirmBtn);

    await waitFor(() => {
      expect(onUploadSuccessMock).toHaveBeenCalledTimes(1);
    });

    const uploadedRows = onUploadSuccessMock.mock.calls[0][0];
    expect(uploadedRows.length).toBe(5);

    expect(uploadedRows[0]).toEqual(expect.objectContaining({
      username: '96391529000',
      email: '',
      password: '86258',
      url: 'https://www.orgsample.org.br/',
      source: 'RedLine Stealer'
    }));

    expect(uploadedRows[1]).toEqual(expect.objectContaining({
      username: '10944100240',
      email: '',
      password: '861313',
      url: 'https://www.orgsample.org.br/',
      source: 'RedLine Stealer'
    }));

    expect(uploadedRows[2]).toEqual(expect.objectContaining({
      username: '010.607.490-33',
      password: '102814'
    }));

    expect(uploadedRows[3]).toEqual(expect.objectContaining({
      username: '546',
      password: '270902'
    }));

    expect(uploadedRows[4]).toEqual(expect.objectContaining({
      username: '666.510.850-34',
      password: 'dar321banksample'
    }));
  });

  it('correctly reveals password when clicking eye button on credential with local password', async () => {
    const credWithPassword: Credential[] = [
      {
        id: 'cred-sergio',
        username: 'sergio_vilanova',
        email: 'sergio_vilanova@banksample.com.br',
        password: 'p02252@',
        url: '',
        source: 'CompilationOfManyBreaches',
        complianceStatus: 'compliant',
        testStatus: 'untested',
        failedRules: [],
        uploadedAt: '2023-01-01T00:00:00Z',
      }
    ];

    render(<CredentialsTable {...defaultProps} credentials={credWithPassword} />);

    // Initially password masked
    expect(screen.getByText('••••••••')).toBeTruthy();
    expect(screen.queryByText('p02252@')).toBeNull();

    // Click reveal eye icon
    const eyeBtn = screen.getByTitle('Revelar Senha do Banco');
    fireEvent.click(eyeBtn);

    // Password revealed in table
    await waitFor(() => {
      expect(screen.getByText('p02252@')).toBeTruthy();
    });

    // Click again to mask
    const eyeOffBtn = screen.getByTitle('Mascarar Senha');
    fireEvent.click(eyeOffBtn);

    await waitFor(() => {
      expect(screen.getByText('••••••••')).toBeTruthy();
      expect(screen.queryByText('p02252@')).toBeNull();
    });
  });

  it('correctly reveals all column passwords when clicking header reveal all eye button', async () => {
    const multiCreds: Credential[] = [
      {
        id: 'cred-100',
        username: 'user1',
        email: 'user1@test.com',
        password: 'pass123user1',
        url: '',
        source: 'Leak1',
        complianceStatus: 'compliant',
        testStatus: 'untested',
        failedRules: [],
        uploadedAt: '2023-01-01T00:00:00Z',
      },
      {
        id: 'cred-101',
        username: 'user2',
        email: 'user2@test.com',
        password: 'pass456user2',
        url: '',
        source: 'Leak2',
        complianceStatus: 'compliant',
        testStatus: 'untested',
        failedRules: [],
        uploadedAt: '2023-01-01T00:00:00Z',
      }
    ];

    render(<CredentialsTable {...defaultProps} credentials={multiCreds} />);

    // Header reveal all button
    const revealAllBtn = screen.getByTitle('Exibir todas as senhas');
    expect(revealAllBtn).toBeTruthy();

    fireEvent.click(revealAllBtn);

    await waitFor(() => {
      expect(screen.getByText('pass123user1')).toBeTruthy();
      expect(screen.getByText('pass456user2')).toBeTruthy();
    });

    // Toggle off
    const hideAllBtn = screen.getByTitle('Ocultar todas as senhas');
    fireEvent.click(hideAllBtn);

    await waitFor(() => {
      expect(screen.queryByText('pass123user1')).toBeNull();
      expect(screen.queryByText('pass456user2')).toBeNull();
    });
  });

  it('renders long passwords, URLs, and sources safely with tooltips without breaking layout', async () => {
    const longTextCred: Credential[] = [
      {
        id: 'cred-long',
        username: 'extremely_long_username_that_might_overflow_the_cell_1234567890',
        email: 'extremely_long_username_that_might_overflow_the_cell_1234567890@banksample.com.br',
        password: 'SuperVeryLongPasswordThatIsOver100CharactersLongToTestTruncationAndPreventTableLayoutBreaking_XYZ999!',
        url: 'https://extremely-long-subdomain-portal.banksampleconsorcio.com.br/autoatendimento.web/alterar-senha/secure/path/token/1234567890',
        source: 'CompilationOfManyBreaches2023_Part_1_Stealers_Logs_Collection_Extremely_Long_Name',
        complianceStatus: 'compliant',
        testStatus: 'untested',
        failedRules: [],
        uploadedAt: '2023-01-01T00:00:00Z',
      }
    ];

    render(<CredentialsTable {...defaultProps} credentials={longTextCred} />);

    // Click reveal eye icon
    const eyeBtn = screen.getByTitle('Revelar Senha do Banco');
    fireEvent.click(eyeBtn);

    await waitFor(() => {
      const passwordSpan = screen.getByTitle('SuperVeryLongPasswordThatIsOver100CharactersLongToTestTruncationAndPreventTableLayoutBreaking_XYZ999!');
      expect(passwordSpan).toBeTruthy();
      expect(passwordSpan.className).toContain('truncate');
    });

    const urlElement = screen.getByTitle('https://extremely-long-subdomain-portal.banksampleconsorcio.com.br/autoatendimento.web/alterar-senha/secure/path/token/1234567890');
    expect(urlElement).toBeTruthy();
    expect(urlElement.className).toContain('truncate');

    const sourceElement = screen.getByTitle('CompilationOfManyBreaches2023_Part_1_Stealers_Logs_Collection_Extremely_Long_Name');
    expect(sourceElement).toBeTruthy();
    expect(sourceElement.className).toContain('truncate');
  });
});

