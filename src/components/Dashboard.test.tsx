/**
 * @vitest-environment jsdom
 */
import React from 'react';
import { render, screen, fireEvent, cleanup } from '@testing-library/react';
import { describe, it, expect, vi, beforeEach, afterEach, Mock } from 'vitest';
import Dashboard from './Dashboard';
import { DashboardStats, Credential } from '../types';

// Mock Recharts components for jsdom environment compatibility and interaction testing
vi.mock('recharts', async () => {
  const original = await vi.importActual<typeof import('recharts')>('recharts');
  return {
    ...original,
    ResponsiveContainer: ({ children }: { children: React.ReactNode }) => (
      <div style={{ width: 800, height: 600 }}>{children}</div>
    ),
    BarChart: ({ children, onClick, data }: any) => (
      <div
        data-testid="barchart"
        data-data={JSON.stringify(data)}
        onClick={() => {
          if (onClick && data && data.length > 0) {
            // Pass the first data item's payload to simulate clicking a bar
            onClick({ activePayload: [{ payload: data[0] }] });
          }
        }}
      >
        {children}
      </div>
    ),
  };
});

describe('Dashboard Component', () => {
  let mockNavigateToTab: Mock<(tab: string) => void>;

  beforeEach(() => {
    mockNavigateToTab = vi.fn<(tab: string) => void>();
  });

  afterEach(() => {
    cleanup();
  });

  const emptyStats: DashboardStats = {
    totalCount: 0,
    untestedCount: 0,
    validCount: 0,
    invalidCount: 0,
    errorCount: 0,
    compliantCount: 0,
    nonCompliantCount: 0,
    corporateCount: 0,
    sources: [],
    brokenRules: [],
  };

  const populatedStats: DashboardStats = {
    totalCount: 100,
    untestedCount: 20,
    validCount: 50,
    invalidCount: 20,
    errorCount: 10,
    compliantCount: 70,
    nonCompliantCount: 30,
    corporateCount: 45,
    topUser: 'admin@empresa.com.br',
    topUserCount: 15,
    topPassword: 'Password123!',
    topPasswordCount: 12,
    topDomain: 'empresa.com.br',
    topDomainCount: 40,
    topSystem: 'mail.empresa.com.br',
    topSystemCount: 25,
    internalCount: 60,
    externalCount: 40,
    topMonthName: 'Janeiro / 2023',
    topMonthCount: 35,
    topYearName: '2023',
    topYearCount: 80,
    newestFirstSeenUser: { user: 'novo.usuario@empresa.com.br', date: '2023-05-10' },
    oldestLastSeenUser: { user: 'antigo.usuario@empresa.com.br', date: '2022-01-15' },
    sources: [
      { name: 'Redline Stealer', count: 60 },
      { name: 'Raccoon Stealer', count: 40 },
    ],
    brokenRules: [
      { ruleId: 'min_length', name: 'Mínimo 8 Caracteres', count: 25 },
      { ruleId: 'required_special_char', name: 'Caractere Especial Obrigatório', count: 15 },
    ],
    topColaboradores: [
      { name: 'admin@empresa.com.br', count: 15 },
      { name: 'joao.silva@empresa.com.br', count: 10 },
    ],
    topDomains: [
      { name: 'empresa.com.br', count: 40 },
      { name: 'servico.com', count: 20 },
    ],
    topPasswords: [
      { name: 'Password123!', count: 12 },
      { name: '123456', count: 8 },
    ],
    topDates: [
      { name: '2023-01-15', count: 25 },
      { name: '2023-02-20', count: 15 },
    ],
    topMeses: [
      { name: '01/2023', count: 35, key: '2023-01' },
      { name: '02/2023', count: 25, key: '2023-02' },
    ],
    monthlyTimeline: [
      { month: 'Jan', vazamentos: 35, key: '2023-01' },
      { month: 'Fev', vazamentos: 25, key: '2023-02' },
    ],
  };

  it('renders empty state message when totalCount is 0', () => {
    render(
      <Dashboard
        stats={emptyStats}
        credentials={[]}
        onNavigateToTab={mockNavigateToTab}
      />
    );

    expect(screen.getByText('Sem Dados de Vazamento Disponíveis')).toBeDefined();
    expect(
      screen.getByText(/Antes de analisar indicadores, faça o upload de um arquivo CSV/i)
    ).toBeDefined();

    const csvButton = screen.getByRole('button', { name: /Ir para Importação de CSV/i });
    expect(csvButton).toBeDefined();

    fireEvent.click(csvButton);
    expect(mockNavigateToTab).toHaveBeenCalledWith('credentials');
  });

  it('renders overview stat cards correctly when totalCount > 0', () => {
    render(
      <Dashboard
        stats={populatedStats}
        credentials={[]}
        onNavigateToTab={mockNavigateToTab}
      />
    );

    expect(screen.getByText('100')).toBeDefined(); // totalCount
    expect(screen.getByText('45')).toBeDefined(); // corporateCount
    expect(screen.getByText('30')).toBeDefined(); // nonCompliantCount
    expect(screen.getByText('50')).toBeDefined(); // validCount
    expect(screen.getByText('Credenciais Internas (%)')).toBeDefined(); // Credenciais Internas (%) card
    expect(screen.getByText('60%')).toBeDefined(); // internalRate percentage
    expect(screen.getByText('20')).toBeDefined(); // untestedCount
  });

  it('navigates to settings tab when clicking corporate domain card or pressing Enter/Space key', () => {
    render(
      <Dashboard
        stats={populatedStats}
        credentials={[]}
        onNavigateToTab={mockNavigateToTab}
      />
    );

    const corpCard = screen.getByRole('button', {
      name: /Ir para Gerenciamento de Domínios Corporativos Legítimos nas Configurações/i,
    });

    // Test click
    fireEvent.click(corpCard);
    expect(mockNavigateToTab).toHaveBeenCalledWith('settings');

    // Test Enter key
    mockNavigateToTab.mockClear();
    fireEvent.keyDown(corpCard, { key: 'Enter' });
    expect(mockNavigateToTab).toHaveBeenCalledWith('settings');

    // Test Space key
    mockNavigateToTab.mockClear();
    fireEvent.keyDown(corpCard, { key: ' ' });
    expect(mockNavigateToTab).toHaveBeenCalledWith('settings');

    // Test non-actionable key
    mockNavigateToTab.mockClear();
    fireEvent.keyDown(corpCard, { key: 'Escape' });
    expect(mockNavigateToTab).not.toHaveBeenCalled();
  });

  it('renders investigation & saturation indicators correctly', () => {
    render(
      <Dashboard
        stats={populatedStats}
        credentials={[]}
        onNavigateToTab={mockNavigateToTab}
      />
    );

    expect(screen.getAllByText('admin@empresa.com.br')[0]).toBeDefined();
    expect(screen.getAllByText('••••••••').length).toBeGreaterThan(0);
    const revealKpiBtn = screen.getByTitle('Exibir senha');
    fireEvent.click(revealKpiBtn);
    expect(screen.getAllByText('Password123!')[0]).toBeDefined();
    expect(screen.getAllByText('empresa.com.br')[0]).toBeDefined();
    expect(screen.getByText('mail.empresa.com.br')).toBeDefined();
    expect(screen.getByText('novo.usuario@empresa.com.br')).toBeDefined();
    expect(screen.getByText('antigo.usuario@empresa.com.br')).toBeDefined();

    // Check formatted date strings
    expect(screen.getByText('Prim.: 10/05/2023')).toBeDefined();
    expect(screen.getByText('Últ.: 15/01/2022')).toBeDefined();
  });

  it('renders top 5 bento grid rankings correctly', () => {
    render(
      <Dashboard
        stats={populatedStats}
        credentials={[]}
        onNavigateToTab={mockNavigateToTab}
      />
    );

    expect(screen.getByText('Top 5 Colaboradores')).toBeDefined();
    expect(screen.getByText('joao.silva@empresa.com.br')).toBeDefined();

    expect(screen.getByText('Top 5 Domínios Base')).toBeDefined();
    expect(screen.getByText('servico.com')).toBeDefined();

    expect(screen.getByText('Top 5 Senhas Mais Vazadas')).toBeDefined();
    expect(screen.getAllByText('••••••••').length).toBeGreaterThan(0);
    const revealBtn = screen.getByTitle('Exibir senhas');
    fireEvent.click(revealBtn);
    expect(screen.getByText('123456')).toBeDefined();

    expect(screen.getByText('Top 5 Datas Críticas')).toBeDefined();
    expect(screen.getByText('15/01/2023')).toBeDefined();
    expect(screen.getByText('20/02/2023')).toBeDefined();

    expect(screen.getByText('Top 5 Meses Críticos')).toBeDefined();
    expect(screen.getByText('01/2023')).toBeDefined();
    expect(screen.getByText('02/2023')).toBeDefined();
  });

  it('computes dynamic activeStats when credentials prop is provided and month zoom filter is clicked', () => {
    const mockCredentials: Credential[] = [
      {
        id: '1',
        username: 'user1',
        email: 'user1@empresa.com.br',
        password: 'Password1!',
        url: 'https://app.empresa.com.br/login',
        source: 'Vazamento Interno',
        uploadedAt: '2023-01-10T10:00:00Z',
        breachDate: '2023-01-10',
        complianceStatus: 'compliant',
        failedRules: [],
        testStatus: 'valid',
        isCorporate: true,
        internal: 'internal',
      },
      {
        id: '2',
        username: 'user2',
        email: 'user2@empresa.com.br',
        password: '123',
        url: 'http://sub.domain.co.uk/admin',
        source: 'Redline Stealer',
        uploadedAt: '2023-01-15T12:00:00Z',
        breachDate: '2023-01-15',
        complianceStatus: 'non_compliant',
        failedRules: ['min_length'],
        testStatus: 'invalid',
        isCorporate: false,
        internal: 'external',
      },
      {
        id: '3',
        username: 'user3',
        email: 'user3@outra.com',
        password: 'Password1!',
        url: 'invalid-url-string',
        source: 'Outra Fonte',
        uploadedAt: '2023-02-05T10:00:00Z',
        breachDate: '2023-02-05',
        complianceStatus: 'compliant',
        failedRules: [],
        testStatus: 'untested',
        isCorporate: false,
      },
    ];

    const timelineStats: DashboardStats = {
      ...populatedStats,
      monthlyTimeline: [
        { month: 'Jan', vazamentos: 2, key: '2023-01' },
        { month: 'Fev', vazamentos: 1, key: '2023-02' },
      ],
    };

    render(
      <Dashboard
        stats={timelineStats}
        credentials={mockCredentials}
        onNavigateToTab={mockNavigateToTab}
      />
    );

    // Simulate clicking on the timeline bar chart to select '2023-01'
    const barCharts = screen.getAllByTestId('barchart');
    // The timeline bar chart is the last bar chart
    const timelineBarChart = barCharts[barCharts.length - 1];
    fireEvent.click(timelineBarChart);

    // Zoom Temporal Ativo banner should appear
    expect(screen.getByText(/Zoom Temporal Ativo — (Janeiro de 2023|Jan \/ 2023)/i)).toBeDefined();

    // Click "Remover Filtro (Ver Geral)" to remove filter
    const removeFilterBtn = screen.getByRole('button', { name: /Remover Filtro \(Ver Geral\)/i });
    expect(removeFilterBtn).toBeDefined();

    fireEvent.click(removeFilterBtn);
    expect(screen.queryByText(/Zoom Temporal Ativo — (Janeiro de 2023|Jan \/ 2023)/i)).toBeNull();
  });

  it('renders chart fallbacks when stats data has empty compliance or status entries', () => {
    const emptyChartStats: DashboardStats = {
      ...populatedStats,
      compliantCount: 0,
      nonCompliantCount: 0,
      validCount: 0,
      invalidCount: 0,
      errorCount: 0,
      untestedCount: 0,
      sources: [],
      brokenRules: [],
      topColaboradores: [],
      topDomains: [],
      topPasswords: [],
      topDates: [],
    };

    render(
      <Dashboard
        stats={emptyChartStats}
        credentials={[]}
        onNavigateToTab={mockNavigateToTab}
      />
    );

    expect(screen.getByText('Nenhuma inconformidade registrada nos logs carregados.')).toBeDefined();
    expect(screen.getByText('Nenhum dado')).toBeDefined();
  });

  it('handles credentials with userinfo URLs, ports, missing dates or malformed URLs gracefully in activeStats calculation', () => {
    const edgeCredentials: Credential[] = [
      {
        id: '1',
        username: 'user_nodate',
        email: '',
        url: 'http://admin:secret@empresa.com.br:8080/login',
        source: '',
        uploadedAt: '2023-03-01',
        complianceStatus: 'compliant',
        failedRules: [],
        testStatus: 'error',
      },
      {
        id: '2',
        username: '',
        email: 'user@complex.org.br',
        password: 'pwd',
        url: 'sub.complex.org.br',
        source: 'Vazamento Interno',
        uploadedAt: '2023-03-01',
        complianceStatus: 'non_compliant',
        failedRules: ['rule1'],
        testStatus: 'untested',
      },
    ];

    const timelineStats: DashboardStats = {
      ...populatedStats,
      monthlyTimeline: [
        { month: 'Mar', vazamentos: 2, key: '2023-03' },
      ],
    };

    render(
      <Dashboard
        stats={timelineStats}
        credentials={edgeCredentials}
        onNavigateToTab={mockNavigateToTab}
      />
    );

    const barCharts = screen.getAllByTestId('barchart');
    const timelineBarChart = barCharts[barCharts.length - 1];
    fireEvent.click(timelineBarChart);

    expect(screen.getByText('Total de Credenciais')).toBeDefined();
    // System hostname should correctly extract 'empresa.com.br' without 'admin' userinfo
    expect(screen.getAllByText('empresa.com.br')[0]).toBeDefined();
  });

  it('renders "Usuários Únicos" card in Inteligência Tática section', () => {
    render(
      <Dashboard
        stats={{ ...populatedStats, uniqueUsersCount: 42 }}
        credentials={[]}
        onNavigateToTab={mockNavigateToTab}
      />
    );

    expect(screen.getByText('Usuários Únicos')).toBeDefined();
    expect(screen.getByText('42')).toBeDefined();
    expect(screen.getByText(/100 credenciais \(42.0% do total\)/i)).toBeDefined();
  });

  it('strictly excludes disabled rules from Inconformidades Políticas de Senha chart', () => {
    const customStats: DashboardStats = {
      ...populatedStats,
      brokenRules: [
        { ruleId: 'active_rule', name: 'Regra Ativa', count: 18 },
        { ruleId: 'disabled_rule', name: 'Regra Desativada', count: 25 },
      ]
    };

    const rules = [
      { id: 'active_rule', name: 'Regra Ativa', description: '', type: 'min_length' as const, value: '8', enabled: true },
      { id: 'disabled_rule', name: 'Regra Desativada', description: '', type: 'min_length' as const, value: '12', enabled: false },
    ];

    render(
      <Dashboard
        stats={customStats}
        credentials={[]}
        onNavigateToTab={mockNavigateToTab}
        rules={rules}
      />
    );

    expect(screen.getByText('Inconformidades Políticas de Senha')).toBeDefined();
    const barCharts = screen.getAllByTestId('barchart');
    // Chart 4 is the broken rules breakdown
    const rulesChart = barCharts.find(bc => {
      const dataStr = bc.getAttribute('data-data');
      return dataStr && dataStr.includes('Regra Ativa');
    });
    expect(rulesChart).toBeDefined();
    const chartData = JSON.parse(rulesChart?.getAttribute('data-data') || '[]');
    expect(chartData.some((d: any) => d.name === 'Regra Ativa')).toBe(true);
    expect(chartData.some((d: any) => d.name === 'Regra Desativada')).toBe(false);
  });

  it('filters "Upload Manual" by default in source chart and allows toggling it back', () => {
    const statsWithManual: DashboardStats = {
      ...populatedStats,
      sources: [
        { name: 'Upload Manual', count: 2387 },
        { name: 'Raccoon Stealer Dumps', count: 27 },
        { name: 'Combolist', count: 27 },
      ]
    };

    render(
      <Dashboard
        stats={statsWithManual}
        credentials={[]}
        onNavigateToTab={mockNavigateToTab}
      />
    );

    // Filter button should be present showing that manual upload is filtered
    const toggleButton = screen.getByRole('button', { name: /Ocultando Manual \(2387\)/i });
    expect(toggleButton).toBeDefined();

    // Chart should contain Raccoon Stealer Dumps and Combolist, but not Upload Manual by default
    const barCharts = screen.getAllByTestId('barchart');
    const sourceChart = barCharts.find(bc => {
      const dataStr = bc.getAttribute('data-data');
      return dataStr && dataStr.includes('Raccoon Stealer Dumps');
    });
    expect(sourceChart).toBeDefined();
    let chartData = JSON.parse(sourceChart?.getAttribute('data-data') || '[]');
    expect(chartData.some((d: any) => d.name === 'Upload Manual')).toBe(false);
    expect(chartData.some((d: any) => d.name === 'Raccoon Stealer Dumps')).toBe(true);

    // Click toggle button to show all
    fireEvent.click(toggleButton);
    expect(screen.getByText(/Exibindo Todas/i)).toBeDefined();

    chartData = JSON.parse(sourceChart?.getAttribute('data-data') || '[]');
    expect(chartData.some((d: any) => d.name === 'Upload Manual')).toBe(true);
  });

  it('renders gracefully and computes fallback metrics when stats is null or has 0 count while credentials exist', () => {
    const mockCredentials: Credential[] = [
      {
        id: 'c1',
        username: 'user1',
        email: 'user1@empresa.com.br',
        password: 'password123',
        url: 'https://vpn.empresa.com.br',
        source: 'RedLine Stealer',
        uploadedAt: '2026-10-15T12:00:00Z',
        complianceStatus: 'non_compliant',
        failedRules: ['Senha muito curta (< 8)'],
        testStatus: 'valid',
        breachDate: '2026-10-15'
      },
      {
        id: 'c2',
        username: 'user2',
        email: 'user2@externo.com',
        password: 'SecurePassword2026!',
        url: 'https://mail.externo.com',
        source: 'Lumma Stealer',
        uploadedAt: '2026-10-20T12:00:00Z',
        complianceStatus: 'compliant',
        failedRules: [],
        testStatus: 'invalid',
        breachDate: '2026-10-20'
      }
    ];

    // Pass stats as null to test fallback calculation
    render(
      <Dashboard
        stats={null as any}
        credentials={mockCredentials}
        onNavigateToTab={mockNavigateToTab}
      />
    );

    // Should render Dashboard and display calculated total 2 without blank page
    expect(screen.getByText('Total de Credenciais')).toBeDefined();
    expect(screen.getAllByText('2').length).toBeGreaterThan(0);
  });

  it('renders gracefully with informative empty state when both stats and credentials are null or empty', () => {
    render(
      <Dashboard
        stats={null as any}
        credentials={[]}
        onNavigateToTab={mockNavigateToTab}
      />
    );

    expect(screen.getByText('Sem Dados de Vazamento Disponíveis')).toBeDefined();
    expect(screen.getByText('Ir para Importação de CSV')).toBeDefined();
  });
});



