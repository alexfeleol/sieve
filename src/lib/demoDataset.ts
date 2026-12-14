import type { ComplianceRule, Credential } from '../types';
import { evaluateCredential } from './complianceEngine';

interface RawDemoRow {
  username: string;
  email: string;
  password: string;
  url: string;
  source: string;
  breachDate: string;
  internal: 'internal' | 'external';
  stealerFamily?: string;
}

const DEMO_ROWS: RawDemoRow[] = [
  { username: 'baraujo', email: 'baraujo@acme.corp', password: 'ControlD#99', url: 'https://sonar.acme.corp/dashboard', source: 'Vazamento Interno', breachDate: '2026-06-08', internal: 'internal', stealerFamily: 'RedLine' },
  { username: 'andre.araujo', email: 'andre.araujo@acme.corp', password: 'CyberPass!', url: 'https://vpn.acme.corp/login', source: 'Vazamento Interno', breachDate: '2026-06-08', internal: 'internal', stealerFamily: 'LummaC2' },
  { username: 'vanessa47', email: 'vanessa47@acme.corp', password: 'Thre@tIntel!', url: 'https://portal.acme.corp/auth', source: 'Vazamento Interno', breachDate: '2026-06-08', internal: 'internal', stealerFamily: 'Vidar' },
  { username: 'andre97', email: 'andre97@acme.corp', password: 'Fifa2026', url: 'https://erp.acme.corp/signin', source: 'Stealer Log #412', breachDate: '2026-05-19', internal: 'internal', stealerFamily: 'LummaC2' },
  { username: 'tnascimento', email: 'tnascimento@acme.corp', password: 'CyberPass!', url: 'https://vpn.acme.corp/login', source: 'Stealer Log #412', breachDate: '2026-05-19', internal: 'internal', stealerFamily: 'Raccoon' },
  { username: 'mircela42', email: 'mircela42@acme.corp', password: 'Shod@n_Scan', url: 'https://gitlab.acme.corp/users/sign_in', source: 'Combo Dump 2026', breachDate: '2026-04-12', internal: 'internal', stealerFamily: 'RedLine' },
  { username: 'marcelo61', email: 'marcelo61@acme.corp', password: 'Ubiquiti_Svn', url: 'https://git.acme.corp/login', source: 'Combo Dump 2026', breachDate: '2026-04-12', internal: 'internal' },
  { username: 'rcastro', email: 'rcastro@acme.corp', password: 'Matrix_2026', url: 'https://intranet.acme.corp/', source: 'Vazamento Interno', breachDate: '2026-06-02', internal: 'internal', stealerFamily: 'Vidar' },
  { username: 'mircela56', email: 'mircela56@acme.corp', password: 'SysAdmin#2026', url: 'https://sonar.acme.corp/dashboard', source: 'Stealer Log #412', breachDate: '2026-05-25', internal: 'internal', stealerFamily: 'LummaC2' },
  { username: 'pereira72', email: 'pereira72@acme.corp', password: 'SonarPass!', url: 'https://sonar.acme.corp/dashboard', source: 'Vazamento Interno', breachDate: '2026-06-08', internal: 'internal' },
  { username: 'gabriela69', email: 'gabriela69@acme.corp', password: 'GuardiaN_26', url: 'https://jira.acme.corp/login', source: 'Combo Dump 2026', breachDate: '2026-03-18', internal: 'internal', stealerFamily: 'RedLine' },
  { username: 'gabriela26', email: 'gabriela26@acme.corp', password: 'RootAccess!', url: 'https://vpn.acme.corp/login', source: 'Stealer Log #412', breachDate: '2026-05-11', internal: 'internal', stealerFamily: 'LummaC2' },
  { username: 'costa.alecrim', email: 'costa.alecrim@acme.corp', password: 'Thre@tIntel!', url: 'https://portal.acme.corp/auth', source: 'Vazamento Interno', breachDate: '2026-06-08', internal: 'internal' },
  { username: 'fernando71', email: 'fernando71@acme.corp', password: '123456', url: 'https://crm.acme.corp/login', source: 'Combo Dump 2026', breachDate: '2026-02-27', internal: 'internal', stealerFamily: 'Raccoon' },
  { username: 'patricia.cunha', email: 'patricia.cunha@acme.corp', password: 'Admin#2026', url: 'https://sso.acme.corp/oauth', source: 'Stealer Log #412', breachDate: '2026-05-30', internal: 'internal', stealerFamily: 'LummaC2' },
  { username: 'parceiro.vendas', email: 'parceiro.vendas@fornecedor.example', password: 'Guest7761', url: 'https://parceiros.acme.corp/login', source: 'Breach Terceiros', breachDate: '2026-04-21', internal: 'external' },
  { username: 'suporte.ext', email: 'suporte.ext@consultoria.example', password: 'SecDemo@2026', url: 'https://helpdesk.acme.corp/portal', source: 'Breach Terceiros', breachDate: '2026-05-04', internal: 'external' },
  { username: 'claudio77', email: 'claudio77@acme.corp', password: 'SonarPass!', url: 'https://sonar.acme.corp/dashboard', source: 'Vazamento Interno', breachDate: '2026-06-08', internal: 'internal', stealerFamily: 'Vidar' },
];

export const DEMO_ORG_DOMAINS: string[] = ['acme.corp'];

/**
 * Generates a fictional, self-contained @acme.corp dataset for exploring
 * Sieve Security in Static Browser Mode without any external server.
 */
export function buildDemoCredentials(rules: ComplianceRule[]): Credential[] {
  const now = new Date().toISOString();
  return DEMO_ROWS.map((row, idx) => {
    const { complianceStatus, failedRules } = evaluateCredential(
      { username: row.username, email: row.email, password: row.password },
      rules
    );
    return {
      id: `demo_cred_${String(idx + 1).padStart(3, '0')}`,
      username: row.username,
      email: row.email,
      password: row.password,
      url: row.url,
      source: row.source,
      uploadedAt: now,
      complianceStatus,
      failedRules,
      testStatus: 'untested',
      testedAt: null,
      testResponse: null,
      cpf: '',
      internal: row.internal,
      breachDate: row.breachDate,
      stealerFamily: row.stealerFamily,
    };
  });
}
