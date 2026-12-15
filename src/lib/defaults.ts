import {
  ApiCollectorConfig,
  ApiTesterConfig,
  ComplianceRule,
  IrrelevantRule,
  N8nConfig,
  ResetApiConfig,
  WebhookConfig,
} from '../types';

export const INITIAL_RULES: ComplianceRule[] = [
  {
    id: '1',
    name: 'Senha muito curta (< 8)',
    description: 'Alerta de segurança para senhas com menos de 8 caracteres.',
    type: 'min_length',
    value: '8',
    enabled: false,
  },
  {
    id: '2',
    name: 'Senha corporativa fraca (< 12)',
    description: 'Recomenda senhas com pelo menos 12 caracteres para a organização.',
    type: 'min_length',
    value: '12',
    enabled: false,
  },
  {
    id: '3',
    name: 'Usuário com Caracteres Especiais',
    description: 'O nome de usuário não deve conter caracteres especiais fora de padrões comuns.',
    type: 'no_special_char',
    value: '',
    enabled: false,
  },
  {
    id: '4',
    name: 'Padrões Proibidos Corporativos',
    description: 'Impede senhas previsíveis como admin, senha, password, mudar123 ou sieve.',
    type: 'forbidden_pattern',
    value: '123456,admin,senha,password,mudar123,sieve,12345678,qwerty',
    enabled: false,
  },
  {
    id: '5',
    name: 'Monitoramento de Domínio Interno',
    description: 'Destaca credenciais associadas ao domínio interno @acme.corp.',
    type: 'regex_match',
    value: '@acme\\.corp$',
    enabled: false,
  },
  {
    id: '6',
    name: 'Vazamento de Tokens e Chaves de API (AI / Cloud)',
    description: 'Detecta chaves e tokens de serviços de nuvem e IA (OpenAI, Anthropic, AWS, GitHub) expostos como senhas.',
    type: 'regex_match',
    value: '(?:sk-proj-[a-zA-Z0-9_-]{20,}|sk-ant-[a-zA-Z0-9_-]{20,}|AKIA[0-9A-Z]{16}|ghp_[a-zA-Z0-9]{36})',
    enabled: false,
  },
];

export const INITIAL_IRRELEVANT_RULES: IrrelevantRule[] = [
  {
    id: 'irr_1',
    name: 'E-mails Desativados',
    description: 'Sinaliza domínios ou e-mails que foram inativados ou descontinuados pela empresa.',
    type: 'email_ends',
    value: 'desativado.com, inativo.corp, antigo.org',
    enabled: false,
  },
  {
    id: 'irr_2',
    name: 'Sistemas Descontinuados / Legados',
    description: 'Invalida a criticidade de credenciais que pertencem a sistemas antigos desativados.',
    type: 'url_contains',
    value: 'legado-sistema, test-offline, homologacao-antiga',
    enabled: false,
  },
];

export const INITIAL_API_CONFIG: ApiTesterConfig = {
  enabled: false,
  providerType: 'active_directory',
  ldapUrl: 'ldaps://ad.empresa.com:636',
  ldapBaseDn: 'dc=corp,dc=empresa,dc=com',
  ldapBindDn: '',
  ldapBindPassword: '',
  ldapUserFilter: '(|(sAMAccountName={{username}})(mail={{email}})(userPrincipalName={{email}}))',
  ldapTlsRejectUnauthorized: true,
  allowInternalNetwork: false,
  azureTenantId: '',
  azureClientId: '',
  azureClientSecret: '',
  azureAuthMode: 'ropc',
  ssoType: 'generic_oidc',
  ssoTokenUrl: '',
  ssoClientId: '',
  ssoClientSecret: '',
  ssoScope: 'openid profile email',
  url: 'https://auth.empresa.com/api/v1/auth',
  method: 'POST',
  headers: {
    'Content-Type': 'application/json',
    Authorization: '',
  },
  bodyTemplate: '{\n  "username": "{{username}}",\n  "password": "{{password}}"\n}',
  successCondition: 'status_code',
  successValue: '200',
};

export const INITIAL_WEBHOOK_CONFIG: WebhookConfig = {
  url: '',
  enabled: false,
  alertOnValid: true,
  alertOnNonCompliant: false,
};

export const INITIAL_RESET_API_CONFIG: ResetApiConfig = {
  providerType: 'active_directory',
  ldapResetMode: 'pwdLastSet_zero',
  azureResetMode: 'force_password_change',
  url: 'https://iam.empresa.com/api/v1/password-reset',
  method: 'POST',
  headers: {
    'Content-Type': 'application/json',
    Authorization: '',
  },
  bodyTemplate: '{\n  "identity": "{{username}}",\n  "forcePasswordReset": true\n}',
  successCondition: 'status_code',
  successValue: '200',
  enabled: false,
  domainProfiles: [],
  fallbackToDefaultOnNoDomainMatch: true,
};

export const INITIAL_N8N_CONFIG: N8nConfig = {
  enabled: false,
  webhookUrl: '',
  fetchInterval: 6,
  lastRunStatus: 'never',
  lastRunMessage: '',
  lastRunAt: null,
  authToken: '',
};

export const INITIAL_API_COLLECTOR_CONFIG: ApiCollectorConfig = {
  enabled: false,
  url: '',
  method: 'GET',
  headers: '{\n  "Accept": "application/json"\n}',
  bodyTemplate: '',
  jsonPath: '',
  intervalMinutes: 60,
  lastRunStatus: 'never',
  lastRunMessage: '',
  lastRunAt: null,
  lastImportedCount: 0,
};

export const INITIAL_CSV_HEADER_MAPPING: Record<string, string> = {
  username: 'usuario, user, username, login, conta, account, user_id, userid',
  email: 'email, e-mail, mail, user_email, email_address',
  password: 'senha, password, pass, word, key, secret, pwd, secret_key, contrasena',
  url: 'url, link, site, host, website, endpoint, portal, system',
  source: 'fonte, origem, source, leak, breach_source, breachsource, base, combolist',
  cpf: 'cpf, doc, documento',
  internal: 'interno, internal, corporativo, corp, contexto, context, escopo, scope, ambiente, environment, tipo, rede',
  breachDate: 'data_vazamento, data, breach_date, breachdate, leak_date, leakdate, date, data_do_vazamento, data-vazamento, breach-date, leak-date, data_hora, datahora, timestamp',
  userAgent: 'user_agent, browser, navegador, useragent',
  ipAddress: 'ip, ip_address, address, endereco, client_ip',
  infectionDate: 'infection_date, infection_data, data_infeccao, infectiondate',
  mailDomain: 'mail_domain, maildomain, dominio',
  passwordHash: 'password_hash, passwordhash, hash, md5, sha256',
  cnpj: 'cnpj',
  rg: 'rg',
  rgOrIe: 'rg_or_ie, rgorie',
  name: 'nome, name',
  gender: 'genero, gender',
  motherName: 'mother_name, mothername, nome_mae, mae',
  phone: 'telefone, celular, phone',
  address: 'endereco, address',
  occupation: 'cargo, ocupacao, occupation',
  companyName: 'empresa, company_name, companyname, company',
  hostname: 'hostname, machine, computador, endpoint_name',
  malwareInstallationPath: 'malware_installation_path, malwareinstallationpath',
  hardwareId: 'hardware_id, hardwareid, hwid',
  stealerFamily: 'stealer_family, stealerfamily, stealer, malware',
  packageName: 'package_name, packagename, package',
  entryEmails: 'entry_emails, entryemails',
  entryPhones: 'entry_phones, entryphones',
};

export function cloneDefault<T>(value: T): T {
  return structuredClone(value);
}
