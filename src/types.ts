export interface Credential {
  id: string;
  ownerId?: string;
  ownerEmail?: string;
  username: string;
  email: string;
  password?: string; // Stored securely on server, optional on client
  url: string;
  source: string;
  uploadedAt: string;
  complianceStatus: 'compliant' | 'non_compliant';
  failedRules: string[];
  testStatus: 'untested' | 'valid' | 'invalid' | 'error';
  testedAt?: string | null;
  testResponse?: string | null;
  cpf?: string;
  internal?: 'internal' | 'external' | string;
  breachDate?: string;
  passwordCount?: number;
  passwordHash?: string;
  isCorporate?: boolean;
  isReset?: boolean;
  resetAt?: string | null;
  userAgent?: string;
  ipAddress?: string;
  infectionDate?: string;
  isIrrelevant?: boolean;
  matchedRules?: string[];
  
  // Custom parsed columns:
  mailDomain?: string;
  cnpj?: string;
  rg?: string;
  rgOrIe?: string;
  name?: string;
  gender?: string;
  motherName?: string;
  phone?: string;
  address?: string;
  occupation?: string;
  companyName?: string;
  hostname?: string;
  malwareInstallationPath?: string;
  hardwareId?: string;
  stealerFamily?: string;
  packageName?: string;
  entryEmails?: string;
  entryPhones?: string;
  ctiNote?: string;
}

export type IrrelevantRuleType = 
  | 'email_contains'
  | 'email_ends'
  | 'url_contains'
  | 'username_contains'
  | 'ip_equals'
  | 'any_contains'
  | 'regex_match';

export interface IrrelevantRule {
  id: string;
  name: string;
  description?: string;
  type: IrrelevantRuleType | string;
  value?: string;
  enabled: boolean;
}

export interface ParsedIrrelevantRule extends IrrelevantRule {
  _parsedValues?: string[];
  _cachedRegex?: RegExp | null;
}

export type RuleType = 
  | 'min_length' 
  | 'max_length' 
  | 'forbidden_pattern' 
  | 'no_special_char' 
  | 'required_special_char'
  | 'regex_match';

export interface ComplianceRule {
  id: string;
  name: string;
  description: string;
  type: RuleType;
  value: string;
  enabled: boolean;
  _parsedInt?: number;
  _parsedValues?: string[];
  _cachedRegex?: RegExp | null;
}

export type AuthProviderType = 'active_directory' | 'ldap' | 'sso' | 'custom_api';
export type ResetProviderType = 'active_directory' | 'ldap' | 'azure_ad' | 'custom_api';
export type HttpResetMethod = 'GET' | 'POST' | 'PUT' | 'PATCH';
export type ResetProfilePreset =
  | 'custom_rest'
  | 'forgot_password'
  | 'scim_2'
  | 'webhook_orchestrator';

export interface DomainResetProfile {
  id: string;
  name: string;
  enabled: boolean;
  preset: ResetProfilePreset;
  domainPatterns: string[];
  url: string;
  method: HttpResetMethod;
  headers: Record<string, string>;
  bodyTemplate: string;
  successCondition: 'status_code' | 'contains_string' | 'json_property';
  successValue: string;
  notes?: string;
}

export interface ApiTesterConfig {
  enabled?: boolean;
  providerType?: AuthProviderType;
  // LDAP / Active Directory on-premise
  ldapUrl?: string;
  ldapBaseDn?: string;
  ldapBindDn?: string;
  ldapBindPassword?: string;
  ldapUserFilter?: string;
  ldapTlsRejectUnauthorized?: boolean;
  allowInternalNetwork?: boolean;

  // Active Directory / Microsoft Entra ID (Azure AD / MS Graph)
  azureTenantId?: string;
  azureClientId?: string;
  azureClientSecret?: string;
  azureAuthMode?: 'ropc' | 'graph_search';

  // SSO / Identity Provider (Okta, Keycloak, Generic OIDC)
  ssoType?: 'generic_oidc' | 'okta' | 'keycloak';
  ssoTokenUrl?: string;
  ssoClientId?: string;
  ssoClientSecret?: string;
  ssoScope?: string;

  // Custom API / Gateway HTTP REST
  url: string;
  method: 'GET' | 'POST';
  headers: Record<string, string>;
  bodyTemplate: string;
  successCondition: 'status_code' | 'contains_string' | 'json_property';
  successValue: string; // e.g. "200" or "success" or "valid:true"
}

export interface ResetApiConfig {
  providerType?: ResetProviderType;
  // LDAP / Active Directory reset options
  ldapResetMode?: 'userAccountControl_disable' | 'pwdLastSet_zero' | 'modify_password';
  
  // Azure AD / Entra ID reset options
  azureResetMode?: 'force_password_change' | 'disable_account' | 'revoke_sessions';

  // Custom API / Gateway HTTP REST
  url: string;
  method: HttpResetMethod;
  headers: Record<string, string>;
  bodyTemplate: string;
  successCondition: 'status_code' | 'contains_string' | 'json_property';
  successValue: string; // e.g. "200" or "200,202,204"
  enabled: boolean;

  // Per-domain reset profiles for standalone web apps without central SSO/AD
  domainProfiles?: DomainResetProfile[];
  // When true (default), credentials whose domain does not match any profile fall back to the default provider above
  fallbackToDefaultOnNoDomainMatch?: boolean;
}

export interface WebhookConfig {
  url: string;
  enabled: boolean;
  alertOnValid: boolean;
  alertOnNonCompliant: boolean;
  secretToken?: string;
}

export interface User {
  id: string;
  username?: string;
  email?: string;
  name: string;
  picture?: string;
  role: 'admin';
  isMaster?: boolean;
  createdAt?: string;
}

export interface DashboardStats {
  totalCount: number;
  untestedCount: number;
  validCount: number;
  invalidCount: number;
  errorCount: number;
  compliantCount: number;
  nonCompliantCount: number;
  sources: { name: string; count: number }[];
  brokenRules: { ruleId: string; name: string; count: number }[];
  topUser?: string;
  topUserCount?: number;
  topPassword?: string;
  topPasswordCount?: number;
  topDomain?: string;
  topDomainCount?: number;
  topSystem?: string;
  topSystemCount?: number;
  corporateCount?: number;
  topColaboradores?: { name: string; count: number }[];
  topClientes?: { name: string; count: number }[];
  topFontes?: { name: string; count: number }[];
  topUrls?: { name: string; count: number }[];
  topDomains?: { name: string; count: number }[];
  topPasswords?: { name: string; count: number }[];
  topDates?: { name: string; count: number }[];
  topMeses?: { name: string; count: number; key?: string }[];
  topMonthName?: string;
  topMonthCount?: number;
  topYearName?: string;
  topYearCount?: number;
  internalCount?: number;
  externalCount?: number;
  newestFirstSeenUser?: { user: string; date: string };
  oldestLastSeenUser?: { user: string; date: string };
  monthlyTimeline?: { month: string; vazamentos: number; key?: string }[];
  // CTI, Mitigation & Threat Intelligence indicators
  stealerFamilyCount?: number;
  topStealers?: { name: string; count: number }[];
  resetCount?: number;
  resetRate?: string;
  ctiNotesCount?: number;
  ctiCoverageRate?: string;
  piiExposedCount?: number;
  piiExposureRate?: string;
  distinctEndpointsCount?: number;
  topEndpoints?: { name: string; count: number }[];
  uniqueUsersCount?: number;
}

export interface LegitBaseEntry {
  id: string;
  username: string;
  email: string;
  password?: string;
}

export interface N8nConfig {
  enabled: boolean;
  webhookUrl: string;
  fetchInterval: number;
  lastRunStatus: 'success' | 'error' | 'never';
  lastRunMessage: string;
  lastRunAt: string | null;
  authToken: string;
}

export interface BackupFile {
  encrypted?: boolean;
  payload?: string;
  credentials?: Credential[];
}

export interface ApiCollectorConfig {
  enabled: boolean;
  url: string;
  method: 'GET' | 'POST';
  headers: string;
  bodyTemplate: string;
  jsonPath: string;
  intervalMinutes: number;
  lastRunStatus: 'never' | 'success' | 'error';
  lastRunMessage: string;
  lastRunAt: string | null;
  lastImportedCount: number;
}

