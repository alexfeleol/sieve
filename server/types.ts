import type { Request } from 'express';
import type {
  ApiCollectorConfig,
  ApiTesterConfig,
  ComplianceRule,
  Credential,
  IrrelevantRule,
  LegitBaseEntry,
  N8nConfig,
  ResetApiConfig,
  User,
  WebhookConfig,
} from '../src/types';

export interface StoredUser extends User {
  passwordHash?: string;
}

export interface SessionRecord {
  user: User;
  createdAt: string;
  lastAccessAt?: string;
}

export interface DatabaseSchema {
  credentials: Credential[];
  rules: ComplianceRule[];
  irrelevantRules: IrrelevantRule[];
  apiConfig: ApiTesterConfig;
  webhookConfig: WebhookConfig;
  resetApiConfig: ResetApiConfig;
  n8nConfig: N8nConfig;
  apiCollectorConfig: ApiCollectorConfig;
  csvHeaderMapping: Record<string, string>;
  organizationDomains: string[];
  sessions: Record<string, SessionRecord>;
  users: StoredUser[];
  sampleLegitBase?: LegitBaseEntry[];
}

export interface AuthenticatedRequest extends Request {
  session?: SessionRecord;
  sessionToken?: string;
}

export interface CredentialInputRow {
  username?: string;
  email?: string;
  password?: string;
  url?: string;
  source?: string;
  cpf?: string;
  internal?: string | boolean | number;
  breachDate?: string;
  breach_date?: string;
  data_vazamento?: string;
  date?: string;
  userAgent?: string;
  ipAddress?: string;
  ip?: string;
  infectionDate?: string;
  mailDomain?: string;
  passwordHash?: string;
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
  ownerId?: string;
  ownerEmail?: string;
}
