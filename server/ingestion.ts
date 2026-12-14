import crypto from 'crypto';
import type { ComplianceRule, Credential, ParsedIrrelevantRule } from '../src/types';
import {
  INITIAL_API_COLLECTOR_CONFIG,
  INITIAL_CSV_HEADER_MAPPING,
  INITIAL_N8N_CONFIG,
  cloneDefault,
} from '../src/lib/defaults';
import {
  evaluateCredential,
  getMatchedIrrelevantRules,
  matchAliases,
  preParseIrrelevantRules,
  preParseRules,
} from '../src/lib/complianceEngine';
import { normalizeDate } from '../src/lib/dateUtils';
import { normalizeContext } from '../src/lib/normalizeContext';
import { resolveStealerFamily } from '../src/lib/stealerInference';
import { getCredentialsMap, invalidateCredentialsCaches, invalidateCredentialsIdMap, saveDb } from './db';
import { hashLeakedPassword, isSafeUrl, safeFetch } from './security';
import type { CredentialInputRow, DatabaseSchema } from './types';

const FORBIDDEN_PATH_SEGMENTS = new Set(['__proto__', 'constructor', 'prototype']);

export function recalculateComplianceRules(db: DatabaseSchema): void {
  const parsedRules = preParseRules(db.rules);
  db.credentials = db.credentials.map((cred) => {
    const evalResult = evaluateCredential(cred, parsedRules);
    return {
      ...cred,
      complianceStatus: evalResult.complianceStatus,
      failedRules: evalResult.failedRules,
    };
  });
  invalidateCredentialsCaches();
}

export function recalculateIrrelevantRules(db: DatabaseSchema): void {
  const parsedIrrRules = preParseIrrelevantRules(db.irrelevantRules);
  db.credentials = db.credentials.map((cred) => {
    const matched = getMatchedIrrelevantRules(cred, parsedIrrRules);
    return {
      ...cred,
      isIrrelevant: matched.length > 0,
      matchedRules: matched,
    };
  });
  invalidateCredentialsCaches();
}

export function mergeOrInsertCredential(
  db: { credentials: Credential[] },
  row: CredentialInputRow,
  parsedRules: readonly ComplianceRule[],
  parsedIrrRules: readonly ParsedIrrelevantRule[],
  credentialsMap: Map<string, number>,
  defaultSource: string = 'Importação Manual',
  defaultUrl: string = '',
  now: string = new Date().toISOString(),
  ownerId?: string,
  ownerEmail?: string
): { isNew: boolean } {
  const email = row.email || '';
  const username = row.username || (email ? email.split('@')[0] : '') || 'unknown';
  const rawPass = row.password !== undefined && row.password !== null ? String(row.password).trim() : '';
  const password = rawPass && !rawPass.includes('Masked') ? rawPass : '';
  const url = row.url || defaultUrl;
  const source = row.source || defaultSource;
  const cpf = row.cpf || '';
  const internal = normalizeContext(row.internal);
  const rawDate = row.breachDate || row.breach_date || row.data_vazamento || row.date || '';
  const breachDate = rawDate ? normalizeDate(rawDate) || rawDate : now.split('T')[0];
  const userAgent = row.userAgent || '';
  const ipAddress = row.ipAddress || row.ip || '';
  const infectionDate = row.infectionDate || '';
  const mailDomain = row.mailDomain || '';
  // Fast non-blocking HMAC-SHA256 fingerprint instead of event-loop-blocking bcrypt.hashSync
  const computedHash = password ? hashLeakedPassword(password) : '';
  const passwordHash = row.passwordHash || computedHash;
  const cnpj = row.cnpj || '';
  const rg = row.rg || '';
  const rgOrIe = row.rgOrIe || '';
  const name = row.name || '';
  const gender = row.gender || '';
  const motherName = row.motherName || '';
  const phone = row.phone || '';
  const address = row.address || '';
  const occupation = row.occupation || '';
  const companyName = row.companyName || '';
  const hostname = row.hostname || '';
  const malwareInstallationPath = row.malwareInstallationPath || '';
  const hardwareId = row.hardwareId || '';
  const stealerFamily =
    row.stealerFamily || resolveStealerFamily({ stealerFamily: row.stealerFamily, source }) || '';
  const packageName = row.packageName || '';
  const entryEmails = row.entryEmails || '';
  const entryPhones = row.entryPhones || '';
  const ctiNote = row.ctiNote !== undefined ? String(row.ctiNote).trim() : '';

  const finalOwnerEmail = (row.ownerEmail || ownerEmail || '').toLowerCase().trim();
  const finalOwnerId = row.ownerId || ownerId || '';
  const ownerPrefix = finalOwnerEmail || finalOwnerId || '';
  const prefixStr = ownerPrefix ? `${ownerPrefix}|` : '';

  const { complianceStatus, failedRules } = evaluateCredential(
    { username, email, password: password || row.password || '' },
    parsedRules
  );

  const credObjForIrr: Partial<Credential> = {
    username,
    email,
    password,
    url,
    source,
    cpf,
    internal,
    breachDate,
    userAgent,
    ipAddress,
    infectionDate,
    mailDomain,
    passwordHash,
    cnpj,
    rg,
    rgOrIe,
    name,
    gender,
    motherName,
    phone,
    address,
    occupation,
    companyName,
    hostname,
    malwareInstallationPath,
    hardwareId,
    stealerFamily,
    packageName,
    entryEmails,
    entryPhones,
    ctiNote,
  };

  const matchedIrrRules = getMatchedIrrelevantRules(credObjForIrr, parsedIrrRules);
  const isIrr = matchedIrrRules.length > 0;

  const exactKey = `${prefixStr}${String(email).toLowerCase()}|${String(username).toLowerCase()}|${String(url).toLowerCase()}|${String(password)}`;
  const identityKey = `${prefixStr}${String(email).toLowerCase()}|${String(username).toLowerCase()}|${String(url).toLowerCase()}`;

  const keyValExact = credentialsMap.get(exactKey);
  const keyValIdentity = credentialsMap.get(identityKey);
  const matchIndex =
    keyValExact !== undefined ? keyValExact : keyValIdentity !== undefined ? keyValIdentity : -1;

  if (matchIndex >= 0 && db.credentials[matchIndex]) {
    const existing = db.credentials[matchIndex];
    const finalPassword =
      password || (existing.password && !existing.password.includes('Masked') ? existing.password : '');
    const finalHash = password ? computedHash : existing.passwordHash || passwordHash;

    db.credentials[matchIndex] = {
      ...existing,
      ownerEmail: existing.ownerEmail || (finalOwnerEmail || undefined),
      ownerId: existing.ownerId || (finalOwnerId || undefined),
      username: username || existing.username || 'unknown',
      email: email || existing.email || '',
      password: finalPassword || existing.password || '',
      passwordHash: finalHash,
      url: url || existing.url || '',
      source: source || existing.source || '',
      complianceStatus,
      failedRules,
      uploadedAt: now,
      cpf: cpf || existing.cpf || '',
      internal: internal || existing.internal || '',
      breachDate: breachDate || existing.breachDate || '',
      userAgent: userAgent || existing.userAgent || '',
      ipAddress: ipAddress || existing.ipAddress || '',
      infectionDate: infectionDate || existing.infectionDate || '',
      mailDomain: mailDomain || existing.mailDomain || '',
      cnpj: cnpj || existing.cnpj || '',
      rg: rg || existing.rg || '',
      rgOrIe: rgOrIe || existing.rgOrIe || '',
      name: name || existing.name || '',
      gender: gender || existing.gender || '',
      motherName: motherName || existing.motherName || '',
      phone: phone || existing.phone || '',
      address: address || existing.address || '',
      occupation: occupation || existing.occupation || '',
      companyName: companyName || existing.companyName || '',
      hostname: hostname || existing.hostname || '',
      malwareInstallationPath: malwareInstallationPath || existing.malwareInstallationPath || '',
      hardwareId: hardwareId || existing.hardwareId || '',
      stealerFamily: stealerFamily || existing.stealerFamily || '',
      packageName: packageName || existing.packageName || '',
      entryEmails: entryEmails || existing.entryEmails || '',
      entryPhones: entryPhones || existing.entryPhones || '',
      ctiNote: row.ctiNote !== undefined ? ctiNote : existing.ctiNote || '',
      isIrrelevant: isIrr,
      matchedRules: matchedIrrRules,
    };
    credentialsMap.set(exactKey, matchIndex);
    credentialsMap.set(identityKey, matchIndex);
    return { isNew: false };
  }

  const newCred: Credential = {
    id: 'cred_' + crypto.randomBytes(8).toString('hex'),
    ownerEmail: finalOwnerEmail || undefined,
    ownerId: finalOwnerId || undefined,
    username,
    email,
    password,
    passwordHash,
    url,
    source,
    uploadedAt: now,
    complianceStatus,
    failedRules,
    testStatus: 'untested',
    testedAt: null,
    testResponse: null,
    cpf,
    internal,
    breachDate,
    userAgent,
    ipAddress,
    infectionDate,
    mailDomain,
    cnpj,
    rg,
    rgOrIe,
    name,
    gender,
    motherName,
    phone,
    address,
    occupation,
    companyName,
    hostname,
    malwareInstallationPath,
    hardwareId,
    stealerFamily,
    packageName,
    entryEmails,
    entryPhones,
    ctiNote,
    isIrrelevant: isIrr,
    matchedRules: matchedIrrRules,
  };

  db.credentials.push(newCred);
  invalidateCredentialsIdMap();
  const newIdx = db.credentials.length - 1;
  credentialsMap.set(exactKey, newIdx);
  credentialsMap.set(identityKey, newIdx);
  return { isNew: true };
}

export function parseN8NPayload(text: string, db?: Partial<DatabaseSchema> | null): CredentialInputRow[] {
  const trimmed = text.trim();
  if (trimmed.startsWith('[') || trimmed.startsWith('{')) {
    try {
      const parsed: unknown = JSON.parse(trimmed);
      const rows = Array.isArray(parsed) ? parsed : [parsed];
      return rows
        .filter((r): r is Record<string, unknown> => typeof r === 'object' && r !== null)
        .map((r) => ({
          username: String(r.username || r.usuario || ''),
          email: String(r.email || ''),
          password: String(r.password || r.senha || ''),
          url: String(r.url || ''),
          source: String(r.source || r.breach_source || r.breachSource || ''),
          cpf: String(r.cpf || ''),
          internal: String(r.internal || ''),
          breachDate: String(r.breachDate || r.breach_date || ''),
          userAgent: String(r.userAgent || r.user_agent || ''),
          ipAddress: String(r.ipAddress || r.ip || ''),
          infectionDate: String(r.infectionDate || r.infection_date || ''),
          mailDomain: String(r.mailDomain || r.mail_domain || r.maildomain || ''),
          passwordHash: String(r.passwordHash || r.password_hash || r.passwordhash || ''),
          cnpj: String(r.cnpj || ''),
          rg: String(r.rg || ''),
          rgOrIe: String(r.rgOrIe || r.rg_or_ie || r.rgorie || ''),
          name: String(r.name || r.nome || ''),
          gender: String(r.gender || r.genero || ''),
          motherName: String(r.motherName || r.mother_name || r.mothername || ''),
          phone: String(r.phone || r.telefone || r.celular || ''),
          address: String(r.address || r.endereco || ''),
          occupation: String(r.occupation || r.cargo || r.ocupacao || ''),
          companyName: String(r.companyName || r.company_name || r.companyname || r.company || r.empresa || ''),
          hostname: String(r.hostname || ''),
          malwareInstallationPath: String(
            r.malwareInstallationPath || r.malware_installation_path || r.malwareinstallationpath || ''
          ),
          hardwareId: String(r.hardwareId || r.hardware_id || r.hardwareid || r.hwid || ''),
          stealerFamily: String(r.stealerFamily || r.stealer_family || r.stealerfamily || r.stealer || ''),
          packageName: String(r.packageName || r.package_name || r.packagename || ''),
          entryEmails: String(r.entryEmails || r.entry_emails || r.entryemails || ''),
          entryPhones: String(r.entryPhones || r.entry_phones || r.entryphones || ''),
        }));
    } catch {
      // Fall through to CSV parsing
    }
  }

  const lines = trimmed.split(/\r?\n/);
  const parsedRows: CredentialInputRow[] = [];
  let headers: string[] = [];
  let startIndex = 0;

  if (lines.length > 0) {
    const firstLine = lines[0].toLowerCase();
    if (
      firstLine.includes('email') ||
      firstLine.includes('senha') ||
      firstLine.includes('username') ||
      firstLine.includes('password') ||
      firstLine.includes('usuario') ||
      firstLine.includes('user')
    ) {
      headers = lines[0].split(/[;,]/).map((h) => h.trim().toLowerCase());
      startIndex = 1;
    }
  }

  const mapping = db?.csvHeaderMapping || INITIAL_CSV_HEADER_MAPPING;
  const headerMap: { idx: number; key: keyof CredentialInputRow }[] = [];

  if (headers.length > 0) {
    const orderedKeys: (keyof CredentialInputRow)[] = [
      'email',
      'password',
      'username',
      'source',
      'url',
      'cpf',
      'internal',
      'breachDate',
      'userAgent',
      'ipAddress',
      'infectionDate',
      'mailDomain',
      'passwordHash',
      'cnpj',
      'rg',
      'rgOrIe',
      'name',
      'gender',
      'motherName',
      'phone',
      'address',
      'occupation',
      'companyName',
      'hostname',
      'malwareInstallationPath',
      'hardwareId',
      'stealerFamily',
      'packageName',
      'entryEmails',
      'entryPhones',
    ];

    headers.forEach((h, idx) => {
      for (const key of orderedKeys) {
        const alias = mapping[key];
        if (alias && matchAliases(h, alias)) {
          headerMap.push({ idx, key });
          break;
        }
      }
    });
  }

  for (let i = startIndex; i < lines.length; i++) {
    const line = lines[i].trim();
    if (!line) continue;
    const parts = line.split(/[;,]/).map((p) => p.trim());

    if (headers.length > 0) {
      const rowObj: Record<string, string> = {};
      for (let j = 0; j < headerMap.length; j++) {
        const { idx, key } = headerMap[j];
        if (idx < parts.length) {
          rowObj[key] = parts[idx];
        }
      }
      parsedRows.push(rowObj as CredentialInputRow);
    } else if (parts.length >= 2) {
      if (parts.length === 2) {
        const [first, second] = parts;
        const isEmail = first.includes('@');
        parsedRows.push({
          username: isEmail ? first.split('@')[0] : first,
          email: isEmail ? first : '',
          password: second,
        });
      } else {
        parsedRows.push({
          username: parts[0],
          email: parts[1],
          password: parts[2],
        });
      }
    }
  }
  return parsedRows;
}

export async function performPullFromN8N(db: DatabaseSchema) {
  if (!db.n8nConfig) {
    db.n8nConfig = cloneDefault(INITIAL_N8N_CONFIG);
  }
  const config = db.n8nConfig;
  if (!config.webhookUrl) {
    throw new Error('Endereço do Webhook do n8n não está configurado.');
  }

  const urlCheck = await isSafeUrl(config.webhookUrl);
  if (!urlCheck.safe) {
    throw new Error(`URL de Webhook do n8n inválida ou insegura por motivos de segurança: ${urlCheck.error}`);
  }

  const headers: Record<string, string> = {
    Accept: 'application/json, text/csv, text/plain',
  };

  if (config.authToken) {
    if (
      config.authToken.toLowerCase().startsWith('bearer ') ||
      config.authToken.toLowerCase().startsWith('basic ')
    ) {
      headers['Authorization'] = config.authToken;
    } else {
      headers['Authorization'] = `Bearer ${config.authToken}`;
    }
  }

  const res = await safeFetch(config.webhookUrl, { method: 'GET', headers }, { timeoutMs: 15000 });
  if (!res.ok) {
    throw new Error(`n8n retornou erro HTTP ${res.status}`);
  }

  const text = await res.text();
  const rows = parseN8NPayload(text, db);

  if (rows.length === 0) {
    return { added: 0, updated: 0, count: 0 };
  }

  const now = new Date().toISOString();
  let added = 0;
  let updated = 0;

  const credentialsMap = getCredentialsMap(db);
  const parsedRules = preParseRules(db.rules);
  const parsedIrrRules = preParseIrrelevantRules(db.irrelevantRules);

  for (const row of rows) {
    if (!row.username && !row.email) continue;
    const { isNew } = mergeOrInsertCredential(
      db,
      row,
      parsedRules,
      parsedIrrRules,
      credentialsMap,
      'Integração Automática n8n',
      'n8n-pull-synchronizer',
      now
    );
    if (isNew) added++;
    else updated++;
  }

  config.lastRunStatus = 'success';
  config.lastRunMessage = `Busca realizada com sucesso! ${added} novas credenciais importadas, ${updated} atualizadas.`;
  config.lastRunAt = now;
  saveDb(db);

  return { added, updated, count: rows.length };
}

export async function performPullFromGenericApi(
  db: Partial<DatabaseSchema> & { credentials: Credential[]; rules: ComplianceRule[]; irrelevantRules: ParsedIrrelevantRule[] }
) {
  if (!db.apiCollectorConfig) {
    db.apiCollectorConfig = cloneDefault(INITIAL_API_COLLECTOR_CONFIG);
  }
  const config = db.apiCollectorConfig;
  const rawUrl = (config.url || '').trim();
  if (!rawUrl) {
    throw new Error('A URL do endpoint da API de coleta não está configurada.');
  }

  const urlCheck = await isSafeUrl(rawUrl);
  if (!urlCheck.safe) {
    throw new Error(`URL de API inválida ou bloqueada por segurança: ${urlCheck.error}`);
  }

  let headers: Record<string, string> = {
    Accept: 'application/json, text/plain, */*',
    'User-Agent': 'Sieve-CTI-Collector/1.0',
  };

  if (config.headers && config.headers.trim()) {
    try {
      const parsed: unknown = JSON.parse(config.headers);
      if (typeof parsed === 'object' && parsed !== null && !Array.isArray(parsed)) {
        headers = { ...headers, ...(parsed as Record<string, string>) };
      }
    } catch {
      console.warn('Aviso: Cabeçalhos personalizados da API de coleta não são um JSON válido.');
    }
  }

  const fetchOptions: RequestInit = {
    method: config.method || 'GET',
    headers,
  };

  if (config.method === 'POST' && config.bodyTemplate && config.bodyTemplate.trim()) {
    fetchOptions.body = config.bodyTemplate.trim();
  }

  const res = await safeFetch(rawUrl, fetchOptions, { timeoutMs: 15000 });
  if (!res.ok) {
    throw new Error(`A API externa retornou status de erro HTTP ${res.status} (${res.statusText})`);
  }

  const contentType = (res.headers.get('content-type') || '').toLowerCase();
  const text = await res.text();

  let rawList: Record<string, unknown>[] = [];

  if (contentType.includes('json') || text.trim().startsWith('{') || text.trim().startsWith('[')) {
    try {
      const parsedData: unknown = JSON.parse(text);
      if (Array.isArray(parsedData)) {
        rawList = parsedData.filter((x): x is Record<string, unknown> => typeof x === 'object' && x !== null);
      } else if (typeof parsedData === 'object' && parsedData !== null) {
        const record = parsedData as Record<string, unknown>;
        if (config.jsonPath && config.jsonPath.trim()) {
          const pathSegments = config.jsonPath.trim().split('.');
          let current: unknown = record;
          for (const segment of pathSegments) {
            if (FORBIDDEN_PATH_SEGMENTS.has(segment)) {
              current = null;
              break;
            }
            if (
              current &&
              typeof current === 'object' &&
              Object.prototype.hasOwnProperty.call(current, segment)
            ) {
              current = (current as Record<string, unknown>)[segment];
            } else {
              current = null;
              break;
            }
          }
          if (Array.isArray(current)) {
            rawList = current.filter((x): x is Record<string, unknown> => typeof x === 'object' && x !== null);
          } else if (current && typeof current === 'object') {
            rawList = [current as Record<string, unknown>];
          }
        }

        if (rawList.length === 0) {
          const autoKeys = ['credentials', 'data', 'items', 'results', 'leaks', 'records', 'accounts'];
          let found: unknown = null;
          for (const k of autoKeys) {
            if (Array.isArray(record[k])) {
              found = record[k];
              break;
            }
          }
          if (Array.isArray(found)) {
            rawList = found.filter((x): x is Record<string, unknown> => typeof x === 'object' && x !== null);
          } else {
            rawList = [record];
          }
        }
      }
    } catch {
      rawList = parseN8NPayload(text, db) as unknown as Record<string, unknown>[];
    }
  } else {
    rawList = parseN8NPayload(text, db) as unknown as Record<string, unknown>[];
  }

  if (rawList.length === 0) {
    config.lastRunStatus = 'success';
    config.lastRunMessage =
      'Conexão realizada com sucesso, porém nenhum registro de credencial foi localizado no retorno.';
    config.lastRunAt = new Date().toISOString();
    config.lastImportedCount = 0;
    saveDb(db);
    return { added: 0, updated: 0, count: 0 };
  }

  const strVal = (v: unknown): string => (v !== undefined && v !== null ? String(v) : '');

  const normalizedRows: CredentialInputRow[] = rawList
    .map((r) => {
      const username = strVal(r.username || r.user || r.usuario || r.login);
      const email = strVal(r.email || r.mail || r['e-mail']);
      const password = strVal(r.password || r.pass || r.senha || r.word);
      const url = strVal(r.url || r.host || r.site || r.link || r.target);
      const source = strVal(r.source || r.fonte || r.origem || r.breach_source || r.leak) || 'Coleta Automática API';
      const breachDate = strVal(r.breachDate || r.breach_date || r.date || r.data || r.data_vazamento);
      const ctiNote = strVal(r.ctiNote || r.cti_note || r.nota || r.note || r.observacao);

      return {
        username: username || (email ? email.split('@')[0] : 'unknown'),
        email,
        password,
        url,
        source,
        breachDate,
        ctiNote,
        cpf: strVal(r.cpf),
        cnpj: strVal(r.cnpj),
        rg: strVal(r.rg),
        rgOrIe: strVal(r.rgOrIe || r.rg_or_ie),
        name: strVal(r.name || r.nome),
        phone: strVal(r.phone || r.telefone || r.celular),
        internal: strVal(r.internal || r.interno),
        userAgent: strVal(r.userAgent || r.user_agent),
        ipAddress: strVal(r.ipAddress || r.ip),
        infectionDate: strVal(r.infectionDate || r.infection_date),
        mailDomain: strVal(r.mailDomain || r.mail_domain),
        passwordHash: strVal(r.passwordHash || r.password_hash),
        hostname: strVal(r.hostname),
        stealerFamily: strVal(r.stealerFamily || r.stealer_family),
        hardwareId: strVal(r.hardwareId || r.hardware_id || r.hwid),
        packageName: strVal(r.packageName || r.package_name),
        malwareInstallationPath: strVal(r.malwareInstallationPath || r.malware_installation_path),
        occupation: strVal(r.occupation || r.cargo),
        companyName: strVal(r.companyName || r.company || r.empresa),
        address: strVal(r.address || r.endereco),
        entryEmails: strVal(r.entryEmails || r.entry_emails),
        entryPhones: strVal(r.entryPhones || r.entry_phones),
      };
    })
    .filter((r) => Boolean(r.username || r.email || r.password));

  const now = new Date().toISOString();
  let added = 0;
  let updated = 0;

  const credentialsMap = getCredentialsMap(db);
  const parsedRules = preParseRules(db.rules);
  const parsedIrrRules = preParseIrrelevantRules(db.irrelevantRules);

  for (const row of normalizedRows) {
    const { isNew } = mergeOrInsertCredential(
      db,
      row,
      parsedRules,
      parsedIrrRules,
      credentialsMap,
      'Coleta Automática API',
      'api-collector-sync',
      now
    );
    if (isNew) added++;
    else updated++;
  }

  config.lastRunStatus = 'success';
  config.lastRunMessage = `Download automático concluído com sucesso! ${added} novas credenciais indexadas, ${updated} atualizadas (total processado: ${normalizedRows.length}).`;
  config.lastRunAt = now;
  config.lastImportedCount = added;
  saveDb(db);

  return { added, updated, count: normalizedRows.length };
}
