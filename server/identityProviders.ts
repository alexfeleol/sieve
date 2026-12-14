import { Client as LdapClient, Change, Attribute } from 'ldapts';
import type { ApiTesterConfig, ResetApiConfig } from '../src/types';
import { isSafeLdapUrl, isSafeUrl, isServerPrivateNetworkAllowed, safeFetch } from './security';

export interface ProviderTestResult {
  status: 'valid' | 'invalid' | 'error';
  message: string;
  details?: Record<string, unknown>;
}

export interface LiveConnectionResult {
  success: boolean;
  provider: string;
  latencyMs: number;
  message: string;
  details?: Record<string, unknown>;
}

export function escapeLdapFilter(str: string): string {
  if (typeof str !== 'string') return '';
  return str
    .replace(/\\/g, '\\5c')
    .replace(/\*/g, '\\2a')
    .replace(/\(/g, '\\28')
    .replace(/\)/g, '\\29')
    .replace(/\0/g, '\\00');
}

function getEffectiveAllowPrivate(configAllowPrivate?: boolean): boolean {
  return Boolean(configAllowPrivate) && isServerPrivateNetworkAllowed();
}

export async function verifyLdapCredential(
  config: Partial<ApiTesterConfig>,
  username: string,
  email: string,
  password?: string
): Promise<ProviderTestResult> {
  if (!config.ldapUrl) {
    return { status: 'error', message: 'Host/URL do servidor LDAP/AD não foi configurado.' };
  }

  const ldapUrl = String(config.ldapUrl).trim();
  const ldapUrlCheck = await isSafeLdapUrl(ldapUrl, Boolean(config.allowInternalNetwork));
  if (!ldapUrlCheck.safe) {
    return { status: 'error', message: ldapUrlCheck.error || 'URL LDAP bloqueada por segurança.' };
  }

  const tlsOptions = {
    rejectUnauthorized:
      config.ldapTlsRejectUnauthorized !== undefined ? Boolean(config.ldapTlsRejectUnauthorized) : true,
  };

  if (!password) {
    return { status: 'invalid', message: 'Credencial sem senha para validação no diretório.' };
  }

  if (!username && !email) {
    return { status: 'invalid', message: 'Credencial sem identificador (usuário/e-mail) para pesquisa LDAP.' };
  }

  try {
    if (config.ldapBindDn && config.ldapBindPassword) {
      const adminClient = new LdapClient({
        url: ldapUrl,
        timeout: 6000,
        connectTimeout: 4000,
        tlsOptions,
      });

      try {
        await adminClient.bind(String(config.ldapBindDn).trim(), String(config.ldapBindPassword));

        const filterTemplate =
          config.ldapUserFilter ||
          '(|(sAMAccountName={{username}})(mail={{email}})(userPrincipalName={{email}}))';
        const filter = filterTemplate
          .replace(/\{\{username\}\}/g, () => escapeLdapFilter(username || ''))
          .replace(/\{\{email\}\}/g, () => escapeLdapFilter(email || ''));

        const baseDn = (config.ldapBaseDn || '').trim();
        const searchRes = await adminClient.search(baseDn, {
          scope: 'sub',
          filter,
          attributes: ['dn', 'sAMAccountName', 'mail', 'userPrincipalName', 'userAccountControl', 'pwdLastSet'],
        });

        if (!searchRes.searchEntries || searchRes.searchEntries.length === 0) {
          return {
            status: 'invalid',
            message: `Usuário '${username || email}' não localizado no escopo Base DN: ${baseDn}`,
          };
        }

        if (searchRes.searchEntries.length > 1) {
          return {
            status: 'error',
            message: `Filtro LDAP ambíguo: retornou ${searchRes.searchEntries.length} contas para '${username || email}'. Refine o filtro LDAP.`,
          };
        }

        const userEntry = searchRes.searchEntries[0];
        const userDn = userEntry.dn;

        const uac = Number(userEntry.userAccountControl);
        if (!Number.isNaN(uac) && (uac & 2) !== 0) {
          return {
            status: 'invalid',
            message: `Conta desabilitada no Active Directory (userAccountControl: 0x${uac.toString(16)} - ACCOUNTDISABLE).`,
            details: { dn: userDn, uac },
          };
        }

        const userClient = new LdapClient({
          url: ldapUrl,
          timeout: 6000,
          connectTimeout: 4000,
          tlsOptions,
        });

        try {
          await userClient.bind(userDn, password);
          await userClient.unbind();
          return {
            status: 'valid',
            message: `Autenticação LDAP/Active Directory BEM-SUCEDIDA! A senha vazada está ATIVA para ${userDn}.`,
            details: { dn: userDn, sAMAccountName: userEntry.sAMAccountName, uac },
          };
        } catch (bindErr: unknown) {
          await userClient.unbind().catch(() => {});
          const errMsg = bindErr instanceof Error ? bindErr.message : 'Credenciais incorretas';
          return {
            status: 'invalid',
            message: `Autenticação LDAP/AD recusada para ${userDn}: ${errMsg}`,
            details: { dn: userDn, ldapError: errMsg },
          };
        }
      } finally {
        await adminClient.unbind().catch(() => {});
      }
    } else {
      const principal = username && username.includes('@') ? username : email || username;
      const userClient = new LdapClient({
        url: ldapUrl,
        timeout: 6000,
        connectTimeout: 4000,
        tlsOptions,
      });

      try {
        await userClient.bind(principal, password);
        await userClient.unbind();
        return {
          status: 'valid',
          message: `Autenticação LDAP direta BEM-SUCEDIDA para ${principal}! Conta e senha ativas no diretório.`,
        };
      } catch (bindErr: unknown) {
        await userClient.unbind().catch(() => {});
        const errMsg = bindErr instanceof Error ? bindErr.message : 'Credenciais incorretas';
        return {
          status: 'invalid',
          message: `Autenticação LDAP direta recusada para ${principal}: ${errMsg}`,
        };
      }
    }
  } catch (err: unknown) {
    const errMsg = err instanceof Error ? err.message : String(err);
    return {
      status: 'error',
      message: `Erro na comunicação com o servidor LDAP/Active Directory (${ldapUrl}): ${errMsg}`,
    };
  }
}

export async function verifyAzureAdCredential(
  config: Partial<ApiTesterConfig>,
  username: string,
  email: string,
  password?: string
): Promise<ProviderTestResult> {
  const tenantId = (config.azureTenantId || 'organizations').trim();
  const clientId = (config.azureClientId || '').trim();
  const clientSecret = (config.azureClientSecret || '').trim();

  if (!clientId) {
    return { status: 'error', message: 'Client ID (Application ID) do Microsoft Entra ID não configurado.' };
  }
  if (!password) {
    return { status: 'invalid', message: 'Credencial sem senha para teste no Microsoft Entra ID.' };
  }

  const tokenUrl = `https://login.microsoftonline.com/${encodeURIComponent(tenantId)}/oauth2/v2.0/token`;
  const upn = (email || username || '').trim();

  const bodyParams = new URLSearchParams({
    client_id: clientId,
    grant_type: 'password',
    username: upn,
    password,
    scope: 'https://graph.microsoft.com/.default openid offline_access profile',
  });
  if (clientSecret) {
    bodyParams.append('client_secret', clientSecret);
  }

  try {
    const res = await safeFetch(
      tokenUrl,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: bodyParams.toString(),
      },
      { skipSsrfCheck: true, timeoutMs: 8000 }
    );

    const resJson = (await res.json().catch(() => ({}))) as Record<string, unknown>;

    if (res.ok && resJson.access_token) {
      return {
        status: 'valid',
        message: `Autenticação Microsoft Entra ID (Azure AD) CONFIRMADA para ${upn}! Senha ativa na nuvem Microsoft 365.`,
        details: { token_type: resJson.token_type, scope: resJson.scope },
      };
    }

    const desc = String(resJson.error_description || resJson.error || '');
    if (desc.includes('AADSTS50126')) {
      return {
        status: 'invalid',
        message: `Microsoft Entra ID: Senha incorreta ou usuário ${upn} não coincide com o vazamento.`,
        details: { error: resJson.error, desc },
      };
    }
    if (desc.includes('AADSTS50053')) {
      return {
        status: 'valid',
        message: `Microsoft Entra ID: Conta ${upn} está BLOQUEADA por políticas de segurança. Identidade confirmada ativa!`,
        details: { desc },
      };
    }
    if (desc.includes('AADSTS50076') || desc.includes('AADSTS50079') || desc.includes('AADSTS50158')) {
      return {
        status: 'valid',
        message: `Microsoft Entra ID: Senha PRIMÁRIA VÁLIDA para ${upn}! Requisitou MFA secundário. Credencial ativa!`,
        details: { mfaRequired: true, desc },
      };
    }
    if (desc.includes('AADSTS50034')) {
      return {
        status: 'invalid',
        message: `Microsoft Entra ID: A conta ${upn} não existe no locatário (Tenant) informado.`,
        details: { desc },
      };
    }

    return {
      status: 'invalid',
      message: `Resposta do Microsoft Entra ID para ${upn}: ${desc.substring(0, 300) || 'Falha na autenticação'}`,
      details: resJson,
    };
  } catch (err: unknown) {
    const errMsg = err instanceof Error ? err.message : String(err);
    return {
      status: 'error',
      message: `Falha na requisição ao Microsoft Entra ID (${tokenUrl}): ${errMsg}`,
    };
  }
}

export async function verifySsoCredential(
  config: Partial<ApiTesterConfig>,
  username: string,
  email: string,
  password?: string
): Promise<ProviderTestResult> {
  const ssoType = config.ssoType || 'generic_oidc';
  const ssoUrl = (config.ssoTokenUrl || config.url || '').trim();

  if (!ssoUrl) {
    return { status: 'error', message: 'Endpoint URL do Provedor SSO não configurado.' };
  }
  if (!password) {
    return { status: 'invalid', message: 'Credencial sem senha para validação no SSO.' };
  }

  const allowPrivate = getEffectiveAllowPrivate(config.allowInternalNetwork);
  const urlCheck = await isSafeUrl(ssoUrl, allowPrivate);
  if (!urlCheck.safe) {
    return { status: 'error', message: urlCheck.error || 'URL do Provedor SSO inválida ou insegura.' };
  }

  const userIdentifier = email || username || '';

  try {
    if (ssoType === 'okta') {
      const res = await safeFetch(
        ssoUrl,
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
          body: JSON.stringify({
            username: userIdentifier,
            password,
            options: { multiOptionalFactorEnroll: false, warnBeforePasswordExpired: false },
          }),
        },
        { allowPrivate, timeoutMs: 8000 }
      );

      const data = (await res.json().catch(() => ({}))) as Record<string, unknown>;
      if (
        res.ok &&
        (data.status === 'SUCCESS' || data.status === 'MFA_REQUIRED' || data.status === 'PASSWORD_EXPIRED')
      ) {
        return {
          status: 'valid',
          message: `Autenticação Okta SSO CONFIRMADA para ${userIdentifier}! Status Okta: ${data.status}. Senha vazada ativa.`,
          details: { oktaStatus: data.status },
        };
      }
      return {
        status: 'invalid',
        message: `Autenticação Okta SSO recusada para ${userIdentifier}: ${String(data.errorSummary || 'Senha inválida')}`,
        details: data,
      };
    } else {
      const bodyParams = new URLSearchParams({
        grant_type: 'password',
        username: userIdentifier,
        password,
        client_id: (config.ssoClientId || '').trim(),
        scope: (config.ssoScope || 'openid profile email').trim(),
      });
      if (config.ssoClientSecret) {
        bodyParams.append('client_secret', config.ssoClientSecret.trim());
      }

      const res = await safeFetch(
        ssoUrl,
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
          body: bodyParams.toString(),
        },
        { allowPrivate, timeoutMs: 8000 }
      );

      const data = (await res.json().catch(() => ({}))) as Record<string, unknown>;
      if (res.ok && (data.access_token || data.id_token)) {
        return {
          status: 'valid',
          message: `Autenticação SSO/OIDC CONFIRMADA para ${userIdentifier}! Token emitido pelo Provedor de Identidade.`,
          details: { token_type: data.token_type },
        };
      }
      return {
        status: 'invalid',
        message: `Autenticação SSO/OIDC recusada para ${userIdentifier}: ${String(data.error_description || data.error || 'Credenciais inválidas')}`,
        details: data,
      };
    }
  } catch (err: unknown) {
    const errMsg = err instanceof Error ? err.message : String(err);
    return {
      status: 'error',
      message: `Erro na comunicação com o Provedor SSO (${ssoUrl}): ${errMsg}`,
    };
  }
}

export async function resetLdapCredential(
  config: Partial<ApiTesterConfig & ResetApiConfig>,
  username: string,
  email: string
): Promise<{ success: boolean; message: string; details?: Record<string, unknown> }> {
  const ldapUrl = (config.ldapUrl || '').trim();
  if (!ldapUrl) {
    return { success: false, message: 'URL do servidor LDAP/AD não configurada no resetador.' };
  }

  const ldapCheck = await isSafeLdapUrl(ldapUrl, Boolean(config.allowInternalNetwork));
  if (!ldapCheck.safe) {
    return { success: false, message: ldapCheck.error || 'URL LDAP bloqueada por segurança.' };
  }

  if (!username && !email) {
    return { success: false, message: 'Identificador de usuário/e-mail ausente para reset LDAP.' };
  }

  const resetMode = config.ldapResetMode || 'pwdLastSet_zero';
  const tlsOptions = {
    rejectUnauthorized:
      config.ldapTlsRejectUnauthorized !== undefined ? Boolean(config.ldapTlsRejectUnauthorized) : true,
  };

  if (!config.ldapBindDn || !config.ldapBindPassword) {
    return {
      success: false,
      message:
        'Conta de serviço administrativa (Bind DN e Senha) é obrigatória para executar resets no LDAP/AD.',
    };
  }

  if (resetMode !== 'pwdLastSet_zero' && resetMode !== 'userAccountControl_disable') {
    return {
      success: false,
      message: `Modo de reset LDAP '${resetMode}' não implementado. Utilize 'pwdLastSet_zero' ou 'userAccountControl_disable'.`,
    };
  }

  const adminClient = new LdapClient({
    url: ldapUrl,
    timeout: 7000,
    connectTimeout: 5000,
    tlsOptions,
  });

  try {
    await adminClient.bind(config.ldapBindDn, config.ldapBindPassword);

    const filterTemplate =
      config.ldapUserFilter ||
      '(|(sAMAccountName={{username}})(mail={{email}})(userPrincipalName={{email}}))';
    const filter = filterTemplate
      .replace(/\{\{username\}\}/g, () => escapeLdapFilter(username || ''))
      .replace(/\{\{email\}\}/g, () => escapeLdapFilter(email || ''));

    const baseDn = (config.ldapBaseDn || '').trim();
    const searchRes = await adminClient.search(baseDn, {
      scope: 'sub',
      filter,
      attributes: ['dn', 'sAMAccountName', 'mail', 'userAccountControl'],
    });

    if (!searchRes.searchEntries || searchRes.searchEntries.length === 0) {
      return { success: false, message: `Conta ${username || email} não encontrada no LDAP/AD para reset.` };
    }

    if (searchRes.searchEntries.length > 1) {
      return {
        success: false,
        message: `Reset abortado por segurança: o filtro LDAP retornou ${searchRes.searchEntries.length} contas para '${username || email}'. Refine o filtro para garantir correspondência única.`,
      };
    }

    const userDn = searchRes.searchEntries[0].dn;

    if (resetMode === 'pwdLastSet_zero') {
      await adminClient.modify(userDn, [
        new Change({
          operation: 'replace',
          modification: new Attribute({
            type: 'pwdLastSet',
            values: ['0'],
          }),
        }),
      ]);
      return {
        success: true,
        message: `RESET ATIVO CONCLUÍDO no Active Directory para ${userDn}! Atributo 'pwdLastSet: 0' gravado. Troca obrigatória exigida no próximo logon.`,
      };
    } else {
      const currentUac = Number(searchRes.searchEntries[0].userAccountControl) || 512;
      const newUac = (currentUac | 2).toString();
      await adminClient.modify(userDn, [
        new Change({
          operation: 'replace',
          modification: new Attribute({
            type: 'userAccountControl',
            values: [newUac],
          }),
        }),
      ]);
      return {
        success: true,
        message: `BLOQUEIO DE EMERGÊNCIA CONCLUÍDO no Active Directory para ${userDn}! Conta desabilitada imediatamente (UAC: ${newUac}).`,
      };
    }
  } catch (err: unknown) {
    const errMsg = err instanceof Error ? err.message : String(err);
    return {
      success: false,
      message: `Erro na execução do reset no LDAP/Active Directory: ${errMsg}`,
    };
  } finally {
    await adminClient.unbind().catch(() => {});
  }
}

export async function testConnectionLive(
  config: Partial<ApiTesterConfig>
): Promise<LiveConnectionResult> {
  const provider =
    config.providerType ||
    (config.ldapUrl ? 'ldap' : config.azureTenantId ? 'active_directory' : 'custom_api');
  const startTime = Date.now();
  const allowPrivate = getEffectiveAllowPrivate(config.allowInternalNetwork);

  try {
    if (provider === 'ldap' || (provider === 'active_directory' && config.ldapUrl)) {
      if (!config.ldapUrl) {
        return {
          success: false,
          provider: 'Active Directory / LDAP',
          latencyMs: 0,
          message: 'URL/Host LDAP(S) não configurado.',
        };
      }
      const ldapUrl = String(config.ldapUrl).trim();
      const ldapCheck = await isSafeLdapUrl(ldapUrl, Boolean(config.allowInternalNetwork));
      if (!ldapCheck.safe) {
        return {
          success: false,
          provider: 'Active Directory / LDAP',
          latencyMs: Date.now() - startTime,
          message: ldapCheck.error || 'URL LDAP bloqueada por segurança.',
        };
      }

      const client = new LdapClient({
        url: ldapUrl,
        timeout: 5000,
        connectTimeout: 4000,
        tlsOptions: {
          rejectUnauthorized:
            config.ldapTlsRejectUnauthorized !== undefined ? Boolean(config.ldapTlsRejectUnauthorized) : true,
        },
      });

      try {
        if (config.ldapBindDn && config.ldapBindPassword) {
          await client.bind(String(config.ldapBindDn).trim(), String(config.ldapBindPassword));
          const searchRes = await client.search((config.ldapBaseDn || '').trim(), {
            scope: 'base',
            attributes: ['namingContexts', 'defaultNamingContext', 'supportedLDAPVersion'],
          });
          const latencyMs = Date.now() - startTime;
          return {
            success: true,
            provider: 'Active Directory / LDAP',
            latencyMs,
            message: `Conexão e Bind Administrativo efetuados com SUCESSO no servidor LDAP (${ldapUrl}) em ${latencyMs}ms!`,
            details: { entriesCount: searchRes.searchEntries.length },
          };
        } else {
          await client.bind('', '');
          const latencyMs = Date.now() - startTime;
          return {
            success: true,
            provider: 'Active Directory / LDAP',
            latencyMs,
            message: `Conexão e Handshake TLS estabelecidos com SUCESSO no servidor LDAP (${ldapUrl}) em ${latencyMs}ms!`,
          };
        }
      } finally {
        await client.unbind().catch(() => {});
      }
    } else if (provider === 'active_directory' && (config.azureTenantId || config.azureClientId)) {
      const tenant = (config.azureTenantId || 'organizations').trim();
      const openIdUrl = `https://login.microsoftonline.com/${encodeURIComponent(tenant)}/v2.0/.well-known/openid-configuration`;
      const res = await safeFetch(openIdUrl, { method: 'GET' }, { skipSsrfCheck: true, timeoutMs: 8000 });
      const latencyMs = Date.now() - startTime;
      if (res.ok) {
        const data = (await res.json()) as { issuer?: string; token_endpoint?: string };
        return {
          success: true,
          provider: 'Microsoft Entra ID (Azure AD)',
          latencyMs,
          message: `Conexão com o locatário Microsoft Entra ID confirmada com sucesso! Issuer: ${data.issuer}`,
          details: { issuer: data.issuer, token_endpoint: data.token_endpoint },
        };
      }
      await res.body?.cancel().catch(() => {});
      return {
        success: false,
        provider: 'Microsoft Entra ID (Azure AD)',
        latencyMs,
        message: `Erro ao validar locatário Microsoft Entra ID (HTTP ${res.status}). Verifique o Tenant ID informado.`,
      };
    } else if (provider === 'sso') {
      const ssoUrl = (config.ssoTokenUrl || config.url || '').trim();
      if (!ssoUrl) {
        return { success: false, provider: 'SSO', latencyMs: 0, message: 'URL de Endpoint SSO não informada.' };
      }
      const ssoCheck = await isSafeUrl(ssoUrl, allowPrivate);
      if (!ssoCheck.safe) {
        return {
          success: false,
          provider: 'SSO',
          latencyMs: 0,
          message: ssoCheck.error || 'URL de Endpoint SSO insegura.',
        };
      }
      const res = await safeFetch(ssoUrl, { method: 'HEAD' }, { allowPrivate, timeoutMs: 6000 }).catch(() =>
        safeFetch(ssoUrl, { method: 'GET' }, { allowPrivate, timeoutMs: 6000 })
      );
      await res.body?.cancel().catch(() => {});
      const latencyMs = Date.now() - startTime;
      return {
        success: true,
        provider: 'SSO / Identity Provider',
        latencyMs,
        message: `Endpoint do Provedor SSO alcançável com sucesso (HTTP ${res.status}) em ${latencyMs}ms.`,
      };
    } else {
      const targetUrl = (config.url || '').trim();
      if (!targetUrl) {
        return { success: false, provider: 'Custom API', latencyMs: 0, message: 'URL da API não informada.' };
      }
      const check = await isSafeUrl(targetUrl, allowPrivate);
      if (!check.safe) {
        return {
          success: false,
          provider: 'Custom API',
          latencyMs: 0,
          message: check.error || 'URL insegura.',
        };
      }
      const res = await safeFetch(
        targetUrl,
        { method: 'OPTIONS', headers: config.headers || {} },
        { allowPrivate, timeoutMs: 6000 }
      ).catch(() =>
        safeFetch(targetUrl, { method: 'GET', headers: config.headers || {} }, { allowPrivate, timeoutMs: 6000 })
      );
      await res.body?.cancel().catch(() => {});
      const latencyMs = Date.now() - startTime;
      return {
        success: true,
        provider: 'API Customizada',
        latencyMs,
        message: `Conexão com a API corporativa estabelecida com sucesso (HTTP ${res.status}) em ${latencyMs}ms.`,
      };
    }
  } catch (err: unknown) {
    const latencyMs = Date.now() - startTime;
    const errMsg = err instanceof Error ? err.message : String(err);
    return {
      success: false,
      provider: provider || 'Provedor de Identidade',
      latencyMs,
      message: `Falha na verificação de conexão: ${errMsg}`,
    };
  }
}
