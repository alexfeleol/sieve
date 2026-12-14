import { describe, it, expect } from 'vitest';
import { matchAliases } from '../../server';

describe('matchAliases', () => {
  it('returns false if headerText or aliasesStr are empty, whitespace-only, or contain no valid tokens', () => {
    expect(matchAliases('', 'foo,bar')).toBe(false);
    expect(matchAliases('header', '')).toBe(false);
    expect(matchAliases('', '')).toBe(false);
    expect(matchAliases('   ', 'foo,bar')).toBe(false);
    expect(matchAliases('header', '   ')).toBe(false);
    expect(matchAliases('header', ' , ,  , ')).toBe(false);
  });

  it('matches exactly (happy path)', () => {
    expect(matchAliases('username', 'usuario, user, username, login')).toBe(true);
    expect(matchAliases('user', 'usuario, user, username, login')).toBe(true);
    expect(matchAliases('login', 'usuario, user, username, login')).toBe(true);
  });

  it('is case-insensitive', () => {
    expect(matchAliases('UserName', 'usuario, user, username, login')).toBe(true);
    expect(matchAliases('USER', 'usuario, USER, username, login')).toBe(true);
    expect(matchAliases('eMaIl', 'EMAIL, MAIL')).toBe(true);
  });

  it('normalizes accents and diacritics (NFD)', () => {
    expect(matchAliases('usuário', 'usuario, user')).toBe(true);
    expect(matchAliases('usuario', 'usuário, user')).toBe(true);
    expect(matchAliases('género', 'genero')).toBe(true);
    expect(matchAliases('ocupação', 'ocupacao')).toBe(true);
    expect(matchAliases('endereço', 'endereco')).toBe(true);
    expect(matchAliases('organização', 'organizacao')).toBe(true);
    expect(matchAliases('SEÇÃO', 'secao')).toBe(true);
  });

  it('handles spaces and empty tokens in aliasesStr', () => {
    expect(matchAliases('foo', '  ,  foo  ,  ')).toBe(true);
    expect(matchAliases('bar', ' ,, bar, ')).toBe(true);
  });

  it('avoids matching "user_agent", "navegador", or "browser" when alias is "user"', () => {
    expect(matchAliases('user_agent', 'user')).toBe(false);
    expect(matchAliases('useragent', 'user')).toBe(false);
    expect(matchAliases('navegador', 'user')).toBe(false);
    expect(matchAliases('browser', 'user')).toBe(false);
    expect(matchAliases('user_browser_type', 'user')).toBe(false);

    // Should still match "user" when header is just "user" or non-agent headers
    expect(matchAliases('user', 'user')).toBe(true);
    expect(matchAliases('user_id', 'user')).toBe(true);
  });

  it('requires exact or cleaned exact match for short aliases (<= 3 chars)', () => {
    expect(matchAliases('cpf', 'cpf')).toBe(true);
    expect(matchAliases('rg', 'rg')).toBe(true);
    expect(matchAliases('ip', 'ip')).toBe(true);

    // Fails on partial matches for short aliases
    expect(matchAliases('mycpf', 'cpf')).toBe(false);
    expect(matchAliases('myrg', 'rg')).toBe(false);
    expect(matchAliases('ip_address', 'ip')).toBe(false);

    // Cleaned exact match still works (stripping punctuation/symbols)
    expect(matchAliases('c.p.f.', 'cpf')).toBe(true);
    expect(matchAliases('i-p', 'ip')).toBe(true);
    expect(matchAliases('r_g', 'rg')).toBe(true);
  });

  it('supports partial matching using includes() for longer aliases (> 3 chars)', () => {
    expect(matchAliases('email_address', 'email')).toBe(true);
    expect(matchAliases('password_hash', 'password')).toBe(true);
    expect(matchAliases('my_source', 'source')).toBe(true);

    // Alias includes header (bidirectional includes check)
    expect(matchAliases('mail', 'email_address, my_mail')).toBe(true);
  });

  it('matches cleaned alphanumeric strings when exact match fails', () => {
    expect(matchAliases('user_name', 'username')).toBe(true);
    expect(matchAliases('company_name', 'companyname')).toBe(true);
    expect(matchAliases('breach-date', 'breach_date')).toBe(true);
    expect(matchAliases('phone_number_#1', 'phonenumber1')).toBe(true);
  });

  it('returns false when headerText does not match any alias in aliasesStr', () => {
    expect(matchAliases('phone', 'email, password, username')).toBe(false);
    expect(matchAliases('unrelated_field', 'source, url, internal')).toBe(false);
  });
});
