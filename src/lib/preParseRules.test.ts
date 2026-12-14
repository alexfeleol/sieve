import { describe, it, expect } from 'vitest';
import { evaluateCredential, preParseRules } from '../../server';
import { evaluateCredentialOffline, preParseRulesOffline } from './offlineStorage';
import { ComplianceRule } from '../types';

describe('preParseRules and evaluateCredential optimization', () => {
  const sampleRules: ComplianceRule[] = [
    {
      id: 'r1',
      name: 'Senha curta',
      description: 'Mínimo de 8 caracteres',
      type: 'min_length',
      value: '8',
      enabled: true,
    },
    {
      id: 'r2',
      name: 'Senha muito longa',
      description: 'Máximo de 64 caracteres',
      type: 'max_length',
      value: '64',
      enabled: true,
    },
    {
      id: 'r3',
      name: 'Padrão proibido',
      description: 'Palavras proibidas',
      type: 'forbidden_pattern',
      value: '123456, admin, senha , password',
      enabled: true,
    },
    {
      id: 'r4',
      name: 'Usuário sem especial',
      description: 'Sem caracteres especiais no usuário',
      type: 'no_special_char',
      value: '',
      enabled: true,
    },
    {
      id: 'r5',
      name: 'Exige especial na senha',
      description: 'Símbolo obrigatório',
      type: 'required_special_char',
      value: '',
      enabled: true,
    },
    {
      id: 'r6',
      name: 'Domínio corporativo',
      description: 'Emails corporativos acme.corp',
      type: 'regex_match',
      value: '@acme\\.corp$',
      enabled: true,
    },
  ];

  it('preParseRules populates pre-parsed fields correctly', () => {
    const parsed = preParseRules(sampleRules);
    expect(parsed[0]._parsedInt).toBe(8);
    expect(parsed[1]._parsedInt).toBe(64);
    expect(parsed[2]._parsedValues).toEqual(['123456', 'admin', 'senha', 'password']);
    expect(parsed[5]._cachedRegex).toBeInstanceOf(RegExp);
  });

  it('preParseRulesOffline populates pre-parsed fields correctly', () => {
    const parsed = preParseRulesOffline(sampleRules);
    expect(parsed[0]._parsedInt).toBe(8);
    expect(parsed[1]._parsedInt).toBe(64);
    expect(parsed[2]._parsedValues).toEqual(['123456', 'admin', 'senha', 'password']);
    expect(parsed[5]._cachedRegex).toBeInstanceOf(RegExp);
  });

  it('evaluateCredential lazy-caches non-enumerable rule properties', () => {
    const freshRules = sampleRules.map(r => ({ ...r }));

    // First evaluation triggers lazy caching
    const result = evaluateCredential(
      { username: 'john_doe', email: 'john@acme.corp', password: '123456_admin' },
      freshRules
    );

    expect(result.complianceStatus).toBe('non_compliant');
    expect(result.failedRules).toContain('Padrão proibido');

    // Verify properties were cached on the rule object as non-enumerable
    expect((freshRules[0] as any)._parsedInt).toBe(8);
    expect((freshRules[2] as any)._parsedValues).toEqual(['123456', 'admin', 'senha', 'password']);
    expect((freshRules[5] as any)._cachedRegex).toBeInstanceOf(RegExp);

    // Verify non-enumerable caching does not pollute JSON.stringify
    const jsonStr = JSON.stringify(freshRules[0]);
    expect(jsonStr).not.toContain('_parsedInt');
  });

  it('evaluateCredentialOffline lazy-caches non-enumerable rule properties', () => {
    const freshRules = sampleRules.map(r => ({ ...r }));

    const result = evaluateCredentialOffline(
      { username: 'safeuser', email: 'safe@company.com', password: 'SuperSafe#Pass2026!' },
      freshRules
    );

    expect(result.complianceStatus).toBe('compliant');
    expect(result.failedRules).toHaveLength(0);

    // Verify non-enumerable caching
    expect((freshRules[0] as any)._parsedInt).toBe(8);
    expect((freshRules[2] as any)._parsedValues).toEqual(['123456', 'admin', 'senha', 'password']);

    const jsonStr = JSON.stringify(freshRules[0]);
    expect(jsonStr).not.toContain('_parsedInt');
  });

  it('handles invalid rule values and malformed regex safely', () => {
    const invalidRules: ComplianceRule[] = [
      { id: 'i1', name: 'Bad min', description: '', type: 'min_length', value: 'invalid_num', enabled: true },
      { id: 'i2', name: 'Bad max', description: '', type: 'max_length', value: 'invalid_num', enabled: true },
      { id: 'i3', name: 'Bad regex', description: '', type: 'regex_match', value: '[unclosed_bracket', enabled: true },
      { id: 'i4', name: 'Long regex', description: '', type: 'regex_match', value: 'a'.repeat(251), enabled: true },
    ];

    const parsed = preParseRules(invalidRules);
    expect(parsed[0]._parsedInt).toBe(0);
    expect(parsed[1]._parsedInt).toBe(128);
    expect(parsed[2]._cachedRegex).toBeNull();
    expect(parsed[3]._cachedRegex).toBeNull();

    const res = evaluateCredential({ password: 'short' }, parsed);
    expect(res).toBeDefined();
  });

  it('bypasses disabled rules correctly', () => {
    const disabledRule: ComplianceRule[] = [
      { id: 'd1', name: 'Disabled Min', description: '', type: 'min_length', value: '20', enabled: false },
    ];

    const res = evaluateCredential({ password: 'short' }, disabledRule);
    expect(res.complianceStatus).toBe('compliant');
    expect(res.failedRules).toHaveLength(0);
  });
});
