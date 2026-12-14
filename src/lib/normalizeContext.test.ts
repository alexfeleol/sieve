import { describe, it, expect } from 'vitest';
import { normalizeContext } from './normalizeContext';

describe('normalizeContext', () => {
  it('normalizes internal terms correctly', () => {
    expect(normalizeContext('sim')).toBe('internal');
    expect(normalizeContext('Sim')).toBe('internal');
    expect(normalizeContext('SIM')).toBe('internal');
    expect(normalizeContext('s')).toBe('internal');
    expect(normalizeContext('S')).toBe('internal');
    expect(normalizeContext('1')).toBe('internal');
    expect(normalizeContext(1)).toBe('internal');
    expect(normalizeContext('true')).toBe('internal');
    expect(normalizeContext(true)).toBe('internal');
    expect(normalizeContext('interno')).toBe('internal');
    expect(normalizeContext('Interno')).toBe('internal');
    expect(normalizeContext('interna')).toBe('internal');
    expect(normalizeContext('internal')).toBe('internal');
    expect(normalizeContext('corp')).toBe('internal');
    expect(normalizeContext('corporativo')).toBe('internal');
    expect(normalizeContext('int')).toBe('internal');
    expect(normalizeContext('Rede Interna')).toBe('internal');
    expect(normalizeContext('contexto corporativo')).toBe('internal');
  });

  it('normalizes external terms correctly', () => {
    expect(normalizeContext('externo')).toBe('external');
    expect(normalizeContext('Externo')).toBe('external');
    expect(normalizeContext('externa')).toBe('external');
    expect(normalizeContext('external')).toBe('external');
    expect(normalizeContext('ext')).toBe('external');
    expect(normalizeContext('Ext')).toBe('external');
    expect(normalizeContext('nao')).toBe('external');
    expect(normalizeContext('não')).toBe('external');
    expect(normalizeContext('Não')).toBe('external');
    expect(normalizeContext('NÃO')).toBe('external');
    expect(normalizeContext('0')).toBe('external');
    expect(normalizeContext(0)).toBe('external');
    expect(normalizeContext('false')).toBe('external');
    expect(normalizeContext(false)).toBe('external');
    expect(normalizeContext('n')).toBe('external');
    expect(normalizeContext('N')).toBe('external');
    expect(normalizeContext('acesso externo')).toBe('external');
  });

  it('returns empty string for undefined, empty, or unknown terms', () => {
    expect(normalizeContext('')).toBe('');
    expect(normalizeContext('   ')).toBe('');
    expect(normalizeContext(null)).toBe('');
    expect(normalizeContext(undefined)).toBe('');
    expect(normalizeContext('-')).toBe('');
    expect(normalizeContext('indefinido')).toBe('');
    expect(normalizeContext('desconhecido')).toBe('');
    expect(normalizeContext('aleatorio123')).toBe('');
  });
});
