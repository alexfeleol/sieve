import { describe, it, expect } from 'vitest';
import { validatePasswordComplexity, getPasswordStrengthLabel } from './passwordValidation';

describe('passwordValidation engine', () => {
  it('rejects passwords shorter than 8 characters', () => {
    const res = validatePasswordComplexity('Ab1!');
    expect(res.valid).toBe(false);
    expect(res.checks.minLength).toBe(false);
    expect(res.errors).toContain('Mínimo de 8 caracteres');
  });

  it('rejects passwords without uppercase letters', () => {
    const res = validatePasswordComplexity('senha123!@#');
    expect(res.valid).toBe(false);
    expect(res.checks.hasUppercase).toBe(false);
    expect(res.errors).toContain('Pelo menos uma letra maiúscula (A-Z)');
  });

  it('rejects passwords without lowercase letters', () => {
    const res = validatePasswordComplexity('SENHA123!@#');
    expect(res.valid).toBe(false);
    expect(res.checks.hasLowercase).toBe(false);
    expect(res.errors).toContain('Pelo menos uma letra minúscula (a-z)');
  });

  it('rejects passwords without numbers', () => {
    const res = validatePasswordComplexity('SenhaForte!@#');
    expect(res.valid).toBe(false);
    expect(res.checks.hasNumber).toBe(false);
    expect(res.errors).toContain('Pelo menos um número (0-9)');
  });

  it('rejects passwords without special characters', () => {
    const res = validatePasswordComplexity('SenhaForte1234');
    expect(res.valid).toBe(false);
    expect(res.checks.hasSpecial).toBe(false);
    expect(res.errors).toContain('Pelo menos um caractere especial (!@#$%...)');
  });

  it('accepts passwords meeting all complexity requirements', () => {
    const res = validatePasswordComplexity('S1eve#Sec2026!');
    expect(res.valid).toBe(true);
    expect(res.score).toBe(5);
    expect(res.errors).toHaveLength(0);
    expect(res.checks.minLength).toBe(true);
    expect(res.checks.hasUppercase).toBe(true);
    expect(res.checks.hasLowercase).toBe(true);
    expect(res.checks.hasNumber).toBe(true);
    expect(res.checks.hasSpecial).toBe(true);
  });

  it('returns appropriate strength labels and colors based on score', () => {
    expect(getPasswordStrengthLabel(5).label).toContain('Excelente');
    expect(getPasswordStrengthLabel(4).label).toBe('Forte');
    expect(getPasswordStrengthLabel(3).label).toBe('Média');
    expect(getPasswordStrengthLabel(2).label).toBe('Fraca');
    expect(getPasswordStrengthLabel(1).label).toBe('Muito Fraca');
    expect(getPasswordStrengthLabel(0).label).toBe('Muito Fraca');
  });
});
