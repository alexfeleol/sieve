/**
 * Password complexity validation engine for Sieve
 * Enforces strong security requirements (min 8 chars, uppercase, lowercase, number, symbol)
 */

export interface PasswordComplexityResult {
  valid: boolean;
  score: number; // 0 to 5
  errors: string[];
  checks: {
    minLength: boolean;
    hasUppercase: boolean;
    hasLowercase: boolean;
    hasNumber: boolean;
    hasSpecial: boolean;
  };
}

export function validatePasswordComplexity(password: string): PasswordComplexityResult {
  const p = typeof password === 'string' ? password : '';
  const checks = {
    minLength: p.length >= 8,
    hasUppercase: /[A-Z]/.test(p),
    hasLowercase: /[a-z]/.test(p),
    hasNumber: /[0-9]/.test(p),
    hasSpecial: /[!@#$%^&*()_+\-=[\]{};':"\\|,.<>/?`~]/.test(p),
  };

  const errors: string[] = [];
  if (!checks.minLength) errors.push('Mínimo de 8 caracteres');
  if (!checks.hasUppercase) errors.push('Pelo menos uma letra maiúscula (A-Z)');
  if (!checks.hasLowercase) errors.push('Pelo menos uma letra minúscula (a-z)');
  if (!checks.hasNumber) errors.push('Pelo menos um número (0-9)');
  if (!checks.hasSpecial) errors.push('Pelo menos um caractere especial (!@#$%...)');

  let score = 0;
  if (checks.minLength) score++;
  if (checks.hasUppercase) score++;
  if (checks.hasLowercase) score++;
  if (checks.hasNumber) score++;
  if (checks.hasSpecial) score++;

  return {
    valid: checks.minLength && checks.hasUppercase && checks.hasLowercase && checks.hasNumber && checks.hasSpecial,
    score,
    errors,
    checks,
  };
}

export function getPasswordStrengthLabel(score: number): { label: string; color: string } {
  switch (score) {
    case 5:
      return { label: 'Excelente (Muito Forte)', color: 'text-emerald-400 bg-emerald-500' };
    case 4:
      return { label: 'Forte', color: 'text-cyan-400 bg-cyan-500' };
    case 3:
      return { label: 'Média', color: 'text-amber-400 bg-amber-500' };
    case 2:
      return { label: 'Fraca', color: 'text-orange-400 bg-orange-500' };
    default:
      return { label: 'Muito Fraca', color: 'text-rose-400 bg-rose-500' };
  }
}
