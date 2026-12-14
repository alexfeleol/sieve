import { describe, it, expect } from 'vitest';
import { normalizeDate } from './dateUtils';

describe('normalizeDate', () => {
  it('handles null, undefined, empty, and invalid strings', () => {
    expect(normalizeDate(null)).toBe('');
    expect(normalizeDate(undefined)).toBe('');
    expect(normalizeDate('')).toBe('');
    expect(normalizeDate('   ')).toBe('');
    expect(normalizeDate('-')).toBe('');
    expect(normalizeDate('0')).toBe('');
    expect(normalizeDate('null')).toBe('');
  });

  it('normalizes ISO string timestamps', () => {
    expect(normalizeDate('2026-10-21T14:30:00.000Z')).toBe('2026-10-21');
    expect(normalizeDate('2025-05-12T00:00:00Z')).toBe('2025-05-12');
  });

  it('normalizes date strings with space separation', () => {
    expect(normalizeDate('2026-10-21 14:30:00')).toBe('2026-10-21');
  });

  it('normalizes Brazilian DD/MM/YYYY dates', () => {
    expect(normalizeDate('21/10/2026')).toBe('2026-10-21');
    expect(normalizeDate('05/03/2025')).toBe('2025-03-05');
    expect(normalizeDate('5/3/2025')).toBe('2025-03-05');
  });

  it('normalizes Brazilian DD-MM-YYYY dates', () => {
    expect(normalizeDate('21-10-2026')).toBe('2026-10-21');
  });

  it('normalizes short year format DD/MM/YY', () => {
    expect(normalizeDate('21/10/26')).toBe('2026-10-21');
  });

  it('normalizes YYYY/MM/DD dates', () => {
    expect(normalizeDate('2026/10/21')).toBe('2026-10-21');
  });

  it('normalizes already standard YYYY-MM-DD dates', () => {
    expect(normalizeDate('2026-10-28')).toBe('2026-10-28');
  });
});
