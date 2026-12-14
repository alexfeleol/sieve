import { describe, it, expect } from 'vitest';
import { escapeCsvValue, getCredentialIdentityKey } from './csvUtils';

describe('csvUtils', () => {
  describe('escapeCsvValue (CWE-1236 CSV Formula Injection Prevention)', () => {
    it('wraps standard values in quotes and doubles internal quotes', () => {
      expect(escapeCsvValue('normal')).toBe('"normal"');
      expect(escapeCsvValue('hello "world"')).toBe('"hello ""world"""');
      expect(escapeCsvValue(null)).toBe('""');
      expect(escapeCsvValue(undefined)).toBe('""');
    });

    it('neutralizes formula prefixes (=, +, -, @, tab, CR) at start of value', () => {
      expect(escapeCsvValue('=cmd|\'/C calc\'!A0')).toBe('"\'=cmd|\'/C calc\'!A0"');
      expect(escapeCsvValue('+1+1')).toBe('"\'+1+1"');
      expect(escapeCsvValue('-2+3')).toBe('"\'-2+3"');
      expect(escapeCsvValue('@SUM(1+1)')).toBe('"\'@SUM(1+1)"');
      expect(escapeCsvValue('\t=1+1')).toBe('"\'\t=1+1"');
      expect(escapeCsvValue('\r=1+1')).toBe('"\'\r=1+1"');
    });

    it('neutralizes formula prefixes preceded by whitespace', () => {
      expect(escapeCsvValue('   =HYPERLINK("http://evil")')).toBe('"\'   =HYPERLINK(""http://evil"")"');
      expect(escapeCsvValue('  +cmd')).toBe('"\'  +cmd"');
    });
  });

  describe('getCredentialIdentityKey', () => {
    it('prefers trimmed username, falls back to email, then empty string', () => {
      expect(getCredentialIdentityKey({ username: '  jdoe  ', email: 'jdoe@corp.com' })).toBe('jdoe');
      expect(getCredentialIdentityKey({ username: '   ', email: ' jdoe@corp.com ' })).toBe('jdoe@corp.com');
      expect(getCredentialIdentityKey({ username: '', email: '' })).toBe('');
    });
  });
});
