import { describe, it, expect } from 'vitest';
import {
  hexToBuf,
  bufToHex,
  encryptBackup,
  decryptBackup,
  fallbackEncrypt,
  fallbackDecrypt,
  getBackupAlgorithmLabel,
} from './crypto';

describe('decryptBackup', () => {
  it('should throw an error if the cipher text signature is unsupported', async () => {
    await expect(decryptBackup('invalid_sig:somedata', 'password')).rejects.toThrow(
      'Assinatura do arquivo de backup criptografado incorreta ou inválida.'
    );
  });
});

describe('legacy fallbackDecrypt and fallbackEncrypt', () => {
  it('should successfully decrypt legacy fallback cipher payloads', () => {
    const text = 'Sensitive backup data payload';
    const pass = 'strong-fallback-pass-99';

    const encrypted = fallbackEncrypt(text, pass);
    expect(encrypted).toMatch(/^fallback:[0-9a-f]+:[0-9a-f]+$/);

    const decrypted = fallbackDecrypt(encrypted, pass);
    expect(decrypted).toBe(text);
  });

  it('should produce garbled/mismatched output when decrypted with wrong password', () => {
    const text = 'Secret payload';
    const encrypted = fallbackEncrypt(text, 'correct-password');
    const decrypted = fallbackDecrypt(encrypted, 'wrong-password');
    expect(decrypted).not.toBe(text);
  });

  it('should throw error when ciphertext prefix is not "fallback"', () => {
    expect(() => fallbackDecrypt('v1:1234567890abcdef:1234567890abcdef', 'pass')).toThrow(
      'Formato de backup criptografado fallback inválido.'
    );
  });

  it('should throw error when ciphertext has wrong number of parts', () => {
    expect(() => fallbackDecrypt('fallback:saltonly', 'pass')).toThrow(
      'Formato de backup criptografado fallback inválido.'
    );
    expect(() => fallbackDecrypt('fallback', 'pass')).toThrow(
      'Formato de backup criptografado fallback inválido.'
    );
    expect(() => fallbackDecrypt('', 'pass')).toThrow(
      'Formato de backup criptografado fallback inválido.'
    );
    expect(() => fallbackDecrypt('fallback:salt:hex:extrapart', 'pass')).toThrow(
      'Formato de backup criptografado fallback inválido.'
    );
  });

  it('should work seamlessly when decryptBackup receives a legacy fallback: prefixed payload', async () => {
    const text = 'Backup data for legacy migration test';
    const pass = 'integration-pass';
    const fallbackCipher = fallbackEncrypt(text, pass);
    const result = await decryptBackup(fallbackCipher, pass);
    expect(result).toBe(text);
  });
});

describe('hexToBuf', () => {
  it('should convert a valid even-length lowercase hex string to Uint8Array', () => {
    const result = hexToBuf('48656c6c6f');
    expect(result).toBeInstanceOf(Uint8Array);
    expect(Array.from(result)).toEqual([0x48, 0x65, 0x6c, 0x6c, 0x6f]);
  });

  it('should convert an uppercase hex string correctly', () => {
    const result = hexToBuf('48656C6C6F');
    expect(result[2]).toBe(0x6c);
  });

  it('should return an empty Uint8Array for an empty string', () => {
    const result = hexToBuf('');
    expect(result).toBeInstanceOf(Uint8Array);
    expect(result.length).toBe(0);
  });

  it('should reject odd-length hex strings instead of silently truncating', () => {
    expect(() => hexToBuf('48656')).toThrow(/hexadecimal/i);
  });

  it('should reject non-hex characters instead of coercing NaN to 0', () => {
    expect(() => hexToBuf('48zz6c')).toThrow(/hexadecimal/i);
  });
});

describe('bufToHex & roundtrip', () => {
  it('should convert an ArrayBuffer to a lowercase hex string and roundtrip cleanly', () => {
    const bytes = new Uint8Array([0, 1, 15, 16, 127, 128, 254, 255]);
    const hex = bufToHex(bytes.buffer);
    expect(hex).toBe('00010f107f80feff');
    expect(Array.from(hexToBuf(hex))).toEqual(Array.from(bytes));
  });
});

describe('encryptBackup and decryptBackup (v2 AES-256-GCM / PBKDF2 600k)', () => {
  it('should encrypt using v2: format and decrypt with correct password', async () => {
    const data = JSON.stringify({ secret: 'my-sensitive-data' });
    const password = 'correct-password-123';

    const encrypted = await encryptBackup(data, password);
    expect(encrypted).toMatch(/^v2:[0-9a-f]+:[0-9a-f]+:[0-9a-f]+$/);
    expect(getBackupAlgorithmLabel(encrypted)).toContain('600k');

    const decrypted = await decryptBackup(encrypted, password);
    expect(decrypted).toBe(data);
  });

  it('should throw error when decrypting v2 payload with an incorrect password', async () => {
    const data = JSON.stringify({ secret: 'my-sensitive-data' });
    const encrypted = await encryptBackup(data, 'correct-password-123');
    await expect(decryptBackup(encrypted, 'wrong-password-456')).rejects.toThrow(
      'Senha de criptografia incorreta para o arquivo de backup.'
    );
  });

  it('should fail closed in encryptBackup when crypto.subtle is unavailable (no silent downgrade)', async () => {
    const originalCrypto = globalThis.crypto;
    try {
      Object.defineProperty(globalThis, 'crypto', {
        value: { getRandomValues: originalCrypto?.getRandomValues.bind(originalCrypto) },
        configurable: true,
        writable: true,
      });

      await expect(encryptBackup('secret-payload', 'password')).rejects.toThrow(/Web Crypto/i);
    } finally {
      Object.defineProperty(globalThis, 'crypto', {
        value: originalCrypto,
        configurable: true,
        writable: true,
      });
    }
  });

  it('should throw error for invalid signature prefix in decryptBackup', async () => {
    await expect(decryptBackup('invalidprefix:salt:iv:cipher', 'pass')).rejects.toThrow(
      'Assinatura do arquivo de backup criptografado incorreta ou inválida.'
    );
    await expect(decryptBackup('', 'pass')).rejects.toThrow(
      'Assinatura do arquivo de backup criptografado incorreta ou inválida.'
    );
    await expect(decryptBackup('v3:salt:iv:cipher', 'pass')).rejects.toThrow(
      'Assinatura do arquivo de backup criptografado incorreta ou inválida.'
    );
    await expect(decryptBackup('plain_unencrypted_text', 'pass')).rejects.toThrow(
      'Assinatura do arquivo de backup criptografado incorreta ou inválida.'
    );
  });

  it('should throw error when webCrypto.subtle is unsupported for v1/v2 payload in decryptBackup', async () => {
    const originalCrypto = globalThis.crypto;
    try {
      Object.defineProperty(globalThis, 'crypto', {
        value: { getRandomValues: originalCrypto?.getRandomValues.bind(originalCrypto) },
        configurable: true,
        writable: true,
      });

      await expect(decryptBackup('v1:0011:0011:0011', 'pass')).rejects.toThrow(
        'Seu navegador atual não suporta descriptografia padrão. Use chaves compatíveis.'
      );
      await expect(decryptBackup('v2:0011:0011:0011', 'pass')).rejects.toThrow(
        'Seu navegador atual não suporta descriptografia padrão. Use chaves compatíveis.'
      );
    } finally {
      Object.defineProperty(globalThis, 'crypto', {
        value: originalCrypto,
        configurable: true,
        writable: true,
      });
    }
  });

  it('should throw error for malformed v1/v2 ciphertext format', async () => {
    await expect(decryptBackup('v1:', 'pass')).rejects.toThrow(
      'Formato do arquivo de backup está incompatível ou corrompido.'
    );
    await expect(decryptBackup('v2:saltonly', 'pass')).rejects.toThrow(
      'Formato do arquivo de backup está incompatível ou corrompido.'
    );
    await expect(decryptBackup('v2:0011:0011', 'pass')).rejects.toThrow(
      'Formato do arquivo de backup está incompatível ou corrompido.'
    );
    await expect(decryptBackup('v2:0011:0011:0011:0011', 'pass')).rejects.toThrow(
      'Formato do arquivo de backup está incompatível ou corrompido.'
    );
  });
});
