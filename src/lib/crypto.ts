// Precomputed byte-to-hex lookup table for high-throughput serialization
const BYTE_TO_HEX: string[] = [];
for (let i = 0; i < 256; i++) {
  BYTE_TO_HEX[i] = (i < 16 ? '0' : '') + i.toString(16);
}

const VALID_HEX_REGEX = /^[0-9a-fA-F]*$/;

export const PBKDF2_ITERATIONS_V1 = 60_000;
export const PBKDF2_ITERATIONS_V2 = 600_000;

// High-speed converter from ArrayBuffer to Hex without massive Array allocation
export function bufToHex(buffer: ArrayBuffer): string {
  const bytes = new Uint8Array(buffer);
  const len = bytes.length;
  if (len === 0) return '';
  const CHUNK_SIZE = 65536;
  const chunks: string[] = [];
  for (let i = 0; i < len; i += CHUNK_SIZE) {
    const end = Math.min(i + CHUNK_SIZE, len);
    let sub = '';
    for (let j = i; j < end; j++) {
      sub += BYTE_TO_HEX[bytes[j]];
    }
    chunks.push(sub);
  }
  return chunks.join('');
}

export function hexToBuf(hexString: string): Uint8Array {
  if (typeof hexString !== 'string') {
    throw new Error('String hexadecimal inválida.');
  }
  if (hexString.length === 0) {
    return new Uint8Array(0);
  }
  if (hexString.length % 2 !== 0 || !VALID_HEX_REGEX.test(hexString)) {
    throw new Error('Formato hexadecimal inválido ou corrompido.');
  }
  const len = hexString.length / 2;
  const bytes = new Uint8Array(len);
  for (let i = 0; i < len; i++) {
    bytes[i] = parseInt(hexString.substring(i * 2, i * 2 + 2), 16);
  }
  return bytes;
}

// Legacy fallback cipher retained strictly for decrypting old `fallback:` backups.
// New backups NEVER downgrade to this cipher.
function applyFallbackCipher(inputBytes: Uint8Array, pass: string, salt: string): Uint8Array {
  let hashKey = 0;
  const fullPass = pass + salt;
  for (let i = 0; i < fullPass.length; i++) {
    hashKey = (hashKey * 31 + fullPass.charCodeAt(i)) & 0xffffffff;
  }

  const result = new Uint8Array(inputBytes.length);
  let state = hashKey;
  for (let i = 0; i < inputBytes.length; i++) {
    state = (state * 1664525 + 1013904223) & 0xffffffff;
    const keystreamByte = (state >> 16) & 0xff;
    result[i] = inputBytes[i] ^ keystreamByte;
  }

  return result;
}

/**
 * @deprecated Retained only for legacy test compatibility. `encryptBackup` no longer uses fallback encryption.
 */
export function fallbackEncrypt(text: string, pass: string): string {
  const textBytes = new TextEncoder().encode(text);

  if (typeof crypto === 'undefined' || typeof crypto.getRandomValues !== 'function') {
    throw new Error(
      'Criptografia não suportada neste ambiente: Web Cryptography API (crypto.getRandomValues) é necessária para operação segura.'
    );
  }
  const saltBytes = new Uint8Array(8);
  crypto.getRandomValues(saltBytes);
  const salt = bufToHex(saltBytes.buffer);

  const result = applyFallbackCipher(textBytes, pass, salt);
  const hexCipher = bufToHex(result.buffer);
  return `fallback:${salt}:${hexCipher}`;
}

export function fallbackDecrypt(cipherText: string, pass: string): string {
  const parts = cipherText.split(':');
  if (parts.length !== 3 || parts[0] !== 'fallback') {
    throw new Error('Formato de backup criptografado fallback inválido.');
  }

  const [, salt, hexCipher] = parts;
  const cipherBytes = hexToBuf(hexCipher);

  const result = applyFallbackCipher(cipherBytes, pass, salt);
  return new TextDecoder().decode(result);
}

function getWebCrypto(): Crypto | undefined {
  if (typeof window !== 'undefined' && window.crypto) {
    return window.crypto;
  }
  if (typeof crypto !== 'undefined') {
    return crypto as unknown as Crypto;
  }
  return undefined;
}

async function deriveAesGcmKey(
  webCrypto: Crypto,
  pass: string,
  salt: Uint8Array,
  usage: KeyUsage,
  iterations: number
): Promise<CryptoKey> {
  const enc = new TextEncoder();
  const baseKey = await webCrypto.subtle.importKey(
    'raw',
    enc.encode(pass),
    { name: 'PBKDF2' },
    false,
    ['deriveKey']
  );

  return webCrypto.subtle.deriveKey(
    {
      name: 'PBKDF2',
      salt: salt as BufferSource,
      iterations,
      hash: 'SHA-256',
    },
    baseKey,
    { name: 'AES-GCM', length: 256 },
    false,
    [usage]
  );
}

/**
 * Encrypts a backup payload using AES-256-GCM with PBKDF2-HMAC-SHA256 (600,000 iterations, format `v2:`).
 * Fails closed if Web Crypto API (`crypto.subtle`) is unavailable rather than downgrading to an insecure cipher.
 */
export async function encryptBackup(text: string, pass: string): Promise<string> {
  const webCrypto = getWebCrypto();
  if (!webCrypto || !webCrypto.subtle) {
    throw new Error(
      'Criptografia forte indisponível neste navegador/contexto (requer HTTPS ou localhost com Web Crypto API / AES-GCM). Backup bloqueado para evitar downgrade inseguro.'
    );
  }

  const enc = new TextEncoder();
  const salt = webCrypto.getRandomValues(new Uint8Array(16));
  const iv = webCrypto.getRandomValues(new Uint8Array(12));

  const key = await deriveAesGcmKey(webCrypto, pass, salt, 'encrypt', PBKDF2_ITERATIONS_V2);

  const encrypted = await webCrypto.subtle.encrypt(
    {
      name: 'AES-GCM',
      iv: iv as BufferSource,
    },
    key,
    enc.encode(text)
  );

  const saltHex = bufToHex(salt.buffer);
  const ivHex = bufToHex(iv.buffer);
  const cipherHex = bufToHex(encrypted);

  return `v2:${saltHex}:${ivHex}:${cipherHex}`;
}

export async function decryptBackup(cipherText: string, pass: string): Promise<string> {
  if (cipherText.startsWith('fallback:')) {
    console.warn('[Sieve Crypto] Descriptografando backup legado no formato fallback (inseguro). Recomenda-se reexportar em v2 (AES-256-GCM).');
    return fallbackDecrypt(cipherText, pass);
  }

  const isV2 = cipherText.startsWith('v2:');
  const isV1 = cipherText.startsWith('v1:');

  if (!isV1 && !isV2) {
    throw new Error('Assinatura do arquivo de backup criptografado incorreta ou inválida.');
  }

  const webCrypto = getWebCrypto();
  if (!webCrypto || !webCrypto.subtle) {
    throw new Error('Seu navegador atual não suporta descriptografia padrão. Use chaves compatíveis.');
  }

  const parts = cipherText.split(':');
  if (parts.length !== 4) {
    throw new Error('Formato do arquivo de backup está incompatível ou corrompido.');
  }

  const [, saltHex, ivHex, cipherHex] = parts;
  let salt: Uint8Array;
  let iv: Uint8Array;
  let cipherBytes: Uint8Array;
  try {
    salt = hexToBuf(saltHex);
    iv = hexToBuf(ivHex);
    cipherBytes = hexToBuf(cipherHex);
  } catch {
    throw new Error('Formato do arquivo de backup está incompatível ou corrompido.');
  }

  if (salt.length === 0 || iv.length === 0 || cipherBytes.length === 0) {
    throw new Error('Formato do arquivo de backup está incompatível ou corrompido.');
  }

  const iterations = isV2 ? PBKDF2_ITERATIONS_V2 : PBKDF2_ITERATIONS_V1;
  const key = await deriveAesGcmKey(webCrypto, pass, salt, 'decrypt', iterations);

  try {
    const decrypted = await webCrypto.subtle.decrypt(
      {
        name: 'AES-GCM',
        iv: iv as BufferSource,
      },
      key,
      cipherBytes as BufferSource
    );
    return new TextDecoder().decode(decrypted);
  } catch {
    throw new Error('Senha de criptografia incorreta para o arquivo de backup.');
  }
}

export function getBackupAlgorithmLabel(encryptedPayload: string): string {
  if (encryptedPayload.startsWith('v2:')) {
    return 'AES-256-GCM (PBKDF2 600k)';
  }
  if (encryptedPayload.startsWith('v1:')) {
    return 'AES-256-GCM (PBKDF2 60k)';
  }
  return 'Desconhecido';
}
