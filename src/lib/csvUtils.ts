/**
 * Escapes a CSV cell value and neutralizes spreadsheet Formula Injection (CWE-1236).
 * Prefixes any value whose raw or leading-whitespace-trimmed text starts with
 * '=', '+', '-', '@', '\t', or '\r' with a single quote so Excel / LibreOffice
 * treat the cell strictly as literal text.
 */
const FORMULA_PREFIX_REGEX = /^[=+\-@\t\r]/;

export function escapeCsvValue(val: unknown): string {
  if (val === null || val === undefined) return '""';
  let str = String(val);
  if (FORMULA_PREFIX_REGEX.test(str) || FORMULA_PREFIX_REGEX.test(str.trimStart())) {
    str = `'${str}`;
  }
  return `"${str.replace(/"/g, '""')}"`;
}

/**
 * Shared identity key helper so frequency counting and row lookup stay aligned.
 */
export function getCredentialIdentityKey(cred: { username?: string; email?: string }): string {
  const username = (cred.username || '').trim();
  if (username && username !== '-' && username !== 'unknown') {
    return username;
  }
  return (cred.email || username || '').trim();
}
