/**
 * Normalizes user input or CSV values into standard internal/external context values:
 * - 'internal': "sim", "s", "1", "true", "interno", "interna", "corp", "corporativo", "int", etc.
 * - 'external': "externo", "externa", "external", "ext", "nao", "não", "0", "false", "n", etc.
 * - '': when empty, undefined or unclassified.
 */

const INTERNAL_EXACT = new Set([
  'internal',
  'interno',
  'interna',
  'corp',
  'corporativo',
  'corporativa',
  'int',
  'sim',
  's',
  '1',
  'true',
  'yes',
  'y',
  'inside',
  'lan',
  'onprem',
  'on-prem',
  'on-premise',
]);

const EXTERNAL_EXACT = new Set([
  'external',
  'externo',
  'externa',
  'ext',
  'nao',
  'n',
  '0',
  'false',
  'no',
  'out',
  'wan',
  'internet',
  'public',
  'publico',
  'publica',
]);

export function normalizeContext(val: unknown): 'internal' | 'external' | '' {
  if (val === undefined || val === null) return '';

  if (typeof val === 'boolean') {
    return val ? 'internal' : 'external';
  }

  if (typeof val === 'number') {
    if (val === 1) return 'internal';
    if (val === 0) return 'external';
  }

  const str = String(val)
    .trim()
    .toLowerCase()
    .normalize('NFD')
    .replace(/[\u0300-\u036f]/g, ''); // strip accents: "não" -> "nao"

  if (!str || str === '-' || str === 'null' || str === 'undefined' || str === 'indefinido' || str === 'none') {
    return '';
  }

  if (INTERNAL_EXACT.has(str)) return 'internal';
  if (EXTERNAL_EXACT.has(str)) return 'external';

  // Substring / compound phrase checks (e.g., "rede interna", "acesso externo", "contexto corporativo")
  if (str.includes('intern') || str.includes('corporativ') || str.includes('on-prem') || str.includes('onprem')) {
    return 'internal';
  }
  if (str.includes('extern') || str.includes('public')) {
    return 'external';
  }

  return '';
}
