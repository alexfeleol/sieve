/**
 * Threat Intelligence & CTI Helper: Infostealer Family Resolution & Extraction
 * Identifies and normalizes infostealer malware family names from dedicated
 * fields (stealerFamily) or extracts them automatically from breach source logs.
 */

export const KNOWN_STEALER_PATTERNS: Array<{ name: string; pattern: RegExp }> = [
  { name: 'RedLine', pattern: /\bredline(?:\s+stealer)?\b/i },
  { name: 'Lumma', pattern: /\blumma(?:c2)?(?:\s+stealer)?\b/i },
  { name: 'Vidar', pattern: /\bvidar(?:\s+stealer)?\b/i },
  { name: 'Raccoon', pattern: /\bracc?oon(?:\s+stealer)?\b/i },
  { name: 'Stealc', pattern: /\bstealc(?:\s+stealer)?\b/i },
  { name: 'RisePro', pattern: /\brisepro(?:\s+stealer)?\b/i },
  { name: 'Rhadamanthys', pattern: /\brhadamanthys(?:\s+stealer)?\b/i },
  { name: 'Meduza', pattern: /\bmeduza(?:\s+stealer)?\b/i },
  { name: 'WhiteSnake', pattern: /\bwhitesnake(?:\s+stealer)?\b/i },
  { name: 'Mars', pattern: /\bmars\s+stealer\b/i },
  { name: 'Taurus', pattern: /\btaurus(?:\s+stealer)?\b/i },
  { name: 'Aurora', pattern: /\baurora(?:\s+stealer)?\b/i },
  { name: 'Agent Tesla', pattern: /\bagent\s*tesla\b/i },
  { name: 'CryptBot', pattern: /\bcryptbot\b/i },
  { name: 'Titan', pattern: /\btitan\s+stealer\b/i },
  { name: 'Ducktail', pattern: /\bducktail\b/i },
  { name: 'Eternity', pattern: /\beternity(?:\s+stealer)?\b/i },
  { name: 'Predator', pattern: /\bpredator\s+stealer\b/i },
  { name: 'BlackGuard', pattern: /\bblackguard\b/i },
  { name: 'RecordBreaker', pattern: /\brecordbreaker\b/i },
  { name: 'Mystic', pattern: /\bmystic\s+stealer\b/i },
  { name: 'DarkCloud', pattern: /\bdarkcloud\b/i },
  { name: 'StormKitty', pattern: /\bstormkitty\b/i },
  { name: 'ViperSoftX', pattern: /\bvipersoftx\b/i },
];

const MAX_SOURCE_CACHE_SIZE = 1000;
const sourceStealerCache = new Map<string, string>();
const GENERIC_IGNORED_PREFIXES = new Set(['o', 'um', 'the', 'a', 'an', 'info', 'malware', 'generic']);

function inferFromSource(src: string): string {
  const cached = sourceStealerCache.get(src);
  if (cached !== undefined) {
    return cached;
  }

  let resolved = '';

  // 1. Match known infostealer signatures
  for (const { name, pattern } of KNOWN_STEALER_PATTERNS) {
    if (pattern.test(src)) {
      resolved = name;
      break;
    }
  }

  // 2. Generic fallback for "... Stealer" patterns (e.g. "Amadey Stealer")
  if (!resolved) {
    const genericMatch = src.match(/([a-zA-Z0-9_-]+)\s+stealer/i);
    if (genericMatch && genericMatch[1]) {
      const raw = genericMatch[1].trim();
      if (!GENERIC_IGNORED_PREFIXES.has(raw.toLowerCase())) {
        resolved = raw.charAt(0).toUpperCase() + raw.slice(1);
      }
    }
  }

  if (sourceStealerCache.size >= MAX_SOURCE_CACHE_SIZE) {
    const oldestKey = sourceStealerCache.keys().next().value;
    if (oldestKey !== undefined) {
      sourceStealerCache.delete(oldestKey);
    }
  }
  sourceStealerCache.set(src, resolved);
  return resolved;
}

/**
 * Resolves the infostealer family for a credential.
 * If stealerFamily is already populated, returns it.
 * If not, attempts to infer it from the leak source (e.g., "RedLine Stealer" -> "RedLine").
 */
export function resolveStealerFamily(cred: { stealerFamily?: string | null; source?: string | null }): string {
  const explicit = (cred.stealerFamily || '').trim();
  if (explicit && explicit !== 'Desconhecido' && explicit !== 'Nenhum' && explicit !== '-') {
    return explicit;
  }

  const src = (cred.source || '').trim();
  if (!src) return '';

  return inferFromSource(src);
}
