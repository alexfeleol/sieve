import { describe, it, expect } from 'vitest';
import { resolveStealerFamily } from './stealerInference';

describe('stealerInference', () => {
  it('returns explicit stealerFamily when provided and meaningful', () => {
    expect(resolveStealerFamily({ stealerFamily: 'LummaC2' })).toBe('LummaC2');
  });

  it('infers known stealer families from source strings', () => {
    expect(resolveStealerFamily({ source: 'RedLine Stealer Logs 2025' })).toBe('RedLine');
    expect(resolveStealerFamily({ source: 'Raccoon Stealer dump' })).toBe('Raccoon');
    expect(resolveStealerFamily({ source: 'Vidar Stealer payload' })).toBe('Vidar');
    expect(resolveStealerFamily({ source: 'Upload Manual' })).toBe('');
  });

  it('handles repeated lookups consistently via memoization cache', () => {
    const first = resolveStealerFamily({ source: 'Lumma Stealer batch 1' });
    const second = resolveStealerFamily({ source: 'Lumma Stealer batch 1' });
    expect(first).toBe('Lumma');
    expect(second).toBe(first);
  });
});
