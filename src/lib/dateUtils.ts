/**
 * Normalizes dates from various formats (ISO, DD/MM/YYYY, YYYY-MM-DD, unix timestamp, etc.)
 * into a standard YYYY-MM-DD string.
 */
export function normalizeDate(raw: unknown): string {
  if (raw === null || raw === undefined) return '';
  let str = String(raw).trim();
  if (!str || str === '0' || str === '-' || str.toLowerCase() === 'null' || str.toLowerCase() === 'undefined') {
    return '';
  }

  // Remove surrounding quotes
  if ((str.startsWith('"') && str.endsWith('"')) || (str.startsWith("'") && str.endsWith("'"))) {
    str = str.slice(1, -1).trim();
  }

  // Check if it's a numeric unix timestamp (in seconds or milliseconds)
  if (/^\d{10,13}$/.test(str)) {
    const num = Number(str);
    const ms = str.length === 10 ? num * 1000 : num;
    const d = new Date(ms);
    if (!isNaN(d.getTime())) {
      return d.toISOString().split('T')[0];
    }
  }

  // Extract date portion before space or 'T'
  const datePortion = str.split(/[ T]/)[0].trim();

  // Pattern: DD/MM/YYYY or D/M/YYYY or YYYY/MM/DD
  if (datePortion.includes('/')) {
    const parts = datePortion.split('/');
    if (parts.length === 3) {
      if (parts[0].length === 4) {
        // YYYY/MM/DD
        const year = parts[0];
        const month = parts[1].padStart(2, '0');
        const day = parts[2].padStart(2, '0');
        return `${year}-${month}-${day}`;
      } else {
        // DD/MM/YYYY or DD/MM/YY
        const day = parts[0].padStart(2, '0');
        const month = parts[1].padStart(2, '0');
        let year = parts[2];
        if (year.length === 2) {
          year = Number(year) > 70 ? `19${year}` : `20${year}`;
        }
        if (year.length === 4) {
          return `${year}-${month}-${day}`;
        }
      }
    }
  }

  // Pattern: DD-MM-YYYY or YYYY-MM-DD
  if (datePortion.includes('-')) {
    const parts = datePortion.split('-');
    if (parts.length === 3) {
      if (parts[0].length === 4) {
        // YYYY-MM-DD
        const year = parts[0];
        const month = parts[1].padStart(2, '0');
        const day = parts[2].padStart(2, '0');
        return `${year}-${month}-${day}`;
      } else if (parts[2].length === 4) {
        // DD-MM-YYYY
        const day = parts[0].padStart(2, '0');
        const month = parts[1].padStart(2, '0');
        const year = parts[2];
        return `${year}-${month}-${day}`;
      }
    }
  }

  // Fallback: try Native Date.parse
  const parsed = Date.parse(str);
  if (!isNaN(parsed)) {
    return new Date(parsed).toISOString().split('T')[0];
  }

  return datePortion;
}
