// Comprehensive set of known second-level domain designations (ccSLDs) across global ccTLDs
const KNOWN_CCSLDS = new Set([
  "com", "co", "org", "net", "gov", "gob", "edu", "ac", "mil", "jus", "ind", "inf",
  "adm", "adv", "arq", "cnt", "eng", "med", "not", "odo", "pro", "psi", "rec", "srv",
  "tur", "tv", "etc", "radio", "g12", "leg", "def", "b", "nom", "me", "ltd", "plc",
  "sch", "ne", "or", "go", "asso", "tm", "agr", "am", "art", "bio", "cng", "eco",
  "emp", "fnd", "imb", "jor", "lel", "mat", "mus", "ntr", "ppg", "psc", "qsl", "slg",
  "taxi", "teo", "tmp", "trd", "vet", "vlog", "wiki", "zlg"
]);

/**
 * Extracts the authoritative base/root domain (eTLD+1) from a URL or email address.
 * Accurately treats subdomains (e.g. ww8.banksample.com.br, ww7.banksample.com.br, login.banksample.com)
 * as belonging to the same base domain (e.g. banksample.com.br, banksample.com).
 */
export function getBaseDomain(inputUrl: string, email?: string): string {
  let raw = "";

  if (inputUrl && inputUrl.trim() !== "") {
    raw = inputUrl.trim();
  } else if (email && email.trim() !== "" && email.includes("@")) {
    const atIdx = email.lastIndexOf("@");
    raw = email.slice(atIdx + 1).trim();
  }

  if (!raw) return "Não especificado";

  let s = raw.toLowerCase();

  // Strip protocol scheme (http://, https://, ftp://, etc.)
  const protoIdx = s.indexOf("://");
  if (protoIdx !== -1) {
    s = s.slice(protoIdx + 3);
  }

  // Strip path (/), query (?), and hash (#)
  for (const sep of ["/", "?", "#"]) {
    const idx = s.indexOf(sep);
    if (idx !== -1) {
      s = s.slice(0, idx);
    }
  }

  // Strip userinfo (user:pass@hostname)
  const atIdx = s.lastIndexOf("@");
  if (atIdx !== -1) {
    s = s.slice(atIdx + 1);
  }

  // Strip bracketed IPv6 address e.g. [::1]:8080
  if (s.startsWith("[")) {
    const closeBracket = s.indexOf("]");
    if (closeBracket !== -1) {
      return s.slice(1, closeBracket);
    }
  }

  // Strip port (:8080)
  const colonIdx = s.indexOf(":");
  if (colonIdx !== -1) {
    s = s.slice(0, colonIdx);
  }

  // Clean edge dots
  s = s.trim().replace(/^\.+|\.+$/g, "");
  if (!s) return "Não especificado";

  // Check IPv4 address format
  if (/^(\d{1,3}\.){3}\d{1,3}$/.test(s)) {
    return s;
  }

  // Split into domain labels
  const parts = s.split(".").filter(Boolean);
  if (parts.length === 0) return "Não especificado";
  if (parts.length <= 2) return parts.join(".");

  const last = parts[parts.length - 1];
  const secondLast = parts[parts.length - 2];

  // If last label is a 2-letter ccTLD (e.g. .br, .uk, .au, .ar, .mx) and secondLast is a known ccSLD
  // (e.g. com.br, org.uk, net.au, jus.br, ind.br, gov.br, co.uk, etc.) or short organizational suffix:
  if (last.length === 2 && (KNOWN_CCSLDS.has(secondLast) || (secondLast.length <= 3 && parts.length >= 3))) {
    return parts.slice(-3).join(".");
  }

  // Standard gTLD (e.g. .com, .org, .net, .io, .tech, etc.) -> return domain.tld (eTLD+1)
  return parts.slice(-2).join(".");
}
