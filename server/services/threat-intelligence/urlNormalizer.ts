export interface NormalizedUrl {
  original: string;
  normalized: string;
  hostname: string;
  subdomain: string;
  rootDomain: string;
  tld: string;
  protocol: string;
  path: string;
  isTwoPartVn: boolean;
  isMultiPartTld: boolean;
  isHomographSuspicious: boolean;
  decodedUrl: string;
}

const MULTI_PART_TLDS = new Set([
  'co.uk', 'org.uk', 'ac.uk', 'gov.uk', 'edu.uk', 'ltd.uk', 'plc.uk', 'net.uk', 'sch.uk',
  'co.au', 'com.au', 'org.au', 'edu.au', 'gov.au', 'net.au', 'asn.au',
  'co.nz', 'org.nz', 'edu.nz', 'govt.nz', 'net.nz',
  'co.za', 'org.za', 'edu.za', 'gov.za', 'net.za',
  'co.in', 'org.in', 'edu.in', 'gov.in', 'net.in', 'ac.in',
  'com.sg', 'org.sg', 'edu.sg', 'gov.sg', 'net.sg',
  'com.hk', 'org.hk', 'edu.hk', 'gov.hk', 'net.hk',
  'com.jp', 'co.jp', 'org.jp', 'or.jp', 'ne.jp', 'go.jp', 'ac.jp', 'ed.jp',
  'com.br', 'org.br', 'edu.br', 'gov.br', 'net.br',
  'com.mx', 'org.mx', 'edu.mx', 'gob.mx', 'net.mx',
  'com.fr', 'org.fr', 'edu.fr', 'gouv.fr', 'net.fr',
  'com.de', 'org.de', 'edu.de', 'net.de',
  'com.es', 'org.es', 'edu.es', 'gob.es', 'net.es',
  'com.it', 'org.it', 'edu.it', 'gov.it', 'net.it',
  'com.tr', 'org.tr', 'edu.tr', 'gov.tr', 'net.tr',
  'com.ph', 'org.ph', 'edu.ph', 'gov.ph', 'net.ph',
  'com.id', 'co.id', 'org.id', 'edu.id', 'go.id', 'net.id',
  'com.my', 'org.my', 'edu.my', 'gov.my', 'net.my',
  'com.th', 'org.th', 'edu.th', 'go.th', 'net.th',
  'com.vn', 'gov.vn', 'edu.vn', 'org.vn', 'net.vn', 'ac.vn',
  'co.kr', 'or.kr', 'ne.kr', 'go.kr', 'ac.kr',
  'com.tw', 'org.tw', 'edu.tw', 'gov.tw', 'net.tw',
  'com.ua', 'org.ua', 'edu.ua', 'gov.ua', 'net.ua',
  'co.il', 'org.il', 'edu.il', 'gov.il', 'net.il',
]);

function hasMixedScripts(hostname: string): boolean {
  let hasLatin = false;
  let hasCyrillic = false;
  let hasGreek = false;
  for (const ch of hostname) {
    const code = ch.codePointAt(0);
    if (code === undefined) continue;
    if (code >= 0x0041 && code <= 0x007A) { hasLatin = true; }
    else if (code >= 0x0400 && code <= 0x04FF) { hasCyrillic = true; }
    else if (code >= 0x0370 && code <= 0x03FF) { hasGreek = true; }
    if ((hasLatin && hasCyrillic) || (hasLatin && hasGreek) || (hasCyrillic && hasGreek)) {
      return true;
    }
  }
  return false;
}

/**
 * Extracts the raw hostname from a URL string BEFORE the WHATWG URL parser
 * applies IDNA/Punycode conversion. This is required for homograph detection,
 * because `new URL()` converts non-ASCII hosts to `xn--` (pure ASCII),
 * which would make mixed-script detection impossible on the parsed hostname.
 */
function extractRawHostname(url: string): string {
  let rest = url.trim();
  // Strip protocol
  const protoMatch = rest.match(/^[a-z][a-z0-9+.-]*:\/\//i);
  if (protoMatch) rest = rest.slice(protoMatch[0].length);
  // Strip credentials (user:pass@host)
  const atIdx = rest.indexOf('@');
  if (atIdx >= 0) rest = rest.slice(atIdx + 1);
  // Take up to first / ? # (path/query/fragment)
  const endIdx = rest.search(/[/?#]/);
  if (endIdx >= 0) rest = rest.slice(0, endIdx);
  // Strip port
  const portIdx = rest.indexOf(':');
  if (portIdx >= 0) rest = rest.slice(0, portIdx);
  return rest.toLowerCase();
}

export function normalizeUrl(rawInput: string): NormalizedUrl {
  const trimmed = rawInput.trim();
  const hasExplicitProtocol = /^https?:\/\//i.test(trimmed);
  const candidate = hasExplicitProtocol ? trimmed : `https://${trimmed}`;

  // Percent-decode before parsing to prevent encoded URL bypass
  let decodedCandidate: string;
  try {
    decodedCandidate = decodeURIComponent(candidate);
  } catch {
    decodedCandidate = candidate;
  }

  let parsed: URL | null = null;
  try {
    parsed = new URL(decodedCandidate);
  } catch {
    parsed = null;
  }

  if (!parsed || !parsed.hostname || !parsed.hostname.includes('.')) {
    // Safely extract protocol without re-parsing (candidate may be invalid, e.g. "https://").
    const protoMatch = hasExplicitProtocol ? candidate.match(/^(https?):\/\//i) : null;
    return {
      original: rawInput,
      normalized: candidate,
      hostname: '',
      subdomain: '',
      rootDomain: '',
      tld: '',
      protocol: protoMatch ? protoMatch[1].toLowerCase() : 'unspecified',
      path: '',
      isTwoPartVn: false,
      isMultiPartTld: false,
      isHomographSuspicious: false,
      decodedUrl: decodedCandidate,
    };
  }

  const hostname = parsed.hostname.toLowerCase();
  const protocol = hasExplicitProtocol ? parsed.protocol.replace(':', '') : 'unspecified';
  const parts = hostname.split('.').filter(Boolean);

  // Check for multi-part TLD (e.g. .co.uk) -> root domain is 3 parts
  const lastTwo = parts.length >= 2 ? parts.slice(-2).join('.') : '';
  const isMultiPartTld = MULTI_PART_TLDS.has(lastTwo);
  const isTwoPartVn =
    parts.length >= 3 &&
    parts[parts.length - 1] === 'vn' &&
    ['com', 'gov', 'edu', 'org', 'net', 'ac'].includes(parts[parts.length - 2]);

  const rootDomain = isMultiPartTld
    ? parts.slice(-3).join('.')
    : isTwoPartVn
      ? parts.slice(-3).join('.')
      : parts.slice(-2).join('.');
  const subdomain = isMultiPartTld
    ? parts.slice(0, -3).join('.')
    : isTwoPartVn
      ? parts.slice(0, -3).join('.')
      : parts.slice(0, -2).join('.');
  const tld = parts[parts.length - 1] || '';

  const isHomographSuspicious = hasMixedScripts(extractRawHostname(decodedCandidate));

  return {
    original: rawInput,
    normalized: parsed.toString(),
    hostname,
    subdomain,
    rootDomain,
    tld,
    protocol,
    path: parsed.pathname || '/',
    isTwoPartVn,
    isMultiPartTld,
    isHomographSuspicious,
    decodedUrl: decodedCandidate,
  };
}

export function isSuspiciousTld(tld: string): boolean {
  const SUSPICIOUS_TLDS = new Set([
    'xyz', 'top', 'click', 'tk', 'ml', 'ga', 'cf', 'gq', 'icu', 'vip', 'club',
    'work', 'loan', 'cam', 'buzz', 'rest', 'surf', 'monster', 'shop', 'online', 'site',
  ]);
  return SUSPICIOUS_TLDS.has(tld);
}

export function isUrlShortener(rootDomain: string): boolean {
  const URL_SHORTENERS = new Set([
    'bit.ly', 'tinyurl.com', 't.co', 'cutt.ly', 'shorturl.at', 'rb.gy',
    'is.gd', 'ow.ly', 'goo.gl', 's.id', 'rebrand.ly',
  ]);
  return URL_SHORTENERS.has(rootDomain);
}

export function stripTrackingParams(url: string): string {
  try {
    const parsed = new URL(url);
    const trackingParams = new Set([
      'utm_source', 'utm_medium', 'utm_campaign', 'utm_term', 'utm_content',
      'fbclid', 'gclid', 'ref', 'source', 'medium', 'campaign',
    ]);
    parsed.searchParams.forEach((_, key) => {
      if (trackingParams.has(key)) parsed.searchParams.delete(key);
    });
    return parsed.toString();
  } catch {
    return url;
  }
}
