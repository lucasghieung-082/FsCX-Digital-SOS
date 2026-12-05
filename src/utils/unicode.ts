// Browser-safe Unicode / Punycode helpers (RFC 3492 decode + script detection).
// Used by the URL risk engine to distinguish legitimate IDN domains from
// homograph/confusable spoofs without importing Node's `url` module.

/** Latin / Cyrillic / Greek mixed-script detection (classic homograph signal). */
export function hasMixedScripts(host: string): boolean {
  let hasLatin = false;
  let hasCyrillic = false;
  let hasGreek = false;
  for (const ch of host) {
    const code = ch.codePointAt(0);
    if (code === undefined) continue;
    if (code >= 0x0041 && code <= 0x007a) hasLatin = true;
    else if (code >= 0x0400 && code <= 0x04ff) hasCyrillic = true;
    else if (code >= 0x0370 && code <= 0x03ff) hasGreek = true;
    if ((hasLatin && hasCyrillic) || (hasLatin && hasGreek) || (hasCyrillic && hasGreek)) {
      return true;
    }
  }
  return false;
}

function decodeDigit(cp: number): number {
  if (cp >= 0x30 && cp <= 0x39) return cp - 0x30 + 26; // '0'-'9' -> 26..35
  if (cp >= 0x41 && cp <= 0x5a) return cp - 0x41; // 'A'-'Z' -> 0..25
  if (cp >= 0x61 && cp <= 0x7a) return cp - 0x61; // 'a'-'z' -> 0..25
  return -1;
}

/** Decode a single punycode payload (the part after `xn--`). Returns null if invalid. */
export function punycodeDecode(encoded: string): string | null {
  const base = 36;
  const tMin = 1;
  const tMax = 26;
  const skew = 38;
  const damp = 700;
  const initialBias = 72;
  const initialN = 128;

  const cps: number[] = [];
  let basic = encoded.lastIndexOf('-');
  if (basic < 0) basic = 0;
  for (let j = 0; j < basic; j++) {
    const c = encoded.charCodeAt(j);
    if (c >= 0x80) return null;
    cps.push(c);
  }
  let idx = basic > 0 ? basic + 1 : 0;
  let n = initialN;
  let i = 0;
  let bias = initialBias;

  const adapt = (delta: number, numPoints: number, firstTime: boolean): number => {
    let d = firstTime ? Math.floor(damp / 2) : Math.floor(delta / damp);
    d += Math.floor(d / numPoints);
    let k = 0;
    while (d > (base - tMin) * tMax) {
      d = Math.floor(d / (base - tMin));
      k += base;
    }
    return k + Math.floor(((base - tMin + 1) * d) / (d + skew));
  };

  while (idx < encoded.length) {
    const oldi = i;
    let w = 1;
    for (let k = base; ; k += base) {
      if (idx >= encoded.length) return null;
      const digit = decodeDigit(encoded.charCodeAt(idx++));
      if (digit < 0) return null;
      i += digit * w;
      const t = k <= bias ? tMin : k >= bias + tMax ? tMax : k - bias;
      if (digit < t) break;
      w *= base - t;
    }
    const outLen = cps.length + 1;
    bias = adapt(i - oldi, outLen, oldi === 0);
    n += Math.floor(i / outLen);
    i = i % outLen;
    if (n > 0x10ffff) return null;
    cps.splice(i, 0, n);
    i++;
  }
  return String.fromCodePoint(...cps);
}

export interface DecodedHostname {
  unicode: string;
  hasPunycode: boolean;
  invalidPunycode: boolean;
}

/** Decode every `xn--` label of a hostname to Unicode. */
export function decodeHostname(host: string): DecodedHostname {
  const labels = host.toLowerCase().split('.');
  let hasPunycode = false;
  let invalidPunycode = false;
  const out = labels.map((label) => {
    if (label.startsWith('xn--')) {
      hasPunycode = true;
      const decoded = punycodeDecode(label.slice(4));
      if (decoded === null || decoded.length === 0) {
        invalidPunycode = true;
        return label;
      }
      return decoded;
    }
    return label;
  });
  return { unicode: out.join('.'), hasPunycode, invalidPunycode };
}