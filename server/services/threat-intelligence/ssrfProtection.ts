import { URL } from 'url';

// Cloud metadata endpoints that must never be reachable
const CLOUD_METADATA_IPS = new Set([
  '169.254.169.254', // AWS, Azure, GCP metadata
  '169.254.169.253', // AWS metadata secondary
]);

// Private IPv4 ranges (RFC 1918 + loopback + link-local)
const PRIVATE_IPV4_RANGES = [
  { start: 0x0a000000, end: 0x0affffff, label: '10.0.0.0/8 (Class A private)' },
  { start: 0x7f000000, end: 0x7fffffff, label: '127.0.0.0/8 (loopback)' },
  { start: 0xac100000, end: 0xac1fffff, label: '172.16.0.0/12 (Class B private)' },
  { start: 0xc0a80000, end: 0xc0a8ffff, label: '192.168.0.0/16 (Class C private)' },
  { start: 0xa9fe0000, end: 0xa9feffff, label: '169.254.0.0/16 (link-local)' },
  { start: 0x00000000, end: 0x00ffffff, label: '0.0.0.0/8 (current network)' },
  { start: 0xe0000000, end: 0xefffffff, label: '224.0.0.0/4 (multicast)' },
  { start: 0xf0000000, end: 0xffffffff, label: '240.0.0.0/4 (reserved)' },
];

// IPv6 private ranges
const PRIVATE_IPV6_PREFIXES = [
  '::1',                    // loopback
  'fc00:',                  // unique local (fc00::/7)
  'fd00:',                  // unique local (fd00::/7)
  'fe80:',                  // link-local (fe80::/10)
  'fec0:',                  // site-local (deprecated)
  'ff00:',                  // multicast
  '::ffff:',                // IPv4-mapped IPv6
  '64:ff9b::',              // IPv4/IPv6 translation
  '100::',                  // discard prefix
  '2001:db8:',              // documentation
  '2001:10::',              // deprecated
  '2001:20::',              // deprecated
];

export function ipv4ToNumber(ip: string): number | null {
  const parts = ip.split('.');
  if (parts.length !== 4) return null;
  let num = 0;
  for (const part of parts) {
    const val = Number(part);
    if (!Number.isInteger(val) || val < 0 || val > 255) return null;
    // Reject leading zeros (octal interpretation) - "010" should not be 8
    if (part.length > 1 && part.startsWith('0')) return null;
    num = (num << 8) | val;
  }
  return num >>> 0;
}

export function parseUnusualIpRepresentations(hostname: string): string | null {
  const lower = hostname.toLowerCase();

  // Hexadecimal IPv4: 0xC0A80101 or 0Xc0a80101
  const hexMatch = lower.match(/^0x([0-9a-fA-F]{8})$/);
  if (hexMatch) {
    const num = parseInt(hexMatch[1], 16);
    return `${(num >>> 24) & 0xff}.${(num >>> 16) & 0xff}.${(num >>> 8) & 0xff}.${num & 0xff}`;
  }

  // Decimal IPv4: 3232235777 (for 192.168.1.1)
  const decimalMatch = lower.match(/^(\d{9,10})$/);
  if (decimalMatch) {
    const num = parseInt(decimalMatch[1], 10);
    if (num >= 0 && num <= 0xffffffff) {
      return `${(num >>> 24) & 0xff}.${(num >>> 16) & 0xff}.${(num >>> 8) & 0xff}.${num & 0xff}`;
    }
  }

  // Octal IPv4: 0300.0250.0001.0001 or 0300025000010001
  // Reject any octal-looking IP parts in standard dotted notation
  const octalMatch = hostname.match(/^0[0-7]+(\.0[0-7]+){3}$/);
  if (octalMatch) {
    // Convert octal to decimal
    const parts = hostname.split('.');
    try {
      const decParts = parts.map(p => parseInt(p, 8));
      if (decParts.every(v => v >= 0 && v <= 255)) {
        return decParts.join('.');
      }
    } catch {
      return null;
    }
  }

  return null;
}

function isIpv4Private(ipNum: number): boolean {
  if (CLOUD_METADATA_IPS.has(ipv4NumberToString(ipNum))) {
    return true;
  }
  return PRIVATE_IPV4_RANGES.some((r) => ipNum >= r.start && ipNum <= r.end);
}

function ipv4NumberToString(num: number): string {
  return `${(num >>> 24) & 0xff}.${(num >>> 16) & 0xff}.${(num >>> 8) & 0xff}.${num & 0xff}`;
}

function isIpv6Private(ipv6: string): boolean {
  const lower = ipv6.toLowerCase();
  return PRIVATE_IPV6_PREFIXES.some((prefix) => lower.startsWith(prefix));
}

/**
 * Validates a URL against SSRF attacks.
 * Checks:
 * - Protocol must be http or https
 * - Hostname must not be a private/loopback IP (including unusual representations)
 * - IPv4-mapped IPv6 is blocked
 * - Cloud metadata IPs are blocked
 * - Localhost aliases are blocked
 * Returns { valid: true } or { valid: false, error }
 */
export function validateUrlForSsrf(url: string): { valid: boolean; error?: string } {
  if (!url || !url.trim()) {
    return { valid: false, error: 'URL không được để trống.' };
  }
  if (url.length > 2048) {
    return { valid: false, error: 'URL quá dài (tối đa 2048 ký tự).' };
  }

  let parsed: URL;
  try {
    parsed = new URL(url.trim());
  } catch {
    return { valid: false, error: 'Định dạng URL không hợp lệ.' };
  }

  // Block non-HTTP(S) protocols
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return { valid: false, error: 'Chỉ hỗ trợ URL http hoặc https.' };
  }

  const hostname = parsed.hostname.toLowerCase().replace(/[\[\]]/g, '');

  // Check for unusual IP representations first
  const unusualIp = parseUnusualIpRepresentations(hostname);
  if (unusualIp) {
    const ipNum = ipv4ToNumber(unusualIp);
    if (ipNum !== null && (isIpv4Private(ipNum) || CLOUD_METADATA_IPS.has(unusualIp))) {
      return { valid: false, error: 'Không được tra cứu địa chỉ IP nội bộ/localhost.' };
    }
  }

  // Check if hostname is a literal IPv4 address
  const ipNum = ipv4ToNumber(hostname);
  if (ipNum !== null) {
    if (isIpv4Private(ipNum)) {
      return { valid: false, error: 'Không được tra cứu địa chỉ IP nội bộ/localhost.' };
    }
    return { valid: true };
  }

  // Reject dotted-decimal IPv4 that failed parsing (e.g. leading zeros like 010.0.0.1)
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(hostname)) {
    return { valid: false, error: 'Định dạng địa chỉ IPv4 không hợp lệ.' };
  }

  // Check if hostname is an IPv6 address (contains colons)
  if (hostname.includes(':')) {
    // IPv4-mapped IPv6: ::ffff:192.168.1.1
    const ipv4MappedMatch = hostname.match(/^::ffff:(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})$/);
    if (ipv4MappedMatch) {
      const ipNum = ipv4ToNumber(ipv4MappedMatch[1]);
      if (ipNum !== null && isIpv4Private(ipNum)) {
        return { valid: false, error: 'Không được tra cứu địa chỉ IP nội bộ/localhost.' };
      }
      return { valid: true };
    }
    // General IPv6 private check
    if (isIpv6Private(hostname)) {
      return { valid: false, error: 'Không được tra cứu địa chỉ IP nội bộ/localhost.' };
    }
    return { valid: true };
  }

  // Check for localhost / local hostnames
  if (hostname === 'localhost' || hostname === 'local' || hostname.endsWith('.local')) {
    return { valid: false, error: 'Không được tra cứu địa chỉ IP nội bộ/localhost.' };
  }

  return { valid: true };
}

/**
 * Validates that a resolved IP address is not private/internal.
 * This should be called after DNS resolution to prevent DNS rebinding.
 */
export function validateResolvedIp(ip: string): { valid: boolean; error?: string } {
  const lower = ip.toLowerCase();

  // IPv4-mapped IPv6: ::ffff:192.168.1.1
  const mappedMatch = lower.match(/^::ffff:(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})$/);
  if (mappedMatch) {
    const ipNum = ipv4ToNumber(mappedMatch[1]);
    if (ipNum !== null && isIpv4Private(ipNum)) {
      return { valid: false, error: 'Đã chặn yêu cầu đến địa chỉ IP nội bộ (DNS rebinding).' };
    }
    return { valid: true };
  }

  // Literal IPv4
  const ipNum = ipv4ToNumber(lower);
  if (ipNum !== null) {
    if (isIpv4Private(ipNum) || CLOUD_METADATA_IPS.has(lower)) {
      return { valid: false, error: 'Đã chặn yêu cầu đến địa chỉ IP nội bộ (DNS rebinding).' };
    }
    return { valid: true };
  }

  // IPv6
  if (lower.includes(':')) {
    if (isIpv6Private(lower)) {
      return { valid: false, error: 'Đã chặn yêu cầu đến địa chỉ IP nội bộ (DNS rebinding).' };
    }
    return { valid: true };
  }

  return { valid: true };
}

/**
 * DNS rebinding protection: validates that the original hostname and resolved IP
 * are consistent, and that the resolved IP is not private.
 * Call this both before connecting and after each redirect.
 */
export function validateDnsResult(hostname: string, resolvedIp: string): { valid: boolean; error?: string } {
  // First validate the resolved IP itself
  const ipCheck = validateResolvedIp(resolvedIp);
  if (!ipCheck.valid) {
    return ipCheck;
  }

  // Additional check: ensure the hostname itself isn't pointing to localhost
  if (hostname.toLowerCase() === 'localhost' || hostname.toLowerCase().endsWith('.local')) {
    return { valid: false, error: 'Hostname trỏ đến địa chỉ nội bộ.' };
  }

  return { valid: true };
}

export const MAX_REDIRECTS = 5;
export const MAX_DOWNLOAD_BYTES = 50 * 1024 * 1024; // 50 MB
export const FETCH_TIMEOUT_MS = 30000;

export class RetryableError extends Error {
  retryAfterMs: number;
  constructor(message: string, retryAfterMs: number) {
    super(message);
    this.name = 'RetryableError';
    this.retryAfterMs = retryAfterMs;
  }
}

export function getRetryAfterMs(headers: { get(name: string): string | null }): number | null {
  const retryAfter = headers.get('Retry-After');
  if (!retryAfter) return null;
  const seconds = Number(retryAfter);
  if (!Number.isNaN(seconds)) return seconds * 1000;
  const date = new Date(retryAfter);
  if (!isNaN(date.getTime())) return Math.max(0, date.getTime() - Date.now());
  return null;
}

export async function safeFetch(url: string, init: RequestInit = {}, maxRedirects: number = MAX_REDIRECTS): Promise<Response> {
  let current = url;
  let redirects = 0;
  const seen = new Set<string>();
  while (true) {
    const v = validateUrlForSsrf(current);
    if (!v.valid) throw new Error(v.error || 'Unsafe URL');
    const res = await fetch(current, { ...init, redirect: 'manual' });
    if (res.status >= 300 && res.status < 400) {
      const loc = res.headers.get('location');
      if (!loc) return res;
      if (redirects >= maxRedirects) throw new Error('Too many redirects');
      const next = new URL(loc, current).toString();
      if (seen.has(next)) throw new Error('Redirect loop');
      seen.add(current);
      const rv = validateUrlForSsrf(next);
      if (!rv.valid) throw new Error(rv.error || 'Unsafe redirect');
      current = next;
      redirects++;
      continue;
    }
    return res;
  }
}
