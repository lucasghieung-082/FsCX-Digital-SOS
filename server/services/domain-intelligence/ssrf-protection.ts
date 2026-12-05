export interface SsrfCheckResult {
  safe: boolean;
  reason: string | null;
  resolvedIp: string | null;
  isPrivate: boolean;
  isLocalhost: boolean;
  isLinkLocal: boolean;
  isMetadata: boolean;
}

const PRIVATE_IP_RANGES: Array<{ start: number; end: number; label: string }> = [
  { start: 0x0a000000, end: 0x0affffff, label: '10.0.0.0/8' },
  { start: 0xac100000, end: 0xac1fffff, label: '172.16.0.0/12' },
  { start: 0xc0a80000, end: 0xc0a8ffff, label: '192.168.0.0/16' },
  { start: 0x7f000000, end: 0x7fffffff, label: '127.0.0.0/8 (localhost)' },
  { start: 0xa9fe0000, end: 0xa9feffff, label: '169.254.0.0/16 (link-local)' },
];

const METADATA_IPS = new Set(['169.254.169.254', '169.254.170.2', 'fd00:ec2::254']);

const LOCALHOST_HOSTNAMES = new Set([
  'localhost',
  'localhost.localdomain',
  'ip6-localhost',
  'ip6-loopback',
]);

function ipv4ToNumber(ip: string): number | null {
  const parts = ip.split('.').map(Number);
  if (parts.length !== 4 || parts.some((p) => p < 0 || p > 255 || !Number.isInteger(p))) {
    return null;
  }
  return (parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3];
}

function isPrivateIpv4(ip: string): boolean {
  const num = ipv4ToNumber(ip);
  if (num === null) return false;
  return PRIVATE_IP_RANGES.some((r) => num >= r.start && num <= r.end);
}

function isLinkLocalIpv6(ip: string): boolean {
  return ip.startsWith('fe80:');
}

function isMetadataAddress(hostname: string, ip: string | null): boolean {
  if (METADATA_IPS.has(ip || '')) return true;
  if (ip && ip.startsWith('fd00:ec2:')) return true;
  return false;
}

export function isHostnameAllowed(hostname: string): { allowed: boolean; reason: string | null } {
  const lower = hostname.toLowerCase().trim();

  if (LOCALHOST_HOSTNAMES.has(lower)) {
    return { allowed: false, reason: 'Không cho phép tra cứu localhost.' };
  }
  if (lower === 'localhost' || lower.endsWith('.localhost')) {
    return { allowed: false, reason: 'Không cho phép tra cứu localhost.' };
  }

  const ipNum = ipv4ToNumber(lower);
  if (ipNum !== null) {
    if (isPrivateIpv4(lower)) {
      return { allowed: false, reason: 'Không cho phép tra cứu địa chỉ IP nội bộ (private IP).' };
    }
    if (METADATA_IPS.has(lower)) {
      return { allowed: false, reason: 'Không cho phép tra cứu địa chỉ metadata cloud.' };
    }
  }

  if (lower.includes('169.254.') || lower.includes('fe80:')) {
    return { allowed: false, reason: 'Không cho phép tra cứu địa chỉ link-local.' };
  }

  return { allowed: true, reason: null };
}

export function checkSsrfSafety(hostname: string, resolvedIp: string | null = null): SsrfCheckResult {
  const isLocalhost = LOCALHOST_HOSTNAMES.has(hostname.toLowerCase()) || hostname.toLowerCase() === 'localhost';
  const isLinkLocal = hostname.includes('169.254.') || (resolvedIp !== null && isLinkLocalIpv6(resolvedIp));
  const isMetadata = isMetadataAddress(hostname, resolvedIp);
  const isPrivate = resolvedIp !== null && isPrivateIpv4(resolvedIp);
  const { allowed, reason } = isHostnameAllowed(hostname);

  return {
    safe: allowed,
    reason,
    resolvedIp,
    isPrivate,
    isLocalhost,
    isLinkLocal,
    isMetadata,
  };
}

export const ALLOWED_DNS_RECORD_TYPES = ['A', 'AAAA', 'MX', 'NS', 'TXT'] as const;
export type DnsRecordType = (typeof ALLOWED_DNS_RECORD_TYPES)[number];

export const MAX_DNS_RESULTS = 50;
export const DNS_TIMEOUT_MS = 8000;
export const TLS_TIMEOUT_MS = 10000;
export const RDAP_TIMEOUT_MS = 10000;
