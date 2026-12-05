import ipaddr from 'ipaddr.js';

export type IpAddressClass =
  | 'Public' | 'Private' | 'Loopback' | 'Link-local' | 'Carrier-grade NAT'
  | 'Multicast' | 'Reserved / special-purpose' | 'Unspecified' | 'IPv4-mapped IPv6';

export interface ParsedIpAddress {
  normalized: string;
  version: 4 | 6;
  range: string;
  classification: IpAddressClass;
}

const RANGE_LABELS: Record<string, IpAddressClass> = {
  private: 'Private',
  loopback: 'Loopback',
  linkLocal: 'Link-local',
  carrierGradeNat: 'Carrier-grade NAT',
  multicast: 'Multicast',
  reserved: 'Reserved / special-purpose',
  broadcast: 'Reserved / special-purpose',
  unspecified: 'Unspecified',
  uniqueLocal: 'Private',
  ipv4Mapped: 'IPv4-mapped IPv6',
};

/** Strictly parses IPv4/IPv6 and classifies special-purpose ranges. */
export function parseIpAddress(input: string): ParsedIpAddress | null {
  const value = input.trim();
  if (!value || !ipaddr.isValid(value)) return null;
  // Reject legacy/non-canonical dotted IPv4 forms such as 010.0.0.1.
  if (!value.includes(':') && value.includes('.') && !ipaddr.IPv4.isValidFourPartDecimal(value)) return null;

  try {
    const address = ipaddr.parse(value);
    const range = address.range();
    return {
      normalized: address.toString(),
      version: address.kind() === 'ipv4' ? 4 : 6,
      range,
      classification: RANGE_LABELS[range] || 'Public',
    };
  } catch {
    return null;
  }
}
