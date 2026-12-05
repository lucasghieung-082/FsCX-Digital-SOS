import dns from 'dns/promises';
import { checkSsrfSafety, DNS_TIMEOUT_MS, MAX_DNS_RESULTS } from './ssrf-protection';

export interface DnsRecord {
  type: string;
  value: string;
  ttl?: number;
  priority?: number;
}

export interface DnsResult {
  domain: string;
  records: DnsRecord[];
  hasMx: boolean;
  hasSpf: boolean;
  hasDmarc: boolean;
  hasAaaa: boolean;
  resolvedIp: string | null;
  status: 'available' | 'unavailable' | 'no_match';
  message: string;
  checkedAt: string;
}

function resolveWithTimeout(
  rrtype: string,
  hostname: string,
  timeoutMs: number
): Promise<any[]> {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error('DNS timeout')), timeoutMs);
    (dns.resolve(rrtype, hostname) as Promise<any[]>)
      .then((results) => {
        clearTimeout(timer);
        resolve(results);
      })
      .catch((err) => {
        clearTimeout(timer);
        resolve([]);
      });
  });
}

function parseTxtRecords(records: any[]): string[] {
  return records.flatMap((r: any) => {
    if (Array.isArray(r)) return r.map((x) => String(x));
    return [String(r)];
  });
}

export async function lookupDns(domain: string): Promise<DnsResult> {
  const ssrf = checkSsrfSafety(domain);
  if (!ssrf.safe) {
    return {
      domain,
      records: [],
      hasMx: false,
      hasSpf: false,
      hasDmarc: false,
      hasAaaa: false,
      resolvedIp: null,
      status: 'unavailable',
      message: ssrf.reason || 'Không thể tra cứu DNS.',
      checkedAt: new Date().toISOString(),
    };
  }

  const [aRecords, aaaaRecords, mxRecords, nsRecords, txtRecords] =
    await Promise.all([
      resolveWithTimeout('A', domain, DNS_TIMEOUT_MS),
      resolveWithTimeout('AAAA', domain, DNS_TIMEOUT_MS),
      resolveWithTimeout('MX', domain, DNS_TIMEOUT_MS),
      resolveWithTimeout('NS', domain, DNS_TIMEOUT_MS),
      resolveWithTimeout('TXT', domain, DNS_TIMEOUT_MS),
    ]);

  const allRecords: DnsRecord[] = [];

  for (const r of aRecords.slice(0, MAX_DNS_RESULTS)) {
    allRecords.push({ type: 'A', value: r.address, ttl: r.ttl });
  }
  for (const r of aaaaRecords.slice(0, MAX_DNS_RESULTS)) {
    allRecords.push({ type: 'AAAA', value: r.address, ttl: r.ttl });
  }
  for (const r of mxRecords.slice(0, MAX_DNS_RESULTS)) {
    allRecords.push({ type: 'MX', value: r.exchange, priority: r.priority, ttl: r.ttl });
  }
  for (const r of nsRecords.slice(0, MAX_DNS_RESULTS)) {
    allRecords.push({ type: 'NS', value: r.nsdname, ttl: r.ttl });
  }

  const txtValues = parseTxtRecords(txtRecords);
  for (const v of txtValues.slice(0, MAX_DNS_RESULTS)) {
    allRecords.push({ type: 'TXT', value: v });
  }

  const resolvedIp = aRecords.length > 0 ? aRecords[0].address : (aaaaRecords.length > 0 ? aaaaRecords[0].address : null);

  const spfRecords = txtValues.filter((v) => v.startsWith('v=spf1'));
  const dmarcRecords = txtValues.filter((v) => v.startsWith('v=DMARC1'));

  let status: 'available' | 'unavailable' | 'no_match' = 'available';
  if (allRecords.length === 0) {
    status = 'no_match';
  }

  return {
    domain,
    records: allRecords,
    hasMx: mxRecords.length > 0,
    hasSpf: spfRecords.length > 0,
    hasDmarc: dmarcRecords.length > 0,
    hasAaaa: aaaaRecords.length > 0,
    resolvedIp,
    status,
    message: allRecords.length > 0
      ? `Đã tra cứu ${allRecords.length} bản ghi DNS.`
      : 'Không có bản ghi DNS nào được tìm thấy.',
    checkedAt: new Date().toISOString(),
  };
}
