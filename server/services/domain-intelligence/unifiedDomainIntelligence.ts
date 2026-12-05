import { lookupRdap, RdapResult } from './rdapProvider';
import { lookupDns, DnsResult } from './dnsProvider';
import { lookupTls, TlsResult } from './tlsProvider';

export interface DomainIntelligenceResult {
  domain: string;
  rdap: RdapResult;
  dns: DnsResult;
  tls: TlsResult;
  riskSignals: Array<{
    type: 'rdap' | 'dns' | 'tls';
    severity: 'high' | 'medium' | 'low';
    labelVi: string;
    labelEn: string;
    points: number;
  }>;
  summaryVi: string;
  summaryEn: string;
}

function buildRiskSignals(
  rdap: RdapResult,
  dns: DnsResult,
  tls: TlsResult
): DomainIntelligenceResult['riskSignals'] {
  const signals: DomainIntelligenceResult['riskSignals'] = [];

  if (rdap.status === 'match' && rdap.isNewDomain) {
    signals.push({
      type: 'rdap',
      severity: 'medium',
      labelVi: 'Domain mới đăng ký',
      labelEn: 'Newly registered domain',
      points: 10,
    });
  }

  if (dns.status === 'available' && !dns.hasMx && dns.resolvedIp) {
    signals.push({
      type: 'dns',
      severity: 'low',
      labelVi: 'Không có bản ghi MX',
      labelEn: 'No MX records',
      points: 5,
    });
  }

  if (dns.status === 'available' && !dns.hasSpf) {
    signals.push({
      type: 'dns',
      severity: 'low',
      labelVi: 'Không có bản ghi SPF',
      labelEn: 'No SPF records',
      points: 5,
    });
  }

  if (tls.status === 'available' && tls.certificateExpired) {
    signals.push({
      type: 'tls',
      severity: 'medium',
      labelVi: 'Chứng chỉ TLS đã hết hạn',
      labelEn: 'Expired TLS certificate',
      points: 10,
    });
  }

  if (tls.status === 'available' && tls.certificateValid === false) {
    signals.push({
      type: 'tls',
      severity: 'medium',
      labelVi: 'Chứng chỉ TLS không hợp lệ',
      labelEn: 'Invalid TLS certificate',
      points: 10,
    });
  }

  return signals;
}

export async function runDomainIntelligence(domain: string): Promise<DomainIntelligenceResult> {
  const [rdap, dns, tls] = await Promise.all([
    lookupRdap(domain),
    lookupDns(domain),
    lookupTls(domain),
  ]);

  const riskSignals = buildRiskSignals(rdap, dns, tls);
  const totalPoints = riskSignals.reduce((sum, s) => sum + s.points, 0);

  let summaryVi: string;
  let summaryEn: string;

  if (totalPoints >= 20) {
    summaryVi = 'Phát hiện nhiều dấu hiệu rủi ro từ phân tích domain.';
    summaryEn = 'Multiple risk signals detected from domain analysis.';
  } else if (totalPoints > 0) {
    summaryVi = 'Phát hiện một số dấu hiệu rủi ro nhẹ từ phân tích domain.';
    summaryEn = 'Some minor risk signals detected from domain analysis.';
  } else if (
    rdap.status === 'unavailable' &&
    dns.status === 'unavailable' &&
    tls.status === 'unavailable'
  ) {
    summaryVi = 'Không đủ dữ liệu từ RDAP, DNS và TLS để đánh giá.';
    summaryEn = 'Insufficient data from RDAP, DNS, and TLS to assess.';
  } else {
    summaryVi = 'Không phát hiện dấu hiệu rủi ro rõ ràng từ phân tích domain.';
    summaryEn = 'No clear risk signals detected from domain analysis.';
  }

  return {
    domain,
    rdap,
    dns,
    tls,
    riskSignals,
    summaryVi,
    summaryEn,
  };
}
