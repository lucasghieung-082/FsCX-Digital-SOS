import { assessAbuseIpDb } from '../../../src/utils/abuseIpDbAssessment';
import { ThreatLookupResult, ThreatProvider } from './provider';
import { getEnv } from './config';
import { RetryableError, getRetryAfterMs } from './ssrfProtection';

export class AbuseIpDbProvider implements ThreatProvider {
  name = 'abuseipdb-v2';

  isConfigured() {
    return Boolean(getEnv('ABUSEIPDB_API_KEY'));
  }

  async lookupUrl(_url: string): Promise<ThreatLookupResult> {
    return { provider: this.name, status: 'unavailable', message: 'AbuseIPDB chỉ hỗ trợ tra cứu IP.' };
  }

  async lookupIp(ip: string): Promise<ThreatLookupResult> {
    const apiKey = getEnv('ABUSEIPDB_API_KEY');
    if (!apiKey) return { provider: this.name, status: 'unavailable', message: 'ABUSEIPDB_API_KEY chưa được cấu hình.' };
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 10000);
    try {
      const res = await fetch(`https://api.abuseipdb.com/api/v2/check?ipAddress=${encodeURIComponent(ip)}&maxAgeInDays=90`, { headers: { Key: apiKey, Accept: 'application/json' }, signal: controller.signal });
      clearTimeout(timeout);
      if (res.status === 401 || res.status === 403) return { provider: this.name, status: 'unavailable', message: 'Xác thực AbuseIPDB thất bại.' };
      if (res.status === 422) return { provider: this.name, status: 'unavailable', message: 'Địa chỉ IP không hợp lệ cho AbuseIPDB.' };
      if (res.status === 429) {
        const retryAfterMs = getRetryAfterMs(res.headers);
        throw new RetryableError('AbuseIPDB đã đạt giới hạn tốc độ.', retryAfterMs ?? 1000);
      }
      if (!res.ok) return { provider: this.name, status: 'unavailable', message: `AbuseIPDB yêu cầu thất bại (${res.status}).` };
      const data = await res.json();
      const d = data?.data || {};
      const score = Number(d.abuseConfidenceScore || 0);
      const totalReports = Number(d.totalReports || 0);
      const status = assessAbuseIpDb(score, totalReports);
      const message = status === 'suspicious'
        ? `AbuseIPDB ghi nhận tín hiệu reputation gián tiếp (confidence ${score}/100, ${totalReports} báo cáo); chưa phải xác nhận IOC độc hại.`
        : `AbuseIPDB confidence score: ${score}/100 với ${totalReports} báo cáo; chưa đạt ngưỡng cảnh báo của DIGITAL SOS.`;
      return {
        provider: this.name,
        status,
        message,
        reliability: 0.8,
        isDirectEvidence: false,
        details: {
          abuseConfidenceScore: score,
          totalReports,
          lastReportedAt: d.lastReportedAt || null,
          country: d.countryCode || null,
          isp: d.isp || null,
          categories: d.reports?.map((r: any) => r.categories) || null,
          assessmentPolicy: { minimumScore: 25, minimumReports: 2, evidenceType: 'indirect-reputation' },
        },
      };
    } catch (err) {
      clearTimeout(timeout);
      if (err instanceof RetryableError) throw err;
      if (err instanceof Error && err.name === 'AbortError') throw new RetryableError('AbuseIPDB yêu cầu hết thời gian chờ.', 1000);
      throw new RetryableError(`AbuseIPDB yêu cầu thất bại: ${err instanceof Error ? err.message : String(err)}`, 0);
    }
  }
}
