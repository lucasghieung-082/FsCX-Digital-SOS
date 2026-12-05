import { ThreatLookupResult, ThreatProvider } from './provider';
import { getEnv } from './config';
import { RetryableError, getRetryAfterMs } from './ssrfProtection';

export class VirusTotalProvider implements ThreatProvider {
  name = 'virustotal-v3';

  isConfigured() {
    return Boolean(getEnv('VIRUSTOTAL_API_KEY'));
  }

  private async request(path: string): Promise<ThreatLookupResult> {
    const apiKey = getEnv('VIRUSTOTAL_API_KEY');
    if (!apiKey) return { provider: this.name, status: 'unavailable', message: 'VIRUSTOTAL_API_KEY is not configured.' };
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 10000);
    try {
      const res = await fetch(`https://www.virustotal.com/api/v3/${path}`, { headers: { 'x-apikey': apiKey }, signal: controller.signal });
      clearTimeout(timeout);
      if (res.status === 404) return { provider: this.name, status: 'no_match', message: 'Không có báo cáo VirusTotal. Điều này không đồng nghĩa với an toàn tuyệt đối.' };
      if (res.status === 401 || res.status === 403) return { provider: this.name, status: 'unavailable', message: 'Xác thực VirusTotal thất bại. Kiểm tra khóa API.' };
      if (res.status === 429) {
        const retryAfterMs = getRetryAfterMs(res.headers);
        throw new RetryableError('VirusTotal rate limit exceeded.', retryAfterMs ?? 1000);
      }
      if (res.status >= 500) {
        const retryAfterMs = getRetryAfterMs(res.headers);
        throw new RetryableError(`VirusTotal server error (${res.status}).`, retryAfterMs ?? 1000);
      }
      if (!res.ok) return { provider: this.name, status: 'unavailable', message: `VirusTotal yêu cầu thất bại (${res.status}).` };
      const data = await res.json();
      const stats = data?.data?.attributes?.last_analysis_stats || null;
      const malicious = Number(stats?.malicious || 0);
      if (malicious > 0) return { provider: this.name, status: 'match', message: `VirusTotal found ${malicious} malicious detection(s).`, details: { stats, lastAnalysisDate: data?.data?.attributes?.last_analysis_date || null } };
      return { provider: this.name, status: 'no_match', message: 'VirusTotal found no malicious detections. This is not a guarantee of safety.', details: { stats, lastAnalysisDate: data?.data?.attributes?.last_analysis_date || null } };
    } catch (err) {
      clearTimeout(timeout);
      if (err instanceof RetryableError) throw err;
      if (err instanceof Error && err.name === 'AbortError') throw new RetryableError('VirusTotal request timed out.', 1000);
      throw new RetryableError(`VirusTotal request failed: ${err instanceof Error ? err.message : String(err)}`, 0);
    }
  }

  async lookupUrl(url: string): Promise<ThreatLookupResult> {
    const id = Buffer.from(url).toString('base64').replace(/=+$/, '').replace(/\+/g, '-').replace(/\//g, '_');
    return this.request(`urls/${id}`);
  }

  async lookupIp(ip: string): Promise<ThreatLookupResult> {
    return this.request(`ip_addresses/${encodeURIComponent(ip)}`);
  }

  async lookupDomain(domain: string): Promise<ThreatLookupResult> {
    return this.request(`domains/${encodeURIComponent(domain)}`);
  }

  async lookupHash(hash: string): Promise<ThreatLookupResult> {
    return this.request(`files/${encodeURIComponent(hash)}`);
  }
}
