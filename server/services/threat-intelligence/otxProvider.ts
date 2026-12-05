import { ThreatLookupResult, ThreatProvider } from './provider';
import { getEnv } from './config';
import { RetryableError, getRetryAfterMs } from './ssrfProtection';

export class OtxProvider implements ThreatProvider {
  name = 'alienvault-otx';

  isConfigured() {
    return Boolean(getEnv('OTX_API_KEY'));
  }

  private async request(path: string): Promise<ThreatLookupResult> {
    const apiKey = getEnv('OTX_API_KEY');
    if (!apiKey) return { provider: this.name, status: 'unavailable', message: 'OTX_API_KEY chưa được cấu hình.' };
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 10000);
    try {
      const res = await fetch(`https://otx.alienvault.com/api/v1/indicators${path}`, { headers: { 'X-OTX-API-KEY': apiKey }, signal: controller.signal });
      clearTimeout(timeout);
      if (res.status === 401 || res.status === 403) return { provider: this.name, status: 'unavailable', message: 'Xác thực OTX thất bại.' };
      if (res.status === 404) return { provider: this.name, status: 'no_match', message: 'OTX không có pulse nào cho chỉ tiêu này. Điều này không đồng nghĩa với an toàn tuyệt đối.' };
      if (res.status === 429) {
        const retryAfterMs = getRetryAfterMs(res.headers);
        throw new RetryableError('OTX đã đạt giới hạn tốc độ.', retryAfterMs ?? 1000);
      }
      if (!res.ok) return { provider: this.name, status: 'unavailable', message: `OTX yêu cầu thất bại (${res.status}).` };
      const data = await res.json();
      const pulses = Array.isArray(data?.pulse_info?.pulses) ? data.pulse_info.pulses : [];
      const pulseCount = pulses.length;
      if (pulseCount > 0) return { provider: this.name, status: 'suspicious', message: `OTX có ${pulseCount} pulse liên quan (bằng chứng gián tiếp, cần kiểm tra thêm).`, details: { pulseCount, pulses: pulses.slice(0, 5).map((p: any) => ({ name: p.name, tags: p.tags || [], created: p.created || null })), evidenceType: 'indirect' } };
      return { provider: this.name, status: 'no_match', message: 'OTX found no related pulses. This is not a guarantee of safety.', details: { pulseCount: 0 } };
    } catch (err) {
      clearTimeout(timeout);
      if (err instanceof RetryableError) throw err;
      if (err instanceof Error && err.name === 'AbortError') throw new RetryableError('OTX yêu cầu hết thời gian chờ.', 1000);
      throw new RetryableError(`OTX yêu cầu thất bại: ${err instanceof Error ? err.message : String(err)}`, 0);
    }
  }

  async lookupUrl(url: string): Promise<ThreatLookupResult> {
    return this.request(`/url/${encodeURIComponent(url)}/general`);
  }

  async lookupIp(ip: string): Promise<ThreatLookupResult> {
    const isIPv6 = ip.includes(':');
    return this.request(`/${isIPv6 ? 'IPv6' : 'IPv4'}/${encodeURIComponent(ip)}/general`);
  }

  async lookupDomain(domain: string): Promise<ThreatLookupResult> {
    return this.request(`/domain/${encodeURIComponent(domain)}/general`);
  }

  async lookupHash(hash: string): Promise<ThreatLookupResult> {
    return this.request(`/file/${encodeURIComponent(hash)}/general`);
  }
}
