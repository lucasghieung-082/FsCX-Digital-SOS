import { ThreatLookupResult, ThreatProvider } from './provider';
import { getEnv } from './config';
import { RetryableError, getRetryAfterMs } from './ssrfProtection';

const SEARCH_URL = 'https://urlscan.io/api/v1/search/';
const REQUEST_TIMEOUT_MS = 15000;

function extractDomain(url: string): string | null {
  try {
    return new URL(url).hostname.toLowerCase();
  } catch {
    const candidate = url.trim().toLowerCase().replace(/^https?:\/\//, '').split('/')[0];
    return candidate || null;
  }
}

export class UrlscanProvider implements ThreatProvider {
  name = 'urlscan-io';
  sourceGroup = 'urlscan';

  isConfigured() {
    return Boolean(getEnv('URLSCAN_API_KEY'));
  }

  async lookupUrl(url: string): Promise<ThreatLookupResult> {
    const apiKey = getEnv('URLSCAN_API_KEY');
    if (!apiKey) {
      return {
        provider: this.name,
        status: 'unavailable',
        message: 'URLSCAN_API_KEY chưa được cấu hình.',
        reliability: 0.75,
        sourceGroup: this.sourceGroup,
        isDirectEvidence: false,
        checkedAt: new Date().toISOString(),
      };
    }

    const domain = extractDomain(url);
    if (!domain) {
      return {
        provider: this.name,
        status: 'unavailable',
        message: 'Không thể trích xuất tên miền từ đường link.',
        reliability: 0.75,
        sourceGroup: this.sourceGroup,
        isDirectEvidence: false,
        checkedAt: new Date().toISOString(),
      };
    }

    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS);
    try {
      const endpoint = `${SEARCH_URL}?q=domain:${encodeURIComponent(domain)}&size=10`;
      const res = await fetch(endpoint, {
        headers: { 'API-Key': apiKey, 'Content-Type': 'application/json' },
        signal: controller.signal,
      });
      clearTimeout(timeout);

      if (res.status === 401 || res.status === 403) {
        return {
          provider: this.name,
          status: 'unavailable',
          message: 'Xác thực urlscan.io thất bại. Kiểm tra URLSCAN_API_KEY.',
          reliability: 0.75,
          sourceGroup: this.sourceGroup,
          isDirectEvidence: false,
          checkedAt: new Date().toISOString(),
        };
      }
      if (res.status === 429) {
        const retryAfterMs = getRetryAfterMs(res.headers);
        throw new RetryableError('urlscan.io đã đạt giới hạn tốc độ.', retryAfterMs ?? 1000);
      }
      if (!res.ok) {
        return {
          provider: this.name,
          status: 'unavailable',
          message: `urlscan.io yêu cầu thất bại (${res.status}).`,
          reliability: 0.75,
          sourceGroup: this.sourceGroup,
          isDirectEvidence: false,
          checkedAt: new Date().toISOString(),
        };
      }

      const data = await res.json();
      const results = Array.isArray(data?.results) ? data.results : [];
      if (results.length === 0) {
        return {
          provider: this.name,
          status: 'no_match',
          message: 'urlscan.io chưa có bản quét nào cho tên miền này.',
          reliability: 0.75,
          sourceGroup: this.sourceGroup,
          isDirectEvidence: false,
          checkedAt: new Date().toISOString(),
          details: { scannedCount: 0 },
        };
      }

      let hasMalicious = false;
      let hasSuspicious = false;
      const scannedUrls: string[] = [];
      for (const r of results) {
        const verdicts = r?.verdicts || {};
        const overall = verdicts.overall || {};
        const score = Number(overall.score || 0);
        const malicious = Boolean(overall.malicious);
        const suspicious = Boolean(overall.suspicious);
        const taskUrl = r?.task?.url;
        if (taskUrl) scannedUrls.push(String(taskUrl));
        if (malicious || score >= 70) hasMalicious = true;
        if (suspicious || score >= 40) hasSuspicious = true;
      }

      if (hasMalicious) {
        return {
          provider: this.name,
          status: 'match',
          message: 'urlscan.io phát hiện trang web này là độc hại.',
          reliability: 0.80,
          sourceGroup: this.sourceGroup,
          isDirectEvidence: true,
          checkedAt: new Date().toISOString(),
          details: { scannedUrls, matchedCount: scannedUrls.length },
        };
      }
      if (hasSuspicious) {
        return {
          provider: this.name,
          status: 'suspicious',
          message: 'urlscan.io phát hiện dấu hiệu đáng ngờ về trang web này.',
          reliability: 0.70,
          sourceGroup: this.sourceGroup,
          isDirectEvidence: false,
          checkedAt: new Date().toISOString(),
          details: { scannedUrls },
        };
      }
      return {
        provider: this.name,
        status: 'no_match',
        message: 'urlscan.io không phát hiện mối đe dọa trên các bản quét có sẵn.',
        reliability: 0.75,
        sourceGroup: this.sourceGroup,
        isDirectEvidence: false,
        checkedAt: new Date().toISOString(),
        details: { scannedUrls },
      };
    } catch (err) {
      clearTimeout(timeout);
      if (err instanceof RetryableError) throw err;
      if (err instanceof Error && err.name === 'AbortError') {
        throw new RetryableError('urlscan.io yêu cầu hết thời gian chờ.', 1000);
      }
      throw new RetryableError(`urlscan.io yêu cầu thất bại: ${err instanceof Error ? err.message : String(err)}`, 0);
    }
  }

  async lookupIp(_ip: string): Promise<ThreatLookupResult> {
    return {
      provider: this.name,
      status: 'unavailable',
      message: 'urlscan.io chỉ tra cứu tên miền/URL qua tìm kiếm phổ quát.',
      reliability: 0.75,
      sourceGroup: this.sourceGroup,
      isDirectEvidence: false,
      checkedAt: new Date().toISOString(),
    };
  }

  async lookupDomain(domain: string): Promise<ThreatLookupResult> {
    return this.lookupUrl(`https://${domain}`);
  }

  async lookupHash(_hash: string): Promise<ThreatLookupResult> {
    return {
      provider: this.name,
      status: 'unavailable',
      message: 'urlscan.io không tra cứu mã băm.',
      reliability: 0.75,
      sourceGroup: this.sourceGroup,
      isDirectEvidence: false,
      checkedAt: new Date().toISOString(),
    };
  }
}
