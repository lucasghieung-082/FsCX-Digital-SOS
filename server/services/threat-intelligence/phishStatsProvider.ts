import { ThreatLookupResult, ThreatProvider } from './provider';
import { RetryableError, getRetryAfterMs } from './ssrfProtection';

const PHISHSTATS_API_URL = 'https://api.phishstats.info/api/phishing';
const REQUEST_TIMEOUT_MS = 10000;

function normalizeUrl(url: string): string {
  return url.trim().toLowerCase();
}

function buildFilterUrl(normalizedUrl: string): string {
  const where = `(url,eq,${normalizedUrl})`;
  return `${PHISHSTATS_API_URL}?_where=${encodeURIComponent(where)}`;
}

export class PhishStatsProvider implements ThreatProvider {
  name = 'phishstats';
  sourceGroup = 'phishing-feed';

  isConfigured() {
    return true;
  }

  async lookupUrl(url: string): Promise<ThreatLookupResult> {
    const normalizedUrl = normalizeUrl(url);
    const endpoint = buildFilterUrl(normalizedUrl);
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS);
    try {
      const res = await fetch(endpoint, { signal: controller.signal });
      clearTimeout(timeout);
      if (res.status === 429) {
        const retryAfterMs = getRetryAfterMs(res.headers);
        throw new RetryableError('PhishStats đã đạt giới hạn tốc độ. Vui lòng thử lại sau.', retryAfterMs ?? 1000);
      }
      if (!res.ok) {
        return {
          provider: this.name,
          status: 'unavailable',
          message: `PhishStats yêu cầu thất bại (${res.status}).`,
          reliability: 0.80,
          sourceGroup: this.sourceGroup,
          isDirectEvidence: false,
          checkedAt: new Date().toISOString(),
        };
      }
      const text = await res.text();
      let data: unknown;
      try {
        data = JSON.parse(text);
      } catch {
        return {
          provider: this.name,
          status: 'unavailable',
          message: 'PhishStats trả về dữ liệu không hợp lệ.',
          reliability: 0.80,
          isDirectEvidence: false,
          checkedAt: new Date().toISOString(),
        };
      }
      if (!Array.isArray(data)) {
        return {
          provider: this.name,
          status: 'unavailable',
          message: 'PhishStats trả về dữ liệu không đúng định dạng.',
          reliability: 0.80,
          sourceGroup: this.sourceGroup,
          isDirectEvidence: false,
          checkedAt: new Date().toISOString(),
        };
      }
      if (data.length === 0) {
        return {
          provider: this.name,
          status: 'no_match',
          message: 'PhishStats không có bản ghi cho đường link này. Điều này không đồng nghĩa với an toàn tuyệt đối.',
          reliability: 0.80,
          sourceGroup: this.sourceGroup,
          isDirectEvidence: false,
          checkedAt: new Date().toISOString(),
        };
      }
      const matchedRecord = data.find((r: any) => r && String(r.url || '').toLowerCase() === normalizedUrl);
      if (!matchedRecord) {
        return {
          provider: this.name,
          status: 'no_match',
          message: 'PhishStats không có bản ghi khớp chính xác cho đường link này.',
          reliability: 0.80,
          sourceGroup: this.sourceGroup,
          isDirectEvidence: false,
          checkedAt: new Date().toISOString(),
        };
      }
      const score = matchedRecord.score != null ? Number(matchedRecord.score) : null;
      const reliability = score != null && score >= 7 ? 0.85 : 0.80;
      return {
        provider: this.name,
        status: 'match',
        message: `PhishStats phát hiện đường link này trong danh sách lừa đảo (${data.length} bản ghi khớp).`,
        reliability,
        sourceGroup: this.sourceGroup,
        isDirectEvidence: true,
        checkedAt: new Date().toISOString(),
        details: {
          matchCount: data.length,
          score,
          host: matchedRecord.host || null,
          domain: matchedRecord.domain || null,
          dateUpdate: matchedRecord.date_update || null,
          tags: matchedRecord.tags || null,
        },
      };
    } catch (err) {
      clearTimeout(timeout);
      if (err instanceof RetryableError) throw err;
      if (err instanceof Error && err.name === 'AbortError') {
        throw new RetryableError('PhishStats yêu cầu hết thời gian chờ.', 1000);
      }
      throw new RetryableError(`PhishStats yêu cầu thất bại: ${err instanceof Error ? err.message : String(err)}`, 0);
    }
  }

  async lookupIp(_ip: string): Promise<ThreatLookupResult> {
    return {
      provider: this.name,
      status: 'unavailable',
      message: 'PhishStats hỗ trợ tra cứu đường link (URL) chỉ.',
      reliability: 0.80,
      sourceGroup: this.sourceGroup,
      isDirectEvidence: false,
      checkedAt: new Date().toISOString(),
    };
  }

  async lookupDomain(_domain: string): Promise<ThreatLookupResult> {
    return {
      provider: this.name,
      status: 'unavailable',
      message: 'PhishStats hỗ trợ tra cứu đường link (URL) chỉ.',
      reliability: 0.80,
      sourceGroup: this.sourceGroup,
      isDirectEvidence: false,
      checkedAt: new Date().toISOString(),
    };
  }

  async lookupHash(_hash: string): Promise<ThreatLookupResult> {
    return {
      provider: this.name,
      status: 'unavailable',
      message: 'PhishStats hỗ trợ tra cứu đường link (URL) chỉ.',
      reliability: 0.80,
      sourceGroup: this.sourceGroup,
      isDirectEvidence: false,
      checkedAt: new Date().toISOString(),
    };
  }
}
