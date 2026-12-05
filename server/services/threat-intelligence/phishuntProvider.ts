import { ThreatLookupResult, ThreatProvider } from './provider';
import { RetryableError, getRetryAfterMs } from './ssrfProtection';

const API_BASE = 'https://phishunt.io/api/v1/analyze';
const REQUEST_TIMEOUT_MS = 15000;

export class PhishuntProvider implements ThreatProvider {
  name = 'phishunt';
  sourceGroup = 'phishing-feed';

  isConfigured() {
    return true;
  }

  async lookupUrl(url: string): Promise<ThreatLookupResult> {
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS);
    try {
      const endpoint = `${API_BASE}?url=${encodeURIComponent(url)}`;
      const res = await fetch(endpoint, { signal: controller.signal });
      clearTimeout(timeout);
      if (res.status === 429) {
        const retryAfterMs = getRetryAfterMs(res.headers);
        throw new RetryableError('Phishunt đã đạt giới hạn tốc độ (10 yêu cầu/giây/IP).', retryAfterMs ?? 1000);
      }
      if (!res.ok) {
        return {
          provider: this.name,
          status: 'unavailable',
          message: `Phishunt yêu cầu thất bại (${res.status}).`,
          reliability: 0.80,
          sourceGroup: this.sourceGroup,
          isDirectEvidence: false,
          checkedAt: new Date().toISOString(),
        };
      }
      const data = await res.json();
      if (!data || typeof data !== 'object') {
        return {
          provider: this.name,
          status: 'unavailable',
          message: 'Phishunt trả về dữ liệu không đúng định dạng.',
          reliability: 0.80,
          sourceGroup: this.sourceGroup,
          isDirectEvidence: false,
          checkedAt: new Date().toISOString(),
        };
      }

      const verdict = String(data.verdict || '').toLowerCase();
      const verdictConfidence = String(data.verdict_confidence || '').toLowerCase();
      const known = data.known || {};
      const liveAnalysis = data.live_analysis || {};
      const externalFeeds = data.external_feeds || {};
      const urlRiskScore = Number(liveAnalysis.url_risk_score || 0);
      const urlRisk = String(liveAnalysis.url_risk || '').toLowerCase();
      const inActiveFeed = Boolean(known.in_active_feed);
      const listedExternally = Boolean(externalFeeds.listed);

      const details: Record<string, unknown> = {
        verdict,
        verdictConfidence,
        urlRiskScore,
        urlRisk,
        inActiveFeed,
        listedExternally,
        probability: data.probability || null,
        evidenceType: 'heuristic',
      };

      if (verdict === 'phishing' || inActiveFeed || listedExternally) {
        return {
          provider: this.name,
          status: 'match',
          message: 'Phishunt xác nhận đường link này là lừa đảo.',
          reliability: 0.85,
          sourceGroup: this.sourceGroup,
          isDirectEvidence: true,
          checkedAt: new Date().toISOString(),
          details,
        };
      }

      if (verdict === 'suspicious' || urlRiskScore >= 30 || urlRisk === 'medium' || urlRisk === 'high' || urlRisk === 'critical') {
        return {
          provider: this.name,
          status: 'suspicious',
          message: 'Phishunt phát hiện dấu hiệu đáng ngờ về đường link này (bằng chứng gián tiếp).',
          reliability: 0.70,
          sourceGroup: this.sourceGroup,
          isDirectEvidence: false,
          checkedAt: new Date().toISOString(),
          details,
        };
      }

      return {
        provider: this.name,
        status: 'no_match',
        message: 'Phishunt không có bằng chứng lừa đảo cho đường link này.',
        reliability: 0.80,
        sourceGroup: this.sourceGroup,
        isDirectEvidence: false,
        checkedAt: new Date().toISOString(),
        details,
      };
    } catch (err) {
      clearTimeout(timeout);
      if (err instanceof RetryableError) throw err;
      if (err instanceof Error && err.name === 'AbortError') {
        throw new RetryableError('Phishunt yêu cầu hết thời gian chờ.', 1000);
      }
      throw new RetryableError(`Phishunt yêu cầu thất bại: ${err instanceof Error ? err.message : String(err)}`, 0);
    }
  }

  async lookupIp(_ip: string): Promise<ThreatLookupResult> {
    return {
      provider: this.name,
      status: 'unavailable',
      message: 'Phishunt chỉ tra cứu URL.',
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
      message: 'Phishunt chỉ tra cứu URL.',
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
      message: 'Phishunt chỉ tra cứu URL.',
      reliability: 0.80,
      sourceGroup: this.sourceGroup,
      isDirectEvidence: false,
      checkedAt: new Date().toISOString(),
    };
  }
}
