import { ThreatLookupResult, ThreatProvider } from './provider';
import { getEnv } from './config';
import { RetryableError, getRetryAfterMs } from './ssrfProtection';

const IOC_MAX_AGE_DAYS = 90; // IOC older than 90 days is considered stale

export class ThreatFoxProvider implements ThreatProvider {
  name = 'threatfox-abusech';

  isConfigured() {
    return Boolean(getEnv('THREATFOX_API_KEY'));
  }

  private async request(payload: Record<string, unknown>): Promise<ThreatLookupResult> {
    const apiKey = getEnv('THREATFOX_API_KEY');
    if (!apiKey) {
      return { provider: this.name, status: 'unavailable', message: 'THREATFOX_API_KEY is not configured.', reliability: 0.85, isDirectEvidence: false, checkedAt: new Date().toISOString() };
    }
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 10000);
    try {
      const res = await fetch('https://threatfox-api.abuse.ch/api/v1/', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'Auth-Key': apiKey },
        body: JSON.stringify(payload),
        signal: controller.signal,
      });
      clearTimeout(timeout);
      if (res.status === 401 || res.status === 403) {
        return { provider: this.name, status: 'unavailable', message: 'Xác thực ThreatFox thất bại. Kiểm tra khóa API.', reliability: 0.85, isDirectEvidence: false, checkedAt: new Date().toISOString() };
      }
      if (res.status === 429) {
        const retryAfterMs = getRetryAfterMs(res.headers);
        throw new RetryableError('ThreatFox rate limit exceeded.', retryAfterMs ?? 1000);
      }
      if (!res.ok) {
        return { provider: this.name, status: 'unavailable', message: `ThreatFox request failed (${res.status}).`, reliability: 0.85, isDirectEvidence: false, checkedAt: new Date().toISOString() };
      }
      const data = await res.json();
      if (data?.query_status === 'no_result') {
        return { provider: this.name, status: 'no_match', message: 'ThreatFox has no record for this IOC. This is not a guarantee of safety.', reliability: 0.85, isDirectEvidence: false, checkedAt: new Date().toISOString() };
      }
      if (data?.query_status === 'ok' && Array.isArray(data.data) && data.data.length > 0) {
        const ioc = data.data[0];
        const lastSeen = ioc.last_seen ? new Date(ioc.last_seen).getTime() : null;
        const isStale = lastSeen ? Date.now() - lastSeen > IOC_MAX_AGE_DAYS * 24 * 60 * 60 * 1000 : false;
        const daysSinceLastSeen = lastSeen ? Math.round((Date.now() - lastSeen) / 86400000) : null;
        const reliability = isStale ? 0.60 : 0.85;

        return {
          provider: this.name,
          status: isStale ? 'suspicious' : 'match',
          message: isStale && daysSinceLastSeen !== null
            ? `ThreatFox found ${data.data.length} IOC record(s) (last seen ${daysSinceLastSeen} days ago - data may be stale).`
            : isStale
              ? `ThreatFox found ${data.data.length} IOC record(s) (data may be stale).`
              : `ThreatFox found ${data.data.length} IOC record(s).`,
          reliability,
          isDirectEvidence: true,
          checkedAt: new Date().toISOString(),
          feedUpdatedAt: lastSeen ? new Date(lastSeen).toISOString() : null,
          details: {
            threatType: ioc.threat_type || null,
            malware: ioc.malware || null,
            iocType: ioc.ioc_type || null,
            firstSeen: ioc.first_seen || null,
            lastSeen: ioc.last_seen || null,
            reference: ioc.reference || null,
            iocStale: isStale,
          },
        };
      }
      return { provider: this.name, status: 'inconclusive', message: 'ThreatFox response was inconclusive.', reliability: 0.85, isDirectEvidence: false, checkedAt: new Date().toISOString() };
    } catch (err) {
      clearTimeout(timeout);
      if (err instanceof RetryableError) throw err;
      if (err instanceof Error && err.name === 'AbortError') {
        throw new RetryableError('ThreatFox request timed out.', 1000);
      }
      throw new RetryableError(`ThreatFox request failed: ${err instanceof Error ? err.message : String(err)}`, 0);
    }
  }

  async lookupUrl(url: string): Promise<ThreatLookupResult> {
    return this.request({ query: 'search_ioc', search_term: url, exact_match: true });
  }

  async lookupIp(ip: string): Promise<ThreatLookupResult> {
    return this.request({ query: 'search_ioc', search_term: ip, exact_match: true });
  }

  async lookupDomain(domain: string): Promise<ThreatLookupResult> {
    return this.request({ query: 'search_ioc', search_term: domain, exact_match: true });
  }

  async lookupHash(hash: string): Promise<ThreatLookupResult> {
    return this.request({ query: 'search_ioc', search_term: hash, exact_match: true });
  }
}
