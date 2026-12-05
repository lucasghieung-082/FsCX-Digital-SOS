import { ThreatLookupResult, ThreatProvider } from './provider';
import { getEnv } from './config';
import { RetryableError, getRetryAfterMs } from './ssrfProtection';

export class UrlhausProvider implements ThreatProvider {
  name = 'urlhaus';

  isConfigured() {
    return Boolean(getEnv('URLHAUS_AUTH_KEY'));
  }

  async lookupUrl(url: string): Promise<ThreatLookupResult> {
    const authKey = getEnv('URLHAUS_AUTH_KEY');
    if (!authKey) return { provider: this.name, status: 'unavailable', message: 'URLHAUS_AUTH_KEY is not configured.' };
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 10000);
    try {
      const body = new URLSearchParams({ url });
      const res = await fetch('https://urlhaus-api.abuse.ch/v1/url/', { method: 'POST', headers: { 'Auth-Key': authKey, 'Content-Type': 'application/x-www-form-urlencoded' }, body, signal: controller.signal });
      clearTimeout(timeout);
      if (res.status === 401 || res.status === 403) return { provider: this.name, status: 'unavailable', message: 'Xác thực URLhaus thất bại. Kiểm tra URLHAUS_AUTH_KEY.' };
      if (res.status === 429) {
        const retryAfterMs = getRetryAfterMs(res.headers);
        throw new RetryableError('URLhaus rate limit exceeded.', retryAfterMs ?? 1000);
      }
      if (!res.ok) return { provider: this.name, status: 'unavailable', message: `URLhaus request failed (${res.status}).` };
      const data = await res.json();
      if (data?.query_status === 'no_results') return { provider: this.name, status: 'no_match', message: 'URLhaus has no record for this URL. This is not a guarantee of safety.' };
      if (data?.query_status === 'ok') {
        return { provider: this.name, status: 'match', message: 'URLhaus has a record for this URL.', details: { threat: data.threat || null, url_status: data.url_status || null, date_added: data.date_added || null, last_online: data.last_online || null, tags: data.tags || null } };
      }
      return { provider: this.name, status: 'inconclusive', message: 'URLhaus response was inconclusive.' };
    } catch (err) {
      clearTimeout(timeout);
      if (err instanceof RetryableError) throw err;
      if (err instanceof Error && err.name === 'AbortError') throw new RetryableError('URLhaus request timed out.', 1000);
      throw new RetryableError(`URLhaus request failed: ${err instanceof Error ? err.message : String(err)}`, 0);
    }
  }
}
