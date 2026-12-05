import { ThreatLookupResult } from './provider';
import { VirusTotalProvider } from './virusTotalProvider';
import { AbuseIpDbProvider } from './abuseIpDbProvider';
import { UrlhausProvider } from './urlhausProvider';
import { OtxProvider } from './otxProvider';
import { ThreatFoxProvider } from './threatFoxProvider';
import { OpenPhishProvider } from './openPhishProvider';
import { PhishStatsProvider } from './phishStatsProvider';
import { PhishuntProvider } from './phishuntProvider';
import { ThreatViewUrlProvider } from './threatViewUrlProvider';
import { ThreatViewDomainProvider } from './threatViewDomainProvider';
import { UrlscanProvider } from './urlscanProvider';
import { PhishingDatabaseProvider } from './phishingDatabaseProvider';
import { FeodoTrackerProvider } from './feodoTrackerProvider';
import { getEnv } from './config';
import { RetryableError, getRetryAfterMs } from './ssrfProtection';

interface CacheEntry {
  results: ThreatLookupResult[];
  expiry: number;
}

const cache = new Map<string, CacheEntry>();
const CACHE_TTL = 5 * 60 * 1000; // 5 minutes
const MAX_RETRIES = 3;
const BASE_RETRY_DELAY_MS = 1000;
const MAX_RETRY_DELAY_MS = 8000;

const RETRYABLE_CODES = new Set([
  'ECONNRESET',
  'ETIMEDOUT',
  'ENOTFOUND',
  'ECONNREFUSED',
  'EAI_AGAIN',
  'ENETUNREACH',
]);

const providerReliability: Record<string, number> = {
  'virustotal-v3': 0.95,
  'urlhaus': 0.85,
  'threatfox-abusech': 0.85,
  'openphish-community': 0.80,
  'alienvault-otx': 0.80,
  'abuseipdb-v2': 0.80,
  'phishstats': 0.80,
  'phishunt': 0.80,
  'threatview-url': 0.80,
  'threatview-domain': 0.80,
  'urlscan-io': 0.75,
  'phishing-database': 0.85,
  'feodo-tracker': 0.85,
};

function getCacheKey(kind: string, value: string): string {
  return `${kind}:${value.toLowerCase()}`;
}

function isRetryableError(err: unknown): boolean {
  if (err instanceof RetryableError) return true;
  if (err instanceof Error) {
    const code = (err as any).code;
    if (RETRYABLE_CODES.has(code)) return true;
    if (err.name === 'AbortError') return true;
  }
  return false;
}

function isRetryableHttpStatus(status: number): boolean {
  return status === 429 || status >= 500;
}

function jitter(ms: number): number {
  return ms + Math.floor(Math.random() * 500);
}

function delay(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function sanitizeError(err: unknown): string {
  if (err instanceof Error) {
    return err.message.replace(/[A-Za-z0-9\-_]{20,}/g, '[REDACTED]');
  }
  return String(err);
}

async function withRetry<T>(fn: () => Promise<T>, retries: number = MAX_RETRIES): Promise<T> {
  let lastErr: unknown;
  for (let attempt = 0; attempt <= retries; attempt++) {
    try {
      return await fn();
    } catch (err) {
      lastErr = err;
      if (attempt < retries && isRetryableError(err)) {
        let waitMs: number;
        if (err instanceof RetryableError) {
          waitMs = Math.max(err.retryAfterMs, BASE_RETRY_DELAY_MS);
        } else {
          waitMs = Math.min(BASE_RETRY_DELAY_MS * Math.pow(2, attempt), MAX_RETRY_DELAY_MS);
        }
        await delay(jitter(waitMs));
        continue;
      }
      throw err;
    }
  }
  throw lastErr;
}

async function lookupWithRetry(
  providerName: string,
  fn: () => Promise<ThreatLookupResult>
): Promise<ThreatLookupResult> {
  try {
    return await withRetry(fn);
  } catch (err) {
    console.error(`[ThreatIntel] Provider ${providerName} failed after ${MAX_RETRIES} retries:`, sanitizeError(err));
    return {
      provider: providerName,
      status: 'unavailable',
      message: err instanceof Error ? err.message : 'Provider failed.',
      checkedAt: new Date().toISOString(),
      reliability: providerReliability[providerName] || 0.5,
    };
  }
}

function isOpenPhishEnabled(): boolean {
  return getEnv('OPENPHISH_ENABLED')?.toLowerCase() === 'true';
}

export interface AggregatedThreatIntel {
  overallStatus: 'match' | 'no_match' | 'unavailable' | 'insufficient_data';
  directEvidenceCount: number;
  suspiciousCount: number;
  independentSourceCount: number;
  unavailableCount: number;
  noMatchCount: number;
  confidenceScore: number;
  summaryVi: string;
  summaryEn: string;
  providers: ThreatLookupResult[];
}

export function aggregateThreatIntelligence(results: ThreatLookupResult[]): AggregatedThreatIntel {
  const directEvidence = results.filter((r) => r.status === 'match' || r.status === 'malicious');
  const suspicious = results.filter((r) => r.status === 'suspicious');
  const noMatch = results.filter((r) => r.status === 'no_match');
  const unavailable = results.filter((r) => r.status === 'unavailable' || r.status === 'error');
  const inconclusive = results.filter((r) => r.status === 'inconclusive');

  function sourceKey(r: ThreatLookupResult): string {
    return r.sourceGroup || r.provider;
  }

  const directIndependentSources = new Set([...directEvidence.map(sourceKey)]).size;
  const suspiciousIndependentSources = new Set([...suspicious.map(sourceKey)]).size;

  let overallStatus: 'match' | 'no_match' | 'unavailable' | 'insufficient_data';
  let confidenceScore = 0;

  if (directEvidence.length > 0) {
    overallStatus = 'match';
    const maxReliability = Math.max(...directEvidence.map((r) => r.reliability || 0.5));
    confidenceScore = Math.min(100, Math.round(60 + directIndependentSources * 15 + maxReliability * 25));
  } else if (suspicious.length > 0 && directEvidence.length === 0) {
    overallStatus = 'insufficient_data';
    const maxReliability = Math.max(...suspicious.map((r) => r.reliability || 0.5));
    confidenceScore = Math.min(60, Math.round(20 + suspiciousIndependentSources * 5 + maxReliability * 15));
  } else if (unavailable.length === results.length && results.length > 0) {
    overallStatus = 'insufficient_data';
    confidenceScore = 0;
  } else if (noMatch.length > 0 && unavailable.length === 0) {
    overallStatus = 'no_match';
    confidenceScore = Math.round((noMatch.length / results.length) * 60);
  } else if (noMatch.length > 0 && unavailable.length > 0) {
    overallStatus = 'insufficient_data';
    confidenceScore = Math.round((noMatch.length / results.length) * 40);
  } else {
    overallStatus = 'insufficient_data';
    confidenceScore = 0;
  }

  let summaryVi: string;
  let summaryEn: string;
  if (overallStatus === 'match') {
    summaryVi = `${directIndependentSources} nguồn độc lập phát hiện đe dọa trực tiếp.`;
    summaryEn = `${directIndependentSources} independent source(s) detected direct threat.`;
  } else if (overallStatus === 'no_match') {
    summaryVi = 'Không nguồn nào phát hiện đe dọa. Điều này không đồng nghĩa với an toàn tuyệt đối.';
    summaryEn = 'No source detected threat. This is not a guarantee of safety.';
  } else if (suspicious.length > 0 && directEvidence.length === 0) {
    summaryVi = `Có ${suspicious.length} nguồn cho thấy dấu hiệu đáng ngờ (bằng chứng gián tiếp), cần kiểm tra thêm.`;
    summaryEn = `${suspicious.length} source(s) show indirect suspicion signals, further verification needed.`;
  } else {
    summaryVi = 'Không đủ dữ liệu để kết luận về danh tiếng.';
    summaryEn = 'Insufficient data to conclude reputation.';
  }

  return {
    overallStatus,
    directEvidenceCount: directEvidence.length,
    suspiciousCount: suspicious.length,
    independentSourceCount: overallStatus === 'match'
      ? directIndependentSources
      : overallStatus === 'insufficient_data' && suspicious.length > 0
        ? suspiciousIndependentSources
        : 0,
    unavailableCount: unavailable.length,
    noMatchCount: noMatch.length,
    confidenceScore,
    summaryVi,
    summaryEn,
    providers: results,
  };
}

export async function runUnifiedThreatLookup(kind: 'url' | 'ip' | 'domain' | 'hash', value: string): Promise<ThreatLookupResult[]> {
  const cacheKey = getCacheKey(kind, value);
  const cached = cache.get(cacheKey);
  if (cached && Date.now() < cached.expiry) {
    return cached.results;
  }

  const providers: Promise<ThreatLookupResult>[] = [];
  if (kind === 'url') {
    providers.push(lookupWithRetry('virustotal-v3', () => new VirusTotalProvider().lookupUrl(value)));
    providers.push(lookupWithRetry('urlhaus', () => new UrlhausProvider().lookupUrl(value)));
    providers.push(lookupWithRetry('alienvault-otx', () => new OtxProvider().lookupUrl(value)));
    providers.push(lookupWithRetry('threatfox-abusech', () => new ThreatFoxProvider().lookupUrl(value)));
    if (isOpenPhishEnabled()) {
      providers.push(lookupWithRetry('openphish-community', () => new OpenPhishProvider().lookupUrl(value)));
    }
    providers.push(lookupWithRetry('phishstats', () => new PhishStatsProvider().lookupUrl(value)));
    providers.push(lookupWithRetry('threatview-url', () => new ThreatViewUrlProvider().lookupUrl(value)));
    providers.push(lookupWithRetry('threatview-domain', () => new ThreatViewDomainProvider().lookupUrl(value)));
    providers.push(lookupWithRetry('phishunt', () => new PhishuntProvider().lookupUrl(value)));
    providers.push(lookupWithRetry('urlscan-io', () => new UrlscanProvider().lookupUrl(value)));
    providers.push(lookupWithRetry('phishing-database', () => new PhishingDatabaseProvider().lookupUrl(value)));
  }
  if (kind === 'ip') {
    providers.push(lookupWithRetry('virustotal-v3', () => new VirusTotalProvider().lookupIp(value)));
    providers.push(lookupWithRetry('abuseipdb-v2', () => new AbuseIpDbProvider().lookupIp(value)));
    providers.push(lookupWithRetry('alienvault-otx', () => new OtxProvider().lookupIp(value)));
    providers.push(lookupWithRetry('threatfox-abusech', () => new ThreatFoxProvider().lookupIp(value)));
    providers.push(lookupWithRetry('phishing-database', () => new PhishingDatabaseProvider().lookupIp(value)));
    providers.push(lookupWithRetry('feodo-tracker', () => new FeodoTrackerProvider().lookupIp(value)));
  }
  if (kind === 'domain') {
    providers.push(lookupWithRetry('virustotal-v3', () => new VirusTotalProvider().lookupDomain(value)));
    providers.push(lookupWithRetry('alienvault-otx', () => new OtxProvider().lookupDomain(value)));
    providers.push(lookupWithRetry('threatfox-abusech', () => new ThreatFoxProvider().lookupDomain(value)));
    providers.push(lookupWithRetry('threatview-domain', () => new ThreatViewDomainProvider().lookupDomain(value)));
    providers.push(lookupWithRetry('urlscan-io', () => new UrlscanProvider().lookupDomain(value)));
    providers.push(lookupWithRetry('phishing-database', () => new PhishingDatabaseProvider().lookupDomain(value)));
  }
  if (kind === 'hash') {
    providers.push(lookupWithRetry('virustotal-v3', () => new VirusTotalProvider().lookupHash(value)));
    providers.push(lookupWithRetry('alienvault-otx', () => new OtxProvider().lookupHash(value)));
    providers.push(lookupWithRetry('threatfox-abusech', () => new ThreatFoxProvider().lookupHash(value)));
  }

  const results = await Promise.all(providers);

  const enriched = results.map((r: ThreatLookupResult) => ({
    ...r,
    checkedAt: r.checkedAt || new Date().toISOString(),
    reliability: providerReliability[r.provider] || 0.5,
    isDirectEvidence: r.status === 'match' || r.status === 'malicious',
  }));

  cache.set(cacheKey, { results: enriched, expiry: Date.now() + CACHE_TTL });
  return enriched;
}
