import { ThreatLookupResult, ThreatProvider } from './provider';
import { MAX_DOWNLOAD_BYTES, FETCH_TIMEOUT_MS } from './ssrfProtection';

const LINKS_FEED = 'https://raw.githubusercontent.com/mitchellkrogza/Phishing.Database/master/phishing-links-ACTIVE.txt';
const DOMAINS_FEED = 'https://raw.githubusercontent.com/mitchellkrogza/Phishing.Database/master/phishing-domains-ACTIVE.txt';
const IPS_FEED = 'https://raw.githubusercontent.com/mitchellkrogza/Phishing.Database/master/phishing-IPs-ACTIVE.txt';
const FEED_TTL = 4 * 60 * 60 * 1000; // 4 hours
const MAX_FEED_ENTRIES = 200000;

interface FeedCache {
  entries: Set<string>;
  updatedAt: number;
}

interface FeedState {
  cache: FeedCache | null;
  refreshPromise: Promise<FeedCache | null> | null;
}

const linksState: FeedState = { cache: null, refreshPromise: null };
const domainsState: FeedState = { cache: null, refreshPromise: null };
const ipsState: FeedState = { cache: null, refreshPromise: null };

async function refreshFeed(url: string): Promise<FeedCache> {
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), FETCH_TIMEOUT_MS);
  try {
    const res = await fetch(url, { signal: controller.signal });
    clearTimeout(timeout);
    if (!res.ok) {
      throw new Error(`Phishing.Database feed returned ${res.status}`);
    }

    const contentLength = res.headers.get('content-length');
    if (contentLength) {
      const len = Number(contentLength);
      if (!Number.isNaN(len) && len > MAX_DOWNLOAD_BYTES) {
        throw new Error('Feed download size exceeds limit.');
      }
    }

    const chunks: string[] = [];
    let totalBytes = 0;
    const reader = res.body?.getReader();
    if (!reader) {
      throw new Error('Feed response body is not readable.');
    }

    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      const chunk = new TextDecoder().decode(value, { stream: true });
      chunks.push(chunk);
      totalBytes += value.length;
      if (totalBytes > MAX_DOWNLOAD_BYTES) {
        throw new Error('Feed download size exceeds limit.');
      }
    }

    const text = chunks.join('');
    const entries = new Set<string>();
    let entryCount = 0;

    for (const line of text.split('\n')) {
      const trimmed = line.trim().toLowerCase();
      if (trimmed.length === 0 || trimmed.startsWith('#')) continue;
      entries.add(trimmed);
      entryCount++;
      if (entryCount >= MAX_FEED_ENTRIES) break;
    }

    return { entries, updatedAt: Date.now() };
  } catch {
    clearTimeout(timeout);
    throw new Error('Phishing.Database feed fetch failed');
  }
}

async function getFeed(url: string, state: FeedState): Promise<FeedCache | null> {
  const now = Date.now();
  if (state.cache && now - state.cache.updatedAt < FEED_TTL) {
    return state.cache;
  }

  if (state.refreshPromise) {
    return await state.refreshPromise;
  }

  state.refreshPromise = (async () => {
    try {
      const refreshed = await refreshFeed(url);
      state.cache = refreshed;
      return refreshed;
    } catch {
      return state.cache;
    } finally {
      state.refreshPromise = null;
    }
  })();

  return await state.refreshPromise;
}

/**
 * Checks if targetDomain matches any domain in the feed.
 * Supports exact match and subdomain match.
 * O(k) where k = number of domain parts.
 */
function domainInFeed(domain: string, exactDomains: Set<string>): boolean {
  if (exactDomains.has(domain)) {
    return true;
  }
  const parts = domain.split('.');
  for (let i = 1; i < parts.length; i++) {
    const parent = parts.slice(i).join('.');
    if (exactDomains.has(parent)) {
      return true;
    }
  }
  return false;
}

export class PhishingDatabaseProvider implements ThreatProvider {
  name = 'phishing-database';
  sourceGroup = 'phishing-feed';

  isConfigured() {
    return true;
  }

  async lookupUrl(url: string): Promise<ThreatLookupResult> {
    const normalizedUrl = url.trim().toLowerCase();
    const feed = await getFeed(LINKS_FEED, linksState);
    if (!feed) {
      return {
        provider: this.name,
        status: 'unavailable',
        message: 'Phishing.Database không khả dụng.',
        reliability: 0.85,
        sourceGroup: this.sourceGroup,
        isDirectEvidence: false,
        checkedAt: new Date().toISOString(),
        feedUpdatedAt: null,
      };
    }
    const isStale = Date.now() - feed.updatedAt > FEED_TTL;
    const isMatch = feed.entries.has(normalizedUrl);

    if (isMatch) {
      return {
        provider: this.name,
        status: 'match',
        message: 'Phishing.Database phát hiện đường link này là lừa đảo.',
        reliability: 0.85,
        sourceGroup: this.sourceGroup,
        isDirectEvidence: true,
        checkedAt: new Date().toISOString(),
        feedUpdatedAt: new Date(feed.updatedAt).toISOString(),
      };
    }
    if (isStale) {
      return {
        provider: this.name,
        status: 'unavailable',
        message: 'Dữ liệu Phishing.Database đã quá hạn. Không thể xác nhận không khớp.',
        reliability: 0.65,
        sourceGroup: this.sourceGroup,
        isDirectEvidence: false,
        checkedAt: new Date().toISOString(),
        feedUpdatedAt: new Date(feed.updatedAt).toISOString(),
        details: { feedStale: true },
      };
    }
    return {
      provider: this.name,
      status: 'no_match',
      message: 'Phishing.Database không có bản ghi cho đường link này.',
      reliability: 0.85,
      sourceGroup: this.sourceGroup,
      isDirectEvidence: false,
      checkedAt: new Date().toISOString(),
      feedUpdatedAt: new Date(feed.updatedAt).toISOString(),
    };
  }

  async lookupDomain(domain: string): Promise<ThreatLookupResult> {
    const normalizedDomain = domain.trim().toLowerCase();
    const feed = await getFeed(DOMAINS_FEED, domainsState);
    if (!feed) {
      return {
        provider: this.name,
        status: 'unavailable',
        message: 'Phishing.Database không khả dụng.',
        reliability: 0.85,
        sourceGroup: this.sourceGroup,
        isDirectEvidence: false,
        checkedAt: new Date().toISOString(),
        feedUpdatedAt: null,
      };
    }
    const isStale = Date.now() - feed.updatedAt > FEED_TTL;
    const isMatch = domainInFeed(normalizedDomain, feed.entries);
    if (isMatch) {
      return {
        provider: this.name,
        status: 'match',
        message: 'Phishing.Database phát hiện tên miền này là lừa đảo.',
        reliability: 0.85,
        sourceGroup: this.sourceGroup,
        isDirectEvidence: true,
        checkedAt: new Date().toISOString(),
        feedUpdatedAt: new Date(feed.updatedAt).toISOString(),
      };
    }
    if (isStale) {
      return {
        provider: this.name,
        status: 'unavailable',
        message: 'Dữ liệu Phishing.Database đã quá hạn. Không thể xác nhận không khớp.',
        reliability: 0.65,
        sourceGroup: this.sourceGroup,
        isDirectEvidence: false,
        checkedAt: new Date().toISOString(),
        feedUpdatedAt: new Date(feed.updatedAt).toISOString(),
        details: { feedStale: true },
      };
    }
    return {
      provider: this.name,
      status: 'no_match',
      message: 'Phishing.Database không có bản ghi cho tên miền này.',
      reliability: 0.85,
      sourceGroup: this.sourceGroup,
      isDirectEvidence: false,
      checkedAt: new Date().toISOString(),
      feedUpdatedAt: new Date(feed.updatedAt).toISOString(),
    };
  }

  async lookupIp(ip: string): Promise<ThreatLookupResult> {
    const normalizedIp = ip.trim().toLowerCase();
    const feed = await getFeed(IPS_FEED, ipsState);
    if (!feed) {
      return {
        provider: this.name,
        status: 'unavailable',
        message: 'Phishing.Database không khả dụng.',
        reliability: 0.85,
        sourceGroup: this.sourceGroup,
        isDirectEvidence: false,
        checkedAt: new Date().toISOString(),
        feedUpdatedAt: null,
      };
    }
    const isStale = Date.now() - feed.updatedAt > FEED_TTL;
    const isMatch = feed.entries.has(normalizedIp);
    if (isMatch) {
      return {
        provider: this.name,
        status: 'match',
        message: 'Phishing.Database phát hiện địa chỉ IP này là nguy hiểm.',
        reliability: 0.85,
        sourceGroup: this.sourceGroup,
        isDirectEvidence: true,
        checkedAt: new Date().toISOString(),
        feedUpdatedAt: new Date(feed.updatedAt).toISOString(),
      };
    }
    if (isStale) {
      return {
        provider: this.name,
        status: 'unavailable',
        message: 'Dữ liệu Phishing.Database đã quá hạn. Không thể xác nhận không khớp.',
        reliability: 0.65,
        sourceGroup: this.sourceGroup,
        isDirectEvidence: false,
        checkedAt: new Date().toISOString(),
        feedUpdatedAt: new Date(feed.updatedAt).toISOString(),
        details: { feedStale: true },
      };
    }
    return {
      provider: this.name,
      status: 'no_match',
      message: 'Phishing.Database không có bản ghi cho địa chỉ IP này.',
      reliability: 0.85,
      sourceGroup: this.sourceGroup,
      isDirectEvidence: false,
      checkedAt: new Date().toISOString(),
      feedUpdatedAt: new Date(feed.updatedAt).toISOString(),
    };
  }

  async lookupHash(_hash: string): Promise<ThreatLookupResult> {
    return {
      provider: this.name,
      status: 'unavailable',
      message: 'Phishing.Database không tra cứu mã băm.',
      reliability: 0.85,
      sourceGroup: this.sourceGroup,
      isDirectEvidence: false,
      checkedAt: new Date().toISOString(),
    };
  }
}
