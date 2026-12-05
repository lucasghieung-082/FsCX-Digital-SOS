import { ThreatLookupResult, ThreatProvider } from './provider';
import { MAX_DOWNLOAD_BYTES, FETCH_TIMEOUT_MS } from './ssrfProtection';

const FEED_URL = 'https://threatview.io/Downloads/URL-High-Confidence-Feed.txt';
const FEED_TTL = 60 * 60 * 1000; // 1 hour
const MAX_FEED_ENTRIES = 200000; // Maximum entries to parse from feed

interface FeedCache {
  urls: Set<string>;
  updatedAt: number;
}

let feedCache: FeedCache | null = null;
let refreshPromise: Promise<FeedCache | null> | null = null;

async function refreshFeed(): Promise<FeedCache> {
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), FETCH_TIMEOUT_MS);
  try {
    const res = await fetch(FEED_URL, { signal: controller.signal });
    clearTimeout(timeout);
    if (!res.ok) {
      throw new Error(`ThreatView URL feed returned ${res.status}`);
    }

    // Enforce max download size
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
    const urls = new Set<string>();
    let entryCount = 0;

    for (const line of text.split('\n')) {
      const trimmed = line.trim().toLowerCase();
      if (trimmed.length === 0 || trimmed.startsWith('#')) continue;
      urls.add(trimmed);
      entryCount++;
      if (entryCount >= MAX_FEED_ENTRIES) break;
    }

    return { urls, updatedAt: Date.now() };
  } catch {
    clearTimeout(timeout);
    throw new Error('ThreatView URL feed fetch failed');
  }
}

async function getFeed(): Promise<FeedCache | null> {
  const now = Date.now();
  if (feedCache && now - feedCache.updatedAt < FEED_TTL) {
    return feedCache;
  }

  // Concurrent refresh locking: only one refresh at a time
  if (refreshPromise) {
    return refreshPromise;
  }

  refreshPromise = (async () => {
    try {
      feedCache = await refreshFeed();
      return feedCache;
    } catch {
      if (feedCache) {
        return feedCache;
      }
      return null;
    } finally {
      refreshPromise = null;
    }
  })();

  return refreshPromise;
}

export class ThreatViewUrlProvider implements ThreatProvider {
  name = 'threatview-url';
  sourceGroup = 'threatview-feed';

  isConfigured() {
    return true;
  }

  async lookupUrl(url: string): Promise<ThreatLookupResult> {
    const feed = await getFeed();
    if (!feed) {
      return {
        provider: this.name,
        status: 'unavailable',
        message: 'ThreatView URL feed không khả dụng.',
        reliability: 0.80,
        sourceGroup: this.sourceGroup,
        isDirectEvidence: false,
        checkedAt: new Date().toISOString(),
        feedUpdatedAt: null,
      };
    }

    const isStale = Date.now() - feed.updatedAt > FEED_TTL;
    const normalizedUrl = url.trim().toLowerCase();
    const isMatch = feed.urls.has(normalizedUrl);

    if (isMatch) {
      return {
        provider: this.name,
        status: 'match',
        message: 'ThreatView URL feed phát hiện đường link này là nguy hiểm.',
        reliability: 0.80,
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
        message: 'Dữ liệu ThreatView URL feed đã quá hạn. Không thể xác nhận không khớp.',
        reliability: 0.60,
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
      message: 'ThreatView URL feed không có bản ghi cho đường link này.',
      reliability: 0.80,
      sourceGroup: this.sourceGroup,
      isDirectEvidence: false,
      checkedAt: new Date().toISOString(),
      feedUpdatedAt: new Date(feed.updatedAt).toISOString(),
    };
  }

  async lookupIp(_ip: string): Promise<ThreatLookupResult> {
    return {
      provider: this.name,
      status: 'unavailable',
      message: 'ThreatView URL feed chỉ tra cứu URL.',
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
      message: 'ThreatView URL feed chỉ tra cứu URL.',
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
      message: 'ThreatView URL feed chỉ tra cứu URL.',
      reliability: 0.80,
      sourceGroup: this.sourceGroup,
      isDirectEvidence: false,
      checkedAt: new Date().toISOString(),
    };
  }
}
