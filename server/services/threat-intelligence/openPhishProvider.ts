import { ThreatLookupResult, ThreatProvider } from './provider';
import { getEnv } from './config';
import { MAX_DOWNLOAD_BYTES, FETCH_TIMEOUT_MS } from './ssrfProtection';

const OPENPHISH_FEED_URL = 'https://openphish.com/feed.txt';
const FEED_TTL = 12 * 60 * 60 * 1000; // 12 hours
const MAX_FEED_ENTRIES = 200000;

interface FeedCache {
  urls: Set<string>;
  updatedAt: number;
}

interface FeedState {
  cache: FeedCache | null;
  refreshPromise: Promise<FeedCache | null> | null;
}

const state: FeedState = { cache: null, refreshPromise: null };

async function refreshFeed(): Promise<FeedCache> {
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), FETCH_TIMEOUT_MS);
  try {
    const res = await fetch(OPENPHISH_FEED_URL, { signal: controller.signal });
    clearTimeout(timeout);
    if (!res.ok) {
      throw new Error(`OpenPhish feed returned ${res.status}`);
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
    throw new Error('OpenPhish feed fetch failed');
  }
}

async function getFeed(): Promise<FeedCache | null> {
  const now = Date.now();
  if (state.cache && now - state.cache.updatedAt < FEED_TTL) {
    return state.cache;
  }

  if (state.refreshPromise) {
    return await state.refreshPromise;
  }

  state.refreshPromise = (async () => {
    try {
      const refreshed = await refreshFeed();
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

export class OpenPhishProvider implements ThreatProvider {
  name = 'openphish-community';
  sourceGroup = 'phishing-feed';

  isConfigured() {
    return getEnv('OPENPHISH_ENABLED')?.toLowerCase() === 'true';
  }

  async lookupUrl(url: string): Promise<ThreatLookupResult> {
    const feed = await getFeed();

    if (!feed) {
      return {
        provider: this.name,
        status: 'unavailable',
        message: 'OpenPhish feed không khả dụng.',
        reliability: 0.80,
        sourceGroup: this.sourceGroup,
        isDirectEvidence: false,
        checkedAt: new Date().toISOString(),
        feedUpdatedAt: null,
      };
    }

    const isStale = Date.now() - feed.updatedAt > FEED_TTL;
    const normalizedUrl = url.toLowerCase().trim();
    const isMatch = feed.urls.has(normalizedUrl);

    if (isMatch) {
      return {
        provider: this.name,
        status: 'match',
        message: 'OpenPhish feed phát hiện đường link này là lừa đảo.',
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
        message: 'Dữ liệu OpenPhish feed đã quá hạn. Không thể xác nhận không khớp.',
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
      message: 'OpenPhish feed không có bản ghi cho đường link này.',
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
      message: 'OpenPhish feed chỉ tra cứu URL.',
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
      message: 'OpenPhish feed chỉ tra cứu URL.',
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
      message: 'OpenPhish feed chỉ tra cứu URL.',
      reliability: 0.80,
      sourceGroup: this.sourceGroup,
      isDirectEvidence: false,
      checkedAt: new Date().toISOString(),
    };
  }
}
