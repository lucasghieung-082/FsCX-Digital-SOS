import { ThreatLookupResult, ThreatProvider } from './provider';
import { MAX_DOWNLOAD_BYTES, FETCH_TIMEOUT_MS } from './ssrfProtection';

const FEED_URL = 'https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.json';
const FEED_TTL = 4 * 60 * 60 * 1000; // 4 hours
const MAX_FEED_ENTRIES = 200000;

interface FeedEntry {
  ip: string;
  port?: number | null;
  status?: string | null;
  hostname?: string | null;
  asNumber?: number | null;
  asName?: string | null;
  country?: string | null;
  firstSeen?: string | null;
  lastOnline?: string | null;
  malware?: string | null;
}

interface FeedCache {
  ips: Map<string, FeedEntry>;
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
    const res = await fetch(FEED_URL, { signal: controller.signal });
    clearTimeout(timeout);
    if (!res.ok) {
      throw new Error(`Feodo Tracker feed returned ${res.status}`);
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
    const data = JSON.parse(text);
    if (!Array.isArray(data)) {
      throw new Error('Feodo Tracker feed returned invalid format');
    }

    const ips = new Map<string, FeedEntry>();
    let entryCount = 0;
    for (const item of data) {
      const ip = String(item?.ip_address || '').trim();
      if (!ip) continue;
      ips.set(ip, {
        ip,
        port: item.port ?? null,
        status: item.status ?? null,
        hostname: item.hostname ?? null,
        asNumber: item.as_number ?? null,
        asName: item.as_name ?? null,
        country: item.country ?? null,
        firstSeen: item.first_seen ?? null,
        lastOnline: item.last_online ?? null,
        malware: item.malware ?? null,
      });
      entryCount++;
      if (entryCount >= MAX_FEED_ENTRIES) break;
    }
    return { ips, updatedAt: Date.now() };
  } catch {
    clearTimeout(timeout);
    throw new Error('Feodo Tracker feed fetch failed');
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

export class FeodoTrackerProvider implements ThreatProvider {
  name = 'feodo-tracker';
  sourceGroup = 'feodo';

  isConfigured() {
    return true;
  }

  async lookupIp(ip: string): Promise<ThreatLookupResult> {
    const normalizedIp = ip.trim();
    const feed = await getFeed();
    if (!feed) {
      return {
        provider: this.name,
        status: 'unavailable',
        message: 'Feodo Tracker không khả dụng.',
        reliability: 0.85,
        sourceGroup: this.sourceGroup,
        isDirectEvidence: false,
        checkedAt: new Date().toISOString(),
        feedUpdatedAt: null,
      };
    }
    const isStale = Date.now() - feed.updatedAt > FEED_TTL;
    const entry = feed.ips.get(normalizedIp);
    if (entry) {
      return {
        provider: this.name,
        status: 'match',
        message: `Feodo Tracker phát hiện địa chỉ IP này là C2/botnet (${entry.malware || 'không rõ'}).`,
        reliability: 0.85,
        sourceGroup: this.sourceGroup,
        isDirectEvidence: true,
        checkedAt: new Date().toISOString(),
        feedUpdatedAt: new Date(feed.updatedAt).toISOString(),
        details: {
          ip: entry.ip,
          port: entry.port,
          status: entry.status,
          hostname: entry.hostname,
          asNumber: entry.asNumber,
          asName: entry.asName,
          country: entry.country,
          firstSeen: entry.firstSeen,
          lastOnline: entry.lastOnline,
          malware: entry.malware,
        },
      };
    }
    if (isStale) {
      return {
        provider: this.name,
        status: 'unavailable',
        message: 'Dữ liệu Feodo Tracker đã quá hạn. Không thể xác nhận không khớp.',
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
      message: 'Feodo Tracker không có bản ghi cho địa chỉ IP này.',
      reliability: 0.85,
      sourceGroup: this.sourceGroup,
      isDirectEvidence: false,
      checkedAt: new Date().toISOString(),
      feedUpdatedAt: new Date(feed.updatedAt).toISOString(),
    };
  }

  async lookupUrl(_url: string): Promise<ThreatLookupResult> {
    return {
      provider: this.name,
      status: 'unavailable',
      message: 'Feodo Tracker chỉ tra cứu địa chỉ IP.',
      reliability: 0.85,
      sourceGroup: this.sourceGroup,
      isDirectEvidence: false,
      checkedAt: new Date().toISOString(),
    };
  }

  async lookupDomain(_domain: string): Promise<ThreatLookupResult> {
    return {
      provider: this.name,
      status: 'unavailable',
      message: 'Feodo Tracker chỉ tra cứu địa chỉ IP.',
      reliability: 0.85,
      sourceGroup: this.sourceGroup,
      isDirectEvidence: false,
      checkedAt: new Date().toISOString(),
    };
  }

  async lookupHash(_hash: string): Promise<ThreatLookupResult> {
    return {
      provider: this.name,
      status: 'unavailable',
      message: 'Feodo Tracker chỉ tra cứu địa chỉ IP.',
      reliability: 0.85,
      sourceGroup: this.sourceGroup,
      isDirectEvidence: false,
      checkedAt: new Date().toISOString(),
    };
  }
}
