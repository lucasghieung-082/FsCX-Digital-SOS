import assert from 'node:assert/strict';
import { afterEach, test } from 'node:test';
import { PhishuntProvider } from '../../server/services/threat-intelligence/phishuntProvider';
import { RetryableError } from '../../server/services/threat-intelligence/ssrfProtection';

const realFetch = globalThis.fetch;

function mockFetch(impl: (url: string, init: RequestInit) => Promise<Response>) {
  globalThis.fetch = ((url: string, init: RequestInit) => impl(url, init)) as typeof fetch;
}

afterEach(() => {
  globalThis.fetch = realFetch;
});

function jsonResponse(body: unknown, status = 200) {
  return new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });
}

test('Phishunt: isConfigured returns true (no API key needed)', () => {
  const provider = new PhishuntProvider();
  assert.equal(provider.isConfigured(), true);
});

test('Phishunt: match when verdict is phishing', async () => {
  mockFetch(async () => jsonResponse({
    verdict: 'phishing',
    verdict_confidence: 'high',
    known: { in_active_feed: true, previously_active: false },
    live_analysis: { url_risk_score: 90, url_risk: 'critical' },
    external_feeds: { listed: true },
  }));
  const provider = new PhishuntProvider();
  const result = await provider.lookupUrl('https://evil.example.com/login');
  assert.equal(result.status, 'match');
  assert.equal(result.isDirectEvidence, true);
  assert.ok(result.message.includes('xác nhận'));
});

test('Phishunt: match when in_active_feed is true', async () => {
  mockFetch(async () => jsonResponse({
    verdict: 'no_evidence',
    known: { in_active_feed: true },
    live_analysis: { url_risk_score: 5, url_risk: 'minimal' },
    external_feeds: { listed: false },
  }));
  const provider = new PhishuntProvider();
  const result = await provider.lookupUrl('https://evil.example.com/login');
  assert.equal(result.status, 'match');
});

test('Phishunt: suspicious when verdict is suspicious', async () => {
  mockFetch(async () => jsonResponse({
    verdict: 'suspicious',
    verdict_confidence: 'medium',
    known: { in_active_feed: false },
    live_analysis: { url_risk_score: 40, url_risk: 'medium' },
    external_feeds: { listed: false },
  }));
  const provider = new PhishuntProvider();
  const result = await provider.lookupUrl('https://evil.example.com/login');
  assert.equal(result.status, 'suspicious');
  assert.equal(result.isDirectEvidence, false);
  assert.ok(result.message.includes('dấu hiệu đáng ngờ'));
});

test('Phishunt: suspicious when url_risk_score >= 30', async () => {
  mockFetch(async () => jsonResponse({
    verdict: 'no_evidence',
    known: { in_active_feed: false },
    live_analysis: { url_risk_score: 35, url_risk: 'low' },
    external_feeds: { listed: false },
  }));
  const provider = new PhishuntProvider();
  const result = await provider.lookupUrl('https://evil.example.com/login');
  assert.equal(result.status, 'suspicious');
});

test('Phishunt: no_match when no evidence', async () => {
  mockFetch(async () => jsonResponse({
    verdict: 'no_evidence',
    known: { in_active_feed: false, previously_active: false },
    live_analysis: { url_risk_score: 8, url_risk: 'minimal' },
    external_feeds: { listed: false },
  }));
  const provider = new PhishuntProvider();
  const result = await provider.lookupUrl('https://example.com');
  assert.equal(result.status, 'no_match');
  assert.equal(result.isDirectEvidence, false);
});

test('Phishunt: unavailable on HTTP 429 rate limit', async () => {
  mockFetch(async () => jsonResponse({ error: 'rate limit' }, 429));
  const provider = new PhishuntProvider();
  await assert.rejects(
    async () => await provider.lookupUrl('https://example.com'),
    (err: unknown) => {
      assert.ok(err instanceof RetryableError);
      assert.ok(err.message.includes('giới hạn tốc độ'));
      return true;
    }
  );
});

test('Phishunt: unavailable on timeout', async () => {
  mockFetch(
    (_url, init) =>
      new Promise((_resolve, reject) => {
        init.signal?.addEventListener('abort', () => {
          const abort = new Error('aborted');
          abort.name = 'AbortError';
          reject(abort);
        });
      })
  );
  const provider = new PhishuntProvider();
  await assert.rejects(
    async () => await provider.lookupUrl('https://example.com'),
    (err: unknown) => {
      assert.ok(err instanceof RetryableError);
      assert.ok(err.message.includes('hết thời gian chờ'));
      return true;
    }
  );
});

test('Phishunt: unavailable on malformed response', async () => {
  mockFetch(async () => new Response('not json', { status: 200, headers: { 'content-type': 'text/plain' } }));
  const provider = new PhishuntProvider();
  await assert.rejects(
    async () => await provider.lookupUrl('https://example.com'),
    (err: unknown) => {
      assert.ok(err instanceof RetryableError);
      return true;
    }
  );
});

test('Phishunt: unavailable on network failure', async () => {
  mockFetch(async () => { throw new TypeError('fetch failed'); });
  const provider = new PhishuntProvider();
  await assert.rejects(
    async () => await provider.lookupUrl('https://example.com'),
    (err: unknown) => {
      assert.ok(err instanceof RetryableError);
      return true;
    }
  );
});

test('Phishunt: lookupIp returns unavailable', async () => {
  const provider = new PhishuntProvider();
  const result = await provider.lookupIp('8.8.8.8');
  assert.equal(result.status, 'unavailable');
});
