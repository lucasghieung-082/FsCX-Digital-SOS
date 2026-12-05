import assert from 'node:assert/strict';
import { afterEach, test } from 'node:test';
import { PhishStatsProvider } from '../../server/services/threat-intelligence/phishStatsProvider';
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

test('PhishStats: isConfigured returns true (anonymous access, no API key)', () => {
  const provider = new PhishStatsProvider();
  assert.equal(provider.isConfigured(), true);
});

test('PhishStats: match when a record matches the submitted URL exactly', async () => {
  let capturedUrl = '';
  mockFetch(async (url, _init) => {
    capturedUrl = String(url);
    assert.ok(capturedUrl.includes('api.phishstats.info/api/phishing'), 'expected phishstats endpoint');
    assert.ok(capturedUrl.includes('_where='), 'expected _where filter parameter');
    assert.ok(capturedUrl.includes('checkin-arrivals'), 'expected submitted URL in filter');
    return jsonResponse([
      {
        id: 11604820,
        url: 'https://checkin-arrivals.com/9GG3VC9JH',
        host: 'checkin-arrivals.com',
        score: 8.6,
        date_update: '2026-11-29T22:22:38.000Z',
        tags: 'cdn',
      },
    ]);
  });
  const provider = new PhishStatsProvider();
  const result = await provider.lookupUrl('https://checkin-arrivals.com/9GG3VC9JH');
  assert.equal(result.status, 'match');
  assert.ok(result.message.includes('PhishStats phát hiện'));
  assert.equal(result.isDirectEvidence, true);
  assert.ok(result.details?.matchCount === 1);
});

test('PhishStats: no_match when API returns empty array', async () => {
  mockFetch(async () => jsonResponse([]));
  const provider = new PhishStatsProvider();
  const result = await provider.lookupUrl('https://example.com');
  assert.equal(result.status, 'no_match');
  assert.ok(result.message.includes('không có bản ghi'));
  assert.equal(result.isDirectEvidence, false);
});

test('PhishStats: no_match when records returned but none match the submitted URL', async () => {
  mockFetch(async () =>
    jsonResponse([
      { id: 1, url: 'https://other-site.com/evil', score: 9 },
      { id: 2, url: 'https://another.com/bad', score: 8 },
    ])
  );
  const provider = new PhishStatsProvider();
  const result = await provider.lookupUrl('https://example.com');
  assert.equal(result.status, 'no_match');
});

test('PhishStats: unavailable on HTTP 429 rate limit', async () => {
  mockFetch(async () => new Response(JSON.stringify({ error: 'Anonymous daily limit reached' }), { status: 429, headers: { 'content-type': 'application/json' } }));
  const provider = new PhishStatsProvider();
  await assert.rejects(
    async () => await provider.lookupUrl('https://example.com'),
    (err: unknown) => {
      assert.ok(err instanceof RetryableError);
      assert.ok(err.message.includes('giới hạn tốc độ'));
      return true;
    }
  );
});

test('PhishStats: unavailable on timeout', async () => {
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
  const provider = new PhishStatsProvider();
  await assert.rejects(
    async () => await provider.lookupUrl('https://example.com'),
    (err: unknown) => {
      assert.ok(err instanceof RetryableError);
      assert.ok(err.message.includes('hết thời gian chờ'));
      return true;
    }
  );
});

test('PhishStats: unavailable on malformed response (non-array)', async () => {
  mockFetch(async () => jsonResponse({ error: 'something went wrong' }));
  const provider = new PhishStatsProvider();
  const result = await provider.lookupUrl('https://example.com');
  assert.equal(result.status, 'unavailable');
  assert.ok(result.message.includes('không đúng định dạng'));
});

test('PhishStats: unavailable on network failure', async () => {
  mockFetch(async () => {
    throw new TypeError('fetch failed');
  });
  const provider = new PhishStatsProvider();
  await assert.rejects(
    async () => await provider.lookupUrl('https://example.com'),
    (err: unknown) => {
      assert.ok(err instanceof RetryableError);
      assert.ok(err.message.includes('thất bại'));
      return true;
    }
  );
});

test('PhishStats: unavailable on non-JSON response', async () => {
  mockFetch(async () => new Response('not json', { status: 200, headers: { 'content-type': 'text/plain' } }));
  const provider = new PhishStatsProvider();
  const result = await provider.lookupUrl('https://example.com');
  assert.equal(result.status, 'unavailable');
});
