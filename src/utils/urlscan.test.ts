import assert from 'node:assert/strict';
import { afterEach, test } from 'node:test';
import { UrlscanProvider } from '../../server/services/threat-intelligence/urlscanProvider';
import { RetryableError } from '../../server/services/threat-intelligence/ssrfProtection';

const realFetch = globalThis.fetch;
const realEnv = process.env;

function mockFetch(impl: (url: string, init: RequestInit) => Promise<Response>) {
  globalThis.fetch = ((url: string, init: RequestInit) => impl(url, init)) as typeof fetch;
}

function setEnv(key: string, value: string | undefined) {
  if (value === undefined) {
    delete process.env[key];
  } else {
    process.env[key] = value;
  }
}

afterEach(() => {
  globalThis.fetch = realFetch;
  process.env = realEnv;
});

function jsonResponse(body: unknown, status = 200) {
  return new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });
}

test('Urlscan: unavailable when API key missing', async () => {
  setEnv('URLSCAN_API_KEY', undefined);
  const provider = new UrlscanProvider();
  assert.equal(provider.isConfigured(), false);
  const result = await provider.lookupUrl('https://example.com');
  assert.equal(result.status, 'unavailable');
  assert.ok(result.message.includes('URLSCAN_API_KEY'));
});

test('Urlscan: match when scan verdict malicious', async () => {
  setEnv('URLSCAN_API_KEY', 'test-key');
  mockFetch(async (url, _init) => {
    assert.ok(String(url).includes('urlscan.io/api/v1/search/'));
    assert.ok(String(url).includes('q=domain:'));
    return jsonResponse({
      results: [
        { task: { url: 'https://evil.example.com', domain: 'evil.example.com' }, verdicts: { overall: { score: 90, malicious: true, suspicious: false } } },
      ],
    });
  });
  const provider = new UrlscanProvider();
  assert.equal(provider.isConfigured(), true);
  const result = await provider.lookupUrl('https://evil.example.com/page');
  assert.equal(result.status, 'match');
  assert.equal(result.isDirectEvidence, true);
});

test('Urlscan: suspicious when scan verdict suspicious', async () => {
  setEnv('URLSCAN_API_KEY', 'test-key');
  mockFetch(async () => jsonResponse({
    results: [
      { task: { url: 'https://evil.example.com', domain: 'evil.example.com' }, verdicts: { overall: { score: 50, malicious: false, suspicious: true } } },
    ],
  }));
  const provider = new UrlscanProvider();
  const result = await provider.lookupUrl('https://evil.example.com');
  assert.equal(result.status, 'suspicious');
  assert.equal(result.isDirectEvidence, false);
});

test('Urlscan: no_match when scan results exist but all clean', async () => {
  setEnv('URLSCAN_API_KEY', 'test-key');
  mockFetch(async () => jsonResponse({
    results: [
      { task: { url: 'https://evil.example.com', domain: 'evil.example.com' }, verdicts: { overall: { score: 10, malicious: false, suspicious: false } } },
    ],
  }));
  const provider = new UrlscanProvider();
  const result = await provider.lookupUrl('https://evil.example.com');
  assert.equal(result.status, 'no_match');
});

test('Urlscan: no_match when no scan results for domain', async () => {
  setEnv('URLSCAN_API_KEY', 'test-key');
  mockFetch(async () => jsonResponse({ results: [] }));
  const provider = new UrlscanProvider();
  const result = await provider.lookupUrl('https://example.com');
  assert.equal(result.status, 'no_match');
});

test('Urlscan: unavailable on HTTP 401', async () => {
  setEnv('URLSCAN_API_KEY', 'test-key');
  mockFetch(async () => jsonResponse({ error: 'unauthorized' }, 401));
  const provider = new UrlscanProvider();
  const result = await provider.lookupUrl('https://example.com');
  assert.equal(result.status, 'unavailable');
  assert.ok(result.message.includes('Xác thực urlscan.io thất bại'));
});

test('Urlscan: unavailable on HTTP 429', async () => {
  setEnv('URLSCAN_API_KEY', 'test-key');
  mockFetch(async () => jsonResponse({ error: 'rate limit' }, 429));
  const provider = new UrlscanProvider();
  await assert.rejects(
    async () => await provider.lookupUrl('https://example.com'),
    (err: unknown) => {
      assert.ok(err instanceof RetryableError);
      assert.ok(err.message.includes('giới hạn tốc độ'));
      return true;
    }
  );
});

test('Urlscan: unavailable on timeout', async () => {
  setEnv('URLSCAN_API_KEY', 'test-key');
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
  const provider = new UrlscanProvider();
  await assert.rejects(
    async () => await provider.lookupUrl('https://example.com'),
    (err: unknown) => {
      assert.ok(err instanceof RetryableError);
      assert.ok(err.message.includes('hết thời gian chờ'));
      return true;
    }
  );
});

test('Urlscan: unavailable on network failure', async () => {
  setEnv('URLSCAN_API_KEY', 'test-key');
  mockFetch(async () => { throw new TypeError('fetch failed'); });
  const provider = new UrlscanProvider();
  await assert.rejects(
    async () => await provider.lookupUrl('https://example.com'),
    (err: unknown) => {
      assert.ok(err instanceof RetryableError);
      return true;
    }
  );
});

test('Urlscan: unavailable on invalid JSON', async () => {
  setEnv('URLSCAN_API_KEY', 'test-key');
  mockFetch(async () => new Response('not json', { status: 200, headers: { 'content-type': 'application/json' } }));
  const provider = new UrlscanProvider();
  await assert.rejects(
    async () => await provider.lookupUrl('https://example.com'),
    (err: unknown) => {
      assert.ok(err instanceof RetryableError);
      return true;
    }
  );
});

test('Urlscan: lookupDomain works', async () => {
  setEnv('URLSCAN_API_KEY', 'test-key');
  mockFetch(async () => jsonResponse({ results: [] }));
  const provider = new UrlscanProvider();
  const result = await provider.lookupDomain('example.com');
  assert.equal(result.status, 'no_match');
});
