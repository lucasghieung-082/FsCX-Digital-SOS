import assert from 'node:assert/strict';
import { afterEach, test } from 'node:test';
import { UrlhausProvider } from '../../server/services/threat-intelligence/urlhausProvider';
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

test('URLhaus: unavailable when API key missing', async () => {
  setEnv('URLHAUS_AUTH_KEY', undefined);
  const provider = new UrlhausProvider();
  assert.equal(provider.isConfigured(), false);
  const result = await provider.lookupUrl('https://example.com');
  assert.equal(result.status, 'unavailable');
  assert.match(result.message, /URLHAUS_AUTH_KEY/);
});

test('URLhaus: successful request returns match when listed', async () => {
  setEnv('URLHAUS_AUTH_KEY', 'test-key-123');
  let capturedInit: any;
  mockFetch(async (url, init) => {
    capturedInit = init;
    assert.equal(String(url), 'https://urlhaus-api.abuse.ch/v1/url/');
    assert.equal(capturedInit.method, 'POST');
    assert.equal(capturedInit.headers['Auth-Key'], 'test-key-123');
    assert.equal(capturedInit.headers['Content-Type'], 'application/x-www-form-urlencoded');
    const body = String(capturedInit.body);
    assert.ok(body.includes('url='), 'expected url field in form body');
    return jsonResponse({ query_status: 'ok', threat: 'malware', url_status: 'online' });
  });
  const provider = new UrlhausProvider();
  assert.equal(provider.isConfigured(), true);
  const result = await provider.lookupUrl('https://example.com');
  assert.equal(result.status, 'match');
  assert.ok(result.message.includes('record for this URL'));
});

test('URLhaus: unavailable on HTTP 401 unauthorized', async () => {
  setEnv('URLHAUS_AUTH_KEY', 'test-key-123');
  mockFetch(async () => jsonResponse({ error: 'Unauthorized' }, 401));
  const provider = new UrlhausProvider();
  const result = await provider.lookupUrl('https://example.com');
  assert.equal(result.status, 'unavailable');
  assert.ok(result.message.includes('Xác thực URLhaus thất bại'));
});

test('URLhaus: unavailable on network failure', async () => {
  setEnv('URLHAUS_AUTH_KEY', 'test-key-123');
  mockFetch(async () => {
    throw new TypeError('fetch failed');
  });
  const provider = new UrlhausProvider();
  await assert.rejects(
    async () => await provider.lookupUrl('https://example.com'),
    (err: unknown) => {
      assert.ok(err instanceof RetryableError);
      assert.ok(err.message.includes('request failed'));
      return true;
    }
  );
});
