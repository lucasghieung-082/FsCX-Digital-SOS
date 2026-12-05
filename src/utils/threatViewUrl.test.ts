import assert from 'node:assert/strict';
import { afterEach, test } from 'node:test';
import { ThreatViewUrlProvider } from '../../server/services/threat-intelligence/threatViewUrlProvider';

const realFetch = globalThis.fetch;

function mockFetch(impl: (url: string, init: RequestInit) => Promise<Response>) {
  globalThis.fetch = ((url: string, init: RequestInit) => impl(url, init)) as typeof fetch;
}

afterEach(() => {
  globalThis.fetch = realFetch;
});

function textResponse(body: string, status = 200) {
  return new Response(body, { status, headers: { 'content-type': 'text/plain' } });
}

test('ThreatView URL: unavailable on network failure', async () => {
  mockFetch(async () => { throw new TypeError('fetch failed'); });
  const provider = new ThreatViewUrlProvider();
  const result = await provider.lookupUrl('http://evil.example.com/malicious');
  assert.equal(result.status, 'unavailable');
});

test('ThreatView URL: unavailable on timeout', async () => {
  mockFetch(async () => {
    const err = new Error('aborted');
    err.name = 'AbortError';
    throw err;
  });
  const provider = new ThreatViewUrlProvider();
  const result = await provider.lookupUrl('http://evil.example.com/malicious');
  assert.equal(result.status, 'unavailable');
});

test('ThreatView URL: unavailable on non-ok HTTP', async () => {
  mockFetch(async () => textResponse('', 500));
  const provider = new ThreatViewUrlProvider();
  const result = await provider.lookupUrl('http://evil.example.com/malicious');
  assert.equal(result.status, 'unavailable');
});

test('ThreatView URL: lookupIp returns unavailable', async () => {
  const provider = new ThreatViewUrlProvider();
  const result = await provider.lookupIp('8.8.8.8');
  assert.equal(result.status, 'unavailable');
});

test('ThreatView URL: lookupDomain returns unavailable', async () => {
  const provider = new ThreatViewUrlProvider();
  const result = await provider.lookupDomain('evil.com');
  assert.equal(result.status, 'unavailable');
});

test('ThreatView URL: isConfigured returns true (no API key needed)', () => {
  const provider = new ThreatViewUrlProvider();
  assert.equal(provider.isConfigured(), true);
});

test('ThreatView URL: match when exact URL in feed', async () => {
  mockFetch(async () => textResponse('http://evil.example.com/malicious\nhttp://other.com/safe\n'));
  const provider = new ThreatViewUrlProvider();
  const result = await provider.lookupUrl('http://evil.example.com/malicious');
  assert.equal(result.status, 'match');
  assert.equal(result.isDirectEvidence, true);
  assert.ok(result.message.includes('phát hiện'));
});

test('ThreatView URL: no_match when URL not in feed', async () => {
  mockFetch(async () => textResponse('http://evil.example.com/malicious\n'));
  const provider = new ThreatViewUrlProvider();
  const result = await provider.lookupUrl('https://example.com/safe');
  assert.equal(result.status, 'no_match');
  assert.equal(result.isDirectEvidence, false);
});

test('ThreatView URL: normalizes case and trims', async () => {
  mockFetch(async () => textResponse('http://Evil.Example.Com/Malicious\n'));
  const provider = new ThreatViewUrlProvider();
  const result = await provider.lookupUrl('  http://evil.example.com/malicious  ');
  assert.equal(result.status, 'match');
});

test('ThreatView URL: does not do unsafe substring matching', async () => {
  mockFetch(async () => textResponse('http://evil.example.com/malicious\n'));
  const provider = new ThreatViewUrlProvider();
  const result = await provider.lookupUrl('http://evil.example.com/malicious-extra');
  assert.equal(result.status, 'no_match');
});
