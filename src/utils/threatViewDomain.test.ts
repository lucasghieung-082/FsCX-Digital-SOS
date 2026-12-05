import assert from 'node:assert/strict';
import { afterEach, test } from 'node:test';
import { ThreatViewDomainProvider } from '../../server/services/threat-intelligence/threatViewDomainProvider';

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

test('ThreatView Domain: unavailable on network failure', async () => {
  mockFetch(async () => { throw new TypeError('fetch failed'); });
  const provider = new ThreatViewDomainProvider();
  const result = await provider.lookupDomain('evil.example.com');
  assert.equal(result.status, 'unavailable');
});

test('ThreatView Domain: unavailable on timeout', async () => {
  mockFetch(async () => {
    const err = new Error('aborted');
    err.name = 'AbortError';
    throw err;
  });
  const provider = new ThreatViewDomainProvider();
  const result = await provider.lookupDomain('evil.example.com');
  assert.equal(result.status, 'unavailable');
});

test('ThreatView Domain: lookupIp returns unavailable', async () => {
  const provider = new ThreatViewDomainProvider();
  const result = await provider.lookupIp('8.8.8.8');
  assert.equal(result.status, 'unavailable');
});

test('ThreatView Domain: lookupHash returns unavailable', async () => {
  const provider = new ThreatViewDomainProvider();
  const result = await provider.lookupHash('abc123');
  assert.equal(result.status, 'unavailable');
});

test('ThreatView Domain: isConfigured returns true', () => {
  const provider = new ThreatViewDomainProvider();
  assert.equal(provider.isConfigured(), true);
});

test('ThreatView Domain: match exact domain', async () => {
  mockFetch(async () => textResponse('evil.example.com\n'));
  const provider = new ThreatViewDomainProvider();
  const result = await provider.lookupDomain('evil.example.com');
  assert.equal(result.status, 'match');
  assert.equal(result.isDirectEvidence, true);
});

test('ThreatView Domain: subdomain matches listed parent domain', async () => {
  mockFetch(async () => textResponse('evil.example.com\n'));
  const provider = new ThreatViewDomainProvider();
  const result = await provider.lookupDomain('sub.evil.example.com');
  assert.equal(result.status, 'match');
});

test('ThreatView Domain: does not match unrelated similar domain', async () => {
  mockFetch(async () => textResponse('evil.example.com\n'));
  const provider = new ThreatViewDomainProvider();
  const result = await provider.lookupDomain('notevil.example.com');
  assert.equal(result.status, 'no_match');
});

test('ThreatView Domain: lookupUrl extracts domain and matches', async () => {
  mockFetch(async () => textResponse('evil.example.com\n'));
  const provider = new ThreatViewDomainProvider();
  const result = await provider.lookupUrl('https://evil.example.com/page');
  assert.equal(result.status, 'match');
});

test('ThreatView Domain: no_match when domain not in feed', async () => {
  mockFetch(async () => textResponse('evil.example.com\n'));
  const provider = new ThreatViewDomainProvider();
  const result = await provider.lookupDomain('safe.com');
  assert.equal(result.status, 'no_match');
});
