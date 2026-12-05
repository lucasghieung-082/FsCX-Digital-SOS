import assert from 'node:assert/strict';
import { afterEach, test } from 'node:test';
import { FeodoTrackerProvider } from '../../server/services/threat-intelligence/feodoTrackerProvider';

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

const FEODO_RECORD = {
  ip_address: '1.2.3.4',
  port: 443,
  status: 'online',
  hostname: 'c2.example.com',
  as_number: 12345,
  as_name: 'Example AS',
  country: 'US',
  first_seen: '2026-01-01 00:00:00',
  last_online: '2026-06-01',
  malware: 'QakBot',
};

test('Feodo Tracker: unavailable on invalid JSON', async () => {
  mockFetch(async () => new Response('not json', { status: 200, headers: { 'content-type': 'application/json' } }));
  const provider = new FeodoTrackerProvider();
  const result = await provider.lookupIp('1.2.3.4');
  assert.equal(result.status, 'unavailable');
});

test('Feodo Tracker: unavailable on non-array response', async () => {
  mockFetch(async () => jsonResponse({ error: 'invalid' }));
  const provider = new FeodoTrackerProvider();
  const result = await provider.lookupIp('1.2.3.4');
  assert.equal(result.status, 'unavailable');
});

test('Feodo Tracker: unavailable on network failure', async () => {
  mockFetch(async () => { throw new TypeError('fetch failed'); });
  const provider = new FeodoTrackerProvider();
  const result = await provider.lookupIp('1.2.3.4');
  assert.equal(result.status, 'unavailable');
});

test('Feodo Tracker: unavailable on timeout', async () => {
  mockFetch(async () => {
    const err = new Error('aborted');
    err.name = 'AbortError';
    throw err;
  });
  const provider = new FeodoTrackerProvider();
  const result = await provider.lookupIp('1.2.3.4');
  assert.equal(result.status, 'unavailable');
});

test('Feodo Tracker: lookupUrl returns unavailable', async () => {
  const provider = new FeodoTrackerProvider();
  const result = await provider.lookupUrl('https://example.com');
  assert.equal(result.status, 'unavailable');
});

test('Feodo Tracker: lookupDomain returns unavailable', async () => {
  const provider = new FeodoTrackerProvider();
  const result = await provider.lookupDomain('example.com');
  assert.equal(result.status, 'unavailable');
});

test('Feodo Tracker: lookupHash returns unavailable', async () => {
  const provider = new FeodoTrackerProvider();
  const result = await provider.lookupHash('abc');
  assert.equal(result.status, 'unavailable');
});

test('Feodo Tracker: isConfigured returns true', () => {
  const provider = new FeodoTrackerProvider();
  assert.equal(provider.isConfigured(), true);
});

test('Feodo Tracker: match malicious IP with metadata', async () => {
  mockFetch(async () => jsonResponse([FEODO_RECORD]));
  const provider = new FeodoTrackerProvider();
  const result = await provider.lookupIp('1.2.3.4');
  assert.equal(result.status, 'match');
  assert.equal(result.isDirectEvidence, true);
  assert.ok(result.message.includes('C2/botnet'));
  assert.equal(result.details?.malware, 'QakBot');
  assert.equal(result.details?.country, 'US');
});

test('Feodo Tracker: no_match for clean IP', async () => {
  mockFetch(async () => jsonResponse([FEODO_RECORD]));
  const provider = new FeodoTrackerProvider();
  const result = await provider.lookupIp('8.8.8.8');
  assert.equal(result.status, 'no_match');
});

test('Feodo Tracker: preserves metadata in details', async () => {
  mockFetch(async () => jsonResponse([FEODO_RECORD]));
  const provider = new FeodoTrackerProvider();
  const result = await provider.lookupIp('1.2.3.4');
  assert.equal(result.status, 'match');
  assert.equal(result.details?.asName, 'Example AS');
  assert.equal(result.details?.port, 443);
  assert.equal(result.details?.firstSeen, '2026-01-01 00:00:00');
});
