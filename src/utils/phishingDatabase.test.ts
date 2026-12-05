import assert from 'node:assert/strict';
import { afterEach, test } from 'node:test';
import { PhishingDatabaseProvider } from '../../server/services/threat-intelligence/phishingDatabaseProvider';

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

test('Phishing.Database: unavailable on network failure', async () => {
  mockFetch(async () => { throw new TypeError('fetch failed'); });
  const provider = new PhishingDatabaseProvider();
  const result = await provider.lookupUrl('http://evil.example.com/login');
  assert.equal(result.status, 'unavailable');
});

test('Phishing.Database: unavailable on timeout', async () => {
  mockFetch(async () => {
    const err = new Error('aborted');
    err.name = 'AbortError';
    throw err;
  });
  const provider = new PhishingDatabaseProvider();
  const result = await provider.lookupUrl('http://evil.example.com/login');
  assert.equal(result.status, 'unavailable');
});

test('Phishing.Database: unavailable on non-ok HTTP', async () => {
  mockFetch(async () => textResponse('', 500));
  const provider = new PhishingDatabaseProvider();
  const result = await provider.lookupUrl('http://evil.example.com/login');
  assert.equal(result.status, 'unavailable');
});

test('Phishing.Database: lookupHash returns unavailable', async () => {
  const provider = new PhishingDatabaseProvider();
  const result = await provider.lookupHash('abc123');
  assert.equal(result.status, 'unavailable');
});

test('Phishing.Database: isConfigured returns true', () => {
  const provider = new PhishingDatabaseProvider();
  assert.equal(provider.isConfigured(), true);
});

test('Phishing.Database: match malicious URL', async () => {
  mockFetch(async (url) => {
    if (String(url).includes('phishing-links-ACTIVE.txt')) {
      return textResponse('http://evil.example.com/login\nhttp://safe.com/\n');
    }
    return textResponse('');
  });
  const provider = new PhishingDatabaseProvider();
  const result = await provider.lookupUrl('http://evil.example.com/login');
  assert.equal(result.status, 'match');
  assert.equal(result.isDirectEvidence, true);
});

test('Phishing.Database: no_match for clean URL', async () => {
  mockFetch(async (url) => {
    if (String(url).includes('phishing-links-ACTIVE.txt')) {
      return textResponse('http://evil.example.com/login\n');
    }
    return textResponse('');
  });
  const provider = new PhishingDatabaseProvider();
  const result = await provider.lookupUrl('https://example.com/safe');
  assert.equal(result.status, 'no_match');
});

test('Phishing.Database: exact URL match, not substring', async () => {
  mockFetch(async (url) => {
    if (String(url).includes('phishing-links-ACTIVE.txt')) {
      return textResponse('http://evil.example.com/login\n');
    }
    return textResponse('');
  });
  const provider = new PhishingDatabaseProvider();
  const result = await provider.lookupUrl('http://evil.example.com/login-extra');
  assert.equal(result.status, 'no_match');
});

test('Phishing.Database: match malicious domain', async () => {
  mockFetch(async (url) => {
    if (String(url).includes('phishing-domains-ACTIVE.txt')) {
      return textResponse('evil.example.com\nsafe.com\n');
    }
    return textResponse('');
  });
  const provider = new PhishingDatabaseProvider();
  const result = await provider.lookupDomain('evil.example.com');
  assert.equal(result.status, 'match');
});

test('Phishing.Database: match malicious IP', async () => {
  mockFetch(async (url) => {
    if (String(url).includes('phishing-IPs-ACTIVE.txt')) {
      return textResponse('1.2.3.4\n5.6.7.8\n');
    }
    return textResponse('');
  });
  const provider = new PhishingDatabaseProvider();
  const result = await provider.lookupIp('1.2.3.4');
  assert.equal(result.status, 'match');
});

test('Phishing.Database: no_match for clean IP', async () => {
  mockFetch(async (url) => {
    if (String(url).includes('phishing-IPs-ACTIVE.txt')) {
      return textResponse('1.2.3.4\n');
    }
    return textResponse('');
  });
  const provider = new PhishingDatabaseProvider();
  const result = await provider.lookupIp('8.8.8.8');
  assert.equal(result.status, 'no_match');
});

test('Phishing.Database: normalizes case', async () => {
  mockFetch(async (url) => {
    if (String(url).includes('phishing-links-ACTIVE.txt')) {
      return textResponse('HTTP://EVIL.EXAMPLE.COM/LOGIN\n');
    }
    return textResponse('');
  });
  const provider = new PhishingDatabaseProvider();
  const result = await provider.lookupUrl('http://evil.example.com/login');
  assert.equal(result.status, 'match');
});
