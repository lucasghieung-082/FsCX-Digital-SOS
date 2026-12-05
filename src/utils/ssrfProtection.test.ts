import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  validateUrlForSsrf,
  validateResolvedIp,
  validateDnsResult,
  parseUnusualIpRepresentations,
  ipv4ToNumber,
  MAX_REDIRECTS,
  MAX_DOWNLOAD_BYTES,
  FETCH_TIMEOUT_MS,
} from '../../server/services/threat-intelligence/ssrfProtection';

test('SSRF: rejects empty URL', () => {
  assert.equal(validateUrlForSsrf('').valid, false);
  assert.equal(validateUrlForSsrf('   ').valid, false);
  assert.equal(validateUrlForSsrf(null as unknown as string).valid, false);
});

test('SSRF: rejects URL too long', () => {
  const longUrl = 'https://example.com/' + 'a'.repeat(2048);
  assert.equal(validateUrlForSsrf(longUrl).valid, false);
});

test('SSRF: rejects invalid URL format', () => {
  assert.equal(validateUrlForSsrf('not-a-url').valid, false);
  assert.equal(validateUrlForSsrf('htp://example.com').valid, false);
});

test('SSRF: rejects non-http(s) protocols', () => {
  assert.equal(validateUrlForSsrf('ftp://example.com').valid, false);
  assert.equal(validateUrlForSsrf('file:///etc/passwd').valid, false);
  assert.equal(validateUrlForSsrf('javascript:alert(1)').valid, false);
  assert.equal(validateUrlForSsrf('gopher://example.com').valid, false);
});

test('SSRF: accepts public http/https URLs', () => {
  assert.equal(validateUrlForSsrf('http://example.com').valid, true);
  assert.equal(validateUrlForSsrf('https://example.com/path?query=1').valid, true);
  assert.equal(validateUrlForSsrf('https://google.com').valid, true);
});

test('SSRF: blocks literal private IPv4 addresses', () => {
  assert.equal(validateUrlForSsrf('http://127.0.0.1/').valid, false);
  assert.equal(validateUrlForSsrf('http://10.0.0.1/').valid, false);
  assert.equal(validateUrlForSsrf('http://172.16.0.1/').valid, false);
  assert.equal(validateUrlForSsrf('http://192.168.1.1/').valid, false);
  assert.equal(validateUrlForSsrf('http://169.254.169.254/').valid, false);
  assert.equal(validateUrlForSsrf('http://0.0.0.0/').valid, false);
  assert.equal(validateUrlForSsrf('http://224.0.0.1/').valid, false);
  assert.equal(validateUrlForSsrf('http://240.0.0.1/').valid, false);
});

test('SSRF: blocks cloud metadata IP', () => {
  assert.equal(validateUrlForSsrf('http://169.254.169.254/latest/meta-data/').valid, false);
});

test('SSRF: blocks localhost hostname', () => {
  assert.equal(validateUrlForSsrf('http://localhost/').valid, false);
  assert.equal(validateUrlForSsrf('http://local/').valid, false);
  assert.equal(validateUrlForSsrf('http://foo.local/').valid, false);
});

test('SSRF: blocks IPv6 loopback and private', () => {
  assert.equal(validateUrlForSsrf('http://[::1]/').valid, false);
  assert.equal(validateUrlForSsrf('http://[fc00::1]/').valid, false);
  assert.equal(validateUrlForSsrf('http://[fd00::1]/').valid, false);
  assert.equal(validateUrlForSsrf('http://[fe80::1]/').valid, false);
});

test('SSRF: blocks IPv4-mapped IPv6 private', () => {
  assert.equal(validateUrlForSsrf('http://[::ffff:127.0.0.1]/').valid, false);
  assert.equal(validateUrlForSsrf('http://[::ffff:192.168.1.1]/').valid, false);
});

test('SSRF: blocks hexadecimal IPv4 private', () => {
  assert.equal(validateUrlForSsrf('http://0x7f000001/').valid, false);
  assert.equal(validateUrlForSsrf('http://0xc0a80101/').valid, false);
});

test('SSRF: blocks decimal IPv4 private', () => {
  assert.equal(validateUrlForSsrf('http://2130706433/').valid, false);
  assert.equal(validateUrlForSsrf('http://3232235777/').valid, false);
});

test('SSRF: blocks octal IPv4 private', () => {
  assert.equal(validateUrlForSsrf('http://0177.0000.0000.0001/').valid, false);
});

test('SSRF: accepts public IPv4 addresses', () => {
  assert.equal(validateUrlForSsrf('http://8.8.8.8/').valid, true);
  assert.equal(validateUrlForSsrf('http://1.1.1.1/').valid, true);
});

test('SSRF: rejects leading zeros in IPv4 (octal interpretation)', () => {
  // 0177.0000.0000.0001 octal = 127.0.0.1 (loopback) - caught by parseUnusualIpRepresentations
  assert.equal(validateUrlForSsrf('http://0177.0000.0000.0001/').valid, false);
  // 0300.0250.0001.0001 octal = 192.168.1.1 (private) - caught by parseUnusualIpRepresentations
  assert.equal(validateUrlForSsrf('http://0300.0250.0001.0001/').valid, false);
  // Note: Node's URL parser normalizes 010.0.0.1 to 8.0.0.1 (public), which is correctly allowed
  assert.equal(validateUrlForSsrf('http://8.0.0.1/').valid, true);
  // ipv4ToNumber rejects leading zeros as defense-in-depth for non-URL inputs
  assert.equal(ipv4ToNumber('010.0.0.1'), null);
});

test('SSRF: parseUnusualIpRepresentations hex', () => {
  assert.equal(parseUnusualIpRepresentations('0x7f000001'), '127.0.0.1');
  assert.equal(parseUnusualIpRepresentations('0Xc0a80101'), '192.168.1.1');
  assert.equal(parseUnusualIpRepresentations('example.com'), null);
});

test('SSRF: parseUnusualIpRepresentations decimal', () => {
  assert.equal(parseUnusualIpRepresentations('3232235777'), '192.168.1.1');
  assert.equal(parseUnusualIpRepresentations('example.com'), null);
});

test('SSRF: parseUnusualIpRepresentations octal', () => {
  assert.equal(parseUnusualIpRepresentations('0177.0000.0000.0001'), '127.0.0.1');
  assert.equal(parseUnusualIpRepresentations('example.com'), null);
});

test('SSRF: ipv4ToNumber converts correctly', () => {
  assert.equal(ipv4ToNumber('192.168.1.1'), 3232235777);
  assert.equal(ipv4ToNumber('127.0.0.1'), 2130706433);
  assert.equal(ipv4ToNumber('8.8.8.8'), 134744072);
  assert.equal(ipv4ToNumber('not-an-ip'), null);
  assert.equal(ipv4ToNumber('010.0.0.1'), null);
});

test('SSRF: validateResolvedIp blocks private IPs', () => {
  assert.equal(validateResolvedIp('127.0.0.1').valid, false);
  assert.equal(validateResolvedIp('192.168.1.1').valid, false);
  assert.equal(validateResolvedIp('169.254.169.254').valid, false);
  assert.equal(validateResolvedIp('8.8.8.8').valid, true);
  assert.equal(validateResolvedIp('::1').valid, false);
  assert.equal(validateResolvedIp('::ffff:192.168.1.1').valid, false);
  assert.equal(validateResolvedIp('::ffff:8.8.8.8').valid, true);
});

test('SSRF: validateDnsResult blocks private resolved IP', () => {
  assert.equal(validateDnsResult('evil.com', '127.0.0.1').valid, false);
  assert.equal(validateDnsResult('evil.com', '8.8.8.8').valid, true);
  assert.equal(validateDnsResult('localhost', '127.0.0.1').valid, false);
});

test('SSRF: constants', () => {
  assert.equal(MAX_REDIRECTS, 5);
  assert.equal(MAX_DOWNLOAD_BYTES, 50 * 1024 * 1024);
  assert.equal(FETCH_TIMEOUT_MS, 30000);
});

import { safeFetch } from '../../server/services/threat-intelligence/ssrfProtection';

test('safeFetch: rejects private IPv4 destination', async () => {
  await assert.rejects(() => safeFetch('http://127.0.0.1/'), /n?i b?/);
});

test('safeFetch: rejects cloud metadata destination', async () => {
  await assert.rejects(() => safeFetch('http://169.254.169.254/'), /n?i b?/);
});

test('safeFetch: rejects unsafe redirect destination', async () => {
  const originalFetch = globalThis.fetch;
  globalThis.fetch = (async () => new Response(null, { status: 302, headers: { location: 'http://127.0.0.1/' } })) as any;
  await assert.rejects(() => safeFetch('http://example.com/'), /n?i b?/);
  globalThis.fetch = originalFetch;
});

test('safeFetch: enforces redirect limit', async () => {
  const originalFetch = globalThis.fetch;
  let n = 0;
  globalThis.fetch = (async () => {
    n++;
    return new Response(null, { status: 302, headers: { location: `http://example.com/r${n}` } });
  }) as any;
  await assert.rejects(() => safeFetch('http://example.com/', {}, 2), /Too many redirects/);
  globalThis.fetch = originalFetch;
});

test('safeFetch: rejects IPv6 loopback destination', async () => {
  await assert.rejects(() => safeFetch('http://[::1]/'), /n?i b?/);
});

test('safeFetch: rejects redirect loop', async () => {
  const originalFetch = globalThis.fetch;
  globalThis.fetch = (async () => new Response(null, { status: 302, headers: { location: 'http://example.com/' } })) as any;
  await assert.rejects(() => safeFetch('http://example.com/'), /Redirect loop/);
  globalThis.fetch = originalFetch;
});
