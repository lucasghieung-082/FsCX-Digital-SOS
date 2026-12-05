import assert from 'node:assert/strict';
import { test } from 'node:test';
import { parseIpAddress } from './ipAddress.ts';

test('strictly parses IPv4 and IPv6 and normalizes them', () => {
  assert.equal(parseIpAddress('8.8.8.8')?.classification, 'Public');
  assert.equal(parseIpAddress('1.1.1.1')?.classification, 'Public');
  assert.equal(parseIpAddress('2001:4860:4860::8888')?.version, 6);
  assert.equal(parseIpAddress('2001:db8::1')?.classification, 'Reserved / special-purpose');
});

test('classifies special-purpose IPv4 and IPv6 ranges', () => {
  assert.equal(parseIpAddress('10.0.0.1')?.classification, 'Private');
  assert.equal(parseIpAddress('127.0.0.1')?.classification, 'Loopback');
  assert.equal(parseIpAddress('169.254.1.1')?.classification, 'Link-local');
  assert.equal(parseIpAddress('100.64.0.1')?.classification, 'Carrier-grade NAT');
  assert.equal(parseIpAddress('224.0.0.1')?.classification, 'Multicast');
  assert.equal(parseIpAddress('::1')?.classification, 'Loopback');
  assert.equal(parseIpAddress('fc00::1')?.classification, 'Private');
  assert.equal(parseIpAddress('fe80::1')?.classification, 'Link-local');
});

test('rejects malformed and ambiguous IP input', () => {
  for (const value of ['256.1.1.1', '1.2.3', '010.0.0.1', 'example.com', '1.2.3.4/24', '::::']) {
    assert.equal(parseIpAddress(value), null, value);
  }
});
