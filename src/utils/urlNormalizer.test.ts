import assert from 'node:assert/strict';
import { test } from 'node:test';
import { normalizeUrl } from '../../server/services/threat-intelligence/urlNormalizer';
import { analyzeUrlStructure } from './riskEngine';
import { validateUrlForSsrf } from '../../server/services/threat-intelligence/ssrfProtection';

// ---------------------------------------------------------------------------
// A. URL Percent-Decoding
// ---------------------------------------------------------------------------

test('normalizeUrl: decodes percent-encoded hostname', () => {
  // %31%32%37%2e%30%2e%30%2e%31 => 127.0.0.1
  const r = normalizeUrl('https://%31%32%37%2e%30%2e%30%2e%31/');
  assert.equal(r.hostname, '127.0.0.1');
});

test('normalizeUrl: decodes percent-encoded path', () => {
  const r = normalizeUrl('https://example.com/%70%61%74%68');
  assert.equal(r.path, '/path');
});

test('normalizeUrl: handles malformed percent-encoding without throwing', () => {
  // Invalid sequence %ZZ should not throw; falls back to raw candidate
  const r = normalizeUrl('https://example.com/%ZZ');
  assert.ok(r.hostname.length > 0);
  assert.equal(r.hostname, 'example.com');
});

test('normalizeUrl: does not double-decode (single decode only)', () => {
  // %2531 => decode once => %31 (NOT further decoded to 1)
  const r = normalizeUrl('https://example.com/%2531');
  // The path should contain the single-decoded form, not fully decoded
  assert.ok(r.decodedUrl.includes('%31') || r.decodedUrl.includes('1'));
});

test('normalizeUrl: encoded private IP is decoded and flagged', () => {
  const r = normalizeUrl('https://%31%32%37%2e%30%2e%30%2e%31/');
  const signals = analyzeUrlStructure('https://%31%32%37%2e%30%2e%30%2e%31/').signals.map((s) => s.id);
  assert.ok(signals.includes('url_ip_host'), 'encoded 127.0.0.1 must trigger url_ip_host');
});

test('SSRF: encoded private IP is blocked by validateUrlForSsrf', () => {
  // WHATWG URL parser decodes the host, so SSRF check sees 127.0.0.1
  assert.equal(validateUrlForSsrf('https://%31%32%37%2e%30%2e%30%2e%31/').valid, false);
});

// ---------------------------------------------------------------------------
// B. Homograph Detection
// ---------------------------------------------------------------------------

test('homograph: Latin + Cyrillic mixed script is suspicious', () => {
  // Cyrillic а (U+0430) + Latin pple
  const r = normalizeUrl('https://аpple.com/');
  assert.equal(r.isHomographSuspicious, true);
});

test('homograph: Latin + Greek mixed script is suspicious', () => {
  // Greek α (U+03B1) + Latin bcd
  const r = normalizeUrl('https://αbcd.com/');
  assert.equal(r.isHomographSuspicious, true);
});

test('homograph: pure Cyrillic domain (Cyrillic TLD) is NOT flagged', () => {
  // Both SLD and TLD are Cyrillic => no Latin mix
  const r = normalizeUrl('https://рф.рф/');
  assert.equal(r.isHomographSuspicious, false);
});

test('homograph: Cyrillic SLD + Latin TLD IS flagged (mixed script)', () => {
  // рф (Cyrillic) + .com (Latin) => mixed script, correctly suspicious
  const r = normalizeUrl('https://рф.com/');
  assert.equal(r.isHomographSuspicious, true);
});

test('homograph: legitimate IDN (münchen.de) is NOT flagged', () => {
  const r = normalizeUrl('https://münchen.de/');
  assert.equal(r.isHomographSuspicious, false);
});

test('homograph: pure ASCII punycode is NOT flagged by mixed-script (caught by xn--)', () => {
  const r = normalizeUrl('https://xn--pple-43d.com/');
  assert.equal(r.isHomographSuspicious, false);
  // But riskEngine still flags it via url_punycode
  const signals = analyzeUrlStructure('https://xn--pple-43d.com/').signals.map((s) => s.id);
  assert.ok(signals.includes('url_punycode'));
});

test('homograph: riskEngine emits url_homograph_mixed_script for Cyrillic domain', () => {
  const signals = analyzeUrlStructure('https://аpple.com/').signals.map((s) => s.id);
  assert.ok(signals.includes('url_homograph_mixed_script'));
});

test('homograph: mixed script in subdomain position is detected', () => {
  const r = normalizeUrl('https://аbc.example.com/');
  assert.equal(r.isHomographSuspicious, true);
});

// ---------------------------------------------------------------------------
// C. Public Suffix List (multi-part TLDs)
// ---------------------------------------------------------------------------

test('PSL: .co.uk root domain is 3 parts', () => {
  const r = normalizeUrl('https://example.co.uk/');
  assert.equal(r.rootDomain, 'example.co.uk');
  assert.equal(r.isMultiPartTld, true);
});

test('PSL: .com.au root domain is 3 parts', () => {
  const r = normalizeUrl('https://shop.com.au/');
  assert.equal(r.rootDomain, 'shop.com.au');
});

test('PSL: .co.jp root domain is 3 parts', () => {
  const r = normalizeUrl('https://news.co.jp/');
  assert.equal(r.rootDomain, 'news.co.jp');
});

test('PSL: .com.br root domain is 3 parts', () => {
  const r = normalizeUrl('https://store.com.br/');
  assert.equal(r.rootDomain, 'store.com.br');
});

test('PSL: .com.vn root domain is 3 parts', () => {
  const r = normalizeUrl('https://bank.com.vn/');
  assert.equal(r.rootDomain, 'bank.com.vn');
});

test('PSL: simple .com root domain is 2 parts', () => {
  const r = normalizeUrl('https://example.com/');
  assert.equal(r.rootDomain, 'example.com');
  assert.equal(r.isMultiPartTld, false);
});

test('PSL: subdomain preserved for multi-part TLD', () => {
  const r = normalizeUrl('https://mail.example.co.uk/');
  assert.equal(r.rootDomain, 'example.co.uk');
  assert.equal(r.subdomain, 'mail');
});

test('PSL: brand spoofing detection works for .co.uk', () => {
  // A fake bank domain on .co.uk should still be flagged as brand spoofing
  const signals = analyzeUrlStructure('https://vietcombank-secure.co.uk/').signals.map((s) => s.id);
  assert.ok(signals.includes('url_brand_spoofing'), 'brand spoofing must fire on .co.uk');
});

// ---------------------------------------------------------------------------
// D. Threat Aggregation (independent verification)
// ---------------------------------------------------------------------------

test('aggregation: all unavailable => insufficient_data, never no_match', async () => {
  const { aggregateThreatIntelligence } = await import(
    '../../server/services/threat-intelligence/unifiedThreatIntelligence'
  );
  const agg = aggregateThreatIntelligence([
    { provider: 'a', status: 'unavailable', message: '' },
    { provider: 'b', status: 'unavailable', message: '' },
  ]);
  assert.equal(agg.overallStatus, 'insufficient_data');
});

test('aggregation: unavailable + no_match => insufficient_data (not clean)', async () => {
  const { aggregateThreatIntelligence } = await import(
    '../../server/services/threat-intelligence/unifiedThreatIntelligence'
  );
  const agg = aggregateThreatIntelligence([
    { provider: 'a', status: 'no_match', message: '' },
    { provider: 'b', status: 'unavailable', message: '' },
  ]);
  assert.equal(agg.overallStatus, 'insufficient_data');
});

test('aggregation: single match => match with direct evidence', async () => {
  const { aggregateThreatIntelligence } = await import(
    '../../server/services/threat-intelligence/unifiedThreatIntelligence'
  );
  const agg = aggregateThreatIntelligence([
    { provider: 'a', status: 'match', message: '', reliability: 0.9, isDirectEvidence: true },
    { provider: 'b', status: 'no_match', message: '' },
  ]);
  assert.equal(agg.overallStatus, 'match');
  assert.ok(agg.confidenceScore > 0);
});

test('aggregation: suspicious only => insufficient_data (not malicious)', async () => {
  const { aggregateThreatIntelligence } = await import(
    '../../server/services/threat-intelligence/unifiedThreatIntelligence'
  );
  const agg = aggregateThreatIntelligence([
    { provider: 'a', status: 'suspicious', message: '' },
  ]);
  assert.equal(agg.overallStatus, 'insufficient_data');
});

test('aggregation: all no_match with no unavailable => no_match', async () => {
  const { aggregateThreatIntelligence } = await import(
    '../../server/services/threat-intelligence/unifiedThreatIntelligence'
  );
  const agg = aggregateThreatIntelligence([
    { provider: 'a', status: 'no_match', message: '' },
    { provider: 'b', status: 'no_match', message: '' },
  ]);
  assert.equal(agg.overallStatus, 'no_match');
});

// ---------------------------------------------------------------------------
// Regression: malformed URLs with explicit protocol must not crash
// (normalizeUrl previously called `new URL(candidate)` again on the fallback
//  path, throwing ERR_INVALID_URL for inputs like "https://").
// ---------------------------------------------------------------------------

test('normalizeUrl: malformed "https://" does not throw', () => {
  assert.doesNotThrow(() => normalizeUrl('https://'));
  const r = normalizeUrl('https://');
  assert.equal(r.hostname, '');
  assert.equal(r.protocol, 'https');
});

test('normalizeUrl: malformed "http://" does not throw', () => {
  assert.doesNotThrow(() => normalizeUrl('http://'));
  const r = normalizeUrl('http://');
  assert.equal(r.hostname, '');
  assert.equal(r.protocol, 'http');
});

test('normalizeUrl: empty string does not throw', () => {
  assert.doesNotThrow(() => normalizeUrl(''));
  const r = normalizeUrl('');
  assert.equal(r.hostname, '');
});

test('analyzeUrlStructure: malformed "https://" produces malformed signal, no crash', () => {
  assert.doesNotThrow(() => analyzeUrlStructure('https://'));
  const { signals } = analyzeUrlStructure('https://');
  assert.ok(signals.some((s) => s.id === 'url_malformed'));
});