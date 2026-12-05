import assert from 'node:assert/strict';
import { test } from 'node:test';

import { analyzeUrlStructure, buildUnifiedRiskReport } from './riskEngine';
import { decodeHostname, hasMixedScripts, punycodeDecode } from './unicode';

// PHASE 4.1 — Detection hardening regression tests.
// Task 1 (legit IDN FP), Task 2 (open redirect FN), Task 3 (provider correlation).

const sig = (url: string) => analyzeUrlStructure(url).signals.map((s) => s.id);

function verdict(url: string, providers: Array<{ provider: string; status: string; reliability?: number; sourceGroup?: string }>) {
  const { signals } = analyzeUrlStructure(url);
  return buildUnifiedRiskReport({
    sourceType: 'link',
    signals,
    highlightedPhrases: [],
    explanationVi: '',
    explanationEn: '',
    recommendationsVi: [],
    recommendationsEn: [],
    analysisEngine: 'phase41-test',
    providerResults: providers as any,
  });
}

test('unicode: punycode decoder round-trips known labels', () => {
  assert.equal(punycodeDecode('mnchen-3ya'), 'münchen');
  assert.equal(punycodeDecode('bcher-kva'), 'bücher');
  assert.equal(punycodeDecode('pple-43d'), 'аpple'); // Cyrillic а
  assert.equal(hasMixedScripts('аpple'), true);
  assert.equal(hasMixedScripts('münchen'), false);
  const d = decodeHostname('xn--mnchen-3ya.example.com');
  assert.equal(d.hasPunycode, true);
  assert.equal(d.invalidPunycode, false);
});

test('legit IDN domains are NOT flagged (no url_punycode, no homograph)', () => {
  for (const url of [
    'https://münchen.example.com/',
    'https://bücher.example.org/',
    'https://例え.example.com/',
    'https://naïve.example.net/',
    'https://münchen.de/',
    'https://例え.jp/',
  ]) {
    const ids = sig(url);
    assert.ok(!ids.includes('url_punycode'), `${url} must not trigger url_punycode`);
    assert.ok(!ids.includes('url_homograph_mixed_script'), `${url} must not trigger homograph`);
  }
});

test('brand / mixed-script punycode IS flagged', () => {
  for (const url of [
    'https://xn--pple-43d.com/',
    'https://xn--shpee-kye.com/',
    'https://xn--gogle-jye.com/',
    'https://xn--mcrosoft-thh.com/',
    'https://xn--vetcombank-x2i.example.com/',
  ]) {
    assert.ok(sig(url).includes('url_punycode'), `${url} must trigger url_punycode`);
  }
});

test('raw mixed-script homograph is flagged', () => {
  assert.ok(sig('https://аpple.com/').includes('url_homograph_mixed_script'));
  assert.ok(sig('https://gооgle.com/').includes('url_homograph_mixed_script'));
});

test('open redirect: external targets are flagged (plain, encoded, nested, protocol-relative)', () => {
  for (const url of [
    'https://example.com/redirect?url=https://vietcombank-secure.test/',
    'https://example.com/r?u=https%3A%2F%2Fgo.test%2F',
    'https://example.com/r?to=%2520https://x.test/',
    'https://example.com/r?next=//evil.test/path',
    'https://example.com/out?url=https://cdn.example.org/x',
  ]) {
    assert.ok(sig(url).includes('url_open_redirect'), `${url} must trigger url_open_redirect`);
  }
});

test('open redirect: internal redirects and many benign params are NOT flagged', () => {
  for (const url of [
    'https://example.com/r?next=https://sub.example.com/',
    'https://example.com/search?q=a&b=c&d=e&f=g&h=i',
    'https://example.org/page?utm_source=x&utm_medium=y&ref=z',
    'https://shop.example.net/item?id=1&color=red&size=m',
  ]) {
    assert.ok(!sig(url).includes('url_open_redirect'), `${url} must not trigger url_open_redirect`);
  }
});

test('provider correlation: same sourceGroup matches count once (not dangerous)', () => {
  const r = verdict('https://example.com/', [
    { provider: 'openphish-community', status: 'match', reliability: 0.8, sourceGroup: 'phishing-feed' },
    { provider: 'phishstats', status: 'match', reliability: 0.8, sourceGroup: 'phishing-feed' },
    { provider: 'virustotal-v3', status: 'no_match' },
  ]);
  assert.notEqual(r.conclusion, 'dangerous');
  assert.equal(r.conclusion, 'suspicious');
});

test('provider correlation: two INDEPENDENT matches => dangerous', () => {
  const r = verdict('https://example.com/', [
    { provider: 'virustotal-v3', status: 'match', reliability: 0.95 },
    { provider: 'urlhaus', status: 'match', reliability: 0.85 },
  ]);
  assert.equal(r.conclusion, 'dangerous');
});

test('provider correlation: unavailable is never treated as no_match/clean', () => {
  const r = verdict('https://example.com/', [
    { provider: 'virustotal-v3', status: 'no_match' },
    { provider: 'urlhaus', status: 'unavailable' },
  ]);
  assert.notEqual(r.conclusion, 'no_threat_detected');
  assert.equal(r.conclusion, 'insufficient_data');
});

test('provider correlation: indirect suspicion only => insufficient_data (not suspicious+0)', () => {
  const r = verdict('https://example.com/', [
    { provider: 'alienvault-otx', status: 'suspicious', reliability: 0.8 },
    { provider: 'urlhaus', status: 'no_match' },
  ]);
  assert.equal(r.conclusion, 'insufficient_data');
  assert.equal(r.score, 0);
});