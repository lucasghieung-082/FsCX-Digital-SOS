import assert from 'node:assert/strict';
import { test } from 'node:test';

import { analyzeUrlStructure, buildUnifiedRiskReport } from './riskEngine';
import { isScoreMeaningful, scoreDisplayText, scoreBarWidth } from './riskDisplay';
import type { Conclusion } from '../types/safety';

// PHASE — Risk score / verdict consistency regression tests.
// The reported bug: verdict 'suspicious' with risk score 0/100 caused by provider
// (indirect) suspicion while there were zero scored static signals.

type Provider = { provider: string; status: string; reliability?: number; sourceGroup?: string };

function build(url: string, providers: Provider[]) {
  const { signals } = analyzeUrlStructure(url);
  const report = buildUnifiedRiskReport({
    sourceType: 'link',
    signals,
    highlightedPhrases: [],
    explanationVi: '',
    explanationEn: '',
    recommendationsVi: [],
    recommendationsEn: [],
    analysisEngine: 'consistency-test',
    providerResults: providers as any,
  });
  return { signals, report };
}

const CLEAN = 'https://example.com/';
const BRAND = 'https://vietcombank-secure.example.com/';

test('provider indirect suspicion only (no static signal) => insufficient_data, NOT suspicious+0', () => {
  const { signals, report } = build(CLEAN, [
    { provider: 'alienvault-otx', status: 'suspicious', reliability: 0.8 },
    { provider: 'urlhaus', status: 'no_match' },
  ]);
  assert.equal(signals.length, 0, 'clean URL must have no static signals');
  assert.equal(report.score, 0);
  assert.equal(report.conclusion, 'insufficient_data');
  assert.notEqual(report.conclusion, 'suspicious');
  // Score is not meaningful -> UI must not show 0/100.
  assert.equal(isScoreMeaningful(report), false);
  assert.equal(scoreDisplayText(report), '—');
  assert.equal(scoreBarWidth(report), 0);
});

test('single direct provider match (no static signal) => suspicious but score shown as N/A', () => {
  const { report } = build(CLEAN, [
    { provider: 'virustotal-v3', status: 'match', reliability: 0.95 },
    { provider: 'urlhaus', status: 'no_match' },
  ]);
  assert.equal(report.score, 0);
  assert.equal(report.conclusion, 'suspicious');
  // A 0-score suspicious verdict is only allowed when there is a direct match.
  const hasDirectMatch = (report as any).signals; // static signals empty here
  assert.equal(hasDirectMatch.length, 0);
  assert.equal(isScoreMeaningful(report), false);
  assert.equal(scoreDisplayText(report), '—');
});

test('dangerous requires >=2 direct matches; single match is not dangerous', () => {
  const one = build(CLEAN, [
    { provider: 'virustotal-v3', status: 'match', reliability: 0.95 },
    { provider: 'urlhaus', status: 'no_match' },
  ]).report;
  assert.notEqual(one.conclusion, 'dangerous');

  const two = build(CLEAN, [
    { provider: 'virustotal-v3', status: 'match', reliability: 0.95 },
    { provider: 'urlhaus', status: 'match', reliability: 0.85 },
  ]).report;
  assert.equal(two.conclusion, 'dangerous');
  assert.equal(two.score, 0);
  assert.equal(isScoreMeaningful(two), false, 'provider-only dangerous has no static score');
});

test('no_threat_detected is never produced while suspicious static signals exist', () => {
  const { signals, report } = build(BRAND, [
    { provider: 'virustotal-v3', status: 'no_match' },
    { provider: 'urlhaus', status: 'no_match' },
  ]);
  assert.ok(signals.length > 0, 'brand URL must produce a static signal');
  assert.ok(report.score > 0);
  assert.notEqual(report.conclusion, 'no_threat_detected');
  assert.equal(report.conclusion, 'suspicious');
  assert.equal(isScoreMeaningful(report), true);
});

test('insufficient_data with score 0 is shown as N/A (never 0/100)', () => {
  const { report } = build(CLEAN, [
    { provider: 'virustotal-v3', status: 'unavailable' },
    { provider: 'urlhaus', status: 'unavailable' },
  ]);
  assert.equal(report.conclusion, 'insufficient_data');
  assert.equal(report.score, 0);
  assert.equal(isScoreMeaningful(report), false);
  assert.equal(scoreDisplayText(report), '—');
});

test('static signal yields suspicious with a meaningful positive score', () => {
  const { report } = build('http://192.168.1.1/', [
    { provider: 'virustotal-v3', status: 'no_match' },
    { provider: 'urlhaus', status: 'no_match' },
  ]);
  assert.ok(report.score > 0);
  assert.equal(report.conclusion, 'suspicious');
  assert.equal(isScoreMeaningful(report), true);
  assert.equal(scoreDisplayText(report), String(report.score));
});

test('clean URL with sufficient no_match => no_threat_detected with meaningful 0/100', () => {
  const { report } = build(CLEAN, [
    { provider: 'virustotal-v3', status: 'no_match' },
    { provider: 'urlhaus', status: 'no_match' },
  ]);
  assert.equal(report.conclusion, 'no_threat_detected');
  assert.equal(report.score, 0);
  assert.equal(isScoreMeaningful(report), true, '0/100 is legitimate for a clean, sufficiently-checked URL');
  assert.equal(scoreDisplayText(report), '0');
});

test('INVARIANT: suspicious/dangerous with score 0 must be backed by a direct provider match', () => {
  const providerSets: Provider[][] = [
    [{ provider: 'a', status: 'suspicious' }],
    [{ provider: 'a', status: 'match' }],
    [{ provider: 'a', status: 'match' }, { provider: 'b', status: 'match' }],
    [{ provider: 'a', status: 'no_match' }, { provider: 'b', status: 'no_match' }],
    [{ provider: 'a', status: 'unavailable' }],
    [{ provider: 'a', status: 'no_match' }, { provider: 'b', status: 'unavailable' }],
  ];
  const urls = [CLEAN, BRAND, 'http://192.168.1.1/'];
  for (const url of urls) {
    for (const ps of providerSets) {
      const { report } = build(url, ps);
      const c = report.conclusion as Conclusion;
      if ((c === 'suspicious' || c === 'dangerous') && report.score === 0) {
        const hasDirectMatch = ps.some((p) => p.status === 'match' || p.status === 'malicious');
        assert.ok(hasDirectMatch, `${url} ${JSON.stringify(ps)} => ${c} with score 0 but no direct match`);
      }
      // And a 0-score threat verdict must never be displayed as a real 0/100.
      if ((c === 'suspicious' || c === 'dangerous') && report.score === 0) {
        assert.equal(isScoreMeaningful(report), false);
      }
    }
  }
});

test('frontend display mapping matches API data (score/verdict)', () => {
  // Simulates what the API returns and what the cards render.
  const cases: Array<{ conclusion: Conclusion; score: number; expected: string; meaningful: boolean }> = [
    { conclusion: 'suspicious', score: 0, expected: '—', meaningful: false },
    { conclusion: 'dangerous', score: 0, expected: '—', meaningful: false },
    { conclusion: 'insufficient_data', score: 0, expected: '—', meaningful: false },
    { conclusion: 'no_threat_detected', score: 0, expected: '0', meaningful: true },
    { conclusion: 'suspicious', score: 55, expected: '55', meaningful: true },
    { conclusion: 'dangerous', score: 90, expected: '90', meaningful: true },
  ];
  for (const c of cases) {
    assert.equal(scoreDisplayText({ conclusion: c.conclusion, score: c.score }), c.expected);
    assert.equal(isScoreMeaningful({ conclusion: c.conclusion, score: c.score }), c.meaningful);
  }
});
