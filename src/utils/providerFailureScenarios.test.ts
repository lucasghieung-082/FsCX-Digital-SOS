import assert from 'node:assert/strict';
import { test } from 'node:test';

import { analyzeUrlStructure, buildUnifiedRiskReport } from './riskEngine';
import { aggregateThreatIntelligence } from '../../server/services/threat-intelligence/unifiedThreatIntelligence';

// PHASE 3.8 — Provider failure scenarios.
// Each provider maps a failure mode to a ThreatLookupResult status. The contract
// under test: an unavailable/error provider must NEVER be treated as clean evidence,
// and a single direct match must survive partial outages.

function runPipeline(
  url: string,
  providers: Array<{ provider: string; status: string; reliability?: number; sourceGroup?: string }>,
) {
  const { signals } = analyzeUrlStructure(url);
  const agg = aggregateThreatIntelligence(providers as any);
  const report = buildUnifiedRiskReport({
    sourceType: 'link',
    signals,
    highlightedPhrases: [],
    explanationVi: '',
    explanationEn: '',
    recommendationsVi: [],
    recommendationsEn: [],
    analysisEngine: 'Phase 3.8 Provider Failure',
    providerResults: providers as any,
  });
  return { signals, agg, report };
}

const U = (provider: string) => ({ provider, status: 'unavailable' });
const NM = (provider: string, reliability = 0.9) => ({ provider, status: 'no_match', reliability });
const M = (provider: string, reliability = 0.95) => ({ provider, status: 'match', reliability });

const FAILURE_MODES: Array<{ mode: string; provider: string; status: string }> = [
  { mode: 'timeout', provider: 'virustotal-v3', status: 'unavailable' },
  { mode: 'http-401', provider: 'urlhaus', status: 'unavailable' },
  { mode: 'http-403', provider: 'urlhaus', status: 'unavailable' },
  { mode: 'http-429', provider: 'virustotal-v3', status: 'unavailable' },
  { mode: 'http-500', provider: 'threatfox-abusech', status: 'unavailable' },
  { mode: 'http-503', provider: 'alienvault-otx', status: 'unavailable' },
  { mode: 'invalid-response', provider: 'threatfox-abusech', status: 'unavailable' },
  { mode: 'network-failure', provider: 'virustotal-v3', status: 'unavailable' },
  { mode: 'error-status', provider: 'urlhaus', status: 'error' },
];

for (const fm of FAILURE_MODES) {
  test(`provider failure [${fm.mode}] never becomes clean evidence`, () => {
    // Benign URL (no static signals) + a single failed provider => insufficient, not clean.
    const { report, agg } = runPipeline('https://example.com/', [U(fm.provider)]);
    assert.equal(agg.overallStatus, 'insufficient_data', `${fm.mode}: expected insufficient_data`);
    assert.equal(report.conclusion, 'insufficient_data', `${fm.mode}: must not be no_threat_detected`);
  });
}

test('provider failure: all providers failing => insufficient_data, confidence 0', () => {
  const { agg, report } = runPipeline('https://example.com/', [U('a'), U('b'), U('c')]);
  assert.equal(agg.overallStatus, 'insufficient_data');
  assert.equal(agg.confidenceScore, 0);
  assert.equal(report.conclusion, 'insufficient_data');
});

test('provider failure: no_match + failure => insufficient_data (partial coverage)', () => {
  const { agg, report } = runPipeline('https://example.com/', [NM('virustotal-v3'), U('urlhaus')]);
  assert.equal(agg.overallStatus, 'insufficient_data');
  assert.equal(report.conclusion, 'insufficient_data');
});

test('provider failure: one match survives other providers failing', () => {
  const { agg, report } = runPipeline('https://example.com/', [
    M('virustotal-v3'),
    U('urlhaus'),
    U('threatfox-abusech'),
  ]);
  // Aggregation reports match, but the final verdict needs >=2 matching providers
  // to reach 'dangerous'; a single match yields 'suspicious'.
  assert.equal(agg.overallStatus, 'match');
  assert.equal(report.conclusion, 'suspicious');
});

test('provider failure: stale feed no_match is not clean when another provider is down', () => {
  const { agg } = runPipeline('https://example.com/', [NM('threatview-url', 0.6), U('urlhaus')]);
  assert.equal(agg.overallStatus, 'insufficient_data');
});

test('provider failure: conflicting match + no_match => match (direct evidence wins)', () => {
  const { agg, report } = runPipeline('https://example.com/', [M('virustotal-v3'), NM('urlhaus')]);
  assert.equal(agg.overallStatus, 'match');
  // Single matching provider -> suspicious verdict (dangerous requires >=2 matches).
  assert.equal(report.conclusion, 'suspicious');
});

test('provider failure: static signal still fires during total provider outage', () => {
  // Brand-impersonation URL with all providers down: static rule must still flag it.
  const { signals, report } = runPipeline('https://vietcombank-secure.example.com/', [U('virustotal-v3'), U('urlhaus')]);
  assert.ok(signals.some((s) => s.id === 'url_brand_spoofing'));
  assert.equal(report.conclusion, 'suspicious');
});

test('provider failure: correlated same-sourceGroup failures count once', () => {
  const { agg } = runPipeline('https://example.com/', [
    { provider: 'openphish-community', status: 'unavailable', sourceGroup: 'phishing-feed' },
    { provider: 'phishstats', status: 'unavailable', sourceGroup: 'phishing-feed' },
  ]);
  assert.equal(agg.overallStatus, 'insufficient_data');
  assert.equal(agg.unavailableCount, 2);
});
