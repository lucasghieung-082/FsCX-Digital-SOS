import assert from 'node:assert/strict';
import { test } from 'node:test';
import { aggregateThreatIntelligence } from '../../server/services/threat-intelligence/unifiedThreatIntelligence';

function result(
  provider: string,
  status: 'match' | 'suspicious' | 'no_match' | 'unavailable',
  reliability = 0.8,
  sourceGroup?: string
) {
  return { provider, status, message: '', reliability, sourceGroup, isDirectEvidence: status === 'match' };
}

test('aggregate: phishing-feed sourceGroup deduplicates overlapping feeds', () => {
  const agg = aggregateThreatIntelligence([
    result('openphish-community', 'match', 0.80, 'phishing-feed'),
    result('phishstats', 'match', 0.80, 'phishing-feed'),
    result('phishunt', 'match', 0.80, 'phishing-feed'),
    result('phishing-database', 'match', 0.80, 'phishing-feed'),
  ]);
  assert.equal(agg.overallStatus, 'match');
  // All four share sourceGroup 'phishing-feed' => counts as ONE independent source
  assert.equal(agg.independentSourceCount, 1);
  assert.equal(agg.directEvidenceCount, 4);
});

test('aggregate: threatview-feed sourceGroup deduplicates URL + Domain feeds', () => {
  const agg = aggregateThreatIntelligence([
    result('threatview-url', 'match', 0.80, 'threatview-feed'),
    result('threatview-domain', 'match', 0.80, 'threatview-feed'),
  ]);
  assert.equal(agg.independentSourceCount, 1);
});

test('aggregate: providers without sourceGroup fall back to provider name', () => {
  const agg = aggregateThreatIntelligence([
    result('virustotal-v3', 'match', 0.95),
    result('abuseipdb-v2', 'match', 0.80),
  ]);
  assert.equal(agg.independentSourceCount, 2);
});

test('aggregate: mixed match and suspicious from different source groups', () => {
  const agg = aggregateThreatIntelligence([
    result('virustotal-v3', 'match', 0.95),
    result('phishunt', 'suspicious', 0.70, 'phishing-feed'),
  ]);
  assert.equal(agg.overallStatus, 'match');
  assert.equal(agg.directEvidenceCount, 1);
  assert.equal(agg.suspiciousCount, 1);
});

test('aggregate: provider disagreement - match wins over no_match', () => {
  const agg = aggregateThreatIntelligence([
    result('virustotal-v3', 'match', 0.95),
    result('urlhaus', 'no_match', 0.85),
    result('phishstats', 'no_match', 0.80, 'phishing-feed'),
  ]);
  assert.equal(agg.overallStatus, 'match');
  assert.equal(agg.directEvidenceCount, 1);
  assert.equal(agg.noMatchCount, 2);
});

test('aggregate: partial provider failure does not cancel successful match', () => {
  const agg = aggregateThreatIntelligence([
    result('virustotal-v3', 'match', 0.95),
    result('urlhaus', 'unavailable', 0.85),
    result('threatfox-abusech', 'unavailable', 0.85),
  ]);
  assert.equal(agg.overallStatus, 'match');
  assert.equal(agg.unavailableCount, 2);
});

test('aggregate: all providers unavailable => insufficient_data, not safe', () => {
  const agg = aggregateThreatIntelligence([
    result('virustotal-v3', 'unavailable', 0.95),
    result('urlhaus', 'unavailable', 0.85),
    result('phishunt', 'unavailable', 0.80, 'phishing-feed'),
  ]);
  assert.equal(agg.overallStatus, 'insufficient_data');
  assert.equal(agg.confidenceScore, 0);
  assert.equal(agg.unavailableCount, 3);
});

test('aggregate: no_match + unavailable => insufficient_data, never safe', () => {
  const agg = aggregateThreatIntelligence([
    result('virustotal-v3', 'no_match', 0.95),
    result('urlhaus', 'unavailable', 0.85),
  ]);
  assert.equal(agg.overallStatus, 'insufficient_data');
  assert.notEqual(agg.overallStatus, 'no_match');
});

test('aggregate: OTX pulse alone is suspicious, never match', () => {
  const agg = aggregateThreatIntelligence([
    result('alienvault-otx', 'suspicious', 0.80),
    result('virustotal-v3', 'no_match', 0.95),
    result('urlhaus', 'no_match', 0.85),
  ]);
  assert.equal(agg.overallStatus, 'insufficient_data');
  assert.equal(agg.suspiciousCount, 1);
  assert.equal(agg.directEvidenceCount, 0);
  assert.notEqual(agg.overallStatus, 'match');
});

test('aggregate: stale feed match still counts as direct evidence', () => {
  const agg = aggregateThreatIntelligence([
    result('threatview-url', 'match', 0.60, 'threatview-feed'),
    result('virustotal-v3', 'no_match', 0.95),
  ]);
  assert.equal(agg.overallStatus, 'match');
  assert.equal(agg.directEvidenceCount, 1);
});
