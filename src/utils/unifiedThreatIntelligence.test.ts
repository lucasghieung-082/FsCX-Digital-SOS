import assert from 'node:assert/strict';
import { test } from 'node:test';
import { aggregateThreatIntelligence } from '../../server/services/threat-intelligence/unifiedThreatIntelligence';

function result(provider: string, status: 'match' | 'suspicious' | 'no_match' | 'unavailable' | 'inconclusive', reliability = 0.8) {
  return { provider, status, message: '', reliability, isDirectEvidence: status === 'match' };
}

test('aggregate: direct threat evidence => match verdict', () => {
  const agg = aggregateThreatIntelligence([
    result('virustotal-v3', 'match', 0.95),
    result('urlhaus', 'no_match', 0.85),
  ]);
  assert.equal(agg.overallStatus, 'match');
  assert.equal(agg.directEvidenceCount, 1);
  assert.equal(agg.noMatchCount, 1);
  assert.equal(agg.unavailableCount, 0);
  assert.equal(agg.independentSourceCount, 1);
  assert.ok(agg.confidenceScore > 0);
  assert.match(agg.summaryVi, /nguồn độc lập phát hiện đe dọa trực tiếp/);
});

test('aggregate: all providers no_match and none unavailable => no_match', () => {
  const agg = aggregateThreatIntelligence([
    result('virustotal-v3', 'no_match', 0.95),
    result('urlhaus', 'no_match', 0.85),
    result('threatfox-abusech', 'no_match', 0.85),
  ]);
  assert.equal(agg.overallStatus, 'no_match');
  assert.equal(agg.noMatchCount, 3);
  assert.equal(agg.unavailableCount, 0);
  assert.equal(agg.suspiciousCount, 0);
});

test('aggregate: unavailable provider is never counted as no_match', () => {
  const agg = aggregateThreatIntelligence([
    result('virustotal-v3', 'no_match', 0.95),
    result('urlhaus', 'unavailable', 0.85),
  ]);
  assert.equal(agg.overallStatus, 'insufficient_data');
  assert.equal(agg.noMatchCount, 1);
  assert.equal(agg.unavailableCount, 1);
  assert.notEqual(agg.overallStatus, 'no_match');
});

test('aggregate: all providers unavailable => insufficient_data, not safe', () => {
  const agg = aggregateThreatIntelligence([
    result('virustotal-v3', 'unavailable', 0.95),
    result('urlhaus', 'unavailable', 0.85),
  ]);
  assert.equal(agg.overallStatus, 'insufficient_data');
  assert.equal(agg.confidenceScore, 0);
  assert.equal(agg.unavailableCount, 2);
});

test('aggregate: one provider failure does not invalidate match from another', () => {
  const agg = aggregateThreatIntelligence([
    result('virustotal-v3', 'match', 0.95),
    result('urlhaus', 'unavailable', 0.85),
    result('threatfox-abusech', 'unavailable', 0.85),
  ]);
  assert.equal(agg.overallStatus, 'match');
  assert.equal(agg.directEvidenceCount, 1);
  assert.equal(agg.unavailableCount, 2);
});

test('aggregate: OTX pulse count alone => suspicious, never match', () => {
  const agg = aggregateThreatIntelligence([
    result('alienvault-otx', 'suspicious', 0.80),
    result('virustotal-v3', 'no_match', 0.95),
    result('urlhaus', 'no_match', 0.85),
  ]);
  assert.equal(agg.overallStatus, 'insufficient_data');
  assert.equal(agg.suspiciousCount, 1);
  assert.equal(agg.directEvidenceCount, 0);
  assert.notEqual(agg.overallStatus, 'match');
  assert.match(agg.summaryVi, /dấu hiệu đáng ngờ/);
});

test('aggregate: multiple suspicious sources counted as independent', () => {
  const agg = aggregateThreatIntelligence([
    result('alienvault-otx', 'suspicious', 0.80),
    result('threatfox-abusech', 'suspicious', 0.85),
  ]);
  assert.equal(agg.suspiciousCount, 2);
  assert.equal(agg.independentSourceCount, 2);
  assert.ok(agg.confidenceScore > 0);
});

test('aggregate: duplicate provider results deduplicated', () => {
  // Same provider appearing twice should count as one independent source
  const agg = aggregateThreatIntelligence([
    result('virustotal-v3', 'match', 0.95),
    result('virustotal-v3', 'match', 0.95),
  ]);
  assert.equal(agg.directEvidenceCount, 2);
  assert.equal(agg.independentSourceCount, 1);
});

test('aggregate: conflicting match + no_match => match (direct evidence wins)', () => {
  const agg = aggregateThreatIntelligence([
    result('virustotal-v3', 'match', 0.95),
    result('urlhaus', 'no_match', 0.85),
    result('threatfox-abusech', 'no_match', 0.85),
  ]);
  assert.equal(agg.overallStatus, 'match');
  assert.equal(agg.directEvidenceCount, 1);
  assert.equal(agg.noMatchCount, 2);
});

test('aggregate: no_match + unavailable => insufficient_data, never safe', () => {
  const agg = aggregateThreatIntelligence([
    result('virustotal-v3', 'no_match', 0.95),
    result('urlhaus', 'unavailable', 0.85),
  ]);
  assert.equal(agg.overallStatus, 'insufficient_data');
  assert.equal(agg.noMatchCount, 1);
  assert.equal(agg.unavailableCount, 1);
});

test('aggregate: empty results => insufficient_data', () => {
  const agg = aggregateThreatIntelligence([]);
  assert.equal(agg.overallStatus, 'insufficient_data');
  assert.equal(agg.confidenceScore, 0);
  assert.equal(agg.independentSourceCount, 0);
});

test('aggregate: inconclusive results do not produce match or no_match', () => {
  const agg = aggregateThreatIntelligence([
    result('threatfox-abusech', 'inconclusive', 0.85),
    result('urlhaus', 'inconclusive', 0.85),
  ]);
  assert.equal(agg.overallStatus, 'insufficient_data');
  assert.equal(agg.directEvidenceCount, 0);
  assert.equal(agg.noMatchCount, 0);
  assert.equal(agg.unavailableCount, 0);
});
