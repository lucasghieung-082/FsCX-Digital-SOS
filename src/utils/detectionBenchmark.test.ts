import assert from 'node:assert/strict';
import { test } from 'node:test';
import { analyzeUrlStructure } from './riskEngine';
import { aggregateThreatIntelligence } from '../../server/services/threat-intelligence/unifiedThreatIntelligence';
import { BENCHMARK_DATASET, AGGREGATION_SCENARIOS } from '../data/benchmarkDataset';
import type { BenchmarkCase } from '../data/benchmarkDataset';

// ---------------------------------------------------------------------------
// Benchmark: URL structure detection accuracy
// ---------------------------------------------------------------------------

interface ConfusionMatrix {
  tp: number;
  tn: number;
  fp: number;
  fn: number;
}

function classifyPrediction(c: BenchmarkCase): { predictedPositive: boolean; signals: number } {
  const { signals } = analyzeUrlStructure(c.url);
  return { predictedPositive: signals.length > 0, signals: signals.length };
}

function computeMatrix(): { matrix: ConfusionMatrix; details: Array<{ id: string; url: string; gt: string; pred: string; signals: number }> } {
  const matrix: ConfusionMatrix = { tp: 0, tn: 0, fp: 0, fn: 0 };
  const details: Array<{ id: string; url: string; gt: string; pred: string; signals: number }> = [];
  for (const c of BENCHMARK_DATASET) {
    const { predictedPositive, signals } = classifyPrediction(c);
    const expectedPositive = c.groundTruth === 'malicious' || c.groundTruth === 'suspicious';
    const pred = predictedPositive ? 'positive' : 'negative';
    details.push({ id: c.id, url: c.url, gt: c.groundTruth, pred, signals });
    if (expectedPositive && predictedPositive) matrix.tp++;
    else if (!expectedPositive && !predictedPositive) matrix.tn++;
    else if (!expectedPositive && predictedPositive) matrix.fp++;
    else if (expectedPositive && !predictedPositive) matrix.fn++;
  }
  return { matrix, details };
}

function metrics(m: ConfusionMatrix) {
  const precision = m.tp + m.fp > 0 ? m.tp / (m.tp + m.fp) : 0;
  const recall = m.tp + m.fn > 0 ? m.tp / (m.tp + m.fn) : 0;
  const f1 = precision + recall > 0 ? (2 * precision * recall) / (precision + recall) : 0;
  const total = m.tp + m.tn + m.fp + m.fn;
  const accuracy = total > 0 ? (m.tp + m.tn) / total : 0;
  return { precision, recall, f1, accuracy, total };
}

test('BENCHMARK: URL structure detection produces valid confusion matrix', () => {
  const { matrix, details } = computeMatrix();
  const m = metrics(matrix);
  // Log full results for the report (visible in test output).
  console.log('\n=== PHASE 3.4 URL STRUCTURE BENCHMARK ===');
  console.log(`Dataset size: ${m.total}`);
  console.log(`TP=${matrix.tp} TN=${matrix.tn} FP=${matrix.fp} FN=${matrix.fn}`);
  console.log(`Precision=${m.precision.toFixed(3)} Recall=${m.recall.toFixed(3)} F1=${m.f1.toFixed(3)} Accuracy=${m.accuracy.toFixed(3)}`);
  console.log('--- Per-case detail ---');
  for (const d of details) {
    console.log(`  ${d.id} [${d.gt}] -> ${d.pred} (signals=${d.signals}) ${d.url}`);
  }
  // Sanity: matrix must account for every case.
  assert.equal(matrix.tp + matrix.tn + matrix.fp + matrix.fn, BENCHMARK_DATASET.length);
});

test('BENCHMARK: structural categories have no false negatives (signal-only view)', () => {
  const { details } = computeMatrix();
  // This legacy test uses a signal-only model (no provider aggregation), so it only
  // covers URL-structure categories. Provider-driven categories (conflicting-ti,
  // unavailable-provider) and the documented open-redirect FNs are excluded here and
  // covered by the full-pipeline Phase 3.8 benchmark.
  const structural = new Set([
    'benign', 'benign-official', 'impersonation', 'known-pattern',
    'homograph-cyrillic', 'homograph-greek', 'punycode',
    'suspicious-shortener', 'suspicious-ip', 'encoded-ip', 'encoded-benign',
    'encoded-brand', 'suspicious-subdomain', 'malformed',
  ]);
  const fnCases = details.filter((d) => {
    const c = BENCHMARK_DATASET.find((x) => x.id === d.id)!;
    if (!structural.has(c.category)) return false;
    const expectedPositive = c.groundTruth === 'malicious' || c.groundTruth === 'suspicious';
    return expectedPositive && d.pred === 'negative';
  });
  assert.equal(fnCases.length, 0, `structural FNs: ${fnCases.map((d) => d.id).join(',')}`);
});

test('BENCHMARK: benign official domains produce no brand-spoofing false positive', () => {
  for (const c of BENCHMARK_DATASET.filter((x) => x.category === 'benign-official')) {
    const { signals } = analyzeUrlStructure(c.url);
    const ids = signals.map((s) => s.id);
    assert.ok(!ids.includes('url_brand_spoofing'), `${c.url} must not trigger brand spoofing`);
  }
});

test('BENCHMARK: encoded private IP is detected as IP host', () => {
  const { signals } = analyzeUrlStructure('https://%31%32%37%2e%30%2e%30%2e%31/');
  assert.ok(signals.some((s) => s.id === 'url_ip_host'), 'encoded 127.0.0.1 must trigger url_ip_host');
});

test('BENCHMARK: Cyrillic homograph triggers homograph signal', () => {
  const { signals } = analyzeUrlStructure('https://аpple.com/');
  assert.ok(signals.some((s) => s.id === 'url_homograph_mixed_script'), 'Cyrillic homograph must trigger');
});

test('BENCHMARK: legit IDN (münchen) does not trigger homograph false positive', () => {
  const { signals } = analyzeUrlStructure('https://münchen.example.com/');
  assert.ok(!signals.some((s) => s.id === 'url_homograph_mixed_script'), 'münchen must not trigger homograph');
});

// ---------------------------------------------------------------------------
// Benchmark: threat aggregation scenarios
// ---------------------------------------------------------------------------

test('BENCHMARK: aggregation scenarios match expected status', () => {
  console.log('\n=== PHASE 3.4 AGGREGATION BENCHMARK ===');
  for (const sc of AGGREGATION_SCENARIOS) {
    const agg = aggregateThreatIntelligence(sc.providers as any);
    console.log(`  ${sc.id} [${sc.description}] -> ${agg.overallStatus} (expected ${sc.expectedStatus}) conf=${agg.confidenceScore}`);
    assert.equal(agg.overallStatus, sc.expectedStatus, `${sc.id}: expected ${sc.expectedStatus}, got ${agg.overallStatus}`);
  }
});

test('BENCHMARK: duplicate sourceGroup does not inflate independent source count', () => {
  const agg = aggregateThreatIntelligence([
    { provider: 'a', status: 'match', reliability: 0.9, sourceGroup: 'google' },
    { provider: 'b', status: 'match', reliability: 0.9, sourceGroup: 'google' },
  ] as any);
  // Both share sourceGroup 'google' => only 1 independent source.
  assert.equal(agg.independentSourceCount, 1, 'correlated sources must count as 1');
});

test('BENCHMARK: unavailable never produces no_match (clean) verdict', () => {
  const agg = aggregateThreatIntelligence([
    { provider: 'a', status: 'no_match' },
    { provider: 'b', status: 'unavailable' },
  ] as any);
  assert.notEqual(agg.overallStatus, 'no_match', 'unavailable+no_match must not be clean');
  assert.equal(agg.overallStatus, 'insufficient_data');
});