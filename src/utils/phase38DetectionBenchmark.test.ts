import assert from 'node:assert/strict';
import { test } from 'node:test';

import { runBenchmark, formatReport } from './detectionBenchmarkRunner';
import { BENCHMARK_DATASET } from '../data/benchmarkDataset';

const rep = runBenchmark();

test('PHASE 3.8: corpus has at least 180 labeled cases', () => {
  assert.ok(BENCHMARK_DATASET.length >= 180, `expected >=180 cases, got ${BENCHMARK_DATASET.length}`);
});

test('PHASE 3.8: every case carries label metadata', () => {
  for (const c of BENCHMARK_DATASET) {
    assert.ok(c.url !== undefined, `${c.id} missing url`);
    assert.ok(c.groundTruth, `${c.id} missing groundTruth`);
    assert.ok(c.expectedBehavior, `${c.id} missing expectedBehavior`);
    assert.ok(c.expectedVerdict, `${c.id} missing expectedVerdict`);
    assert.ok(c.reason, `${c.id} missing reason`);
  }
});

test('PHASE 3.8: benign + official domains produce zero false positives (excl. known legit-IDN limitation)', () => {
  const benign = rep.results.filter(
    (r) =>
      r.case.groundTruth === 'benign' &&
      r.case.category !== 'legit-idn' &&
      r.klass !== 'INSUFFICIENT',
  );
  const fps = benign.filter((r) => r.klass === 'FP');
  assert.equal(fps.length, 0, `benign FPs: ${fps.map((r) => r.case.id).join(',')}`);
});

test('PHASE 3.8: brand impersonation + known patterns are always detected', () => {
  const cats = ['impersonation', 'known-pattern'];
  const missed = rep.results.filter(
    (r) => cats.includes(r.case.category) && r.klass !== 'TP',
  );
  assert.equal(missed.length, 0, `missed: ${missed.map((r) => r.case.id).join(',')}`);
});

test('PHASE 3.8: unavailable providers never yield a clean (legitimate) verdict', () => {
  const up = rep.results.filter((r) => r.case.category === 'unavailable-provider');
  const clean = up.filter((r) => r.outcome === 'legitimate');
  assert.equal(clean.length, 0, `unavailable became clean: ${clean.map((r) => r.case.id).join(',')}`);
});

test('PHASE 3.8: insufficient-data is never counted as a true negative', () => {
  const ins = rep.results.filter((r) => r.klass === 'INSUFFICIENT');
  assert.ok(ins.length > 0, 'expected some insufficient-data cases');
  for (const r of ins) {
    assert.equal(r.outcome, 'insufficient_data');
    assert.notEqual(r.klass, 'TN');
  }
});

test('PHASE 3.8: all false positives are the known legit-IDN punycode limitation', () => {
  const nonIdnFp = rep.fp.filter((r) => r.case.category !== 'legit-idn');
  assert.equal(nonIdnFp.length, 0, `unexpected FPs: ${nonIdnFp.map((r) => r.case.id).join(',')}`);
  for (const r of rep.fp) {
    assert.ok(r.signalIds.includes('url_punycode'), `${r.case.id} FP must be punycode-driven`);
  }
});

test('PHASE 3.8: all false negatives are the known open-redirect limitation', () => {
  const nonRedirectFn = rep.fn.filter((r) => r.case.category !== 'mocked-redirect');
  assert.equal(nonRedirectFn.length, 0, `unexpected FNs: ${nonRedirectFn.map((r) => r.case.id).join(',')}`);
});

test('PHASE 3.8: metrics are internally consistent', () => {
  const o = rep.overall;
  assert.equal(o.TP + o.TN + o.FP + o.FN + o.insufficient, o.total);
  assert.ok(o.precision >= 0 && o.precision <= 1);
  assert.ok(o.recall >= 0 && o.recall <= 1);
  assert.ok(o.insufficientRate >= 0 && o.insufficientRate <= 1);
});

test('PHASE 3.8: prints full report', () => {
  // eslint-disable-next-line no-console
  console.log('\n' + formatReport(rep));
  assert.ok(rep.perCategory.length >= 12);
});