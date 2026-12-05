// PHASE 3.8 — Reproducible detection benchmark runner.
// Runs every labeled case through the ACTUAL application detection pipeline:
//   normalizeUrl -> analyzeUrlStructure (static rule engine, brand, homograph)
//   -> aggregateThreatIntelligence (provider aggregation, mocked offline)
//   -> buildUnifiedRiskReport (confidence + final verdict)
// No live network access is performed; provider results are mocked per case.

import { analyzeUrlStructure, buildUnifiedRiskReport } from './riskEngine';
import { aggregateThreatIntelligence } from '../../server/services/threat-intelligence/unifiedThreatIntelligence';
import { BENCHMARK_DATASET } from '../data/benchmarkDataset';
import type { BenchmarkCase, MockProvider } from '../data/benchmarkDataset';

export type OutcomeBucket =
  | 'confirmed_malicious'
  | 'suspicious'
  | 'legitimate'
  | 'insufficient_data';

export interface CaseResult {
  case: BenchmarkCase;
  score: number;
  riskLevel: string;
  conclusion: string;
  outcome: OutcomeBucket;
  signalIds: string[];
  providerStatus: string;
  confidence: number;
  predictedPositive: boolean;
  gtPositive: boolean;
  // classification relative to ground truth
  klass: 'TP' | 'TN' | 'FP' | 'FN' | 'INSUFFICIENT';
}

export interface CategoryMetrics {
  category: string;
  total: number;
  TP: number;
  TN: number;
  FP: number;
  FN: number;
  insufficient: number;
  precision: number;
  recall: number;
  f1: number;
  accuracy: number;
  insufficientRate: number;
}

export interface OverallMetrics {
  total: number;
  TP: number;
  TN: number;
  FP: number;
  FN: number;
  insufficient: number;
  precision: number;
  recall: number;
  f1: number;
  accuracy: number;
  insufficientRate: number;
  // sensitivity view: insufficient counted as a miss for positives / non-TN for negatives
  accuracyStrict: number;
}

function defaultProviders(c: BenchmarkCase): MockProvider[] {
  if (c.providers !== undefined) return c.providers;
  // Realistic clean-feed behavior for reserved/synthetic domains.
  return [
    { provider: 'virustotal-v3', status: 'no_match', reliability: 0.95 },
    { provider: 'urlhaus', status: 'no_match', reliability: 0.85 },
  ];
}

function bucketFor(conclusion: string): OutcomeBucket {
  switch (conclusion) {
    case 'dangerous':
      return 'confirmed_malicious';
    case 'suspicious':
      return 'suspicious';
    case 'no_threat_detected':
      return 'legitimate';
    default:
      return 'insufficient_data';
  }
}

export function runCase(c: BenchmarkCase): CaseResult {
  const { signals } = analyzeUrlStructure(c.url);
  const providers = defaultProviders(c);
  const agg = aggregateThreatIntelligence(providers as any);

  const report = buildUnifiedRiskReport({
    sourceType: 'link',
    signals,
    highlightedPhrases: [],
    explanationVi: '',
    explanationEn: '',
    recommendationsVi: [],
    recommendationsEn: [],
    analysisEngine: 'Phase 3.8 Benchmark',
    providerResults: providers as any,
  });

  const conclusion = report.conclusion ?? 'insufficient_data';
  const outcome = bucketFor(conclusion);
  const predictedPositive = outcome === 'confirmed_malicious' || outcome === 'suspicious';
  const gtPositive = c.groundTruth === 'malicious' || c.groundTruth === 'suspicious';

  let klass: CaseResult['klass'];
  if (outcome === 'insufficient_data') {
    klass = 'INSUFFICIENT';
  } else if (gtPositive && predictedPositive) {
    klass = 'TP';
  } else if (!gtPositive && !predictedPositive) {
    klass = 'TN';
  } else if (!gtPositive && predictedPositive) {
    klass = 'FP';
  } else {
    klass = 'FN';
  }

  return {
    case: c,
    score: report.score,
    riskLevel: report.riskLevel,
    conclusion,
    outcome,
    signalIds: signals.map((s) => s.id),
    providerStatus: agg.overallStatus,
    confidence: agg.confidenceScore,
    predictedPositive,
    gtPositive,
    klass,
  };
}

function ratio(n: number, d: number): number {
  return d === 0 ? 0 : n / d;
}

function computeMetrics(
  category: string,
  results: CaseResult[],
): CategoryMetrics {
  let TP = 0, TN = 0, FP = 0, FN = 0, insufficient = 0;
  for (const r of results) {
    if (r.klass === 'TP') TP++;
    else if (r.klass === 'TN') TN++;
    else if (r.klass === 'FP') FP++;
    else if (r.klass === 'FN') FN++;
    else insufficient++;
  }
  const total = results.length;
  const precision = ratio(TP, TP + FP);
  const recall = ratio(TP, TP + FN);
  const f1 = ratio(2 * precision * recall, precision + recall);
  const accuracy = ratio(TP + TN, TP + TN + FP + FN); // decidable subset only
  const insufficientRate = ratio(insufficient, total);
  return { category, total, TP, TN, FP, FN, insufficient, precision, recall, f1, accuracy, insufficientRate };
}

export function computeOverall(perCategory: CategoryMetrics[]): OverallMetrics {
  const sum = (k: keyof CategoryMetrics) =>
    perCategory.reduce((a, m) => a + (m[k] as number), 0);
  const TP = sum('TP'), TN = sum('TN'), FP = sum('FP'), FN = sum('FN');
  const insufficient = sum('insufficient');
  const total = sum('total');
  const precision = ratio(TP, TP + FP);
  const recall = ratio(TP, TP + FN);
  const f1 = ratio(2 * precision * recall, precision + recall);
  const accuracy = ratio(TP + TN, TP + TN + FP + FN);
  const insufficientRate = ratio(insufficient, total);
  // Strict: insufficient positive -> miss (FN), insufficient negative -> not TN.
  const TPstrict = TP;
  const FNstrict = FN + results_insufficient_positive(perCategory);
  const TNstrict = TN;
  const FPstrict = FP + results_insufficient_negative(perCategory);
  const accuracyStrict = ratio(TPstrict + TNstrict, TPstrict + TNstrict + FPstrict + FNstrict);
  return { total, TP, TN, FP, FN, insufficient, precision, recall, f1, accuracy, insufficientRate, accuracyStrict };
}

// Helpers to split insufficient by ground-truth polarity using the raw results.
// (Recomputed from the full result set in runBenchmark; these read cached globals.)
let _allResults: CaseResult[] = [];
function results_insufficient_positive(_per: CategoryMetrics[]): number {
  return _allResults.filter((r) => r.klass === 'INSUFFICIENT' && r.gtPositive).length;
}
function results_insufficient_negative(_per: CategoryMetrics[]): number {
  return _allResults.filter((r) => r.klass === 'INSUFFICIENT' && !r.gtPositive).length;
}

export interface BenchmarkReport {
  results: CaseResult[];
  perCategory: CategoryMetrics[];
  overall: OverallMetrics;
  outcomeCounts: Record<OutcomeBucket, number>;
  fp: CaseResult[];
  fn: CaseResult[];
}

export function runBenchmark(dataset: BenchmarkCase[] = BENCHMARK_DATASET): BenchmarkReport {
  const results = dataset.map(runCase);
  _allResults = results;

  const categories = Array.from(new Set(results.map((r) => r.case.category)));
  const perCategory = categories.map((cat) =>
    computeMetrics(cat, results.filter((r) => r.case.category === cat)),
  );
  const overall = computeOverall(perCategory);

  const outcomeCounts: Record<OutcomeBucket, number> = {
    confirmed_malicious: 0,
    suspicious: 0,
    legitimate: 0,
    insufficient_data: 0,
  };
  for (const r of results) outcomeCounts[r.outcome]++;

  return {
    results,
    perCategory,
    overall,
    outcomeCounts,
    fp: results.filter((r) => r.klass === 'FP'),
    fn: results.filter((r) => r.klass === 'FN'),
  };
}

function pct(x: number): string {
  return `${(x * 100).toFixed(1)}%`;
}

export function formatReport(rep: BenchmarkReport): string {
  const lines: string[] = [];
  lines.push('=== PHASE 3.8 DETECTION BENCHMARK ===');
  lines.push(`Cases: ${rep.results.length}`);
  lines.push(
    `Outcomes: confirmed_malicious=${rep.outcomeCounts.confirmed_malicious} ` +
      `suspicious=${rep.outcomeCounts.suspicious} legitimate=${rep.outcomeCounts.legitimate} ` +
      `insufficient=${rep.outcomeCounts.insufficient_data}`,
  );
  lines.push('');
  lines.push('Per-category metrics (precision/recall/F1/accuracy on decidable subset):');
  for (const m of rep.perCategory) {
    lines.push(
      `  ${m.category.padEnd(22)} n=${String(m.total).padStart(2)} ` +
        `TP=${m.TP} TN=${m.TN} FP=${m.FP} FN=${m.FN} INS=${m.insufficient} ` +
        `P=${pct(m.precision)} R=${pct(m.recall)} F1=${pct(m.f1)} ` +
        `Acc=${pct(m.accuracy)} InsRate=${pct(m.insufficientRate)}`,
    );
  }
  const o = rep.overall;
  lines.push('');
  lines.push(
    `OVERALL n=${o.total} TP=${o.TP} TN=${o.TN} FP=${o.FP} FN=${o.FN} INS=${o.insufficient} ` +
      `P=${pct(o.precision)} R=${pct(o.recall)} F1=${pct(o.f1)} Acc=${pct(o.accuracy)} ` +
      `AccStrict=${pct(o.accuracyStrict)} InsRate=${pct(o.insufficientRate)}`,
  );
  if (rep.fp.length) {
    lines.push('');
    lines.push(`FALSE POSITIVES (${rep.fp.length}):`);
    for (const r of rep.fp) {
      lines.push(`  ${r.case.id} ${r.case.url} -> ${r.conclusion} signals=[${r.signalIds.join(',')}]`);
    }
  }
  if (rep.fn.length) {
    lines.push('');
    lines.push(`FALSE NEGATIVES (${rep.fn.length}):`);
    for (const r of rep.fn) {
      lines.push(`  ${r.case.id} ${r.case.url} -> ${r.conclusion} signals=[${r.signalIds.join(',')}]`);
    }
  }
  return lines.join('\n');
}

// CLI entry: `tsx src/utils/detectionBenchmarkRunner.ts`
if (typeof process !== 'undefined' && process.argv?.[1]?.includes('detectionBenchmarkRunner')) {
  const rep = runBenchmark();
  // eslint-disable-next-line no-console
  console.log(formatReport(rep));
}