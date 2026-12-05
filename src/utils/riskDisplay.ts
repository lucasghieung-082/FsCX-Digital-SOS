// PHASE — Risk score / verdict consistency display helpers.
// A numeric 0-100 risk score is only meaningful when it reflects scored static
// signals. When the verdict is driven purely by provider evidence (or data is
// insufficient) a 0/100 display is misleading and must be shown as "—".

import type { Conclusion } from '../types/safety';

export interface ScoreVerdictLike {
  conclusion?: Conclusion | null;
  score: number;
}

/**
 * True only when the numeric score is a trustworthy representation of risk:
 *  - insufficient_data  -> never a real score
 *  - suspicious/dangerous with score 0 (provider-only evidence, no static rule) -> not a real score
 */
export function isScoreMeaningful(r: ScoreVerdictLike): boolean {
  const c = r.conclusion ?? 'insufficient_data';
  if (c === 'insufficient_data') return false;
  if (r.score === 0 && (c === 'suspicious' || c === 'dangerous')) return false;
  return true;
}

/** Display text for the score value: the number, or an em dash when not meaningful. */
export function scoreDisplayText(r: ScoreVerdictLike): string {
  return isScoreMeaningful(r) ? String(r.score) : '—';
}

/** Bar width percentage (0 when the score is not meaningful). */
export function scoreBarWidth(r: ScoreVerdictLike): number {
  return isScoreMeaningful(r) ? Math.max(6, r.score) : 0;
}