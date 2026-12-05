export type AbuseIpDbStatus = 'no_match' | 'suspicious';

/**
 * AbuseIPDB is reputation telemetry, not a direct IOC confirmation.
 * Tiny scores or isolated reports are retained as metadata but do not raise an alert.
 * These are DIGITAL SOS triage thresholds, not AbuseIPDB's own verdict.
 */
export function assessAbuseIpDb(scoreInput: unknown, reportsInput: unknown): AbuseIpDbStatus {
  const score = Number(scoreInput);
  const reports = Number(reportsInput);
  if (!Number.isFinite(score) || !Number.isFinite(reports)) return 'no_match';
  return score >= 25 && reports >= 2 ? 'suspicious' : 'no_match';
}
