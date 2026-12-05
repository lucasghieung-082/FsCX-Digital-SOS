import assert from 'node:assert/strict';
import { test } from 'node:test';
import { assessAbuseIpDb } from './abuseIpDbAssessment.ts';

test('AbuseIPDB low-confidence or isolated reports do not become direct threat matches', () => {
  assert.equal(assessAbuseIpDb(0, 0), 'no_match');
  assert.equal(assessAbuseIpDb(1, 1), 'no_match');
  assert.equal(assessAbuseIpDb(24, 20), 'no_match');
  assert.equal(assessAbuseIpDb(80, 1), 'no_match');
});

test('AbuseIPDB repeated material reputation signals remain indirect suspicion', () => {
  assert.equal(assessAbuseIpDb(25, 2), 'suspicious');
  assert.equal(assessAbuseIpDb(100, 20), 'suspicious');
});
