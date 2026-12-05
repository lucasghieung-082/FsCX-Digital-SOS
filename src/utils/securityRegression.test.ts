import assert from 'node:assert/strict';
import { test } from 'node:test';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import { validateUrlForSsrf } from '../../server/services/threat-intelligence/ssrfProtection';

const __dirname = dirname(fileURLToPath(import.meta.url));
const SERVER_TS = join(__dirname, '..', '..', 'server.ts');

// ---------------------------------------------------------------------------
// Rate limiting coverage (HIGH severity fix)
// ---------------------------------------------------------------------------

test('security: rateLimitMiddleware is applied to /api/analyze-message', () => {
  const src = readFileSync(SERVER_TS, 'utf8');
  assert.match(
    src,
    /app\.post\('\/api\/analyze-message',\s*rateLimitMiddleware/,
    '/api/analyze-message must be rate-limited (calls paid Gemini API)'
  );
});

test('security: rateLimitMiddleware is applied to /api/chat', () => {
  const src = readFileSync(SERVER_TS, 'utf8');
  assert.match(
    src,
    /app\.post\('\/api\/chat',\s*rateLimitMiddleware/,
    '/api/chat must be rate-limited (calls paid Gemini API)'
  );
});

test('security: rateLimitMiddleware is applied to /api/analyze-email', () => {
  const src = readFileSync(SERVER_TS, 'utf8');
  assert.match(
    src,
    /app\.post\('\/api\/analyze-email',\s*rateLimitMiddleware/,
    '/api/analyze-email must be rate-limited (runs multi-provider threat intel)'
  );
});

test('security: rateLimitMiddleware is applied to /api/analyze-link', () => {
  const src = readFileSync(SERVER_TS, 'utf8');
  assert.match(
    src,
    /app\.post\('\/api\/analyze-link',\s*rateLimitMiddleware/,
    '/api/analyze-link must remain rate-limited'
  );
});

test('security: rateLimitMiddleware is applied to /api/threat-intelligence/unified', () => {
  const src = readFileSync(SERVER_TS, 'utf8');
  assert.match(
    src,
    /app\.post\('\/api\/threat-intelligence\/unified',\s*rateLimitMiddleware/,
    '/api/threat-intelligence/unified must remain rate-limited'
  );
});

test('security: rate limit default is 30 requests/minute', () => {
  const src = readFileSync(SERVER_TS, 'utf8');
  assert.match(src, /TI_RATE_LIMIT_MAX.*\|\|\s*30/, 'default rate limit must be 30');
});

test('security: rate limit returns 429 with Retry-After', () => {
  const src = readFileSync(SERVER_TS, 'utf8');
  assert.match(src, /status\(429\)/, 'rate limit must return HTTP 429');
  assert.match(src, /Retry-After/, 'rate limit must set Retry-After header');
});

// ---------------------------------------------------------------------------
// Email URL SSRF validation (MEDIUM severity fix)
// ---------------------------------------------------------------------------

test('security: analyze-email validates URLs with validateUrlForSsrf', () => {
  const src = readFileSync(SERVER_TS, 'utf8');
  assert.match(
    src,
    /validateUrlForSsrf\(url\)\.valid/,
    'analyze-email must validate each URL with validateUrlForSsrf before threat lookup'
  );
});

test('security: validateUrlForSsrf blocks private IPs in email URLs', () => {
  assert.equal(validateUrlForSsrf('http://127.0.0.1/').valid, false);
  assert.equal(validateUrlForSsrf('http://10.0.0.1/').valid, false);
  assert.equal(validateUrlForSsrf('http://192.168.1.1/').valid, false);
  assert.equal(validateUrlForSsrf('http://169.254.169.254/').valid, false);
});

test('security: validateUrlForSsrf blocks localhost in email URLs', () => {
  assert.equal(validateUrlForSsrf('http://localhost/').valid, false);
  assert.equal(validateUrlForSsrf('http://foo.local/').valid, false);
});

test('security: validateUrlForSsrf allows public URLs in email', () => {
  assert.equal(validateUrlForSsrf('https://example.com/').valid, true);
  assert.equal(validateUrlForSsrf('https://phishing-test.example.org/path').valid, true);
});

test('security: validateUrlForSsrf blocks non-http(s) schemes', () => {
  assert.equal(validateUrlForSsrf('ftp://example.com/').valid, false);
  assert.equal(validateUrlForSsrf('file:///etc/passwd').valid, false);
  assert.equal(validateUrlForSsrf('javascript:alert(1)').valid, false);
});

// ---------------------------------------------------------------------------
// Defense-in-depth: encoded private IP still blocked
// ---------------------------------------------------------------------------

test('security: encoded private IP blocked by validateUrlForSsrf', () => {
  // %31%32%37%2e%30%2e%30%2e%31 => 127.0.0.1 (WHATWG decodes host)
  assert.equal(validateUrlForSsrf('https://%31%32%37%2e%30%2e%30%2e%31/').valid, false);
});

// ---------------------------------------------------------------------------
// Deployment: server must not start on Vercel (serverless import)
// ---------------------------------------------------------------------------

test('security: isDirectRun guards against Vercel serverless startup', () => {
  const src = readFileSync(SERVER_TS, 'utf8');
  // Must check process.env.VERCEL to avoid calling app.listen on Vercel.
  assert.match(
    src,
    /isDirectRun\s*=\s*!process\.env\.VERCEL/,
    'isDirectRun must be false on Vercel to prevent app.listen in serverless'
  );
  // Must NOT be hardcoded to true (the old bug).
  assert.doesNotMatch(
    src,
    /const isDirectRun = true/,
    'isDirectRun must not be hardcoded to true (causes app.listen on Vercel)'
  );
});

// ---------------------------------------------------------------------------
// Health endpoint
// ---------------------------------------------------------------------------

test('health: /api/health route is registered', () => {
  const src = readFileSync(SERVER_TS, 'utf8');
  assert.match(src, /app\.get\('\/api\/health'/, '/api/health must be registered');
});

test('health: buildHealthReport returns ok status with 13 providers', async () => {
  const { buildHealthReport } = await import('../../server/services/health');
  const r = buildHealthReport();
  assert.equal(r.status, 'ok');
  assert.equal(r.providers.length, 13);
  assert.equal(r.summary.total, 13);
  assert.equal(r.summary.configured + r.summary.unconfigured, 13);
});

test('health: report never contains env var values (only booleans)', async () => {
  const { buildHealthReport } = await import('../../server/services/health');
  const r = buildHealthReport();
  const serialized = JSON.stringify(r);
  // Must not contain any key-like long tokens.
  assert.doesNotMatch(serialized, /[A-Za-z0-9_-]{30,}/, 'health report must not leak secrets');
  for (const p of r.providers) {
    assert.equal(typeof p.configured, 'boolean');
    assert.ok(p.name.length > 0);
  }
});

test('health: provider count matches 13 and includes all names', async () => {
  const { buildHealthReport } = await import('../../server/services/health');
  const r = buildHealthReport();
  const names = r.providers.map((p) => p.name);
  assert.ok(names.includes('virustotal-v3'));
  assert.ok(names.includes('abuseipdb-v2'));
  assert.ok(names.includes('openphish-community'));
});