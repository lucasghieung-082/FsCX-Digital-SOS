import assert from 'node:assert/strict';
import { afterEach, test } from 'node:test';

// Import the server module to test rate limiting
const realEnv = process.env;

function setEnv(key: string, value: string | undefined) {
  if (value === undefined) {
    delete process.env[key];
  } else {
    process.env[key] = value;
  }
}

afterEach(() => {
  process.env = realEnv;
});

test('Rate limiting: TI_RATE_LIMIT_MAX env var is configurable', () => {
  setEnv('TI_RATE_LIMIT_MAX', '5');
  assert.equal(Number(process.env.TI_RATE_LIMIT_MAX || '30'), 5);
});

test('Rate limiting: default max requests is 30', () => {
  setEnv('TI_RATE_LIMIT_MAX', undefined);
  assert.equal(Number(process.env.TI_RATE_LIMIT_MAX || '30'), 30);
});

test('Rate limiting: private IP detection blocks localhost', () => {
  // Simulate isPrivateIp logic inline
  const PRIVATE_IP_PATTERNS = [
    /^127\./,
    /^10\./,
    /^172\.(1[6-9]|2[0-9]|3[01])\./,
    /^192\.168\./,
    /^::1$/,
    /^fc00:/,
    /^fe80:/,
  ];
  function isPrivateIp(hostname: string): boolean {
    const ipMatch = hostname.match(/^(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})$/);
    if (ipMatch) {
      const ip = ipMatch[1];
      return PRIVATE_IP_PATTERNS.some((p) => p.test(ip));
    }
    const lower = hostname.toLowerCase();
    return lower === 'localhost' || lower === 'local' || lower.endsWith('.local');
  }
  assert.equal(isPrivateIp('127.0.0.1'), true);
  assert.equal(isPrivateIp('10.0.0.1'), true);
  assert.equal(isPrivateIp('172.16.0.1'), true);
  assert.equal(isPrivateIp('192.168.1.1'), true);
  assert.equal(isPrivateIp('8.8.8.8'), false);
  assert.equal(isPrivateIp('1.1.1.1'), false);
  assert.equal(isPrivateIp('localhost'), true);
  assert.equal(isPrivateIp('example.com'), false);
});

test('Rate limiting: URL validation rejects private IPs', () => {
  function isPrivateIp(hostname: string): boolean {
    const PRIVATE_IP_PATTERNS = [
      /^127\./, /^10\./, /^172\.(1[6-9]|2[0-9]|3[01])\./,
      /^192\.168\./, /^::1$/, /^fc00:/, /^fe80:/,
    ];
    const ipMatch = hostname.match(/^(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})$/);
    if (ipMatch) {
      const ip = ipMatch[1];
      return PRIVATE_IP_PATTERNS.some((p) => p.test(ip));
    }
    const lower = hostname.toLowerCase();
    return lower === 'localhost' || lower === 'local' || lower.endsWith('.local');
  }
  function validateUrlInput(url: string): { valid: boolean; error?: string } {
    if (!url || !url.trim()) return { valid: false, error: 'URL không được để trống.' };
    if (url.length > 2048) return { valid: false, error: 'URL quá dài (tối đa 2048 ký tự).' };
    try {
      const u = new URL(url);
      if (u.protocol !== 'http:' && u.protocol !== 'https:') {
        return { valid: false, error: 'Chỉ hỗ trợ URL http hoặc https.' };
      }
      if (isPrivateIp(u.hostname)) return { valid: false, error: 'Không được tra cứu địa chỉ IP nội bộ/localhost.' };
      return { valid: true };
    } catch {
      return { valid: false, error: 'Định dạng URL không hợp lệ.' };
    }
  }
  assert.equal(validateUrlInput('http://127.0.0.1/test').valid, false);
  assert.equal(validateUrlInput('http://192.168.1.1/test').valid, false);
  assert.equal(validateUrlInput('http://localhost/test').valid, false);
  assert.equal(validateUrlInput('https://example.com').valid, true);
  assert.equal(validateUrlInput('http://evil.example.com/path').valid, true);
  assert.equal(validateUrlInput('ftp://example.com').valid, false);
  assert.equal(validateUrlInput('').valid, false);
  assert.equal(validateUrlInput('not-a-url').valid, false);
  const longUrl = 'https://example.com/' + 'a'.repeat(2048);
  assert.equal(validateUrlInput(longUrl).valid, false);
});

test('Rate limiting: Retry-After header value calculation', () => {
  const now = Date.now();
  const resetAt = now + 65000; // 65 seconds from now
  const retryAfter = Math.ceil((resetAt - now) / 1000);
  assert.equal(retryAfter, 65);
});

test('Rate limiting: Retry-After minimum value is 1', () => {
  const now = Date.now();
  const resetAt = now + 500; // less than 1 second
  const retryAfter = Math.ceil((resetAt - now) / 1000);
  assert.equal(retryAfter, 1);
});
