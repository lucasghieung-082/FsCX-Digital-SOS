import assert from 'node:assert/strict';
import { afterEach, test } from 'node:test';
import { ApiError, postJson } from './apiClient.ts';

const realFetch = globalThis.fetch;

function mockFetch(impl: (url: string, init: RequestInit) => Promise<Response>) {
  globalThis.fetch = ((url: string, init: RequestInit) => impl(url, init)) as typeof fetch;
}

async function rejection(promise: Promise<unknown>): Promise<ApiError> {
  try {
    await promise;
  } catch (err) {
    if (!(err instanceof ApiError)) throw err;
    return err;
  }
  throw new Error('Đáng lẽ phải bị từ chối');
}

afterEach(() => {
  globalThis.fetch = realFetch;
});

test('trả về dữ liệu JSON khi thành công và gửi đúng body', async () => {
  let sent: unknown;
  mockFetch(async (_url, init) => {
    sent = JSON.parse(String(init.body));
    return new Response(JSON.stringify({ reply: 'xin chào' }), { status: 200 });
  });
  const data = await postJson<{ reply: string }>('/api/chat', { a: 1 }, 'vi');
  assert.deepEqual(data, { reply: 'xin chào' });
  assert.deepEqual(sent, { a: 1 });
});

test('ưu tiên thông báo lỗi do server trả về', async () => {
  mockFetch(async () => new Response(JSON.stringify({ error: 'Thiếu khóa API' }), { status: 503 }));
  const err = await rejection(postJson('/api/chat', {}, 'vi'));
  assert.equal(err.message, 'Thiếu khóa API');
  assert.equal(err.status, 503);
});

test('phản hồi HTML (proxy/Vercel) không làm lộ lỗi parse JSON thô', async () => {
  mockFetch(async () => new Response('<html>Gateway Timeout</html>', { status: 504 }));
  const err = await rejection(postJson('/api/chat', {}, 'vi'));
  assert.doesNotMatch(err.message, /JSON|token|<html/i);
  assert.match(err.message, /sự cố/);
});

test('413 trả về thông báo dữ liệu quá lớn', async () => {
  mockFetch(async () => new Response('Payload Too Large', { status: 413 }));
  const err = await rejection(postJson('/api/analyze-message', {}, 'vi'));
  assert.match(err.message, /quá lớn/);
});

test('mất kết nối trả về thông báo mạng bản địa hóa, không phải "Failed to fetch"', async () => {
  mockFetch(async () => {
    throw new TypeError('Failed to fetch');
  });
  const vi = await rejection(postJson('/api/chat', {}, 'vi'));
  assert.match(vi.message, /kết nối/);
  const en = await rejection(postJson('/api/chat', {}, 'en'));
  assert.match(en.message, /Cannot reach the server/);
  assert.equal(vi.status, 0);
});

test('hết thời gian chờ được báo riêng', async () => {
  mockFetch(
    (_url, init) =>
      new Promise((_resolve, reject) => {
        init.signal?.addEventListener('abort', () => {
          const abort = new Error('aborted');
          abort.name = 'AbortError';
          reject(abort);
        });
      })
  );
  const err = await rejection(postJson('/api/chat', {}, 'vi', { timeoutMs: 20 }));
  assert.match(err.message, /quá lâu/);
});

test('200 nhưng nội dung không phải JSON bị từ chối rõ ràng', async () => {
  mockFetch(async () => new Response('không phải json', { status: 200 }));
  const err = await rejection(postJson('/api/chat', {}, 'vi'));
  assert.match(err.message, /không hợp lệ/);
});
