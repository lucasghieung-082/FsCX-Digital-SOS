import type { Language } from '../types/safety';

/** Lỗi API đã được chuẩn hóa: `message` luôn an toàn để hiển thị trực tiếp cho người dùng. */
export class ApiError extends Error {
  readonly status: number;

  constructor(message: string, status: number) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
  }
}

const COPY = {
  vi: {
    network: 'Không thể kết nối tới máy chủ. Vui lòng kiểm tra mạng và thử lại.',
    timeout: 'Máy chủ phản hồi quá lâu. Vui lòng thử lại sau ít phút.',
    tooLarge: 'Dữ liệu gửi đi quá lớn. Hãy dùng ảnh nhỏ hơn hoặc rút gọn nội dung.',
    notFound: 'Không tìm thấy dịch vụ phân tích. Vui lòng tải lại trang và thử lại.',
    rateLimited: 'Hệ thống đang nhận quá nhiều yêu cầu. Vui lòng thử lại sau ít phút.',
    server: 'Máy chủ đang gặp sự cố tạm thời. Vui lòng thử lại sau.',
    invalid: 'Máy chủ trả về dữ liệu không hợp lệ. Vui lòng thử lại.',
    generic: 'Yêu cầu không thành công. Vui lòng thử lại.',
  },
  en: {
    network: 'Cannot reach the server. Check your connection and try again.',
    timeout: 'The server took too long to respond. Please try again shortly.',
    tooLarge: 'The request is too large. Use a smaller image or shorten the content.',
    notFound: 'Analysis service not found. Please reload the page and try again.',
    rateLimited: 'Too many requests right now. Please try again shortly.',
    server: 'The server hit a temporary problem. Please try again later.',
    invalid: 'The server returned an invalid response. Please try again.',
    generic: 'The request failed. Please try again.',
  },
} as const;

function messageForStatus(status: number, lang: Language): string {
  const copy = COPY[lang];
  if (status === 413) return copy.tooLarge;
  if (status === 404) return copy.notFound;
  if (status === 429) return copy.rateLimited;
  if (status >= 500) return copy.server;
  return copy.generic;
}

function parseJson(raw: string): unknown {
  if (!raw) return undefined;
  try {
    return JSON.parse(raw);
  } catch {
    return undefined;
  }
}

function extractServerMessage(data: unknown): string | null {
  if (data && typeof data === 'object' && 'error' in data) {
    const value = (data as { error: unknown }).error;
    if (typeof value === 'string' && value.trim()) return value;
  }
  return null;
}

export interface PostJsonOptions {
  /** Thời gian chờ tối đa (ms). Mặc định 45 giây, đủ cho chuỗi model dự phòng ở server. */
  timeoutMs?: number;
}

/**
 * POST JSON tới backend và trả về dữ liệu đã parse.
 * Mọi lỗi (mạng, hết thời gian, phản hồi không phải JSON, mã HTTP lỗi) đều được ném ra
 * dưới dạng `ApiError` với thông báo đã bản địa hóa — không bao giờ lộ lỗi kỹ thuật thô.
 */
export async function postJson<T>(
  url: string,
  body: unknown,
  lang: Language = 'vi',
  { timeoutMs = 45_000 }: PostJsonOptions = {}
): Promise<T> {
  const copy = COPY[lang];
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);

  let response: Response;
  try {
    response = await fetch(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
      signal: controller.signal,
    });
  } catch (err) {
    const aborted = err instanceof Error && err.name === 'AbortError';
    throw new ApiError(aborted ? copy.timeout : copy.network, 0);
  } finally {
    clearTimeout(timer);
  }

  let raw = '';
  try {
    raw = await response.text();
  } catch {
    throw new ApiError(copy.network, response.status);
  }
  const data = parseJson(raw);

  if (!response.ok) {
    throw new ApiError(
      extractServerMessage(data) ?? messageForStatus(response.status, lang),
      response.status
    );
  }
  if (data === undefined) {
    throw new ApiError(copy.invalid, response.status);
  }
  return data as T;
}
