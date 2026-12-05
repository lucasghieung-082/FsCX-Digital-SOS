import 'dotenv/config';
import 'dotenv/config';
import express from 'express';
import { isIP } from 'node:net';
import path from 'path';
import fs from 'fs';
import { fileURLToPath } from 'url';
import { GoogleGenAI, ThinkingLevel, Type } from '@google/genai';
import {
  analyzeUrlStructure,
  buildUnifiedRiskReport,
  evaluateMessageHeuristics,
  VERIFIABLE_RULE_CATALOG,
} from './src/utils/riskEngine.ts';
import { normalizeUrl, isSuspiciousTld, isUrlShortener, stripTrackingParams } from './server/services/threat-intelligence/urlNormalizer';
import { runDomainIntelligence } from './server/services/domain-intelligence/unifiedDomainIntelligence';
import { buildHealthReport } from './server/services/health';
import type { Language, ScanContextSummary } from './src/types/safety.ts';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const app = express();
const PORT = Number(process.env.PORT) || 3000;
const MAX_CHAT_MESSAGE_CHARS = 4000;
const MAX_SCAN_TEXT_CHARS = 20000;

// SSRF protection
import { validateUrlForSsrf, validateResolvedIp, MAX_DOWNLOAD_BYTES, FETCH_TIMEOUT_MS } from './server/services/threat-intelligence/ssrfProtection';
import dns from 'dns';
import { promisify } from 'util';
const dnsLookup = promisify(dns.lookup);

// Trusted proxy configuration (set TRUSTED_PROXY_IPS as comma-separated list, e.g. "10.0.0.0/8,172.16.0.0/12,192.168.0.0/16")
const TRUSTED_PROXY_IPS_ENV = process.env.TRUSTED_PROXY_IPS || '';
const TRUSTED_PROXY_IPS = TRUSTED_PROXY_IPS_ENV.split(',').map(s => s.trim()).filter(Boolean);

function isTrustedProxy(ip: string): boolean {
  if (!TRUSTED_PROXY_IPS.length) return false;
  // Simple CIDR/prefix matching
  return TRUSTED_PROXY_IPS.some(proxy => {
    if (proxy.includes('/')) {
      // CIDR notation
      const [net, bits] = proxy.split('/');
      const netNum = ipv4ToNumber(net);
      const ipNum = ipv4ToNumber(ip);
      if (netNum === null || ipNum === null) return false;
      const mask = (0xFFFFFFFF << (32 - Number(bits))) >>> 0;
      return (netNum & mask) === (ipNum & mask);
    }
    return proxy === ip;
  });
}

function ipv4ToNumber(ip: string): number | null {
  const parts = ip.split('.');
  if (parts.length !== 4) return null;
  let num = 0;
  for (const part of parts) {
    const val = Number(part);
    if (!Number.isInteger(val) || val < 0 || val > 255) return null;
    num = (num << 8) | val;
  }
  return num >>> 0;
}

function getClientIp(req: express.Request): string {
  // If behind trusted proxy, use X-Forwarded-For (first entry = original client)
  const xff = req.headers['x-forwarded-for'];
  if (xff && TRUSTED_PROXY_IPS.length > 0) {
    const directIp = req.socket?.remoteAddress || '';
    if (isTrustedProxy(directIp)) {
      const firstHop = String(xff).split(',')[0]?.trim();
      if (firstHop) return firstHop;
    }
  }
  // Otherwise use direct connection address only (do not trust spoofable headers)
  return req.socket?.remoteAddress || req.ip || 'unknown';
}

// Rate limiting configuration (per-IP, in-memory)
const RATE_LIMIT_WINDOW_MS = 60 * 1000; // 1 minute
const RATE_LIMIT_MAX_REQUESTS = Number(process.env.TI_RATE_LIMIT_MAX) || 30; // 30 requests per minute per IP
const rateLimitStore = new Map<string, { count: number; resetAt: number }>();

function rateLimitMiddleware(req: express.Request, res: express.Response, next: express.NextFunction): void {
  const ip = getClientIp(req);
  const now = Date.now();
  const entry = rateLimitStore.get(ip);
  if (!entry || now > entry.resetAt) {
    rateLimitStore.set(ip, { count: 1, resetAt: now + RATE_LIMIT_WINDOW_MS });
    return next();
  }
  if (entry.count >= RATE_LIMIT_MAX_REQUESTS) {
    void res.status(429).set('Retry-After', Math.ceil((entry.resetAt - now) / 1000).toString()).json({
      error: 'Vượt quá giới hạn số yêu cầu. Vui lòng thử lại sau.',
      retryAfter: Math.ceil((entry.resetAt - now) / 1000),
    });
    return;
  }
  entry.count++;
  next();
}

// Clean up expired rate limit entries periodically
setInterval(() => {
  const now = Date.now();
  for (const [ip, entry] of rateLimitStore.entries()) {
    if (now > entry.resetAt) {
      rateLimitStore.delete(ip);
    }
  }
}, 5 * 60 * 1000);

/**
 * Validates URL input for SSRF, including DNS resolution.
 * Performs both hostname pattern validation and DNS-resolved IP validation.
 */
async function validateUrlInput(url: string): Promise<{ valid: boolean; error?: string; resolvedIp?: string }> {
  // Step 1: Hostname-level validation (unusual IP reps, private ranges, protocols)
  const ssrfCheck = validateUrlForSsrf(url);
  if (!ssrfCheck.valid) {
    return { valid: false, error: ssrfCheck.error };
  }

  let parsed: URL;
  try {
    parsed = new URL(url.trim());
  } catch {
    return { valid: false, error: 'Định dạng URL không hợp lệ.' };
  }

  const hostname = parsed.hostname;

  // Step 2: DNS resolution - resolve to actual IP(s)
  try {
    const resolved = await dnsLookup(hostname, { all: true });
    if (!resolved || resolved.length === 0) {
      return { valid: false, error: 'Không thể giải quyết tên miền.' };
    }

    // Step 3: Validate every resolved IP
    for (const { address, family } of resolved) {
      // Skip IPv6 if we're only concerned about IPv4 metadata, but still validate
      const ipCheck = validateResolvedIp(address);
      if (!ipCheck.valid) {
        return { valid: false, error: ipCheck.error };
      }
    }

    return { valid: true, resolvedIp: resolved[0].address };
  } catch {
    return { valid: false, error: 'Không thể giải quyết tên miền.' };
  }
}

app.use(express.json({ limit: '15mb' }));

// CORS with explicit origin allowlist (replaces wildcard *)
const ALLOWED_ORIGINS_ENV = process.env.ALLOWED_ORIGINS || '';
const ALLOWED_ORIGINS = ALLOWED_ORIGINS_ENV.split(',').map(s => s.trim()).filter(Boolean);

function isAllowedOrigin(origin: string | undefined): boolean {
  if (!origin) return false;
  if (ALLOWED_ORIGINS.length === 0) return false;
  return ALLOWED_ORIGINS.includes(origin);
}

// Security headers applied to all responses
app.use((req, res, next) => {
  const origin = req.headers.origin;
  const allowOrigin = isAllowedOrigin(origin) ? origin : '';
  if (allowOrigin) {
    res.setHeader('Access-Control-Allow-Origin', allowOrigin);
    res.setHeader('Vary', 'Origin');
  }
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type');
  res.setHeader('Access-Control-Max-Age', '86400');
  // Security headers
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  if (process.env.NODE_ENV === 'production') {
    res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
  }
  if (req.method === 'OPTIONS') {
    return res.sendStatus(204);
  }
  return next();
});

// Health-check endpoint: reports service + provider configuration status.
// Never exposes env var values — only configured/unconfigured booleans.
app.get('/api/health', (_req, res) => {
  try {
    const report = buildHealthReport();
    res.json(report);
  } catch {
    res.status(500).json({ status: 'error', timestamp: new Date().toISOString() });
  }
});

app.get('/embed-widget.js', (req, res) => {
  const forwardedProto = (req.headers['x-forwarded-proto'] as string) || req.protocol || 'https';
  const host = req.headers.host || `localhost:${PORT}`;
  const origin = `${forwardedProto}://${host}`;
  res.type('application/javascript; charset=utf-8');
  res.send(`(function () {
  if (window.__digitalSosLoaded) return;
  window.__digitalSosLoaded = true;
  var scriptEl = document.currentScript;
  var tab = (scriptEl && scriptEl.getAttribute('data-tab')) || 'scanner';
  var lang = (scriptEl && scriptEl.getAttribute('data-lang')) || 'vi';
  var baseUrl = ${JSON.stringify(origin)};

  var btn = document.createElement('button');
  btn.type = 'button';
  btn.setAttribute('aria-label', 'DIGITAL SOS');
  btn.textContent = lang === 'en' ? 'DIGITAL SOS Check' : 'Kiểm tra liên kết an toàn SOS';
  btn.style.cssText = 'position:fixed;right:20px;bottom:20px;z-index:2147483000;background:#0f172a;color:#fff;border:1px solid #0e7490;border-radius:10px;padding:11px 16px;font:600 13px/1.2 system-ui,-apple-system,sans-serif;cursor:pointer;box-shadow:0 8px 24px rgba(15,23,42,0.25);';

  var panel = document.createElement('div');
  panel.style.cssText = 'position:fixed;right:20px;bottom:74px;z-index:2147483000;width:min(440px,calc(100vw - 32px));height:min(660px,calc(100vh - 100px));background:#fff;border:1px solid #cbd5e1;border-radius:14px;overflow:hidden;box-shadow:0 18px 40px rgba(15,23,42,0.28);display:none;';

  var iframe = document.createElement('iframe');
  iframe.title = 'DIGITAL SOS Widget';
  iframe.style.cssText = 'width:100%;height:100%;border:0;';
  panel.appendChild(iframe);

  var open = false;
  btn.addEventListener('click', function () {
    open = !open;
    if (open && !iframe.src) {
      iframe.src = baseUrl + '/?embed=1&tab=' + encodeURIComponent(tab) + '&lang=' + encodeURIComponent(lang);
    }
    panel.style.display = open ? 'block' : 'none';
    btn.textContent = open ? (lang === 'en' ? 'Close DIGITAL SOS' : 'Đóng DIGITAL SOS') : (lang === 'en' ? 'DIGITAL SOS Check' : 'Kiểm tra liên kết an toàn SOS');
  });

  document.body.appendChild(panel);
  document.body.appendChild(btn);
})();`);
});

function getGeminiClient(): GoogleGenAI | null {
  const apiKey = process.env.GEMINI_API_KEY;
  if (!apiKey || apiKey === 'MY_GEMINI_API_KEY') {
    return null;
  }
  return new GoogleGenAI({
    apiKey,
    httpOptions: {
      headers: {
        'User-Agent': 'aistudio-build',
      },
    },
  });
}

function formatGeminiError(err: unknown, language: Language = 'vi'): { status: number; message: string } {
  const msg = err instanceof Error ? err.message : String(err);
  if (msg.includes('API_KEY_INVALID') || msg.includes('PERMISSION_DENIED') || msg.includes('403')) {
    return {
      status: 403,
      message:
        language === 'vi'
          ? 'Xin lỗi, tôi không thể tạo câu trả lời ngay lúc này. Vui lòng thử lại sau.'
          : 'Gemini API key is invalid or lacks permissions. Please check Settings > Secrets.',
    };
  }
  if (msg.includes('RESOURCE_EXHAUSTED') || msg.includes('429')) {
    return {
      status: 429,
      message:
        language === 'vi'
           ? 'Hệ thống AI đang nhận quá tải tạm thời. Vui lòng thử lại sau ít phút.'
          : 'AI service rate limit reached temporarily. Please try again shortly.',
    };
  }
  if (msg.includes('TIMEOUT') || msg.includes('503') || msg.includes('UNAVAILABLE') || msg.includes('high demand')) {
    return {
      status: 503,
      message:
        language === 'vi'
          ? 'Dịch vụ Gemini AI đang phản hồi chậm hoặc quá tải tạm thời. Vui lòng thử lại sau vài giây hoặc dùng Kiểm tra quy tắc cục bộ.'
          : 'Gemini AI is responding slowly or under temporary high demand. Please retry shortly or use the Local Rule Check.',
    };
  }
  return {
    status: 502,
    message:
      language === 'vi'
        ? 'Không thể kết nối tới dịch vụ phân tích AI lúc này. Vui lòng thử lại.'
        : 'Unable to reach AI analysis service right now. Please try again.',
  };
}

function withTimeout<T>(promise: Promise<T>, ms: number, label: string): Promise<T> {
  let timer: ReturnType<typeof setTimeout>;
  return Promise.race([
    promise.finally(() => clearTimeout(timer)),
    new Promise<never>((_resolve, reject) => {
      timer = setTimeout(() => reject(new Error(`TIMEOUT: ${label} exceeded ${ms}ms`)), ms);
    }),
  ]);
}

async function generateWithRetry<T>(fn: () => Promise<T>, maxRetries = 1): Promise<T> {
  let lastErr: unknown;
  for (let attempt = 0; attempt <= maxRetries; attempt++) {
    try {
      return await fn();
    } catch (err) {
      lastErr = err;
      const msg = err instanceof Error ? err.message : String(err);
      const isTransient =
        msg.includes('503') ||
        msg.includes('UNAVAILABLE') ||
        msg.includes('429') ||
        msg.includes('fetch failed') ||
        msg.includes('TIMEOUT');
      if (!isTransient || attempt === maxRetries) {
        throw err;
      }
      const delayMs = 600 * Math.pow(2, attempt);
      await new Promise((resolve) => setTimeout(resolve, delayMs));
    }
  }
  throw lastErr;
}

async function generateWithModelFallback<T>(
  runner: (model: 'gemini-4-hydrogen' | 'gemini-3.1-flash-lite') => Promise<T>
): Promise<{ result: T; modelUsed: string }> {
  try {
    const result = await withTimeout(runner('gemini-4-hydrogen'), 8000, 'gemini-4-hydrogen');
    return { result, modelUsed: 'Gemini 4 Hydrogen' };
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    const shouldFallback =
      msg.includes('TIMEOUT') ||
      msg.includes('503') ||
      msg.includes('UNAVAILABLE') ||
      msg.includes('high demand') ||
      msg.includes('429') ||
      msg.includes('RESOURCE_EXHAUSTED');
    if (!shouldFallback) {
      throw err;
    }
    const result = await generateWithRetry(
      () => withTimeout(runner('gemini-3.1-flash-lite'), 12000, 'gemini-3.1-flash-lite'),
      1
    );
    return { result, modelUsed: 'Gemini 3.1 Flash Lite' };
  }
}

app.post('/api/analyze-message', rateLimitMiddleware, async (req, res) => {
  try {
    const {
      inputType = 'sms',
      text = '',
      subject = '',
      imageBase64,
      mimeType,
      language = 'vi',
    } = req.body as {
      inputType: 'sms' | 'email' | 'screenshot';
      text?: string;
      subject?: string;
      imageBase64?: string;
      mimeType?: string;
      language?: Language;
    };

    if (inputType === 'screenshot' && !imageBase64) {
      return res.status(400).json({
        error:
          language === 'vi'
             ? 'Vui lòng tải ảnh chụp màn hình cần phân tích OCR hoặc ảnh chụp màn hình lên để phân tích.'
            : 'Please upload a screenshot image to OCR and analyze.',
      });
    }

    if (String(text).length + String(subject).length > MAX_SCAN_TEXT_CHARS) {
      return res.status(413).json({
        error:
          language === 'vi'
             ? 'Nội dung quá dài. Vui lòng chỉ dán phần nội dung tin nhắn cần kiểm tra (tối đa 20.000 ký tự).'
            : 'Content is too long. Please paste only the suspicious part (20,000 characters max).',
      });
    }

    if (inputType !== 'screenshot' && !text.trim() && !subject.trim()) {
      return res.status(400).json({
        error:
          language === 'vi'
             ? 'Vui lòng nhập nội dung tin nhắn hoặc email cần kiểm tra.'
            : 'Please enter a message or email body to analyze.',
      });
    }

    const ai = getGeminiClient();
    const allowedTactics = Object.keys(VERIFIABLE_RULE_CATALOG).join(', ');

    // Always run local heuristic analysis first (works without AI key)
    const heuristics = evaluateMessageHeuristics(text, subject, []);

    let modelUsed = 'Local Rule Engine';
    let parsed: {
      extractedText?: string;
      detectedTacticIds?: string[];
      suspiciousPhrases?: string[];
      explanationVi?: string;
      explanationEn?: string;
      recommendationsVi?: string[];
      recommendationsEn?: string[];
    } = {};

    if (ai) {
      try {
        const promptInstruction = `Phân tích và đánh giá mức độ rủi ro lừa đảo của nội dung sau cho hệ thống DIGITAL SOS. Nội dung cần phân tích là ${inputType === 'screenshot' ? 'trong ảnh chụp màn hình (trích xuất bằng OCR)' : inputType === 'email' ? 'email (tiêu đề và nội dung)' : 'tin nhắn SMS'}.

QUY TẮC BẢO MẬT CẦN KIỂM TRA:
1. KHÔNG bao giờ khẳng định nội dung an toàn tuyệt đối. Chỉ đánh dấu các mẫu rủi ro có thể xác minh từ danh sách sau: [${allowedTactics}].
2. Khi phát hiện dấu hiệu lừa đảo, cảnh báo ngay và hướng dẫn người dùng không tương tác, không cung cấp OTP/mật khẩu.
3. Liệt kê các cụm từ đáng ngờ chính xác trong nội dung (suspiciousPhrases).
4. Đánh giá rủi ro và đưa ra 3-4 khuyến nghị hành động an toàn bằng tiếng Việt và tiếng Anh.`;












        const parts: Array<{ text: string } | { inlineData: { mimeType: string; data: string } }> = [];
        if (inputType === 'screenshot' && imageBase64) {
          const cleanBase64 = imageBase64.includes(',') ? imageBase64.split(',')[1] : imageBase64;
          parts.push({
            inlineData: {
              mimeType: mimeType || 'image/png',
              data: cleanBase64,
            },
          });
        }
        parts.push({
          text: `${promptInstruction}\n\n${subject ? `Subject: ${subject}\n` : ''}${text ? `Content:\n${text}` : 'Không có nội dung văn bản, chỉ có ảnh OCR.'}`,
        });

        const { result: response } = await generateWithModelFallback((model) =>
          ai.models.generateContent({
            model,
            contents: { parts },
            config: {
              thinkingConfig: {
                thinkingLevel: model === 'gemini-4-hydrogen' ? ThinkingLevel.LOW : ThinkingLevel.MINIMAL,
              },
              responseMimeType: 'application/json',
              responseSchema: {
                type: Type.OBJECT,
                properties: {
                  extractedText: { type: Type.STRING, description: 'Full OCR extracted text from screenshot, or echoed input text.' },
                  detectedTacticIds: { type: Type.ARRAY, items: { type: Type.STRING }, description: `List of matching verifiable rule IDs strictly from: ${allowedTactics}` },
                  suspiciousPhrases: { type: Type.ARRAY, items: { type: Type.STRING }, description: 'Exact suspicious phrases, URLs, or urgent statements found in the text.' },
                  explanationVi: { type: Type.STRING },
                  explanationEn: { type: Type.STRING },
                  recommendationsVi: { type: Type.ARRAY, items: { type: Type.STRING } },
                  recommendationsEn: { type: Type.ARRAY, items: { type: Type.STRING } },
                },
                required: ['extractedText', 'detectedTacticIds', 'suspiciousPhrases', 'explanationVi', 'explanationEn', 'recommendationsVi', 'recommendationsEn'],
              },
            },
          })
        );
        parsed = JSON.parse(response.text || '{}');
        modelUsed = 'Gemini';
      } catch {
        modelUsed = 'Local Rule Engine';
      }
    }

    const effectiveText = inputType === 'screenshot' ? (parsed.extractedText || text) : text;

    const finalHeuristics = ai && parsed.detectedTacticIds
      ? evaluateMessageHeuristics(effectiveText, subject, parsed.detectedTacticIds)
      : heuristics;

    const report = buildUnifiedRiskReport({
      sourceType: inputType,
      signals: finalHeuristics.signals,
      highlightedPhrases: [
        ...finalHeuristics.matchedPhrases,
        ...(parsed.suspiciousPhrases || []),
      ],
      explanationVi: parsed.explanationVi ||
        (finalHeuristics.signals.length > 0
           ? 'Nội dung có dấu hiệu lừa đảo cần kiểm tra kĩ'
            : 'Chưa phát hiện dấu hiệu lừa đảo rõ ràng, nhưng không đảm bảo an toàn tuyệt đối.')
      ,
      explanationEn: parsed.explanationEn ||
        (finalHeuristics.signals.length > 0
          ? 'Content shows potential scam indicators requiring careful review.'
          : 'No clear scam indicators detected, though absolute safety cannot be guaranteed.'),
      recommendationsVi: parsed.recommendationsVi && parsed.recommendationsVi.length > 0
        ? parsed.recommendationsVi
        : [
            'Không nhấn vào liên kết lạ hoặc chia sẻ OTP/mật khẩu.',
            'Xác minh trực tiếp qua kênh chính thức.'
          ],
      recommendationsEn: parsed.recommendationsEn && parsed.recommendationsEn.length > 0
        ? parsed.recommendationsEn
        : [
            'Do not click unknown links or share OTPs or passwords.',
            'Verify directly through official channels.',
          ],
      extractedText: inputType === 'screenshot' ? effectiveText : undefined,
      isDemo: false,
      analysisEngine: `Digital SOS Rule Engine + ${modelUsed}`,
    });

    return res.json({ report });
  } catch (err) {
    console.error('Error in /api/analyze-message:', err);
    const { status, message } = formatGeminiError(err, req.body?.language === 'en' ? 'en' : 'vi');
    return res.status(status).json({ error: message });
  }
});

app.post('/api/analyze-link', rateLimitMiddleware, async (req, res) => {
  try {
    const { url = '', language = 'vi' } = req.body as {
      url?: string;
      language?: Language;
    };

    if (!url.trim()) {
      return res.status(400).json({
        error: language === 'vi'
          ? 'Vui lòng nhập đường link cần kiểm tra.'
          : 'Please enter a URL to inspect.',
      });
    }

    const urlValidation = await validateUrlInput(url);
    if (!urlValidation.valid) {
      return res.status(400).json({ error: urlValidation.error });
    }

    const ai = getGeminiClient();
    const { details, signals } = analyzeUrlStructure(url);
    const normalized = normalizeUrl(url);
    const lookupUrl = stripTrackingParams(normalized.normalized);
    const { runUnifiedThreatLookup, aggregateThreatIntelligence } = await import('./server/services/threat-intelligence/unifiedThreatIntelligence');
    const providerResults = await runUnifiedThreatLookup('url', lookupUrl).catch(() => []);
    const tiAggregation = aggregateThreatIntelligence(providerResults);
    const domainIntel = await runDomainIntelligence(details.rootDomain || details.hostname).catch(() => undefined);

    let modelUsed = 'Local Rule Engine';
    let parsed: { explanationVi?: string; explanationEn?: string; recommendationsVi?: string[]; recommendationsEn?: string[] } = {};

    if (ai) {
      try {
        const { result: response } = await generateWithModelFallback((model) =>
          ai.models.generateContent({
            model,
            contents: `Phân tích mức độ an toàn của đường link sau với các quy tắc chuyên viên an toàn mạng cho học sinh/phụ huynh:
URL cần kiểm tra: ${details.originalUrl}
Hostname: ${details.hostname || 'không xác định'}
Tên miền gốc (Root domain): ${details.rootDomain || 'không xác định'}
Tên miền phụ (Subdomain): ${details.subdomain || 'không có'}
Đuôi tên miền (TLD): ${details.tld || 'không rõ'}
Giao thức: ${details.protocol}
Không nằm trong danh sách trang thông tin chính thức: ${details.isOfficialVerifiedDomain ? 'Có (' + details.matchedBrandName + ')' : 'Không'}
Các dấu hiệu vi phạm quy tắc bảo mật được phát hiện: ${signals.map((s) => `${s.ruleCode}: ${s.titleVi} (${s.evidence})`).join('; ') || 'Không phát hiện dấu hiệu vi phạm bất thường trong cấu trúc URL'}

YÊU CẦU:
1. Giải thích rủi ro tại sao đường link này có thể rơi vào lừa đảo phishing.
2. KHÔNG BAO GIỜ khẳng định website an toàn tuyệt đối 100% (ngay cả khi không có dấu hiệu xấu).
3. Đưa ra 3 khuyến nghị hành động ngăn chặn bằng tiếng Việt và tiếng Anh.`,
            config: {
              thinkingConfig: {
                thinkingLevel:
                  model === 'gemini-4-hydrogen' ? ThinkingLevel.LOW : ThinkingLevel.MINIMAL,
              },
            },
          })
         );
        parsed = JSON.parse(response.text || '{}');
        modelUsed = 'Gemini';
      } catch {
        modelUsed = 'Local Rule Engine';
      }
    }

    const report = buildUnifiedRiskReport({
      sourceType: 'link',
      signals,
      highlightedPhrases: [details.hostname, details.tld ? `.${details.tld}` : ''].filter(Boolean),
      explanationVi:
        parsed.explanationVi ||
        (signals.length > 0
           ? 'URL này có các đặc điểm xuất hiện trong trang gian mạo.'
           : 'Chưa phát hiện dấu hiệu nguy hiểm rõ ràng trong cấu trúc tên miền, tuy nhiên luôn thận trọng trước khi nhập thông tin.')
      ,
      explanationEn:
        parsed.explanationEn ||
        (signals.length > 0
          ? 'The URL exhibits structural traits commonly found in phishing domains.'
          : 'No immediate threat traits were found in URL structure, though absolute safety cannot be guaranteed.'),
      recommendationsVi:
        parsed.recommendationsVi && parsed.recommendationsVi.length > 0
          ? parsed.recommendationsVi
          : [
              'Kiểm tra tên miền gốc ngay trước dấu "/" đầu tiên.',
              'Không nhập mật khẩu hay OTP nếu chưa chắc chắn.'
            ],
      recommendationsEn:
        parsed.recommendationsEn && parsed.recommendationsEn.length > 0
          ? parsed.recommendationsEn
          : [
              'Inspect the root domain directly before the first "/".',
              'Never submit passwords or OTPs if unsure.',
            ],
      urlDetails: {
        ...details,
        normalizedUrl: lookupUrl,
        isSuspiciousTld: isSuspiciousTld(normalized.tld),
        isUrlShortener: isUrlShortener(normalized.rootDomain),
        lookupSource: `Digital SOS URL Engine + Threat Registry + ${modelUsed}`,
        threatIntel: {
          overallStatus: tiAggregation.overallStatus,
          directEvidenceCount: tiAggregation.directEvidenceCount,
          suspiciousCount: tiAggregation.suspiciousCount,
          independentSourceCount: tiAggregation.independentSourceCount,
          unavailableCount: tiAggregation.unavailableCount,
          noMatchCount: tiAggregation.noMatchCount,
          confidenceScore: tiAggregation.confidenceScore,
          summaryVi: tiAggregation.summaryVi,
          summaryEn: tiAggregation.summaryEn,
        },
        domainIntelligence: domainIntel
          ? {
              domain: domainIntel.domain,
              rdap: {
                registered: domainIntel.rdap.registered,
                creationDate: domainIntel.rdap.creationDate,
                updatedDate: domainIntel.rdap.updatedDate,
                registrar: domainIntel.rdap.registrar,
                domainAgeDays: domainIntel.rdap.domainAgeDays,
                isNewDomain: domainIntel.rdap.isNewDomain,
                status: domainIntel.rdap.status,
                message: domainIntel.rdap.message,
              },
              dns: {
                hasMx: domainIntel.dns.hasMx,
                hasSpf: domainIntel.dns.hasSpf,
                hasDmarc: domainIntel.dns.hasDmarc,
                hasAaaa: domainIntel.dns.hasAaaa,
                resolvedIp: domainIntel.dns.resolvedIp,
                recordCount: domainIntel.dns.records.length,
                status: domainIntel.dns.status,
                message: domainIntel.dns.message,
              },
              tls: {
                hasTls: domainIntel.tls.hasTls,
                certificateValid: domainIntel.tls.certificateValid,
                certificateExpired: domainIntel.tls.certificateExpired,
                certificateExpiryDate: domainIntel.tls.certificateExpiryDate,
                issuer: domainIntel.tls.issuer,
                subject: domainIntel.tls.subject,
                daysUntilExpiry: domainIntel.tls.daysUntilExpiry,
                status: domainIntel.tls.status,
                message: domainIntel.tls.message,
              },
              riskSignals: domainIntel.riskSignals,
              summaryVi: domainIntel.summaryVi,
              summaryEn: domainIntel.summaryEn,
            }
          : undefined,
      },
      isDemo: false,
      analysisEngine: `Digital SOS URL Engine + ${modelUsed}`,
      providerResults,
    });

    return res.json({ report });
  } catch (err) {
    console.error('Error in /api/analyze-link:', err);
    const { status, message } = formatGeminiError(err, req.body?.language === 'en' ? 'en' : 'vi');
    return res.status(status).json({ error: message });
  }
});

app.post('/api/chat', rateLimitMiddleware, async (req, res) => {
  try {
    const {
      messages = [],
      scanContext,
      pageContext,
      language = 'vi',
    } = req.body as {
      messages: Array<{ role: 'user' | 'assistant'; content: string }>;
      scanContext?: ScanContextSummary | null;
      pageContext?: string;
      language?: Language;
    };

    const safeMessages = (Array.isArray(messages) ? messages : [])
      .filter(
        (m): m is { role: 'user' | 'assistant'; content: string } =>
          !!m &&
          (m.role === 'user' || m.role === 'assistant') &&
          typeof m.content === 'string' &&
          m.content.trim().length > 0
      )
      .map((m) => ({ role: m.role, content: m.content.slice(0, MAX_CHAT_MESSAGE_CHARS) }));

    if (!safeMessages.length) {
      return res.status(400).json({
        error:
          language === 'vi'
            ? 'Vui lòng nhập câu hỏi cho trợ lý SOS.'
            : 'Please enter a question for the SOS assistant.'
      });
    }

    const ai = getGeminiClient();

    if (!ai) {
      return res.json({
        reply:
          language === 'en'
            ? 'AI assistant is currently unavailable. Please try again later.'
           : 'Trợ lý AI hiện không khả dụng. Vui lòng thử lại sau.',
        modelUsed: 'offline-fallback',
      });
    }

    const contextBlock = scanContext
      ? `\n\nNGỮ CẢNH BẢO MẬT TỪ KẾT QUẢ KIỂM TRA VỪA NGAY (chỉ được đưa vào khi người dùng đang nhập liệu vào tin nhắn/link đang được quét):
- Loại: ${scanContext.sourceType} | Mức độ rủi ro: ${scanContext.score}/100 (${scanContext.riskLevel})
- Bản tóm tắt nội dung đã được xóa nhạy cảm: ${scanContext.redactedPreview}
- Các dấu hiệu nguy hiểm: ${scanContext.topSignals.join('; ') || 'Chưa phát hiện dấu hiệu rõ ràng rủi ro'}
- Giải thích: ${scanContext.explanation}`
      : '';

    const pageBlock = pageContext
          ? 'Xin lỗi, tôi không thể tạo câu trả lời ngay lúc này. Vui lòng thử lại sau.'
      : '';

    const appManualSummary = `TÓM TẮT NỘI DUNG TRANG WEB DIGITAL SOS (chỉ được đưa vào khi người dùng đang tương tác với các tính năng web):
- Kiểm tra tin nhắn SMS, Email hoặc chụp ảnh màn hình: nhập nội dung cần kiểm tra, sau đó AI giải thích và đánh giá rủi ro (OCR).
- Kiểm tra liên kết URL: nhập URL cần kiểm tra, phân tích tên miền gốc, HTTPS và các dấu hiệu nguy hiểm.
- 4 mức rủi ro: Cấp 1 (An toàn tương đối), Cấp 2 (Cần chú ý), Cấp 3 (Đáng ngờ), Cấp 4 (Nguy hiểm). Không khẳng định an toàn tuyệt đối 100%.
- Hồ sơ người dùng & Avatar: tùy chỉnh tên hiển thị, ảnh đại diện, độ tuổi và cách giải thích theo từng đối tượng.
- Hệ thống học tập: 10 mẫu cảnh báo, bài học ngắn và thử thách an toàn mạng.
- Giải thích theo độ tuổi: cung cấp nội dung giải thích phù hợp với tiểu học, trung học và người lớn.`;

    const systemInstruction = `Bạn là trợ lý SOS AI Assistant của DIGITAL SOS, một trợ lý an toàn mạng giúp trả lời câu hỏi về an toàn số.
NGUYÊN TẮC TRẢ LỜI CỦA TRỢ LÝ SOS AI TRÊN WEBSITE DIGITAL SOS:
1. LUÔN THÔNG BÁO CẢNH BÁO BẢO MẬT NGAY ĐẦU TIÊN. Tuyệt đối KHÔNG cho phép hoặc khuyến khích giao dịch ("Chúc mừng bạn đã thắng! Hãy nhập mã để nhận..."), KHÔNG yêu cầu người dùng cung cấp OTP/số tài khoản.
2. TRẢ LỜI BẢO MẬT TỪ KẾT QUẢ KIỂM TRA VỚI CẢNH BÁO HIỆM MANG NHẤT:
   - Nếu người dùng hỏi về tình huống khẩn cấp (link, mã OTP, chuyển khoản, giả danh tổ chức/an toàn): Nếu thấy dấu hiệu đáng ngờ, khuyên ngừng ngay, báo cáo ngay.
   - Nếu người dùng hỏi về thông tin nhạy cảm (OTP, root domain...): Trả lời ngắn gọn trong 1-2 câu + 1 bước đi kèm.
   - Nếu người dùng hỏi về tính năng của DIGITAL SOS: Chỉ đưa ra thông tin về tính năng có sẵn trên trang web theo cách tin cậy và rõ ràng nhất.
3. NGÔN NGỮ, GÌ GỢI Ý, HỌC TẬP THEO: Ngôn ngữ tiếng Việt rõ ràng, bình tĩnh, dễ hiểu cho học sinh và người lớn. Trả lời bằng 4-5 câu.
4. Không khẳng định an toàn tuyệt đối 100%.

${appManualSummary}${contextBlock}${pageBlock}`;

    const recentMessages = safeMessages.slice(-8);
    const firstUserIdx = recentMessages.findIndex((m) => m.role === 'user');
    const normalizedMessages =
      firstUserIdx >= 0 ? recentMessages.slice(firstUserIdx) : recentMessages;

    const contents = normalizedMessages.map((m) => ({
      role: m.role === 'assistant' ? ('model' as const) : ('user' as const),
      parts: [{ text: m.content }],
    }));

    const { result: response } = await generateWithModelFallback((model) =>
      ai.models.generateContent({
        model,
        contents,
        config: {
          systemInstruction,
          temperature: 0.3,
          thinkingConfig: {
            thinkingLevel:
              model === 'gemini-4-hydrogen' ? ThinkingLevel.LOW : ThinkingLevel.MINIMAL,
          },
        },
      })
    );

    return res.json({
      reply:
        response.text?.trim() ||
        (language === 'vi'
          ? 'Xin lỗi, tôi không thể tạo câu trả lời ngay lúc này. Vui lòng thử lại sau.'
          : 'Sorry, I could not generate a reply right now. Please try again.'),
    });
  } catch (err) {
    console.error('Error in /api/chat:', err);
    const { status, message } = formatGeminiError(err, req.body?.language === 'en' ? 'en' : 'vi');
    return res.status(status).json({ error: message });
  }
});

const NEWS_SOURCES = [
  { id: 'vnexpress', publisher: 'VnExpress', url: 'https://vnexpress.net/rss/khoa-hoc-cong-nghe.rss', country: 'VN', language: 'vi', category: 'technology' },
  { id: 'thanhnien', publisher: 'Thanh Nien', url: 'https://thanhnien.vn/rss/home.rss', country: 'VN', language: 'vi', category: 'general' },
  { id: 'tuoitre', publisher: 'Tuoi Tre', url: 'https://tuoitre.vn/rss/tin-moi-nhat.rss', country: 'VN', language: 'vi', category: 'general' },
  { id: 'dantri', publisher: 'Dan Tri', url: 'https://dantri.com.vn/rss/home.rss', country: 'VN', language: 'vi', category: 'general' },
  { id: 'vietnamnet', publisher: 'VietNamNet', url: 'https://vietnamnet.vn/home.rss', country: 'VN', language: 'vi', category: 'general' },
  { id: 'hackernews', publisher: 'The Hacker News', url: 'https://feeds.feedburner.com/TheHackersNews', country: 'US', language: 'en', category: 'cybersecurity' },
  { id: 'bleepingcomputer', publisher: 'BleepingComputer', url: 'https://www.bleepingcomputer.com/feed/', country: 'US', language: 'en', category: 'cybersecurity' },
  { id: 'krebs', publisher: 'Krebs on Security', url: 'https://krebsonsecurity.com/feed/', country: 'US', language: 'en', category: 'cybersecurity' },
];

function parseRssItems(xml: string, source: any) {
  const items: any[] = [];
  const re = /<item>([\s\S]*?)<\/item>/g;
  let m;
  while ((m = re.exec(xml)) !== null) {
    const block = m[1];
    const title = decodeEntities((block.match(/<title><!\[CDATA\[(.*?)\]\]><\/title>/) || block.match(/<title>(.*?)<\/title>/))?.[1] || '');
    const link = ((block.match(/<link>(.*?)<\/link>/))?.[1] || '').trim();
    const desc = decodeEntities((block.match(/<description><!\[CDATA\[(.*?)\]\]><\/description>/) || block.match(/<description>(.*?)<\/description>/))?.[1] || '');
    const pubDate = (block.match(/<pubDate>(.*?)<\/pubDate>/))?.[1] || '';
    let image = null;
    const mediaContent = block.match(/<media:content[^>]+url=["']([^"']+)["']/);
    const mediaThumb = block.match(/<media:thumbnail[^>]+url=["']([^"']+)["']/);
    const enclosure = block.match(/<enclosure[^>]+url=["']([^"']+)["'][^>]*type=["']image/);
    const imgMatch = desc.match(/<img[^>]+src=["']([^"']+)["']/);
    image = mediaContent?.[1] || mediaThumb?.[1] || enclosure?.[1] || imgMatch?.[1] || null;
    items.push({ title: title.trim(), link: link.trim(), desc: desc.trim(), pubDate: pubDate.trim(), image, publisher: source.publisher, sourceId: source.id });
  }
  return items;
}

function classifyNews(text: string) {
  const t = text.toLowerCase();
  const positive = ['lừa đảo','phishing','giả mạo','mã độc','an ninh mạng','an toàn thông tin','rò rỉ dữ liệu','deepfake','ransomware','bảo mật','tấn công mạng','cảnh báo','chi phối tài khoản','dữ liệu cá nhân','scam','malware','vulnerability','data breach','cyberattack','identity theft','account takeover'];
  const negative = ['smartphone review','game','thể thao','giải trí','ra mắt','review điện thoại'];
  if (negative.some(k => t.includes(k)) && !positive.some(k => t.includes(k))) return null;
  if (!positive.some(k => t.includes(k))) return null;
  if (t.includes('phishing') || t.includes('giả mạo') || t.includes('đăng link') || t.includes('fake website')) return 'Phishing & Website giả mạo';
  if (t.includes('deepfake') || t.includes('ai ')) return 'AI & Deepfake';
  if (t.includes('dữ liệu') || t.includes('rò rỉ') || t.includes('data breach') || t.includes('privacy')) return 'Bảo mật dữ liệu';
  if (t.includes('tài khoản') || t.includes('mật khẩu') || t.includes('account')) return 'Bảo vệ tài khoản';
  if (t.includes('chính sách') || t.includes('cảnh báo') || t.includes('warning')) return 'Chính sách & Cảnh báo chính thức';
  if (t.includes('lừa đảo') || t.includes('scam') || t.includes('fraud')) return 'Cảnh báo lừa đảo';
  return 'An ninh mạng';
}

function decodeEntities(str: string) {
  if (!str) return str;
  let s = str;
  for (let i = 0; i < 3; i++) {
    const next = s
      .replace(/&amp;/g, '&')
      .replace(/&quot;/g, '"')
      .replace(/&#39;/g, "'")
      .replace(/&apos;/g, "'")
      .replace(/&lt;/g, '<')
      .replace(/&gt;/g, '>')
      .replace(/&nbsp;/g, ' ')
      .replace(/&#x([0-9a-fA-F]+);/g, (_, h) => String.fromCharCode(parseInt(h, 16)))
      .replace(/&#(\d+);/g, (_, d) => String.fromCharCode(parseInt(d, 10)));
    if (next === s) break;
    s = next;
  }
  return s;
}
const ARTICLES_FILE = process.env.VERCEL ? path.join('/tmp', 'news-articles.json') : path.join(process.cwd(), 'data', 'news-articles.json');
let cachedArticles: any[] = [];
function readArticles() { try { const d = JSON.parse(fs.readFileSync(ARTICLES_FILE, 'utf8')); if (Array.isArray(d)) { cachedArticles = d; return d; } } catch {} try { const bundled = JSON.parse(fs.readFileSync(path.join(process.cwd(), 'data', 'news-articles.json'), 'utf8')); if (Array.isArray(bundled)) { cachedArticles = bundled; return bundled; } } catch {} return cachedArticles; }
function writeArticles(list: any[]) { cachedArticles = list; try { fs.mkdirSync(path.dirname(ARTICLES_FILE), { recursive: true }); fs.writeFileSync(ARTICLES_FILE, JSON.stringify(list, null, 2)); } catch {} }

let syncing = false;
async function syncNews() {
  if (syncing) return;
  syncing = true;
  const existing = readArticles();
  const seen = new Set(existing.map((a: any) => a.link.toLowerCase().replace(/\?.*$/, '')));
  const merged = [...existing];
  for (const src of NEWS_SOURCES) {
    try {
      const r = await fetch(src.url);
      const xml = await r.text();
      const items = parseRssItems(xml, src);
      for (const a of items) {
        const cat = classifyNews(a.title + ' ' + a.desc);
        if (!cat) continue;
        const key = a.link.toLowerCase().replace(/\?.*$/, '');
        if (seen.has(key)) continue;
        seen.add(key);
        merged.push({ ...a, category: cat, sourceId: src.id, fetchedAt: new Date().toISOString() });
      }
    } catch (e) { console.error('News source failed:', src.id, e); }
  }
  writeArticles(merged);
  syncing = false;
}

function migrateArticles() {
  const existing = readArticles();
  const seen = new Set();
  const out: any[] = [];
  for (const a of existing) {
    const title = decodeEntities(a.title || '');
    const desc = decodeEntities(a.desc || '');
    const cat = classifyNews(title + ' ' + desc);
    if (!cat) continue;
    const key = (a.link || '').toLowerCase().replace(/\?.*$/, '');
    if (seen.has(key)) continue;
    seen.add(key);
    out.push({ ...a, title, desc, category: cat });
  }
  writeArticles(out);
}

migrateArticles();
cachedArticles = readArticles();
syncNews();
setInterval(syncNews, 30 * 60 * 1000);

app.post('/api/threat-intelligence/unified', rateLimitMiddleware, async (req, res) => {
  try {
    const { kind, value } = req.body || {};

    if (typeof kind !== 'string' || typeof value !== 'string' || !value.trim()) {
      return res.status(400).json({ error: 'Vui lòng cung cấp kind và value hợp lệ.' });
    }
    if (!['url', 'ip', 'domain', 'hash'].includes(kind)) {
      return res.status(400).json({ error: 'Loại tra cứu không được hỗ trợ.' });
    }
    const normalizedValue = value.trim();
    if (normalizedValue.length > 2048) {
      return res.status(413).json({ error: 'Dữ liệu đầu vào vượt quá giới hạn cho phép.' });
    }
    if (kind === 'ip' && isIP(normalizedValue) === 0) {
      return res.status(400).json({ error: 'Địa chỉ IPv4/IPv6 không hợp lệ.' });
    }

    if (kind === 'url') {
      const urlValidation = await validateUrlInput(normalizedValue);
      if (!urlValidation.valid) {
        return res.status(400).json({ error: urlValidation.error });
      }
    }

    const { runUnifiedThreatLookup } = await import('./server/services/threat-intelligence/unifiedThreatIntelligence');
    const results = await runUnifiedThreatLookup(kind as 'url' | 'ip' | 'domain' | 'hash', normalizedValue);
    res.json({ results });
  } catch (e) {
    console.error('Unified threat lookup failed:', e);
    res.status(500).json({ error: 'Failed to run threat intelligence lookup.' });
  }
});

app.post('/api/analyze-email', rateLimitMiddleware, async (req, res) => {
  try {
    const { sender = '', recipient = '', subject = '', body = '', urls: userUrls = [], headers = '' } = req.body || {};

    if (!sender.trim() && !subject.trim() && !body.trim()) {
      return res.status(400).json({ error: 'Vui lòng nhập nội dung email cần phân tích.' });
    }

    const { runUnifiedThreatLookup } = await import('./server/services/threat-intelligence/unifiedThreatIntelligence');
    const { evaluateMessageHeuristics, extractUrlsFromText, analyzeUrlStructure } = await import('./src/utils/riskEngine.ts');
    const { checkEmailAuthentication } = await import('./server/services/email-auth/emailAuthProvider');

    // Extract URLs from subject, body, headers, and user-provided URLs
    const allText = `${String(subject)} ${String(body)} ${String(headers)}`;
    const extractedUrls = extractUrlsFromText(allText);
    const userProvidedUrls = Array.isArray(userUrls) ? userUrls.filter((u: string) => u.trim()) : [];
    const uniqueUrls = [...new Set([...extractedUrls, ...userProvidedUrls])];

    // Run threat intel on each URL (skip SSRF-unsafe URLs: private IPs, localhost, non-http(s))
    const urlResults = await Promise.all(uniqueUrls.map(async (url: string) => {
      const ssrfSafe = validateUrlForSsrf(url).valid;
      const results = ssrfSafe ? await runUnifiedThreatLookup('url', url).catch(() => []) : [];
      const { details, signals } = analyzeUrlStructure(url);
      return { url, results, details, signals, ssrfSafe };
    }));

    // Extract sender domain
    const senderMatch = String(sender).match(/@(.+)$/);
    const senderDomain = senderMatch ? senderMatch[1] : '';

    // Extract sender IP from Received headers
    const receivedMatch = String(headers).match(/Received:\s*\[?([\d.]+)/i);
    const senderIp = receivedMatch ? receivedMatch[1] : '';

    // Run IP threat intel on sender IP if available
    let ipResults: any[] = [];
    if (senderIp) {
      ipResults = await runUnifiedThreatLookup('ip', senderIp).catch(() => []);
    }

    // HIBP check - no API key configured
    const hibpResult = { provider: 'have-i-been-pwned', status: 'unavailable', message: 'Have I Been Pwned API key is not configured.' };

    // Heuristic analysis
    const { signals, extractedUrls: heuristicUrls, matchedPhrases } = evaluateMessageHeuristics(String(body), String(subject));

    // Email authentication (SPF/DKIM/DMARC) via DNS lookups
    const authResults = await checkEmailAuthentication(sender, String(headers));

    // Determine overall risk level and conclusion
    const urlHasMatch = urlResults.some(u => u.results.some(r => r.status === 'match'));
    const ipHasMatch = ipResults.some(r => r.status === 'match');
    const hasMatch = urlHasMatch || ipHasMatch;

    const urlHasUnavailable = urlResults.some(u => u.results.some(r => r.status === 'unavailable'));
    const ipHasUnavailable = ipResults.some(r => r.status === 'unavailable');
    const hasUnavailable = urlHasUnavailable || ipHasUnavailable || hibpResult.status === 'unavailable';

    const urlAllNoMatch = urlResults.length > 0 && urlResults.every(u => u.results.every(r => r.status === 'no_match'));
    const ipAllNoMatch = ipResults.length > 0 && ipResults.every(r => r.status === 'no_match');
    const allNoMatch = urlAllNoMatch && ipAllNoMatch && !hasUnavailable;

    let riskLevel: 'LEVEL_1_SAFE_RELATIVE' | 'LEVEL_2_CAUTION' | 'LEVEL_3_SUSPICIOUS' | 'LEVEL_4_DANGER' = 'LEVEL_1_SAFE_RELATIVE';
    let conclusion: 'dangerous' | 'suspicious' | 'no_threat_detected' | 'insufficient_data' = 'insufficient_data';

    if (hasMatch) {
      riskLevel = 'LEVEL_3_SUSPICIOUS';
      conclusion = 'suspicious';
    } else if (allNoMatch && uniqueUrls.length === 0 && signals.length === 0) {
      riskLevel = 'LEVEL_1_SAFE_RELATIVE';
      conclusion = 'no_threat_detected';
    } else if (hasUnavailable) {
      riskLevel = 'LEVEL_2_CAUTION';
      conclusion = 'insufficient_data';
    } else {
      riskLevel = 'LEVEL_1_SAFE_RELATIVE';
      conclusion = 'no_threat_detected';
    }

    res.json({
      sender, recipient, subject, body,
      senderDomain, senderIp,
      urls: uniqueUrls.map(u => {
        const found = urlResults.find(ur => ur.url === u);
        return { url: u, ...(found?.details || analyzeUrlStructure(u)), results: found?.results || [] };
      }),
      urlResults,
      ipResults,
      hibpResult,
      authResults,
      heuristics: { signals, matchedPhrases },
      riskLevel, conclusion,
      checkedAt: new Date().toISOString(),
    });
  } catch (e) {
    console.error('Email analysis failed:', e);
    res.status(500).json({ error: 'Failed to analyze email.' });
  }
});

app.get('/api/news', async (req, res) => {
    try {
      if (!cachedArticles || cachedArticles.length === 0) {
        cachedArticles = readArticles();
      }
      if (!cachedArticles || cachedArticles.length === 0) {
        await syncNews();
      }
      const articles = (cachedArticles || []).sort((a: any, b: any) => {
        const da = new Date(a.pubDate).getTime() || 0;
        const db = new Date(b.pubDate).getTime() || 0;
        return db - da;
      });
      res.json({ articles });
    } catch (e) { res.status(500).json({ error: 'Failed to fetch news' }); }
  });
// Community report storage (module-level, available to both direct run and Vercel)
const REPORTS_FILE = path.join(process.cwd(), 'data', 'community-reports.json');
function readReports() { try { return JSON.parse(fs.readFileSync(REPORTS_FILE, 'utf8')); } catch { return []; } }
function writeReports(list: any[]) { fs.mkdirSync(path.dirname(REPORTS_FILE), { recursive: true }); fs.writeFileSync(REPORTS_FILE, JSON.stringify(list, null, 2)); }

app.get('/api/community-reports', (req, res) => {
  const q = String(req.query.q || '').toLowerCase();
  const list = readReports().filter((r: any) => !q || r.value.toLowerCase().includes(q) || r.description.toLowerCase().includes(q));
  res.json({ reports: list });
});

app.post('/api/community-reports', rateLimitMiddleware, (req, res) => {
  const { type, value, description } = req.body || {};
  const ALLOWED_TYPES = ['url', 'phone', 'email', 'bank', 'other'];
  if (!value || !description) return res.status(400).json({ error: 'Thiếu thông tin.' });
  if (typeof value !== 'string' || value.trim().length === 0 || value.trim().length > 500) {
    return res.status(400).json({ error: 'Giá trị báo cáo không hợp lệ (1-500 ký tự).' });
  }
  if (typeof description !== 'string' || description.trim().length === 0 || description.trim().length > 2000) {
    return res.status(400).json({ error: 'Mô tả báo cáo không hợp lệ (1-2000 ký tự).' });
  }
  if (!ALLOWED_TYPES.includes(type)) {
    return res.status(400).json({ error: 'Loại báo cáo không hợp lệ.' });
  }
  const list = readReports();
  const report = { id: Date.now().toString(), type, value: value.trim(), description: description.trim(), status: 'pending', createdAt: new Date().toISOString() };
  list.unshift(report);
  writeReports(list);
  res.json({ ok: true, report });
});

async function startServer() {
  const isProd = process.env.NODE_ENV === 'production' || process.argv.includes('--prod');
  if (!isProd) {
    // Vite runs as a separate dev process; no middleware here.
  } else {
    const distPath = path.resolve(__dirname, 'dist');
    app.use(express.static(distPath));
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`DIGITAL SOS server running at http://localhost:${PORT}`);
  });
}

// Chỉ chạy server trực tiếp khi chạy local (npm run dev / npm start).
// Khi được import bởi api/index.ts trên Vercel, không gọi startServer();
// api/index.ts trên Vercel sẽ xuất `app` làm handler cho serverless function.
// Trên Vercel, process.env.VERCEL được set => không khởi động app.listen.
const isDirectRun = !process.env.VERCEL && !!process.argv[1] && /server\.(ts|js)$/.test(process.argv[1]);
if (isDirectRun) { void startServer().catch((e) => console.error('START ERROR', e)); }

export default app;
