import { useEffect, useRef, useState } from 'react';
import {
  AlertCircle,
  Loader2,
  MessageSquare,
  RotateCcw,
  Send,
  ShieldAlert,
  X,
} from 'lucide-react';
import { getCopy } from '../i18n/translations';
import { postJson } from '../utils/apiClient';
import type {
  ChatMessage,
  Language,
  ScanContextSummary,
} from '../types/safety';

interface AiAssistantProps {
  lang: Language;
  scanContext: ScanContextSummary | null;
  onClearContext: () => void;
}

const SUGGESTED_PROMPTS = {
  vi: [
    'Tôi vừa nhấn vào đường link lạ, phải làm gì?',
    'Tôi đã nhập mật khẩu vào website đáng ngờ.',
    'Có người gọi điện yêu cầu cung cấp mã OTP.',
    'Tôi nhận được tin nhắn giả danh giáo viên.',
    'Tôi bị lừa chuyển tiền, cần xử lý thế nào?',
  ],
  en: [
    'I just clicked an unknown link, what should I do?',
    'I entered my password on a suspicious website.',
    'Someone called asking for my OTP code.',
    'I received a message impersonating a teacher.',
    'I was tricked into transferring money, how do I respond?',
  ],
};

function renderFormattedContent(text: string) {
  const parts = text.split(/(\*\*[^*]+\*\*)/g);
  return parts.map((part, idx) => {
    if (part.startsWith('**') && part.endsWith('**') && part.length > 4) {
      return (
        <strong key={idx} className="font-semibold">
          {part.slice(2, -2)}
        </strong>
      );
    }
    return part;
  });
}

function buildOfflineAssistantReply(
  lang: Language,
  question: string,
  ctx?: ScanContextSummary | null
): string {
  const q = question.toLowerCase();

  if (q.includes('otp')) {
    return lang === 'en'
      ? '🚫 Never read or send OTP codes to anyone (including callers claiming to be police or bank staff).\n1. Hang up or stop replying immediately.\n2. Never type OTPs into links sent by strangers.\n3. If you already shared an OTP, call your bank hotline right away to freeze transactions.'
      : '🚫 Tuyệt đối KHÔNG đọc hoặc gửi mã OTP cho bất kỳ ai (kể cả người tự xưng công an hay nhân viên ngân hàng).\n1. Cúp máy hoặc ngừng trả lời ngay lập tức.\n2. Không nhập mã OTP vào bất kỳ đường link lạ nào.\n3. Nếu lỡ đọc mã OTP rồi, gọi ngay tổng đài chính thức in sau thẻ ngân hàng để khóa giao dịch.';
  }

  if (q.includes('mật khẩu') || q.includes('password')) {
    return lang === 'en'
      ? '🔐 Change that password immediately on the official app or website:\n1. Open the official app/site directly (never via the suspicious link).\n2. Set a brand-new strong password and turn on 2FA.\n3. Also change any other account that used the same password.'
      : '🔐 Cần đổi mật khẩu ngay trên ứng dụng hoặc website chính thức:\n1. Tự mở ứng dụng/trang web chính thức (không bấm lại link cũ).\n2. Đổi sang mật khẩu mới hoàn toàn và bật xác thực 2 lớp (2FA).\n3. Nếu dùng chung mật khẩu đó cho tài khoản khác (Facebook, Gmail, ngân hàng), hãy đổi hết ngay.';
  }

  if (q.includes('chuyển tiền') || q.includes('tiền') || q.includes('money') || q.includes('transfer')) {
    return lang === 'en'
      ? '🆘 Act fast if money was transferred:\n1. Call your bank’s official hotline immediately to report fraud and request an account/transfer freeze.\n2. Keep screenshots of the chat, phone number, and bank transfer receipt.\n3. Tell parents/family and report to local police immediately.'
      : '🆘 Cần xử lý khẩn cấp theo 3 bước sau:\n1. Gọi ngay hotline chính thức của ngân hàng (hoặc ví điện tử) báo giao dịch lừa đảo để xin phong tỏa/hỗ trợ.\n2. Chụp màn hình toàn bộ tin nhắn, số điện thoại, biên lai chuyển khoản làm bằng chứng.\n3. Báo ngay cho người thân và trình báo công an nơi gần nhất.';
  }

  if (q.includes('giáo viên') || q.includes('teacher') || q.includes('giả danh')) {
    return lang === 'en'
      ? '🏫 Verify before replying to any urgent school/teacher message:\n1. Do NOT send money or personal info right away.\n2. Call your homeroom teacher’s saved phone number or check your official class group/parents.\n3. Paste the message into DIGITAL SOS Message Scanner to inspect scam signs.'
      : '🏫 Dấu hiệu giả danh giáo viên — cần kiểm chứng trước khi làm theo:\n1. Tuyệt đối không chuyển tiền học phí, mua quà hay bấm link lạ ngay.\n2. Gọi điện trực tiếp vào số điện thoại quen của cô/thầy giáo hoặc hỏi bố mẹ để xác nhận.\n3. Chụp ảnh hoặc dán tin nhắn vào mục Kiểm tra tin nhắn để đối chiếu dấu hiệu.';
  }

  if (q.includes('link') || q.includes('nhấn') || q.includes('bấm') || q.includes('clicked')) {
    return lang === 'en'
      ? '🛑 If you only clicked a link and have NOT entered passwords/OTPs:\n1. Close that webpage immediately and do not download/install any file.\n2. Check the URL in DIGITAL SOS Link Checker to see the threat level.\n3. If you typed any login info, change your password immediately on the official app.'
      : '🛑 Nếu mới bấm vào link lạ:\n1. Đóng ngay trang web đó, KHÔNG tải tệp cài đặt và KHÔNG nhập mật khẩu hay OTP.\n2. Nếu chưa nhập thông tin gì và chưa cài file, rủi ro thường chưa xảy ra — hãy dán link vào mục Kiểm tra đường link để xem mức độ nguy hiểm.\n3. Nếu lỡ nhập mật khẩu hoặc cài app lạ, ngắt Wi-Fi/4G, đổi mật khẩu ở máy khác và nhờ người thân kiểm tra.';
  }

  if (lang === 'en') {
    return (
      '🛡️ Quick Calm Safety Steps:\n' +
      '1. Pause and do NOT click links, download files, or share OTPs/passwords.\n' +
      (ctx
        ? `2. Your attached check scored ${ctx.score}/100 — verify directly via the official app or website.\n`
        : '2. Verify the sender through an official app, hotline, or a trusted adult.\n') +
      '3. If you entered a password or sent money, change your password immediately and contact your bank hotline.'
    );
  }
  return (
    '🛡️ Hướng dẫn xử lý bình tĩnh ngay:\n' +
    '1. Dừng lại: KHÔNG bấm link tiếp, KHÔNG cài tệp lạ và KHÔNG đọc OTP / mật khẩu.\n' +
    (ctx
      ? `2. Kết quả đính kèm đạt ${ctx.score}/100 điểm rủi ro — hãy tự mở ứng dụng hoặc website chính thức để kiểm chứng lại.\n`
      : '2. Kiểm chứng lại qua số chính thức, giáo viên hoặc người thân đáng tin cậy.\n') +
    '3. Nếu lỡ nhập mật khẩu hoặc chuyển tiền: đổi mật khẩu ngay trên trang chính thức và gọi hotline ngân hàng.'
  );
}

export function AiAssistant({
  lang,
  scanContext,
  onClearContext,
}: AiAssistantProps) {
  const t = getCopy(lang).assistant;
  const [messages, setMessages] = useState<ChatMessage[]>([
    {
      id: 'welcome',
      role: 'assistant',
      content: t.welcomeMsg,
      timestamp: new Date().toISOString(),
    },
  ]);
  const [input, setInput] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const scrollEndRef = useRef<HTMLDivElement>(null);
  const prevContextIdRef = useRef<string | null>(null);

  useEffect(() => {
    setMessages((prev) =>
      prev.map((m) => (m.id === 'welcome' ? { ...m, content: t.welcomeMsg } : m))
    );
  }, [t.welcomeMsg]);

  useEffect(() => {
    if (scanContext && scanContext.reportId !== prevContextIdRef.current) {
      prevContextIdRef.current = scanContext.reportId;
      const autoContextPrompt =
        lang === 'vi'
          ? `Tôi vừa kiểm tra một ${
              scanContext.sourceType === 'link' ? 'đường link' : 'nội dung tin nhắn'
            } và nhận mức điểm rủi ro ${scanContext.score}/100. Tôi nên xử lý tiếp theo như thế nào để an toàn?`
          : `I just inspected a ${
              scanContext.sourceType === 'link' ? 'link' : 'message'
            } and got a risk score of ${scanContext.score}/100. What safe steps should I take next?`;

      void sendMessageText(autoContextPrompt, scanContext);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [scanContext]);

  useEffect(() => {
    scrollEndRef.current?.scrollIntoView({ behavior: 'smooth' });
  }, [messages, loading]);

  const sendMessageText = async (
    textToSend: string,
    overrideContext?: ScanContextSummary | null
  ) => {
    const clean = textToSend.trim();
    if (!clean || loading) return;
    setError(null);

    const activeCtx = overrideContext !== undefined ? overrideContext : scanContext;

    const userMsg: ChatMessage = {
      id: `u-${Date.now()}`,
      role: 'user',
      content: clean,
      timestamp: new Date().toISOString(),
      attachedContextLabel: activeCtx
        ? `${activeCtx.sourceType.toUpperCase()} · ${activeCtx.score}/100`
        : undefined,
    };

    const nextHistory = [...messages, userMsg];
    setMessages(nextHistory);
    setInput('');
    setLoading(true);

    try {
      const data = await postJson<{ reply: string }>(
        '/api/chat',
        {
          messages: nextHistory
            .filter((m) => m.id !== 'welcome')
            .map((m) => ({ role: m.role, content: m.content })),
          scanContext: activeCtx,
          pageContext: 'assistant',
          language: lang,
        },
        lang
      );
      setMessages((prev) => [
        ...prev,
        {
          id: `a-${Date.now()}`,
          role: 'assistant',
          content: data.reply,
          timestamp: new Date().toISOString(),
        },
      ]);
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : lang === 'vi'
            ? 'Đã xảy ra lỗi không mong muốn. Vui lòng thử lại.'
            : 'An unexpected error occurred. Please try again.'
      );
    } finally {
      setLoading(false);
    }
  };

  const handleResetChat = () => {
    prevContextIdRef.current = null;
    onClearContext();
    setError(null);
    setMessages([
      {
        id: 'welcome',
        role: 'assistant',
        content: t.welcomeMsg,
        timestamp: new Date().toISOString(),
      },
    ]);
  };

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    void sendMessageText(input);
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-slate-100">
            {t.title}
          </h1>
          <p className="mt-1 text-sm text-slate-300">{t.subtitle}</p>
        </div>

        <button
          type="button"
          onClick={handleResetChat}
          className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-surface-2 px-3.5 py-2 text-xs font-semibold text-slate-200 hover:bg-surface-1 whitespace-nowrap"
        >
          <RotateCcw className="h-3.5 w-3.5" />
          <span>{lang === 'vi' ? 'Làm mới hội thoại' : 'Reset Chat'}</span>
        </button>
      </div>

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
        {/* Left: Suggested Situation Prompts */}
        <aside className="space-y-4 lg:col-span-4">
          <div className="rounded-xl border border-slate-700 bg-surface-2 p-5">
            <h2 className="text-sm font-semibold text-slate-100">
              {t.suggestedTitle}
            </h2>
            <div className="mt-3 space-y-2">
              {SUGGESTED_PROMPTS[lang].map((prompt, idx) => (
                <button
                  key={idx}
                  type="button"
                  disabled={loading}
                  onClick={() => void sendMessageText(prompt)}
                  className="flex w-full items-start gap-2.5 rounded-lg border border-slate-700 bg-surface-1 px-3.5 py-2.5 text-left text-xs font-medium leading-relaxed text-slate-800 transition-colors hover:border-cyan-600 hover:bg-cyan-50/40 disabled:opacity-50"
                >
                  <MessageSquare className="mt-0.5 h-3.5 w-3.5 shrink-0 text-cyan-700" />
                  <span>{prompt}</span>
                </button>
              ))}
            </div>
          </div>
        </aside>

        {/* Right: Chat Workspace */}
        <section className="flex h-[600px] flex-col overflow-hidden rounded-xl border border-slate-700 bg-surface-2 lg:col-span-8">
          {/* Attached Scan Context Banner */}
          {scanContext && (
            <div
              data-testid="assistant-context-banner"
              className="flex items-center justify-between gap-3 border-b border-cyan-200 bg-cyan-50 px-5 py-3 text-xs"
            >
              <div className="flex items-center gap-2.5 min-w-0">
                <ShieldAlert className="h-4 w-4 shrink-0 text-cyan-800" />
                <div className="min-w-0">
                  <p className="font-semibold text-cyan-950">{t.contextBanner}</p>
                  <p className="truncate font-mono text-[11px] text-cyan-800">
                    {scanContext.sourceType.toUpperCase()} · {scanContext.score}/100 · {scanContext.redactedPreview}
                  </p>
                </div>
              </div>
              <button
                type="button"
                onClick={() => {
                  prevContextIdRef.current = null;
                  onClearContext();
                }}
                aria-label={t.detachContext}
                className="inline-flex items-center gap-1 rounded border border-cyan-300 bg-surface-2 px-2.5 py-1 font-medium text-cyan-900 hover:bg-cyan-100 shrink-0"
              >
                <X className="h-3.5 w-3.5" />
                <span>{t.detachContext}</span>
              </button>
            </div>
          )}

          {/* Message Stream */}
          <div className="flex-1 space-y-4 overflow-y-auto p-5">
            {messages.map((msg) => (
              <div
                key={msg.id}
                className={`flex ${
                  msg.role === 'user' ? 'justify-end' : 'justify-start'
                }`}
              >
                <div
                  className={`max-w-[85%] rounded-xl px-4 py-3 text-sm leading-relaxed ${
                    msg.role === 'user'
                      ? 'bg-slate-900 text-white'
                      : 'border border-slate-700 bg-surface-1 text-slate-800'
                  }`}
                >
                  {msg.attachedContextLabel && (
                    <p className="mb-1 font-mono text-[11px] text-cyan-300">
                      {msg.attachedContextLabel}
                    </p>
                  )}
                  <div className="whitespace-pre-wrap">{renderFormattedContent(msg.content)}</div>
                </div>
              </div>
            ))}

            {loading && (
              <div className="flex justify-start">
                <div className="inline-flex items-center gap-2 rounded-xl border border-slate-700 bg-surface-1 px-4 py-3 text-xs font-medium text-slate-300">
                  <Loader2 className="h-4 w-4 animate-spin text-cyan-700" />
                  <span>{t.sendingBtn}</span>
                </div>
              </div>
            )}

            {error && (
              <div
                role="alert"
                className="space-y-2 rounded-lg border border-red-200 bg-red-50 p-3 text-xs text-red-800"
              >
                <div className="flex items-start gap-2">
                  <AlertCircle className="mt-0.5 h-4 w-4 shrink-0" />
                  <span>{error}</span>
                </div>
                <button
                  type="button"
                  onClick={() => {
                    const lastUserMsg = [...messages]
                      .reverse()
                      .find((m) => m.role === 'user')?.content || '';
                    setError(null);
                    setMessages((prev) => [
                      ...prev,
                      {
                        id: `a-local-${Date.now()}`,
                        role: 'assistant',
                        content: buildOfflineAssistantReply(
                          lang,
                          lastUserMsg,
                          scanContext
                        ),
                        timestamp: new Date().toISOString(),
                      },
                    ]);
                  }}
                  className="inline-flex items-center gap-1.5 rounded-md border border-red-300 bg-surface-2 px-3 py-1.5 text-xs font-semibold text-red-900 hover:bg-red-100"
                >
                  <span>
                    {lang === 'vi'
                      ? 'Xem hướng dẫn xử lý nhanh (Không cần AI)'
                      : 'Show Quick Safety Steps (Offline)'}
                  </span>
                </button>
              </div>
            )}
            <div ref={scrollEndRef} />
          </div>

          {/* Input Composer */}
          <form
            onSubmit={handleSubmit}
            className="border-t border-slate-700 bg-surface-2 p-4"
          >
            <div className="flex gap-3">
              <label htmlFor="assistant-chat-input" className="sr-only">
                {t.inputPlaceholder}
              </label>
              <input
                id="assistant-chat-input"
                type="text"
                value={input}
                onChange={(e) => setInput(e.target.value)}
                placeholder={t.inputPlaceholder}
                className="min-h-[44px] flex-1 rounded-lg border border-slate-300 px-4 py-2 text-sm text-slate-100 placeholder:text-slate-400 focus:border-cyan-700 focus:outline-none"
              />
              <button
                type="submit"
                disabled={loading || !input.trim()}
                className="inline-flex min-h-[44px] items-center justify-center gap-2 rounded-lg bg-cyan-700 px-5 py-2 text-sm font-semibold text-white transition-colors hover:bg-cyan-800 disabled:cursor-not-allowed disabled:opacity-50 whitespace-nowrap shrink-0"
              >
                <Send className="h-4 w-4" />
                <span>{t.sendBtn}</span>
              </button>
            </div>
          </form>
        </section>
      </div>
    </div>
  );
}

