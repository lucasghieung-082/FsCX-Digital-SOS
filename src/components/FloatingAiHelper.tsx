import { useEffect, useRef, useState } from 'react';
import { ArrowUpRight, Loader2, RotateCcw, Send, Sparkles, X } from 'lucide-react';
import type { Language, NavSection } from '../types/safety';
import { postJson } from '../utils/apiClient';

interface HelperMessage {
  id: string;
  role: 'user' | 'assistant';
  content: string;
}

interface FloatingAiHelperProps {
  lang: Language;
  activeSection: NavSection;
  externalPrompt?: { text: string; nonce: number } | null;
  onOpenFullAssistant: () => void;
}

const SECTION_QUICK_QUESTIONS: Record<
  NavSection,
  { vi: string[]; en: string[] }
> = {
  home: {
    vi: [
      'Trang chủ dùng để làm gì?',
      'Nếu lỡ bấm vào link lạ thì làm sao?',
      'Mã OTP là gì? Sao không được gửi?',
    ],
    en: [
      'How do I start checking something here?',
      'What if I already clicked a strange link?',
      'Why should I never share an OTP code?',
    ],
  },
  scanner: {
    vi: [
      'Làm sao kiểm tra tin nhắn có lừa đảo không?',
      'Chụp ảnh màn hình gửi lên có an toàn không?',
      'Dấu hiệu nào là tin nhắn giả ngân hàng?',
    ],
    en: [
      'How do I check a suspicious message?',
      'Is uploading a screenshot safe?',
      'What are signs of a fake bank SMS?',
    ],
  },
  link: {
    vi: [
      'Tên miền gốc (Root domain) là gì?',
      'Vì sao không có chữ "An toàn 100%"?',
      'Link rút gọn bit.ly có nguy hiểm không?',
    ],
    en: [
      'What is a root domain?',
      'Why does it never say "100% safe"?',
      'Are shortened links risky?',
    ],
  },
  assistant: {
    vi: [
      'Mình cần chuẩn bị gì khi bị dọa chuyển tiền?',
      'Làm sao bật bảo mật 2 lớp (2FA)?',
    ],
    en: [
      'What should I do if pressured to pay?',
      'How do I turn on 2FA protection?',
    ],
  },
  academy: {
    vi: [
      'Làm sao kiếm nhiều điểm XP nhanh?',
      '10 màn Chơi để bảo vệ chơi như thế nào?',
    ],
    en: [
      'How do I earn XP quickly?',
      'How do the 10 Play to Protect levels work?',
    ],
  },
  guide: {
    vi: [
      'Giải thích giúp mình 4 màu cảnh báo là gì?',
      'Bật chữ lớn cho ông bà xem ở đâu?',
      'Hướng dẫn mình đổi tên và ảnh đại diện!',
    ],
    en: [
      'What do the 4 warning colors mean?',
      'Where do I turn on Large Text mode?',
      'How do I change my name and avatar?',
    ],
  },
  history: {
    vi: [
      'DIGITAL SOS có tự lưu tin nhắn của mình không?',
      'Xóa lịch sử kiểm tra như thế nào?',
    ],
    en: [
      'Does DIGITAL SOS store my messages automatically?',
      'How do I delete my scan history?',
    ],
  },
  profile: {
    vi: [
      'Cách đổi tên và ảnh đại diện ở đâu?',
      'Lấy link hoặc mã nhúng lên website của mình ra sao?',
    ],
    en: [
      'How do I change my display name and avatar?',
      'How do I embed DIGITAL SOS on my website?',
    ],
  },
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

function buildOfflineQuickExplain(question: string, lang: Language): string {
  const q = question.toLowerCase();
  if (q.includes('otp')) {
    return lang === 'vi'
      ? '🔐 Mã OTP giống như "chìa khóa mở két sắt dùng 1 lần". Kẻ gian thường giả làm ngân hàng hoặc công an hỏi xin mã này. Bạn tuyệt đối KHÔNG đọc hay nhắn mã OTP cho bất kỳ ai nhé!'
      : '🔐 An OTP is a one-time key to your account or bank. Never share it with anyone, even callers claiming to be bank staff or police.';
  }
  if (q.includes('link') || q.includes('bấm') || q.includes('lỡ')) {
    return lang === 'vi'
      ? '🛟 Đừng hoảng nhé! Bạn làm 3 bước: 1) Đóng ngay trang web đó lại; 2) Không nhập mật khẩu hay mã OTP; 3) Nếu lỡ nhập mật khẩu hoặc chuyển tiền, hãy đổi mật khẩu ở app chính thức và gọi ngay tổng đài ngân hàng + báo người thân.'
      : '🛟 Stay calm! 1) Close that page immediately; 2) Do not enter passwords or OTPs; 3) If you entered a password or sent money, change it on the official app and contact your bank + family right away.';
  }
  if (q.includes('tên miền') || q.includes('root domain')) {
    return lang === 'vi'
      ? '🌐 Tên miền gốc (Root domain) là phần địa chỉ thật đứng ngay trước dấu "/". Ví dụ: trong "vietcombank-xacthuc.xyz/login", tên thật là "vietcombank-xacthuc.xyz" (giả mạo), không phải trang chính thức "vietcombank.com.vn".'
      : '🌐 The root domain is the real website name right before the first "/". Scammers often add brand words to fake domains like "vietcombank-check.xyz".';
  }
  if (q.includes('màu') || q.includes('cấp') || q.includes('color') || q.includes('level')) {
    return lang === 'vi'
      ? '🚦 Có 4 mức dễ nhớ: 🟢 Xanh = An toàn tương đối (vẫn cẩn thận); 🟡 Vàng = Cần chú ý; 🟠 Cam = Đáng ngờ (không bấm link); 🔴 Đỏ = Nguy hiểm cao (dừng lại và hỏi người thân ngay).'
      : '🚦 4 quick levels: 🟢 Green = Relatively Safe; 🟡 Yellow = Needs Attention; 🟠 Orange = Suspicious; 🔴 Red = High Danger (stop and ask a trusted adult).';
  }
  return lang === 'vi'
    ? '🧑‍🎓 Mình là bạn AI của DIGITAL SOS! Hiện kết nối AI trực tuyến đang tạm bận, nhưng bạn có thể dán tin nhắn hoặc đường link cần kiểm tra vào mục "Kiểm tra tin nhắn" / "Kiểm tra đường link" để bộ quy tắc cục bộ kiểm tra tức thì, hoặc bấm "Hỏi SOS" để xem hướng dẫn chi tiết nhé!'
    : '🧑‍🎓 Hi! The live AI explainer is temporarily busy, but you can use the Message Scanner or Link Checker for instant local rule checks, or open "Ask SOS" for full guidance!';
}

export function FloatingAiHelper({
  lang,
  activeSection,
  externalPrompt,
  onOpenFullAssistant,
}: FloatingAiHelperProps) {
  const [isOpen, setIsOpen] = useState(false);
  const [input, setInput] = useState('');
  const [loading, setLoading] = useState(false);
  const [messages, setMessages] = useState<HelperMessage[]>([
    {
      id: 'helper-welcome',
      role: 'assistant',
      content:
        lang === 'vi'
          ? 'Chào bạn! 👋 Mình là bạn AI đồng hành. Bạn có thắc mắc gì về tin nhắn, đường link hay cách dùng DIGITAL SOS? Bấm câu hỏi gợi ý hoặc gõ câu hỏi cho mình nhé! ✨'
          : 'Hi there! 👋 I am your friendly AI study buddy. Confused about a message, link, or how to use DIGITAL SOS? Tap a quick question or ask me anything! ✨',
    },
  ]);
  const endRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    setMessages((prev) =>
      prev.map((m) =>
        m.id === 'helper-welcome'
          ? {
              ...m,
              content:
                lang === 'vi'
                  ? 'Chào bạn! 👋 Mình là bạn AI đồng hành. Bạn có thắc mắc gì về tin nhắn, đường link hay cách dùng DIGITAL SOS? Bấm câu hỏi gợi ý hoặc gõ câu hỏi cho mình nhé! ✨'
                  : 'Hi there! 👋 I am your friendly AI study buddy. Confused about a message, link, or how to use DIGITAL SOS? Tap a quick question or ask me anything! ✨',
            }
          : m
      )
    );
  }, [lang]);

  useEffect(() => {
    if (isOpen) {
      endRef.current?.scrollIntoView({ behavior: 'smooth' });
    }
  }, [messages, isOpen, loading]);

  const askQuickAi = async (rawQuestion: string) => {
    const trimmed = rawQuestion.trim();
    if (!trimmed || loading) return;

    const userMsg: HelperMessage = {
      id: `u_${Date.now()}`,
      role: 'user',
      content: trimmed,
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
            .filter((m) => m.id !== 'helper-welcome')
            .slice(-6)
            .map((m) => ({
              role: m.role,
              content: m.content,
            })),
          language: lang,
          pageContext: activeSection,
        },
        lang
      );
      setMessages((prev) => [
        ...prev,
        {
          id: `a_${Date.now()}`,
          role: 'assistant',
          content: data.reply,
        },
      ]);
    } catch {
      setMessages((prev) => [
        ...prev,
        {
          id: `a_${Date.now()}`,
          role: 'assistant',
          content: buildOfflineQuickExplain(trimmed, lang),
        },
      ]);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    if (externalPrompt && externalPrompt.text) {
      setIsOpen(true);
      void askQuickAi(externalPrompt.text);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [externalPrompt?.nonce]);

  const quickChips = SECTION_QUICK_QUESTIONS[activeSection]?.[lang] || SECTION_QUICK_QUESTIONS.home[lang];

  return (
    <div className="fixed bottom-4 right-4 z-40 sm:bottom-6 sm:right-6">
      {isOpen && (
        <div
          role="dialog"
          aria-label={lang === 'vi' ? 'Bạn AI giải thích nhanh' : 'AI Quick Explainer'}
          data-testid="floating-ai-panel"
          className="mb-3 flex max-h-[75vh] w-[calc(100vw-2rem)] flex-col overflow-hidden rounded-2xl border border-slate-700 bg-surface-2 shadow-2xl sm:w-[390px]"
        >
          {/* Header */}
          <div className="flex shrink-0 items-center justify-between gap-2 bg-slate-950 px-4 py-3 text-white">
            <div className="flex items-center gap-2.5 min-w-0">
              <span
                aria-hidden="true"
                className="flex h-9 w-9 shrink-0 items-center justify-center rounded-full border border-cyan-400/50 bg-cyan-900 text-lg"
              >
                🧑‍🎓
              </span>
              <div className="min-w-0">
                <p className="truncate text-sm font-bold text-white">
                  {lang === 'vi' ? 'Bạn AI Giải Thích Nhanh' : 'Student AI Buddy'}
                </p>
                <p className="truncate text-[11px] text-cyan-300">
                  {lang === 'vi'
                    ? 'Giải đáp mọi thắc mắc dễ hiểu ✨'
                    : 'Plain-language answers anytime ✨'}
                </p>
              </div>
            </div>
            <div className="flex items-center gap-1 shrink-0">
              <button
                type="button"
                onClick={() =>
                  setMessages([
                    {
                      id: 'helper-welcome',
                      role: 'assistant',
                      content:
                        lang === 'vi'
                          ? 'Chào bạn! 👋 Mình là bạn AI đồng hành. Bạn có thắc mắc gì về tin nhắn, đường link hay cách dùng DIGITAL SOS? Bấm câu hỏi gợi ý hoặc gõ câu hỏi cho mình nhé! ✨'
                          : 'Hi there! 👋 I am your friendly AI study buddy. Confused about a message, link, or how to use DIGITAL SOS? Tap a quick question or ask me anything! ✨',
                    },
                  ])
                }
                title={lang === 'vi' ? 'Làm mới' : 'Reset'}
                aria-label={lang === 'vi' ? 'Làm mới hội thoại nhanh' : 'Reset quick chat'}
                className="rounded-lg p-1.5 text-slate-300 hover:bg-slate-800 hover:text-white"
              >
                <RotateCcw className="h-3.5 w-3.5" />
              </button>
              <button
                type="button"
                onClick={() => {
                  setIsOpen(false);
                  onOpenFullAssistant();
                }}
                title={lang === 'vi' ? 'Mở khung Hỏi SOS đầy đủ' : 'Open full Ask SOS'}
                className="inline-flex items-center gap-1 rounded-lg border border-slate-700 bg-slate-900 px-2 py-1 text-[11px] font-medium text-cyan-200 hover:bg-slate-800"
              >
                <span>{lang === 'vi' ? 'Phòng lớn' : 'Full Chat'}</span>
                <ArrowUpRight className="h-3 w-3" />
              </button>
              <button
                type="button"
                aria-label={lang === 'vi' ? 'Đóng trợ lý nhanh' : 'Close quick helper'}
                onClick={() => setIsOpen(false)}
                className="rounded-lg p-1.5 text-slate-300 hover:bg-slate-800 hover:text-white"
              >
                <X className="h-4 w-4" />
              </button>
            </div>
          </div>

          {/* Context Quick Prompts */}
          <div className="shrink-0 border-b border-slate-700 bg-surface-1 px-3.5 py-2.5">
            <p className="mb-1.5 flex items-center gap-1 text-[11px] font-semibold text-slate-300">
              <Sparkles className="h-3 w-3 text-cyan-700" />
              <span>
                {lang === 'vi' ? 'Thắc mắc thường gặp — bấm để hỏi:' : 'Quick questions:'}
              </span>
            </p>
            <div className="flex flex-wrap gap-1.5">
              {quickChips.map((chip) => (
                <button
                  key={chip}
                  type="button"
                  disabled={loading}
                  onClick={() => void askQuickAi(chip)}
                  className="rounded-lg border border-slate-700 bg-surface-2 px-2.5 py-1 text-left text-[11px] font-medium text-slate-200 transition-colors hover:border-cyan-600 hover:text-cyan-900 disabled:opacity-50"
                >
                  {chip}
                </button>
              ))}
            </div>
          </div>

          {/* Messages */}
          <div className="min-h-0 flex-1 space-y-3 overflow-y-auto bg-surface-2 p-3.5">
            {messages.map((msg) => {
              const isUser = msg.role === 'user';
              return (
                <div
                  key={msg.id}
                  className={`flex items-start gap-2 ${isUser ? 'justify-end' : 'justify-start'}`}
                >
                  {!isUser && (
                    <span
                      aria-hidden="true"
                      className="flex h-7 w-7 shrink-0 items-center justify-center rounded-full bg-cyan-50 text-sm border border-cyan-200"
                    >
                      🧑‍🎓
                    </span>
                  )}
                  <div
                    className={`max-w-[82%] rounded-xl px-3 py-2 text-xs leading-relaxed whitespace-pre-line ${
                      isUser
                        ? 'bg-slate-900 text-white'
                        : 'border border-slate-700 bg-surface-1 text-slate-800'
                    }`}
                  >
                    {renderFormattedContent(msg.content)}
                  </div>
                </div>
              );
            })}
            {loading && (
              <div className="flex items-center gap-2 text-xs text-slate-500">
                <Loader2 className="h-3.5 w-3.5 animate-spin text-cyan-700" />
                <span>
                  {lang === 'vi' ? 'Bạn AI đang giải thích…' : 'Buddy is explaining…'}
                </span>
              </div>
            )}
            <div ref={endRef} />
          </div>

          {/* Input */}
          <form
            onSubmit={(e) => {
              e.preventDefault();
              void askQuickAi(input);
            }}
            className="flex items-center gap-2 border-t border-slate-700 bg-surface-1 p-2.5"
          >
            <input
              type="text"
              value={input}
              onChange={(e) => setInput(e.target.value)}
              placeholder={
                lang === 'vi'
                  ? 'Hỏi nhanh điều bạn chưa rõ…'
                  : 'Ask anything unclear…'
              }
              className="flex-1 rounded-lg border border-slate-300 bg-surface-2 px-3 py-2 text-xs text-slate-100 placeholder:text-slate-400 focus:border-cyan-600 focus:outline-none"
            />
            <button
              type="submit"
              disabled={loading || !input.trim()}
              className="inline-flex h-8 w-8 shrink-0 items-center justify-center rounded-lg bg-cyan-700 text-white transition-colors hover:bg-cyan-600 disabled:opacity-50"
              aria-label={lang === 'vi' ? 'Gửi câu hỏi' : 'Send question'}
            >
              <Send className="h-3.5 w-3.5" />
            </button>
          </form>
        </div>
      )}

      {/* Floating Bottom-Right Student Avatar Trigger */}
      <button
        type="button"
        onClick={() => setIsOpen((v) => !v)}
        data-testid="floating-ai-helper-btn"
        aria-expanded={isOpen}
        className="group flex items-center gap-2.5 rounded-full border border-cyan-500/40 bg-slate-950 py-2 pl-2 pr-3.5 text-left text-white shadow-xl transition-all hover:border-cyan-400 hover:bg-slate-900 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-cyan-500"
      >
        <span className="relative flex h-10 w-10 shrink-0 items-center justify-center rounded-full bg-gradient-to-br from-cyan-500 to-teal-500 text-xl shadow-inner">
          <span aria-hidden="true">🧑‍🎓</span>
          <span
            aria-hidden="true"
            className="absolute -right-0.5 -top-0.5 flex h-4 w-4 items-center justify-center rounded-full bg-amber-400 text-[10px] font-bold text-slate-950"
          >
            ?
          </span>
        </span>
        <span className="min-w-0">
          <span className="block text-xs font-bold leading-tight text-white">
            {lang === 'vi' ? 'Hỏi AI giải thích' : 'Ask AI Buddy'}
          </span>
          <span className="hidden text-[10px] text-cyan-300 sm:block">
            {lang === 'vi' ? 'Thắc mắc? Bấm mình nhé! ✨' : 'Got a question? Tap me! ✨'}
          </span>
        </span>
      </button>
    </div>
  );
}

