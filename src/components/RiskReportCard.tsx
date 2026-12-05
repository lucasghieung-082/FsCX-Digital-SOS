import { useEffect, useState } from 'react';
import {
  AlertTriangle,
  Banknote,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Clock,
  Flag,
  Gift,
  KeyRound,
  Link2,
  MessageSquare,
  ShieldAlert,
  ShieldCheck,
  ShieldQuestion,
  Smartphone,
  Sparkles,
  Square,
  UserX,
  Volume2,
} from 'lucide-react';
import { getCopy } from '../i18n/translations';
import { isScoreMeaningful, scoreDisplayText, scoreBarWidth } from '../utils/riskDisplay';
import type {
  AgeAudience,
  Language,
  RiskReport,
  SafetyLevel,
  ThreatSignal,
  ThreatVisualKind,
} from '../types/safety';

interface RiskReportCardProps {
  report: RiskReport;
  lang: Language;
  ageAudience: AgeAudience;
  onChangeAudience?: (next: AgeAudience) => void;
  inspectedText?: string;
  onAskAi: (report: RiskReport) => void;
  onOpenEmergency?: () => void;
  onFlagCommunity?: (reportId: string) => void;
}

function renderHighlightedText(text: string, phrases: string[]) {
  if (!text || phrases.length === 0) {
    return <span>{text}</span>;
  }
  const cleanPhrases = phrases
    .map((p) => p.trim())
    .filter((p) => p.length >= 2)
    .sort((a, b) => b.length - a.length);

  if (cleanPhrases.length === 0) {
    return <span>{text}</span>;
  }

  const escaped = cleanPhrases.map((p) => p.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'));
  const regex = new RegExp(`(${escaped.join('|')})`, 'gi');
  const parts = text.split(regex);

  return (
    <>
      {parts.map((part, idx) => {
        const isMatch = cleanPhrases.some(
          (p) => p.toLowerCase() === part.toLowerCase()
        );
        if (isMatch) {
          return (
            <mark
              key={idx}
              className="rounded bg-amber-100 px-1 py-0.5 font-semibold text-red-900 underline decoration-red-400 decoration-2 underline-offset-2"
            >
              {part}
            </mark>
          );
        }
        return <span key={idx}>{part}</span>;
      })}
    </>
  );
}

const VISUAL_ICON_MAP: Record<
  ThreatVisualKind,
  { Icon: typeof Clock; bgClass: string; iconClass: string }
> = {
  urgency: {
    Icon: Clock,
    bgClass: 'bg-amber-100 text-amber-800',
    iconClass: 'text-amber-700',
  },
  impersonation: {
    Icon: UserX,
    bgClass: 'bg-orange-100 text-orange-800',
    iconClass: 'text-orange-700',
  },
  secrets: {
    Icon: KeyRound,
    bgClass: 'bg-red-100 text-red-800',
    iconClass: 'text-red-700',
  },
  money: {
    Icon: Banknote,
    bgClass: 'bg-red-100 text-red-800',
    iconClass: 'text-red-700',
  },
  link: {
    Icon: Link2,
    bgClass: 'bg-orange-100 text-orange-800',
    iconClass: 'text-orange-700',
  },
  lure: {
    Icon: Gift,
    bgClass: 'bg-amber-100 text-amber-800',
    iconClass: 'text-amber-700',
  },
  app: {
    Icon: Smartphone,
    bgClass: 'bg-red-100 text-red-800',
    iconClass: 'text-red-700',
  },
};

export function RiskReportCard({
  report,
  lang,
  ageAudience,
  onChangeAudience,
  inspectedText,
  onAskAi,
  onOpenEmergency,
  onFlagCommunity,
}: RiskReportCardProps) {
  const t = getCopy(lang).report;
  const [showBreakdown, setShowBreakdown] = useState(false);
  const [localAudience, setLocalAudience] = useState<AgeAudience>(ageAudience);
  const [selectedSignalId, setSelectedSignalId] = useState<string | null>(
    report.signals[0]?.id ?? null
  );
  const [flagged, setFlagged] = useState(false);
  const [showEmergencySteps, setShowEmergencySteps] = useState(false);
  const [ttsState, setTtsState] = useState<'idle' | 'playing'>('idle');

  useEffect(() => {
    setLocalAudience(ageAudience);
  }, [ageAudience]);

  useEffect(() => {
    setSelectedSignalId(report.signals[0]?.id ?? null);
    setFlagged(false);
    setShowEmergencySteps(false);
    stopReading();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [report.id]);

  useEffect(() => {
    return () => {
      stopReading();
    };
  }, []);

  const stopReading = () => {
    if (typeof window !== 'undefined' && 'speechSynthesis' in window) {
      window.speechSynthesis.cancel();
    }
    setTtsState('idle');
  };

  const LEVEL_CONFIG: Record<
    SafetyLevel,
    {
      dotColor: string;
      badgeStyle: string;
      headerBg: string;
      barColor: string;
      title: string;
      action: string;
      desc: string;
      Icon: typeof ShieldCheck;
      sosiMood: 'encourage' | 'warning';
    }
  > = {
    LEVEL_1_SAFE_RELATIVE: {
      dotColor: 'bg-emerald-500',
      badgeStyle: 'bg-emerald-50 text-emerald-950 border-emerald-300',
      headerBg: 'bg-emerald-950',
      barColor: 'bg-emerald-400',
      title: t.level1Title,
      action: t.level1Action,
      desc: t.level1Desc,
      Icon: ShieldCheck,
      sosiMood: 'encourage',
    },
    LEVEL_2_CAUTION: {
      dotColor: 'bg-amber-400',
      badgeStyle: 'bg-amber-50 text-amber-950 border-amber-300',
      headerBg: 'bg-slate-900',
      barColor: 'bg-amber-400',
      title: t.level2Title,
      action: t.level2Action,
      desc: t.level2Desc,
      Icon: AlertTriangle,
      sosiMood: 'warning',
    },
    LEVEL_3_SUSPICIOUS: {
      dotColor: 'bg-orange-500',
      badgeStyle: 'bg-orange-50 text-orange-950 border-orange-300',
      headerBg: 'bg-slate-950',
      barColor: 'bg-orange-500',
      title: t.level3Title,
      action: t.level3Action,
      desc: t.level3Desc,
      Icon: ShieldQuestion,
      sosiMood: 'warning',
    },
    LEVEL_4_DANGER: {
      dotColor: 'bg-red-500',
      badgeStyle: 'bg-red-50 text-red-950 border-red-300',
      headerBg: 'bg-slate-950',
      barColor: 'bg-red-500',
      title: t.level4Title,
      action: t.level4Action,
      desc: t.level4Desc,
      Icon: ShieldAlert,
      sosiMood: 'warning',
    },
  };

  const levelMeta = LEVEL_CONFIG[report.riskLevel];
  const LevelIcon = levelMeta.Icon;

  const conclusion = report.conclusion ?? (report.riskLevel === 'LEVEL_1_SAFE_RELATIVE' ? 'no_threat_detected' : report.riskLevel === 'LEVEL_4_DANGER' ? 'dangerous' : 'suspicious');
  const conclusionTitle =
    conclusion === 'insufficient_data' ? 'CHƯA ĐỦ DỮ LIỆU' :
    conclusion === 'no_threat_detected' ? 'CHƯA PHÁT HIỆN MỐI ĐE DỌA' :
    conclusion === 'suspicious' ? 'ĐÁNG NGỜ' : 'NGUY HIỂM';

  const scoreMeaningful = isScoreMeaningful(report);
  const isInsufficient = conclusion === 'insufficient_data';
  const headerAction = isInsufficient
    ? (lang === 'vi' ? 'Chưa đủ dữ liệu để kết luận' : 'Insufficient data to conclude')
    : levelMeta.action;
  const headerDesc = isInsufficient
    ? (lang === 'vi'
        ? 'Không đủ dữ liệu từ hệ thống bảo mật để đưa ra mức rủi ro tin cậy. Điều này không có nghĩa là liên kết an toàn.'
        : 'Not enough security data to assign a trustworthy risk level. This does not mean the link is safe.')
    : levelMeta.desc;

  const headerBg = conclusion === 'insufficient_data' ? 'bg-slate-900' : levelMeta.headerBg;
  const badgeStyle = conclusion === 'insufficient_data' ? 'bg-slate-100 text-slate-900 border-slate-300' : levelMeta.badgeStyle;
  const dotColor = conclusion === 'insufficient_data' ? 'bg-slate-400' : levelMeta.dotColor;
  const barColor = conclusion === 'insufficient_data' ? 'bg-slate-400' : levelMeta.barColor;

  const activeExplanation =
    lang === 'vi'
      ? report.explainByAgeVi?.[localAudience] || report.explanationVi
      : report.explainByAgeEn?.[localAudience] || report.explanationEn;

  const recommendations =
    lang === 'vi' ? report.recommendationsVi : report.recommendationsEn;

  const handleAudiencePick = (next: AgeAudience) => {
    setLocalAudience(next);
    onChangeAudience?.(next);
  };

  const handleReadAloud = () => {
    if (ttsState === 'playing') {
      stopReading();
      return;
    }

    const spokenText = `${conclusionTitle}. ${levelMeta.action}. ${activeExplanation} ${
      recommendations[0] ? recommendations[0] : ''
    }`;

    if (typeof window !== 'undefined' && 'speechSynthesis' in window) {
      try {
        window.speechSynthesis.cancel();
        const utter = new SpeechSynthesisUtterance(spokenText);
        utter.lang = lang === 'vi' ? 'vi-VN' : 'en-US';
        utter.rate = 0.96;
        utter.onend = () => setTtsState('idle');
        utter.onerror = () => setTtsState('idle');
        setTtsState('playing');
        window.speechSynthesis.speak(utter);
      } catch {
        setTtsState('idle');
      }
    }
  };

  return (
    <section
      aria-label={t.header}
      data-testid="risk-report-card"
      className="@container overflow-hidden rounded-2xl border border-slate-700 bg-surface-2 shadow-xs"
    >
      {/* Demo vs Live clarity banner */}
      <div
        className={`flex flex-wrap items-center justify-between gap-2 border-b px-5 py-2.5 text-xs ${
          report.isDemo
            ? 'border-amber-200 bg-amber-50/80 text-amber-900'
            : 'border-slate-700 bg-surface-1 text-slate-300'
        }`}
      >
        <span className="font-semibold">
          {report.isDemo ? t.demoBadge : t.liveBadge}
          {!report.isDemo && report.analysisEngine ? ` · ${report.analysisEngine}` : ''}
        </span>
        <span className="font-mono text-[11px] text-slate-500 tabular-nums">
          {new Date(report.checkedAt).toLocaleString(lang === 'vi' ? 'vi-VN' : 'en-US')}
        </span>
      </div>

      {/* 4-Level Dual-Coded Visual Header */}
      <div className={`${headerBg} px-5 py-6 text-white sm:px-6`}>
        <div className="flex flex-col gap-5 @2xl:flex-row @2xl:items-center @2xl:justify-between">
          <div className="flex min-w-0 items-start gap-4">
            <div className="flex h-14 w-14 shrink-0 items-center justify-center rounded-xl border border-white/20 bg-surface-2/10 text-white">
              <LevelIcon className="h-7 w-7" />
            </div>
            <div className="min-w-0 space-y-2">
              <p className="text-[11px] font-bold tracking-wider text-cyan-300">
                {t.header}
              </p>
              <div className="inline-flex items-center gap-2 rounded-lg border bg-surface-2 px-3 py-1.5 text-xs font-bold text-slate-100 shadow-xs">
                <span
                  aria-hidden="true"
                  className={`h-3 w-3 shrink-0 rounded-full ${dotColor}`}
                />
                <LevelIcon className="h-4 w-4 shrink-0 text-slate-100" />
                <span className="whitespace-nowrap">{conclusionTitle}</span>
              </div>
              <p className="text-base font-bold text-white sm:text-lg">
                {headerAction}
              </p>
              <p className="max-w-xl text-sm leading-relaxed text-slate-200">
                {headerDesc}
              </p>
            </div>
          </div>

          <div className="flex shrink-0 flex-col items-start border-t border-white/15 pt-4 @2xl:items-end @2xl:border-t-0 @2xl:pt-0">
            <div className="flex items-baseline gap-1 font-mono tabular-nums">
              <span
                data-testid="risk-score-value"
                className="text-4xl font-bold tracking-tight text-white"
              >
                {scoreDisplayText(report)}
              </span>
              {scoreMeaningful && <span className="text-sm font-medium text-slate-300">/100</span>}
            </div>
            <div className="mt-2 h-2.5 w-44 overflow-hidden rounded-full bg-surface-2/15">
              <div
                className={`h-full transition-all duration-300 ${levelMeta.barColor}`}
                style={{ width: `${scoreBarWidth(report)}%` }}
              />
            </div>

            <div className="mt-3 flex flex-wrap items-center gap-2">
              <button
                type="button"
                onClick={handleReadAloud}
                data-testid="tts-read-aloud-btn"
                className="inline-flex items-center gap-1.5 rounded-lg bg-cyan-600 px-3 py-1.5 text-xs font-semibold text-white transition-colors hover:bg-cyan-500 whitespace-nowrap"
              >
                {ttsState === 'playing' ? (
                  <Square className="h-3.5 w-3.5" />
                ) : (
                  <Volume2 className="h-3.5 w-3.5" />
                )}
                <span>
                  {ttsState === 'playing' ? t.stopReadingBtn : t.readAloudBtn}
                </span>
              </button>

              <button
                type="button"
                onClick={() => setShowBreakdown((v) => !v)}
                className="inline-flex items-center gap-1 rounded-lg border border-white/25 px-2.5 py-1.5 text-xs font-medium text-cyan-200 hover:bg-surface-2/10 whitespace-nowrap"
              >
                <span>{t.breakdownToggle}</span>
                {showBreakdown ? (
                  <ChevronUp className="h-3.5 w-3.5" />
                ) : (
                  <ChevronDown className="h-3.5 w-3.5" />
                )}
              </button>
            </div>
          </div>
        </div>

        {showBreakdown && (
          <div className="mt-5 rounded-xl border border-white/15 bg-black/30 p-4 text-xs">
            {report.breakdown.length === 0 ? (
              <p className="text-slate-200">0/100 — {t.noSignals}</p>
            ) : (
              <div className="space-y-2">
                {report.breakdown.map((item) => (
                  <div
                    key={item.id}
                    className="flex items-center justify-between gap-4 text-slate-200"
                  >
                    <span>{lang === 'vi' ? item.labelVi : item.labelEn}</span>
                    <span className="font-mono font-semibold text-cyan-300 tabular-nums">
                      +{item.points}
                    </span>
                  </div>
                ))}
                <div className="flex items-center justify-between border-t border-white/15 pt-2 font-semibold text-white">
                  <span>
                    {lang === 'vi'
                      ? 'Tổng điểm quy tắc (tối đa 100)'
                      : 'Total Rule Score (capped at 100)'}
                  </span>
                  <span className="font-mono tabular-nums">{report.score}/100</span>
                </div>
              </div>
            )}
          </div>
        )}
      </div>

      <div className="divide-y divide-slate-200">
        {/* Visual Threat Cards (Priority 3) */}
        <div className="px-5 py-5 sm:px-6">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h4 className="text-sm font-bold text-slate-100">
              {t.detectedSignals}{' '}
              {report.signals.length > 0 && (
                <span className="font-mono text-red-700 tabular-nums">
                  ({report.signals.length})
                </span>
              )}
            </h4>
          </div>

          {report.signals.length === 0 ? (
            <p className="mt-2.5 text-sm text-slate-300">{t.noSignals}</p>
          ) : (
            <div className="mt-3 grid grid-cols-1 gap-3 sm:grid-cols-2">
              {report.signals.map((signal: ThreatSignal) => {
                const visual = VISUAL_ICON_MAP[signal.visualKind] || VISUAL_ICON_MAP.link;
                const SignalIcon = visual.Icon;
                const isSelected = selectedSignalId === signal.id;
                const ageText =
                  lang === 'vi'
                    ? signal.explainByAgeVi[localAudience]
                    : signal.explainByAgeEn[localAudience];

                return (
                  <button
                    key={signal.id}
                    type="button"
                    onClick={() =>
                      setSelectedSignalId(isSelected ? null : signal.id)
                    }
                    className={`flex flex-col items-start gap-2 rounded-xl border p-4 text-left transition-all ${
                      isSelected
                        ? 'border-cyan-600 bg-cyan-50/50 shadow-xs'
                        : 'border-slate-700 bg-surface-1/70 hover:border-cyan-500'
                    }`}
                  >
                    <div className="flex w-full items-center justify-between gap-2">
                      <div className="flex items-center gap-2.5">
                        <span
                          className={`flex h-9 w-9 shrink-0 items-center justify-center rounded-lg ${visual.bgClass}`}
                        >
                          <SignalIcon className={`h-5 w-5 ${visual.iconClass}`} />
                        </span>
                        <span className="text-sm font-bold text-slate-100">
                          {lang === 'vi' ? signal.shortTagVi : signal.shortTagEn}
                        </span>
                      </div>
                      <span className="font-mono text-xs font-semibold text-slate-500 tabular-nums">
                        +{signal.points}
                      </span>
                    </div>

                    <p className="text-xs leading-relaxed text-slate-200">
                      {ageText}
                    </p>

                    {signal.evidence && (
                      <p className="w-full truncate rounded bg-surface-2 px-2.5 py-1 font-mono text-[11px] text-slate-300 border border-slate-700">
                        {signal.evidence}
                      </p>
                    )}
                  </button>
                );
              })}
            </div>
          )}
        </div>

        {/* Highlighted suspicious phrases (rendered safely as plain <mark>, never clickable <a>) */}
        {inspectedText && (
          <div className="px-5 py-5 sm:px-6">
            <h4 className="text-xs font-bold tracking-wide text-slate-500">
              {t.highlightedTitle}
            </h4>
            <p className="mt-2.5 rounded-xl border border-slate-700 bg-surface-1 p-3.5 text-sm leading-relaxed text-slate-800 break-words">
              {renderHighlightedText(inspectedText, report.highlightedPhrases)}
            </p>
          </div>
        )}

        {/* Age-Adaptive Explanation ("AI Explain for Everyone") */}
        <div className="px-5 py-5 sm:px-6">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <h4 className="text-sm font-bold text-slate-100">{t.aiExplanation}</h4>

            <div className="flex flex-wrap items-center gap-1.5">
              {(
                [
                  { id: 'elementary', label: t.audienceElementary },
                  { id: 'middle', label: t.audienceMiddle },
                  { id: 'adult', label: t.audienceAdult },
                ] as const
              ).map((item) => (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => handleAudiencePick(item.id)}
                  className={`rounded-lg border px-2.5 py-1 text-xs font-semibold transition-colors whitespace-nowrap ${
                    localAudience === item.id
                      ? 'border-cyan-700 bg-cyan-700 text-white'
                      : 'border-slate-700 bg-surface-1 text-slate-200 hover:bg-slate-100'
                  }`}
                >
                  {item.label}
                </button>
              ))}

              {localAudience !== 'elementary' && (
                <button
                  type="button"
                  onClick={() => handleAudiencePick('elementary')}
                  className="inline-flex items-center gap-1 rounded-lg border border-cyan-300 bg-cyan-50 px-2.5 py-1 text-xs font-semibold text-cyan-900 hover:bg-cyan-100 whitespace-nowrap"
                >
                  <Sparkles className="h-3.5 w-3.5" />
                  <span>{t.simplerBtn}</span>
                </button>
              )}
            </div>
          </div>

          <p
            data-testid="age-explanation-text"
            className="mt-3 rounded-xl border border-cyan-100 bg-cyan-50/50 p-4 text-sm leading-relaxed text-slate-100"
          >
            {activeExplanation}
          </p>
        </div>

        {/* Recommendations + Action Bridge + Emergency Recovery + Community Report */}
        <div className="px-5 py-5 sm:px-6">
          <h4 className="text-sm font-bold text-slate-100">{t.recommendations}</h4>
          <ul className="mt-3 space-y-2.5">
            {recommendations.map((rec, i) => (
              <li key={i} className="flex items-start gap-2.5 text-sm text-slate-800">
                <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-cyan-700" />
                <span>{rec}</span>
              </li>
            ))}
          </ul>

          <div className="mt-5 flex flex-wrap items-center gap-3 border-t border-slate-700 pt-4">
            <button
              type="button"
              onClick={() => onAskAi(report)}
              className="inline-flex items-center gap-2 rounded-xl bg-cyan-700 px-4 py-2.5 text-sm font-semibold text-white transition-colors hover:bg-cyan-800 whitespace-nowrap"
            >
              <MessageSquare className="h-4 w-4" />
              <span>{t.askAiBtn}</span>
            </button>

            <button
              type="button"
              onClick={() => {
                setShowEmergencySteps((v) => !v);
                onOpenEmergency?.();
              }}
              className="inline-flex items-center gap-2 rounded-xl border border-red-300 bg-red-50 px-4 py-2.5 text-sm font-semibold text-red-800 transition-colors hover:bg-red-100 whitespace-nowrap"
            >
              <ShieldAlert className="h-4 w-4" />
              <span>{t.emergencyBtn}</span>
            </button>

            <button
              type="button"
              disabled={flagged}
              onClick={() => {
                setFlagged(true);
                onFlagCommunity?.(report.id);
              }}
              className={`inline-flex items-center gap-2 rounded-xl border px-4 py-2.5 text-xs font-semibold transition-colors whitespace-nowrap ${
                flagged
                  ? 'border-teal-300 bg-teal-50 text-teal-900 cursor-default'
                  : 'border-slate-300 bg-surface-2 text-slate-200 hover:bg-surface-1'
              }`}
            >
              <Flag className="h-3.5 w-3.5" />
              <span>{flagged ? t.flaggedDone : t.flagBtn}</span>
            </button>
          </div>

          {showEmergencySteps && (
            <div
              role="region"
              aria-label={lang === 'vi' ? '4 bước xử lý khẩn cấp bình tĩnh' : '4 calm recovery steps'}
              className="mt-4 rounded-xl border border-red-200 bg-red-50/70 p-4 text-xs text-slate-800"
            >
              <p className="font-bold text-red-900">
                {lang === 'vi'
                  ? '4 bước bình tĩnh xử lý nếu bạn lỡ bấm link hoặc nhập thông tin:'
                  : '4 calm steps if you accidentally clicked a link or shared info:'}
              </p>
              <ol className="mt-2 list-decimal space-y-1.5 pl-4 leading-relaxed">
                <li>
                  {lang === 'vi'
                    ? 'Đóng ngay tab trình duyệt đó và KHÔNG tải thêm bất kỳ tệp nào (.apk, .exe, .zip).'
                    : 'Close the browser tab immediately and do NOT download any files.'}
                </li>
                <li>
                  {lang === 'vi'
                    ? 'Nếu lỡ nhập mật khẩu: mở ứng dụng/trang chính thức để đổi mật khẩu mới và bật xác thực 2 lớp (2FA).'
                    : 'If you entered a password: open the official app/site right away to change it and turn on 2FA.'}
                </li>
                <li>
                  {lang === 'vi'
                    ? 'Nếu liên quan ngân hàng hoặc OTP: gọi ngay hotline in sau thẻ ngân hàng để tạm khóa thẻ/tài khoản.'
                    : 'If banking or OTP was involved: call the official hotline on the back of your card to freeze access.'}
                </li>
                <li>
                  {lang === 'vi'
                    ? 'Chụp ảnh màn hình làm bằng chứng và báo ngay cho bố mẹ, thầy cô hoặc bấm "Hỏi SOS nhé!" để được hướng dẫn tiếp.'
                    : 'Take a screenshot as evidence, tell a trusted adult, or tap "Ask SOS!" for next steps.'}
                </li>
              </ol>
            </div>
          )}

          <p className="mt-4 text-xs leading-relaxed text-slate-500">
            {t.disclaimer}
          </p>
        </div>
      </div>
    </section>
  );
}

