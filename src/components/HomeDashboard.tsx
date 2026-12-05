import { useState } from 'react';
import {
  AlertTriangle,
  ArrowRight,
  BookOpen,
  CheckCircle2,
  Link2,
  MessageSquare,
  ScanText,
  ShieldAlert,
  UserCog,
} from 'lucide-react';
import shieldImg from '../assets/images/digital_safety_shield_1794988463207.jpg';
import { LATEST_SAFETY_ALERTS } from '../data/threatIntel';
import { getCopy } from '../i18n/translations';
import type {
  AcademyProgress,
  Language,
  NavSection,
  ScanStats,
  UserProfile,
} from '../types/safety';
import { UserAvatar } from './UserAvatar';

interface HomeDashboardProps {
  lang: Language;
  profile: UserProfile;
  scanStats: ScanStats;
  academy: AcademyProgress;
  onNavigate: (section: NavSection) => void;
  onOpenEmbedGuide: () => void;
  onUpdateProfile: (patch: Partial<UserProfile>) => void;
  onQuickInspectInput: (rawInput: string) => void;
  onTestAlertSample: (sampleText: string) => void;
}

export function HomeDashboard({
  lang,
  profile,
  scanStats,
  academy,
  onNavigate,
  onOpenEmbedGuide,
  onUpdateProfile,
  onQuickInspectInput,
  onTestAlertSample,
}: HomeDashboardProps) {
  const t = getCopy(lang).home;
  const [quickInput, setQuickInput] = useState('');
  const [showEmergencyPanel, setShowEmergencyPanel] = useState(false);

  const handleQuickSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (!quickInput.trim()) return;
    onQuickInspectInput(quickInput.trim());
  };

  return (
    <div className="space-y-8">
      {/* Hero Check Prompt + Shield Visual */}
      <section className="grid grid-cols-1 items-stretch gap-6 lg:grid-cols-12">
        <div className="flex flex-col justify-between rounded-xl border border-slate-700 bg-slate-950 p-6 text-white sm:p-8 lg:col-span-8">
          <div>
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="flex items-center gap-3">
                <UserAvatar profile={profile} size="sm" />
                <div>
                  <p className="text-xs font-medium text-cyan-300">
                    {lang === 'vi'
                      ? `👋 Xin chào, ${profile.displayName || 'Bạn'}!`
                      : `👋 Hello, ${profile.displayName || 'Friend'}!`}
                  </p>
                  <p className="text-[11px] text-slate-400">{t.greeting}</p>
                </div>
              </div>
              <button
                type="button"
                onClick={() => onNavigate('profile')}
                className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-xs font-medium text-slate-200 transition-colors hover:border-cyan-500 hover:text-white whitespace-nowrap"
              >
                <UserCog className="h-3.5 w-3.5 text-cyan-400" />
                <span>
                  {lang === 'vi' ? 'Đổi tên & Avatar' : 'Edit Account'}
                </span>
              </button>
            </div>

            <h1 className="mt-4 max-w-2xl text-2xl font-bold tracking-tight text-white sm:text-3xl [text-wrap:balance]">
              {t.heroPrompt}
            </h1>
            <p className="mt-2.5 max-w-xl text-sm leading-relaxed text-slate-300">
              {t.heroSubtitle}
            </p>

            <form onSubmit={handleQuickSubmit} className="mt-6">
              <label htmlFor="home-quick-check" className="sr-only">
                {t.heroPrompt}
              </label>
              <div className="flex flex-col gap-3 sm:flex-row">
                <input
                  id="home-quick-check"
                  type="text"
                  value={quickInput}
                  onChange={(e) => setQuickInput(e.target.value)}
                  placeholder={t.inputPlaceholder}
                  className="min-h-[46px] flex-1 rounded-lg border border-slate-700 bg-slate-900 px-4 py-2.5 text-sm text-white placeholder:text-slate-400 focus:border-cyan-400 focus:outline-none"
                />
                <button
                  type="submit"
                  className="inline-flex min-h-[46px] items-center justify-center gap-2 rounded-lg bg-cyan-600 px-5 py-2.5 text-sm font-semibold text-white transition-colors hover:bg-cyan-500 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-cyan-400 whitespace-nowrap shrink-0"
                >
                  <span>{t.analyzeAutoBtn}</span>
                  <ArrowRight className="h-4 w-4" />
                </button>
              </div>
            </form>
          </div>

          {/* Primary Action Buttons */}
          <div className="mt-6 grid grid-cols-1 gap-3 border-t border-slate-800 pt-6 sm:grid-cols-2">
            <button
              type="button"
              onClick={() => onNavigate('scanner')}
              className="flex items-center justify-between gap-3 rounded-lg border border-slate-700 bg-slate-900/90 px-4 py-3.5 text-left transition-colors hover:border-cyan-500 hover:bg-slate-900"
            >
              <div className="flex items-center gap-3 min-w-0">
                <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-lg bg-cyan-950 text-cyan-300">
                  <ScanText className="h-5 w-5" />
                </div>
                <div className="min-w-0">
                  <p className="truncate text-sm font-semibold text-white">
                    {t.btnScanMessage}
                  </p>
                  <p className="truncate text-xs text-slate-400">
                    {t.btnScanMessageSub}
                  </p>
                </div>
              </div>
              <ArrowRight className="h-4 w-4 shrink-0 text-slate-400" />
            </button>

            <button
              type="button"
              onClick={() => onNavigate('link')}
              className="flex items-center justify-between gap-3 rounded-lg border border-slate-700 bg-slate-900/90 px-4 py-3.5 text-left transition-colors hover:border-cyan-500 hover:bg-slate-900"
            >
              <div className="flex items-center gap-3 min-w-0">
                <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-lg bg-cyan-950 text-cyan-300">
                  <Link2 className="h-5 w-5" />
                </div>
                <div className="min-w-0">
                  <p className="truncate text-sm font-semibold text-white">
                    {t.btnCheckLink}
                  </p>
                  <p className="truncate text-xs text-slate-400">
                    {t.btnCheckLinkSub}
                  </p>
                </div>
              </div>
              <ArrowRight className="h-4 w-4 shrink-0 text-slate-400" />
            </button>
          </div>
        </div>

        {/* Brand Visual + Core Safety Reminders + Emergency Button */}
        <div className="flex flex-col justify-between overflow-hidden rounded-xl border border-slate-700 bg-surface-2 lg:col-span-4">
          <div className="relative h-40 w-full overflow-hidden bg-slate-100">
            <img
              src={shieldImg}
              alt={lang === 'vi' ? 'Khiên bảo vệ DIGITAL SOS' : 'DIGITAL SOS protective glass shield'}
              referrerPolicy="no-referrer"
              className="h-full w-full object-cover"
            />
          </div>
          <div className="flex flex-1 flex-col justify-between gap-4 p-5">
            <div className="space-y-2 text-xs leading-relaxed text-slate-300">
              <p className="font-semibold text-slate-100">
                {lang === 'vi'
                  ? 'Nguyên tắc vàng an toàn số'
                  : 'Core Digital Safety Reminders'}
              </p>
              <p>{t.dailyTip1}</p>
              <p>{t.dailyTip2}</p>
              <p>{t.dailyTip3}</p>
            </div>

            <button
              type="button"
              onClick={() => setShowEmergencyPanel((v) => !v)}
              className="flex w-full items-center justify-between gap-2 rounded-lg border border-red-200 bg-red-50 px-3.5 py-2.5 text-left text-xs transition-colors hover:bg-red-100"
            >
              <div className="min-w-0">
                <p className="font-bold text-red-900">{t.emergencyBtn}</p>
                <p className="mt-0.5 text-[11px] text-red-700">{t.emergencySub}</p>
              </div>
              <ShieldAlert className="h-4 w-4 shrink-0 text-red-700" />
            </button>
          </div>
        </div>
      </section>

      {/* Inline Emergency Recovery Panel (when toggled) */}
      {showEmergencyPanel && (
        <section
          aria-label={t.emergencyBtn}
          className="rounded-xl border border-red-200 bg-red-50/70 p-5 sm:p-6"
        >
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-2 text-red-900">
              <ShieldAlert className="h-5 w-5" />
              <h2 className="text-sm font-bold">{t.emergencyBtn}</h2>
            </div>
            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={() => onNavigate('assistant')}
                className="rounded-lg bg-red-700 px-3 py-1.5 text-xs font-semibold text-white hover:bg-red-800"
              >
                {lang === 'vi' ? 'Hỏi SOS AI ngay' : 'Ask SOS AI now'}
              </button>
              <button
                type="button"
                onClick={() => setShowEmergencyPanel(false)}
                className="rounded-lg border border-red-200 bg-surface-2 px-3 py-1.5 text-xs font-semibold text-slate-200 hover:bg-surface-1"
              >
                {lang === 'vi' ? 'Đóng' : 'Close'}
              </button>
            </div>
          </div>
          <ol className="mt-4 grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
            {(lang === 'vi'
              ? [
                  '1. Đóng ngay tab hoặc đường link lạ. Tuyệt đối không nhập thêm OTP, mật khẩu hay cài tệp tải về.',
                  '2. Nếu lỡ nhập mật khẩu: mở ứng dụng/trang chính thức đổi mật khẩu ngay và bật xác thực 2 lớp (2FA).',
                  '3. Nếu liên quan tiền hoặc ngân hàng: gọi ngay hotline chính thức in sau thẻ để khóa giao dịch.',
                  '4. Chụp ảnh màn hình tin nhắn làm bằng chứng và báo ngay cho bố mẹ, thầy cô hoặc người thân.',
                ]
              : [
                  '1. Close the tab immediately. Do not enter OTPs, passwords, or install any downloaded files.',
                  '2. If you entered a password: change it directly in the official app/website and enable 2FA.',
                  '3. If banking or money was involved: call the official hotline on your card to freeze transfers.',
                  '4. Save a screenshot as evidence and tell a parent, teacher, or trusted adult immediately.',
                ]
            ).map((step, i) => (
              <li
                key={i}
                className="rounded-lg border border-red-200 bg-surface-2 p-3.5 text-xs leading-relaxed text-slate-800"
              >
                {step}
              </li>
            ))}
          </ol>
        </section>
      )}

      {/* First-time 3-step onboarding card (dismissible) */}
      {!profile.onboardingDismissed && (
        <section className="rounded-xl border border-cyan-200 bg-cyan-50/60 p-5">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <h2 className="text-sm font-bold text-slate-100">{t.onboardingTitle}</h2>
            <button
              type="button"
              onClick={() => onUpdateProfile({ onboardingDismissed: true })}
              className="inline-flex items-center gap-1.5 rounded-lg border border-cyan-300 bg-surface-2 px-3 py-1.5 text-xs font-semibold text-cyan-900 hover:bg-cyan-100"
            >
              <CheckCircle2 className="h-3.5 w-3.5" />
              <span>{t.onboardingDismiss}</span>
            </button>
          </div>
          <div className="mt-3 grid grid-cols-1 gap-3 text-xs text-slate-200 md:grid-cols-3">
            <p className="rounded-lg border border-cyan-100 bg-surface-2 p-3">{t.onboardingStep1}</p>
            <p className="rounded-lg border border-cyan-100 bg-surface-2 p-3">{t.onboardingStep2}</p>
            <p className="rounded-lg border border-cyan-100 bg-surface-2 p-3">{t.onboardingStep3}</p>
          </div>
        </section>
      )}

      {/* User Activity Stats Row */}
      <section aria-label={t.statsTitle}>
        <h2 className="text-sm font-semibold text-slate-100">{t.statsTitle}</h2>
        <div className="mt-3 grid grid-cols-2 gap-4 lg:grid-cols-4">
          <div className="rounded-xl border border-slate-700 bg-surface-2 p-4">
            <p className="text-xs text-slate-500">{t.statScans}</p>
            <p className="mt-1.5 font-mono text-2xl font-bold text-slate-100 tabular-nums">
              {scanStats.totalScans}
            </p>
          </div>
          <div className="rounded-xl border border-slate-700 bg-surface-2 p-4">
            <p className="text-xs text-slate-500">{t.statHighRisk}</p>
            <p className="mt-1.5 font-mono text-2xl font-bold text-red-700 tabular-nums">
              {scanStats.highRiskCount}
            </p>
          </div>
          <div className="rounded-xl border border-slate-700 bg-surface-2 p-4">
            <p className="text-xs text-slate-500">{t.statAcademyXp}</p>
            <p className="mt-1.5 font-mono text-2xl font-bold text-cyan-700 tabular-nums">
              {academy.xp}
            </p>
          </div>
          <div className="rounded-xl border border-slate-700 bg-surface-2 p-4">
            <p className="text-xs text-slate-500">{t.statQuizBest}</p>
            <p className="mt-1.5 font-mono text-2xl font-bold text-slate-100 tabular-nums">
              {academy.quizBestScore}%
            </p>
          </div>
        </div>
      </section>

      {/* Latest Safety Alerts + Shortcuts */}
      <section className="grid grid-cols-1 gap-6 lg:grid-cols-12">
        <div className="space-y-3 lg:col-span-7">
          <h2 className="text-sm font-semibold text-slate-100">{t.alertsTitle}</h2>
          <div className="divide-y divide-slate-200 rounded-xl border border-slate-700 bg-surface-2">
            {LATEST_SAFETY_ALERTS.map((alert) => {
              const isHigh = alert.severity === 'high';
              return (
                <article key={alert.id} className="p-5">
                  <div className="flex flex-wrap items-center gap-2 text-xs text-slate-500">
                    <span
                      className={`inline-flex items-center gap-1 font-semibold ${
                        isHigh ? 'text-red-700' : 'text-amber-800'
                      }`}
                    >
                      {isHigh ? (
                        <ShieldAlert className="h-3.5 w-3.5" />
                      ) : (
                        <AlertTriangle className="h-3.5 w-3.5" />
                      )}
                      {lang === 'vi' ? alert.categoryVi : alert.categoryEn}
                    </span>
                    <span aria-hidden="true">·</span>
                    <span className="font-mono tabular-nums">{alert.date}</span>
                  </div>
                  <h3 className="mt-1.5 text-sm font-semibold text-slate-100">
                    {lang === 'vi' ? alert.titleVi : alert.titleEn}
                  </h3>
                  <p className="mt-1 text-xs leading-relaxed text-slate-300">
                    {lang === 'vi' ? alert.summaryVi : alert.summaryEn}
                  </p>
                  <button
                    type="button"
                    onClick={() => onTestAlertSample(alert.sampleTriggerText)}
                    className="mt-3 inline-flex items-center gap-1.5 text-xs font-semibold text-cyan-700 hover:text-cyan-800"
                  >
                    <span>{t.alertsAction}</span>
                    <ArrowRight className="h-3.5 w-3.5" />
                  </button>
                </article>
              );
            })}
          </div>
        </div>

        <div className="space-y-3 lg:col-span-5">
          <h2 className="text-sm font-semibold text-slate-100">{t.shortcutsTitle}</h2>
          <div className="space-y-4">
            <button
              type="button"
              onClick={() => onNavigate('assistant')}
              className="flex w-full items-start gap-4 rounded-xl border border-slate-700 bg-surface-2 p-5 text-left transition-colors hover:border-cyan-600"
            >
              <div className="flex h-11 w-11 shrink-0 items-center justify-center rounded-lg bg-slate-900 text-cyan-300">
                <MessageSquare className="h-5 w-5" />
              </div>
              <div className="min-w-0 flex-1">
                <p className="text-sm font-semibold text-slate-100">
                  {t.shortcutAssistantTitle}
                </p>
                <p className="mt-1 text-xs leading-relaxed text-slate-300">
                  {t.shortcutAssistantDesc}
                </p>
              </div>
              <ArrowRight className="mt-1 h-4 w-4 shrink-0 text-slate-400" />
            </button>

            <button
              type="button"
              onClick={() => onNavigate('academy')}
              className="flex w-full items-start gap-4 rounded-xl border border-slate-700 bg-surface-2 p-5 text-left transition-colors hover:border-cyan-600"
            >
              <div className="flex h-11 w-11 shrink-0 items-center justify-center rounded-lg bg-cyan-50 text-cyan-800">
                <BookOpen className="h-5 w-5" />
              </div>
              <div className="min-w-0 flex-1">
                <p className="text-sm font-semibold text-slate-100">
                  {t.shortcutAcademyTitle}
                </p>
                <p className="mt-1 text-xs leading-relaxed text-slate-300">
                  {t.shortcutAcademyDesc}
                </p>
              </div>
              <ArrowRight className="mt-1 h-4 w-4 shrink-0 text-slate-400" />
            </button>

            <button
              type="button"
              onClick={() => onNavigate('guide')}
              className="flex w-full items-start gap-4 rounded-xl border border-slate-700 bg-surface-2 p-5 text-left transition-colors hover:border-cyan-600"
            >
              <div className="flex h-11 w-11 shrink-0 items-center justify-center rounded-lg bg-amber-50 text-xl">
                <span aria-hidden="true">📖</span>
              </div>
              <div className="min-w-0 flex-1">
                <p className="text-sm font-semibold text-slate-100">
                  {lang === 'vi'
                    ? '📖 Hướng dẫn sử dụng (Cho người mới)'
                    : '📖 Beginner User Guide'}
                </p>
                <p className="mt-1 text-xs leading-relaxed text-slate-300">
                  {lang === 'vi'
                    ? 'Xem từng bước đơn giản bằng hình & emoji dành cho học sinh, cô bác lớn tuổi.'
                    : 'Easy step-by-step guide with friendly icons for students, parents, and seniors.'}
                </p>
              </div>
              <ArrowRight className="mt-1 h-4 w-4 shrink-0 text-slate-400" />
            </button>

            <button
              type="button"
              onClick={onOpenEmbedGuide}
              className="flex w-full items-start gap-4 rounded-xl border border-slate-700 bg-surface-2 p-5 text-left transition-colors hover:border-cyan-600"
            >
              <div className="flex h-11 w-11 shrink-0 items-center justify-center rounded-lg bg-slate-100 text-slate-800">
                <Link2 className="h-5 w-5" />
              </div>
              <div className="min-w-0 flex-1">
                <p className="text-sm font-semibold text-slate-100">
                  {lang === 'vi'
                    ? '🌐 Nhúng vào Website & Link chia sẻ'
                    : '🌐 Embed on Website & Shared URL'}
                </p>
                <p className="mt-1 text-xs leading-relaxed text-slate-300">
                  {lang === 'vi'
                    ? 'Mở Shared App URL hoặc lấy mã <script>, <iframe> áp dụng vào web riêng.'
                    : 'Open the public Shared App URL or copy embed snippets for your own site.'}
                </p>
              </div>
              <ArrowRight className="mt-1 h-4 w-4 shrink-0 text-slate-400" />
            </button>
          </div>
        </div>
      </section>
    </div>
  );
}

