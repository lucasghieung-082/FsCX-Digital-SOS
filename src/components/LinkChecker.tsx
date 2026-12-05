import { useEffect, useState } from 'react';
import { Link2, Loader2, SearchCheck, Eraser, ChevronDown } from 'lucide-react';
import { postJson } from '../utils/apiClient';
import type { AgeAudience, Conclusion, Language, RiskReport } from '../types/safety';
import type { ThreatLookupResult } from '../types/safety';
import { analyzeUrlStructure, buildUnifiedRiskReport } from '../utils/riskEngine';
import { isScoreMeaningful, scoreDisplayText, scoreBarWidth } from '../utils/riskDisplay';

interface Props {
  lang: Language;
  ageAudience: AgeAudience;
  onChangeAudience: (n: AgeAudience) => void;
  prefilledUrl?: { value: string; nonce: number } | string;
  onReportGenerated: (r: RiskReport, raw: string) => void;
}

const CONCLUSION_TITLE: Record<Conclusion, { vi: string; en: string }> = {
  dangerous: { vi: 'NGUY HIỂM', en: 'DANGER' },
  suspicious: { vi: 'ĐÁNG NGỜ', en: 'SUSPICIOUS' },
  no_threat_detected: { vi: 'CHƯA PHÁT HIỆN MỐI ĐE DỌA', en: 'NO THREAT DETECTED' },
  insufficient_data: { vi: 'CHƯA ĐỦ DỮ LIỆU', en: 'INSUFFICIENT DATA' },
};

const CONCLUSION_CAPTION: Record<Conclusion, { vi: string; en: string }> = {
  dangerous: { vi: 'Có dấu hiệu nguy cơ cao. Hãy nhờ người lớn đáng tin cậy kiểm tra.', en: 'High-risk signs found. Ask a trusted adult to review it.' },
  suspicious: { vi: 'Có nhiều dấu hiệu có thể liên quan đến lừa đảo.', en: 'Multiple scam-related patterns detected.' },
  no_threat_detected: { vi: 'Chưa phát hiện dấu hiệu đáng ngờ rõ ràng. Vẫn nên cẩn thận.', en: 'No clear suspicious signs found yet. Still verify before proceeding.' },
  insufficient_data: { vi: 'Không đủ dữ liệu để đưa ra kết luận.', en: 'Not enough data to reach a conclusion.' },
};

const CONCLUSION_STYLE: Record<Conclusion, {
  dot: string;
  border: string;
  bg: string;
  text: string;
  bar: string;
  score: string;
}> = {
  dangerous: {
    dot: 'bg-red-500', border: 'border-red-500/35', bg: 'bg-red-900/20',
    text: 'text-red-400', bar: 'bg-red-500', score: 'text-red-400',
  },
  suspicious: {
    dot: 'bg-amber-500', border: 'border-amber-500/35', bg: 'bg-amber-900/20',
    text: 'text-amber-400', bar: 'bg-amber-500', score: 'text-amber-400',
  },
  no_threat_detected: {
    dot: 'bg-emerald-500', border: 'border-emerald-500/30', bg: 'bg-emerald-900/15',
    text: 'text-emerald-300', bar: 'bg-emerald-500', score: 'text-emerald-300',
  },
  insufficient_data: {
    dot: 'bg-slate-500', border: 'border-slate-500/35', bg: 'bg-slate-900/30',
    text: 'text-slate-400', bar: 'bg-slate-500', score: 'text-slate-400',
  },
};

const PROVIDER_NAMES: Record<string, string> = {
  'virustotal-v3': 'VirusTotal',
  urlhaus: 'URLhaus',
  'alienvault-otx': 'AlienVault OTX',
  'threatfox-abusech': 'ThreatFox',
  'openphish-community': 'OpenPhish',
  'abuseipdb-v2': 'AbuseIPDB',
  'phishstats': 'PhishStats',
  'phishunt': 'Phishunt',
  'threatview-url': 'ThreatView URL Feed',
  'threatview-domain': 'ThreatView Domain Feed',
  'urlscan-io': 'urlscan.io',
  'phishing-database': 'Phishing.Database',
  'feodo-tracker': 'Feodo Tracker',
};

const STATUS_LABELS: Record<string, { vi: string; color: string }> = {
  match: { vi: 'PHÁT HIỆN ĐE DỌA', color: 'bg-red-500/20 text-red-400 border-red-500/30' },
  malicious: { vi: 'Phát hiện độc hại', color: 'bg-red-500/20 text-red-400 border-red-500/30' },
  suspicious: { vi: 'Đáng ngờ', color: 'bg-amber-500/20 text-amber-400 border-amber-500/30' },
  no_match: { vi: 'Không tìm thấy dữ liệu khớp', color: 'bg-slate-500/20 text-slate-400 border-slate-500/30' },
  unavailable: { vi: 'Chưa kiểm tra được', color: 'bg-slate-500/20 text-slate-400 border-slate-500/30' },
  error: { vi: 'Kiểm tra gặp lỗi', color: 'bg-slate-500/20 text-slate-400 border-slate-500/30' },
};

function friendlyProviderName(raw: string): string {
  return PROVIDER_NAMES[raw] || raw.replace(/[-_]/g, ' ').replace(/\b\w/g, (c) => c.toUpperCase());
}

function tiStatusColor(status: string): string {
  switch (status) {
    case 'match': return 'text-red-400';
    case 'no_match': return 'text-emerald-300';
    case 'insufficient_data': return 'text-amber-400';
    case 'unavailable': return 'text-slate-400';
    default: return 'text-slate-400';
  }
}

function tiStatusLabel(status: string, lang: Language): string {
  const labels: Record<string, { vi: string; en: string }> = {
    match: { vi: 'PHÁT HIỆN ĐE DỌA', en: 'THREAT DETECTED' },
    no_match: { vi: 'KHÔNG PHÁT HIỆN', en: 'NO THREAT DETECTED' },
    insufficient_data: { vi: 'CHƯA ĐỦ DỮ LIỆU', en: 'INSUFFICIENT DATA' },
    unavailable: { vi: 'CHƯA KIỂM TRA ĐƯỢC', en: 'UNAVAILABLE' },
  };
  const entry = (labels as Record<string, { vi: string; en: string }>)[status];
  return (entry ? entry[lang === 'vi' ? 'vi' : 'en'] : status);
}

function signalDisplayLabel(signal: { id: string; visualKind: string; shortTagVi: string; shortTagEn: string; evidence: string }, lang: Language): string {
  if (signal.id === 'url_brand_spoofing') {
    return lang === 'vi' ? `Tên miền khác với trang chính thức của ${signal.shortTagVi}` : `Domain differs from official site of ${signal.shortTagEn}`;
  }
  if (signal.id === 'authority_brand_impersonation') {
    return lang === 'vi' ? 'Nội dung tự xưng là tổ chức uy tín' : 'Content claims to be a trusted institution';
  }
  return signal.shortTagVi;
}

function signalDisplayExplanation(signal: { id: string; explainByAgeVi: Record<AgeAudience, string>; explainByAgeEn: Record<AgeAudience, string>; evidence: string }, lang: Language, ageAudience: AgeAudience): string {
  const full = lang === 'vi' ? signal.explainByAgeVi[ageAudience] : signal.explainByAgeEn[ageAudience];
  const firstSentence = lang === 'vi' ? full.split(/[.!?]/)[0] : full.split(/[.!?]/)[0];
  return firstSentence.trim() || full;
}

export function LinkChecker({ lang, ageAudience, onChangeAudience, prefilledUrl, onReportGenerated }: Props) {
  const [urlInput, setUrlInput] = useState(typeof prefilledUrl === 'string' ? prefilledUrl : prefilledUrl?.value || '');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [threatIntelResults, setThreatIntelResults] = useState<ThreatLookupResult[] | null>(null);
  const [report, setReport] = useState<RiskReport | null>(null);
  const [isOnline, setIsOnline] = useState(typeof navigator === 'undefined' ? true : navigator.onLine);
  const [showTechDetails, setShowTechDetails] = useState(false);

  useEffect(() => {
    const v = typeof prefilledUrl === 'string' ? prefilledUrl : prefilledUrl?.value;
    if (v) { setUrlInput(v); setError(null); setReport(null); }
  }, [prefilledUrl]);

  useEffect(() => {
    if (typeof window === 'undefined') return;
    setIsOnline(navigator.onLine);
    const onOnline = () => setIsOnline(true);
    const onOffline = () => setIsOnline(false);
    window.addEventListener('online', onOnline);
    window.addEventListener('offline', onOffline);
    return () => {
      window.removeEventListener('online', onOnline);
      window.removeEventListener('offline', onOffline);
    };
  }, []);

  const handleCheck = async (e?: React.FormEvent) => {
    if (e) e.preventDefault();
    setError(null);
    if (!urlInput.trim()) { setError(lang === 'vi' ? 'Vui lòng nhập đường link cần kiểm tra.' : 'Please enter a URL to check.'); return; }
    setLoading(true);
    try {
      const data = await postJson<{ report: RiskReport }>('/api/analyze-link', { url: urlInput.trim(), language: lang }, lang);
      setReport(data.report);
      onReportGenerated(data.report, urlInput.trim());
      try {
        const r = await fetch('/api/threat-intelligence/unified', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ kind: 'url', value: urlInput.trim() }) });
        const data2 = await r.json();
        setThreatIntelResults(data2.results || []);
      } catch {
        setThreatIntelResults([]);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : (lang === 'vi' ? 'Đã xảy ra lỗi. Vui lòng thử lại.' : 'An error occurred.'));
    } finally {
      setLoading(false);
    }
  };

  const handleLocal = () => {
    const clean = urlInput.trim();
    if (!clean) return;
    const { details, signals } = analyzeUrlStructure(clean);
    const localReport = buildUnifiedRiskReport({
      sourceType: 'link', signals,
      highlightedPhrases: [details.hostname, details.tld ? `.${details.tld}` : ''].filter(Boolean),
      explanationVi: signals.length > 0 ? 'Phát hiện đặc điểm đáng ngờ trong cấu trúc URL.' : 'Chưa thấy dấu hiệu nguy hiểm rõ ràng, nhưng không công cụ nào đảm bảo an toàn tuyệt đối.',
      explanationEn: signals.length > 0 ? 'Suspicious structural traits detected.' : 'No immediate threat traits found.',
      recommendationsVi: ['Kiểm tra kỹ tên miền gốc.', 'Không nhập mật khẩu hay OTP nếu chưa chắc chắn.'],
      recommendationsEn: ['Inspect the root domain.', 'Never enter passwords or OTPs when unsure.'],
      urlDetails: details, isDemo: false, analysisEngine: 'Local URL Engine',
    });
    setReport(localReport);
    setError(null);
    onReportGenerated(localReport, clean);
  };

  return (
    <section className="mx-auto max-w-4xl px-4 sm:px-6 lg:px-8 space-y-6">
      {/* 1. Page header */}
      <div className="space-y-3 sm:space-y-4">
        <h1 className="text-3xl font-bold tracking-tight text-white sm:text-4xl">
          Kiểm tra liên kết đáng ngờ
        </h1>
        <p className="text-sm text-slate-300 max-w-xl sm:text-base leading-relaxed">
          Phát hiện dấu hiệu phishing và liên kết nguy hiểm trước khi bạn truy cập.
        </p>
      </div>

      {/* 2. URL input card */}
      <form onSubmit={handleCheck} className="rounded-2xl border border-white/10 bg-white/5 p-5 sm:p-6 shadow-sm">
        <div className="flex flex-col sm:flex-row sm:items-start sm:justify-between gap-4">
          <div className="flex flex-col gap-2 sm:flex-none sm:w-[48%]">
            {!isOnline && (
              <span className="inline-flex items-center gap-1.5 rounded-md border border-red-500/30 bg-red-900/20 px-2.5 py-1 text-[11px] font-semibold text-red-300">
                <span className="h-2 w-2 rounded-full bg-red-500 animate-pulse" />
                Mạng ngoại tuyến — kiểm tra cục bộ
              </span>
            )}
            <label htmlFor="link-checker-input" className="block text-xs font-semibold uppercase tracking-wider text-slate-400">
              Đường link
            </label>
            <div className="relative mt-1">
              <Link2 className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-white/40" />
              <input
                id="link-checker-input"
                type="text"
                value={urlInput}
                onChange={(e) => setUrlInput(e.target.value)}
                placeholder="https://example.com"
                className="min-h-[48px] w-full rounded-xl border border-white/10 bg-white/10 pl-10 pr-4 py-3 text-sm font-mono text-slate-100 placeholder:text-slate-500 overflow-hidden whitespace-nowrap text-ellipsis focus:ring-1 focus:ring-fscx-orange focus:border-fscx-orange focus:outline-none"
              />
            </div>
            {error && (
              <p className="mt-3 rounded-md border border-red-500/30 bg-red-900/20 px-3 py-2 text-sm text-red-300">
                {error}
              </p>
            )}
          </div>
          <div className="flex flex-col sm:flex-row gap-3 w-full sm:w-auto sm:flex-none">
            <button type="submit" disabled={loading} className="inline-flex min-h-[48px] w-full sm:w-auto items-center justify-center gap-2 rounded-xl bg-fscx-orange px-6 py-3 text-sm font-semibold text-white hover:bg-fscx-orange-hover disabled:opacity-60 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-fscx-orange focus-visible:ring-offset-2">
              {loading ? <Loader2 className="h-4 w-4 animate-spin" /> : <SearchCheck className="h-4 w-4" />}
              {loading ? 'Đang kiểm tra...' : 'Kiểm tra'}
            </button>
            <button
              type="button"
              disabled={loading}
              onClick={() => { setUrlInput(''); setError(null); setReport(null); }}
              className="inline-flex min-h-[48px] w-full sm:w-auto items-center justify-center gap-2 rounded-xl border border-white/10 px-5 py-3 text-sm font-semibold text-white/90 hover:bg-white/10 disabled:opacity-60 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-white/30 focus-visible:ring-offset-2"
            >
              <Eraser className="h-4 w-4" /> Xóa
            </button>
          </div>
        </div>
        <button
          type="button"
          disabled={loading}
          onClick={handleLocal}
          className="mt-4 inline-flex w-full sm:w-auto items-center justify-center gap-2 rounded-xl border border-white/10 bg-white/5 px-4 py-2.5 text-xs font-semibold text-fscx-orange hover:bg-white/10 disabled:opacity-60"
        >
          <Eraser className="h-3.5 w-3.5" /> Kiểm tra cục bộ (offline)
        </button>
      </form>

      {/* 3 & 4. Result card + compact local indicators */}
      {report && (
        <>
          <section className="rounded-2xl border border-white/10 bg-white/5 p-5 sm:p-6 shadow-sm">
            <div className="flex flex-wrap items-center gap-2 mb-4">
              <span className={`inline-flex items-center gap-1 rounded-md px-2.5 py-1 text-[11px] font-semibold ${
                report.isDemo
                  ? 'border-amber-500/30 bg-amber-900/20 text-amber-300'
                  : 'border-slate-600/40 bg-slate-900/40 text-slate-300'
              }`}>
                {report.isDemo ? 'Ví dụ minh họa giao diện · Không phải kết quả quét thật' : 'Kết quả kiểm tra trực tiếp'}
              </span>
              {report.analysisEngine && (
                <span className="text-[11px] font-mono text-slate-500 tabular-nums">· {report.analysisEngine}</span>
              )}
              <span className="text-[11px] font-mono text-slate-500 tabular-nums">
                {new Date(report.checkedAt).toLocaleString(lang === 'vi' ? 'vi-VN' : 'en-US')}
              </span>
            </div>

            {/* Conclusion badge/title */}
            <div className="flex flex-col sm:flex-row sm:items-start sm:justify-between gap-3">
              <div className={`inline-flex items-center gap-2 rounded-lg border px-3 py-2.5 text-sm font-bold whitespace-nowrap ${CONCLUSION_STYLE[report.conclusion ?? 'insufficient_data'].border} ${CONCLUSION_STYLE[report.conclusion ?? 'insufficient_data'].bg} ${CONCLUSION_STYLE[report.conclusion ?? 'insufficient_data'].text}`}>
                <span className={`h-2.5 w-2.5 shrink-0 rounded-full ${CONCLUSION_STYLE[report.conclusion ?? 'insufficient_data'].dot}`} aria-hidden="true" />
                <span>
                  {CONCLUSION_TITLE[report.conclusion ?? 'insufficient_data'][lang === 'vi' ? 'vi' : 'en']}
                </span>
              </div>
            </div>

            {/* Risk score */}
            <div className="mt-5 sm:mt-6">
              <div className="flex items-baseline gap-1.5 mb-2">
                <span data-testid="risk-score-value" className={`text-4xl font-bold tracking-tight tabular-nums sm:text-5xl ${CONCLUSION_STYLE[report.conclusion ?? 'insufficient_data'].score}`}>
                  {scoreDisplayText(report)}
                </span>
                {isScoreMeaningful(report) && <span className="text-sm font-medium text-slate-400">/100</span>}
              </div>
              <div className="h-2.5 w-full overflow-hidden rounded-full bg-surface-2/30">
                <div
                  className={`h-full transition-all duration-300 ${CONCLUSION_STYLE[report.conclusion ?? 'insufficient_data'].bar}`}
                  style={{ width: `${scoreBarWidth(report)}%` }}
                />
              </div>
              <p className={`mt-2 text-xs ${CONCLUSION_STYLE[report.conclusion ?? 'insufficient_data'].text}`}>
                {isScoreMeaningful(report)
                  ? CONCLUSION_CAPTION[report.conclusion ?? 'insufficient_data'][lang === 'vi' ? 'vi' : 'en']
                  : (lang === 'vi'
                      ? 'Chưa đủ dữ liệu quy tắc để chấm điểm rủi ro (0 tín hiệu tĩnh). Xem độ tin cậy từ hệ thống bảo mật bên dưới.'
                      : 'Not enough rule data to score risk (0 static signals). See security confidence below.')}
              </p>
            </div>

            {/* Short explanation */}
            <div className="mt-5 sm:mt-6 rounded-lg border border-white/10 bg-white/5 p-3 sm:p-4">
              <p className="text-sm leading-relaxed text-slate-300">
                {lang === 'vi'
                  ? (report.explainByAgeVi?.[ageAudience] || report.explanationVi)
                  : (report.explainByAgeEn?.[ageAudience] || report.explanationEn)}
              </p>
            </div>

            {/* Supporting details */}
            <div className="mt-5 sm:mt-6">
              {report.breakdown.length > 0 && (
                <div className="space-y-2">
                  {report.breakdown.map((item) => (
                    <div key={item.id} className="flex items-center justify-between gap-3 rounded-lg border border-white/10 bg-white/5 px-3 py-2 text-sm">
                      <span className="text-slate-300">{lang === 'vi' ? item.labelVi : item.labelEn}</span>
                      <span className="font-mono font-semibold tabular-nums text-slate-100">+{item.points}</span>
                    </div>
                  ))}
                  <div className="mt-2 flex items-center justify-between border-t border-white/10 pt-2">
                    <span className="text-xs font-semibold uppercase tracking-wider text-slate-400">
                      {lang === 'vi' ? 'Tổng điểm quy tắc (tối đa 100)' : 'Total Rule Score (capped at 100)'}
                    </span>
                    <span className="font-mono tabular-nums text-white">{report.score}</span>
                    <span className="text-xs text-slate-400">/100</span>
                  </div>
                </div>
              )}
              {report.urlDetails && (
                <div className="mt-5 sm:mt-6 grid grid-cols-2 sm:grid-cols-4 gap-3">
                  {[
                    { label: lang === 'vi' ? 'Tên trang web gốc' : 'Root domain', value: report.urlDetails.rootDomain },
                    { label: lang === 'vi' ? 'Đuôi tên miền' : 'TLD', value: report.urlDetails.tld ? `.${report.urlDetails.tld}` : '' },
                    { label: lang === 'vi' ? 'Giao thức' : 'Protocol', value: report.urlDetails.protocol },
                    { label: lang === 'vi' ? 'Đường dẫn' : 'Path', value: report.urlDetails.path || '/' },
                  ].map((field) => (
                    <div key={field.label} className="rounded-lg border border-white/10 bg-white/5 p-3">
                      <p className="text-[10px] font-semibold uppercase tracking-wider text-slate-500">{field.label}</p>
                      <p className="mt-1 text-sm font-mono truncate text-slate-200" title={field.value}>{field.value}</p>
                    </div>
                  ))}
                </div>
              )}
            </div>

            <div className="mt-5 sm:mt-6 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
              {report.recommendationsVi.length > 0 && (
                <p className="text-sm leading-relaxed text-slate-300">
                  <span className="font-semibold text-slate-100">
                    {lang === 'vi' ? 'Làm gì tiếp theo:' : 'What next:'}
                  </span>{' '}
                  {(lang === 'vi' ? report.recommendationsVi : report.recommendationsEn).map((rec, i) => (
                    <span key={i}>{i > 0 ? ' · ' : ''}{rec}</span>
                  ))}
                </p>
              )}
            </div>
          </section>

          {/* 4. Compact local indicators */}
          {report.signals.length > 0 && (
            <section className="mt-6 rounded-2xl border border-white/10 bg-white/5 p-5 sm:p-6 shadow-sm">
              <h3 className="text-sm font-semibold uppercase tracking-wider text-white mb-4">
                Dấu hiệu FsCX phát hiện
              </h3>
              <div className="space-y-3 sm:space-y-4">
                {report.signals.map((signal) => {
                  const ageText = signalDisplayExplanation(signal, lang, ageAudience);
                  const isImpersonation =
                    signal.visualKind === 'impersonation' &&
                    (signal.id === 'url_brand_spoofing' || signal.id === 'authority_brand_impersonation');
                  const hasBrandEvidence =
                    signal.id === 'url_brand_spoofing' && signal.evidence.includes('->');
                  return (
                    <div key={signal.id} className="flex flex-col sm:flex-row sm:items-center gap-3 sm:gap-4 rounded-lg border border-white/10 bg-white/5 p-3 sm:p-4">
                      <div className="flex items-center gap-2">
                        <span
                          className={`text-xs font-bold ${isImpersonation ? 'text-red-400' : 'text-white'}`}
                        >
                          {signalDisplayLabel(signal, lang)}
                        </span>
                        <span className="text-[10px] font-mono tabular-nums text-slate-400 bg-white/10 px-2 py-0.5 rounded">
                          +{signal.points}
                        </span>
                      </div>
                      <div className="flex-1 min-w-0 mt-2 sm:mt-0 sm:ml-4">
                        <p className="text-sm text-slate-300 leading-relaxed">{ageText}</p>
                      </div>
                      {signal.evidence && (
                        <p
                          className={`mt-2 sm:mt-0 sm:ml-4 text-right sm:text-left font-mono text-xs truncate max-w-xs sm:max-w-none ${
                            hasBrandEvidence ? 'text-red-300' : 'text-slate-400'
                          }`}
                          title={signal.evidence}
                        >
                          {signal.evidence}
                        </p>
                      )}
                    </div>
                  );
                })}
              </div>
            </section>
          )}

          {/* Tóm tắt tổng hợp từ hệ thống bảo mật */}
          {report.urlDetails?.threatIntel && (
            <section className="mt-6 rounded-2xl border border-white/10 bg-white/5 p-5 sm:p-6 shadow-sm">
              <div className="flex items-center justify-between mb-4">
                <h3 className="text-sm font-semibold uppercase tracking-wider text-white">
                  Tóm tắt hệ thống bảo mật
                </h3>
              </div>
              <div className="grid grid-cols-1 sm:grid-cols-5 gap-3 mb-4">
                <div className="rounded-lg border border-white/10 bg-white/5 p-3">
                  <p className="text-[10px] font-semibold uppercase tracking-wider text-slate-500">Trạng thái tổng hợp</p>
                  <p className={`text-sm font-bold ${tiStatusColor(report.urlDetails.threatIntel.overallStatus)}`}>
                    {tiStatusLabel(report.urlDetails.threatIntel.overallStatus, lang)}
                  </p>
                </div>
                <div className="rounded-lg border border-white/10 bg-white/5 p-3">
                  <p className="text-[10px] font-semibold uppercase tracking-wider text-slate-500">Điểm tin cậy</p>
                  <p className="text-sm font-bold text-slate-100 tabular-nums">{report.urlDetails.threatIntel.confidenceScore}</p>
                </div>
                <div className="rounded-lg border border-white/10 bg-white/5 p-3">
                  <p className="text-[10px] font-semibold uppercase tracking-wider text-slate-500">Nguồn độc lập phát hiện</p>
                  <p className="text-sm font-bold text-slate-100 tabular-nums">{report.urlDetails.threatIntel.independentSourceCount}</p>
                </div>
                <div className="rounded-lg border border-white/10 bg-white/5 p-3">
                  <p className="text-[10px] font-semibold uppercase tracking-wider text-slate-500">Dấu hiệu đáng ngờ</p>
                  <p className={`text-sm font-bold text-slate-100 tabular-nums ${report.urlDetails.threatIntel.suspiciousCount > 0 ? 'text-amber-400' : 'text-slate-400'}`}>
                    {report.urlDetails.threatIntel.suspiciousCount}
                  </p>
                </div>
                <div className="rounded-lg border border-white/10 bg-white/5 p-3">
                  <p className="text-[10px] font-semibold uppercase tracking-wider text-slate-500">Chưa kiểm tra được</p>
                  <p className="text-sm font-bold text-slate-100 tabular-nums">{report.urlDetails.threatIntel.unavailableCount}</p>
                </div>
              </div>
              <p className="text-sm text-slate-300 leading-relaxed">
                {lang === 'vi' ? report.urlDetails.threatIntel.summaryVi : report.urlDetails.threatIntel.summaryEn}
              </p>
              {report.urlDetails.threatIntel.overallStatus === 'match' && (
                <p className="mt-2 text-xs text-red-300 italic">{lang === 'vi' ? 'Có ít nhất một nguồn bảo mật đáng tin cậy báo cáo mối đe dọa trực tiếp.' : 'At least one trusted security source reported a direct threat.'}</p>
              )}
              {report.urlDetails.threatIntel.overallStatus === 'insufficient_data' && report.urlDetails.threatIntel.suspiciousCount > 0 && (
                <p className="mt-2 text-xs text-amber-300 italic">{lang === 'vi' ? 'Có dấu hiệu đáng ngờ từ hệ thống bảo mật nhưng chưa có bằng chứng trực tiếp. Liên kết này vẫn có thể nguy hiểm.' : 'Indirect suspicion signals detected but no direct threat evidence. The link may still be dangerous.'}</p>
              )}
              {report.urlDetails.threatIntel.overallStatus === 'insufficient_data' && report.urlDetails.threatIntel.suspiciousCount === 0 && (
                <p className="mt-2 text-xs text-amber-300 italic">{lang === 'vi' ? 'Không đủ dữ liệu từ hệ thống bảo mật để kết luận. Điều này không đồng nghĩa với việc liên kết an toàn.' : 'Insufficient data from security systems to conclude. This does not mean the link is safe.'}</p>
              )}
            </section>
          )}

          {/* Threat intelligence providers (existing functionality, kept) */}
          {Array.isArray(threatIntelResults) && threatIntelResults.length > 0 && (
            <section className="mt-6 rounded-2xl border border-white/10 bg-white/5 p-5 sm:p-6 shadow-sm">
              <div className="flex items-center justify-between mb-4">
                <h3 className="text-sm font-semibold uppercase tracking-wider text-white">
                  Kết quả từ hệ thống bảo mật
                </h3>
                <button
                  type="button"
                  onClick={() => setShowTechDetails((v) => !v)}
                  className="inline-flex items-center gap-1 rounded-lg border border-white/10 bg-white/10 px-2.5 py-1.5 text-xs font-semibold text-slate-300 hover:bg-white/5"
                >
                  {showTechDetails ? 'Ẩn chi tiết kỹ thuật' : 'Chi tiết kỹ thuật'}
                  <ChevronDown className="h-3 w-3" />
                </button>
              </div>

              <div className="space-y-3 sm:space-y-4">
                {threatIntelResults.map((r: any, i: number) => {
                  const status = r.status || 'unknown';
                  const meta = STATUS_LABELS[status] || STATUS_LABELS.no_match;
                  const provider = friendlyProviderName(r.provider || 'unknown');
                  const reliability = r.reliability != null ? Math.round(Number(r.reliability) * 100) : null;
                  const fresh = r.feedUpdatedAt ? new Date(r.feedUpdatedAt).toLocaleDateString('vi-VN') : null;
                  return (
                    <div key={i} className="flex items-center justify-between gap-3 rounded-lg border border-white/10 bg-white/5 p-3 sm:p-4">
                      <div className="flex-1 min-w-0">
                        <div className="flex items-center gap-1.5 mb-1">
                          <span className="text-sm font-semibold text-slate-200">{provider}</span>
                          <span
                            className={`text-[10px] font-bold uppercase tracking-wider px-2 py-0.5 rounded ${meta.color}`}
                          >
                            {meta.vi}
                          </span>
                        </div>
                        {r.message && (
                          <p className="text-xs text-slate-400 truncate" title={r.message}>
                            {r.message}
                          </p>
                        )}
                        {(reliability != null || fresh) && (
                          <p className="text-[10px] text-slate-500 truncate" title={reliability != null ? `Độ tin cậy: ${reliability}%` : ''}>
                            {reliability != null ? `Độ tin cậy: ${reliability}%` : ''}{fresh ? ` · Cập nhật: ${fresh}` : ''}
                          </p>
                        )}
                      </div>
                    </div>
                  );
                })}
              </div>

              <p className="mt-4 rounded-md border border-red-500/30 bg-red-900/20 px-3 py-2 text-sm text-red-300">
                Không tìm thấy dữ liệu khớp không đồng nghĩa với việc liên kết an toàn.
              </p>

              {showTechDetails && (
                <div className="mt-4 rounded-lg border border-white/10 bg-white/5 p-4">
                  <h4 className="text-[10px] font-semibold uppercase tracking-wider text-slate-500 mb-3">
                    Dữ liệu thô từ nhà cung cấp
                  </h4>
                  <pre className="overflow-x-auto bg-white/5 rounded p-3 text-[10px] font-mono text-slate-400 break-all">
                    {JSON.stringify(threatIntelResults, null, 2)}
                  </pre>
                </div>
              )}
            </section>
          )}

          {/* Domain intelligence - RDAP, DNS, TLS */}
          {report.urlDetails?.domainIntelligence && (
            <section className="mt-6 rounded-2xl border border-white/10 bg-white/5 p-5 sm:p-6 shadow-sm">
              <div className="flex items-center justify-between mb-4">
                <h3 className="text-sm font-semibold uppercase tracking-wider text-white">
                  Thông tin tên miền (RDAP · DNS · TLS)
                </h3>
              </div>

              <div className="space-y-3 sm:space-y-4">
                {/* RDAP */}
                <div className="rounded-lg border border-white/10 bg-white/5 p-3 sm:p-4">
                  <div className="flex items-center gap-2 mb-2">
                    <span className="text-[10px] font-semibold uppercase tracking-wider text-slate-500">RDAP</span>
                    {report.urlDetails.domainIntelligence.rdap.isNewDomain && (
                      <span className={`text-[10px] font-bold uppercase tracking-wider px-2 py-0.5 rounded bg-amber-500/20 text-amber-400 border-amber-500/30`}>
                        Domain mới
                      </span>
                    )}
                  </div>
                  <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 text-sm">
                    <div>
                      <p className="text-[10px] font-semibold uppercase tracking-wider text-slate-500">Trang ký</p>
                      <p className="text-slate-300">{report.urlDetails.domainIntelligence.rdap.registered ? 'Có' : 'Không'}</p>
                    </div>
                    <div>
                      <p className="text-[10px] font-semibold uppercase tracking-wider text-slate-500">Tuổi domain</p>
                      <p className="text-slate-300 font-mono">
                        {report.urlDetails.domainIntelligence.rdap.domainAgeDays !== null
                          ? `${report.urlDetails.domainIntelligence.rdap.domainAgeDays} ngày`
                          : 'Không rõ'}
                      </p>
                    </div>
                    <div>
                      <p className="text-[10px] font-semibold uppercase tracking-wider text-slate-500">Nhà đăng ký</p>
                      <p className="text-slate-300 truncate">{report.urlDetails.domainIntelligence.rdap.registrar || 'Không rõ'}</p>
                    </div>
                    <div>
                      <p className="text-[10px] font-semibold uppercase tracking-wider text-slate-500">Ngày đăng ký</p>
                      <p className="text-slate-300 truncate">{report.urlDetails.domainIntelligence.rdap.creationDate || 'Không rõ'}</p>
                    </div>
                  </div>
                  <p className="mt-2 text-xs text-slate-400">{report.urlDetails.domainIntelligence.rdap.message}</p>
                </div>

                {/* DNS */}
                <div className="rounded-lg border border-white/10 bg-white/5 p-3 sm:p-4">
                  <div className="flex items-center gap-2 mb-2">
                    <span className="text-[10px] font-semibold uppercase tracking-wider text-slate-500">DNS</span>
                  </div>
                  <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 text-sm">
                    <div>
                      <p className="text-[10px] font-semibold uppercase tracking-wider text-slate-500">MX</p>
                      <p className={`text-slate-300 font-mono ${report.urlDetails.domainIntelligence.dns.hasMx ? 'text-emerald-300' : 'text-slate-400'}`}>
                        {report.urlDetails.domainIntelligence.dns.hasMx ? 'Có' : 'Không'}
                      </p>
                    </div>
                    <div>
                      <p className="text-[10px] font-semibold uppercase tracking-wider text-slate-500">SPF</p>
                      <p className={`text-slate-300 font-mono ${report.urlDetails.domainIntelligence.dns.hasSpf ? 'text-emerald-300' : 'text-slate-400'}`}>
                        {report.urlDetails.domainIntelligence.dns.hasSpf ? 'Có' : 'Không'}
                      </p>
                    </div>
                    <div>
                      <p className="text-[10px] font-semibold uppercase tracking-wider text-slate-500">DMARC</p>
                      <p className={`text-slate-300 font-mono ${report.urlDetails.domainIntelligence.dns.hasDmarc ? 'text-emerald-300' : 'text-slate-400'}`}>
                        {report.urlDetails.domainIntelligence.dns.hasDmarc ? 'Có' : 'Không'}
                      </p>
                    </div>
                    <div>
                      <p className="text-[10px] font-semibold uppercase tracking-wider text-slate-500">Bản ghi</p>
                      <p className="text-slate-300 font-mono">{report.urlDetails.domainIntelligence.dns.recordCount}</p>
                    </div>
                  </div>
                  <p className="mt-2 text-xs text-slate-400">{report.urlDetails.domainIntelligence.dns.message}</p>
                </div>

                {/* TLS */}
                <div className="rounded-lg border border-white/10 bg-white/5 p-3 sm:p-4">
                  <div className="flex items-center gap-2 mb-2">
                    <span className="text-[10px] font-semibold uppercase tracking-wider text-slate-500">TLS</span>
                    {report.urlDetails.domainIntelligence.tls.certificateExpired && (
                      <span className={`text-[10px] font-bold uppercase tracking-wider px-2 py-0.5 rounded bg-red-500/20 text-red-400 border-red-500/30`}>
                        Hết hạn
                      </span>
                    )}
                  </div>
                  <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 text-sm">
                    <div>
                      <p className="text-[10px] font-semibold uppercase tracking-wider text-slate-500">Có TLS</p>
                      <p className={`text-slate-300 font-mono ${report.urlDetails.domainIntelligence.tls.hasTls ? 'text-emerald-300' : 'text-slate-400'}`}>
                        {report.urlDetails.domainIntelligence.tls.hasTls ? 'Có' : 'Không'}
                      </p>
                    </div>
                    <div>
                      <p className="text-[10px] font-semibold uppercase tracking-wider text-slate-500">Chứng chỉ hợp lệ</p>
                      <p className={`text-slate-300 font-mono ${report.urlDetails.domainIntelligence.tls.certificateValid ? 'text-emerald-300' : report.urlDetails.domainIntelligence.tls.certificateValid === false ? 'text-red-400' : 'text-slate-400'}`}>
                        {report.urlDetails.domainIntelligence.tls.certificateValid === true ? 'Có' : report.urlDetails.domainIntelligence.tls.certificateValid === false ? 'Không' : 'Không rõ'}
                      </p>
                    </div>
                    <div>
                      <p className="text-[10px] font-semibold uppercase tracking-wider text-slate-500">Hết hạn trong</p>
                      <p className="text-slate-300 font-mono">
                        {report.urlDetails.domainIntelligence.tls.daysUntilExpiry !== null
                          ? `${report.urlDetails.domainIntelligence.tls.daysUntilExpiry} ngày`
                          : 'Không rõ'}
                      </p>
                    </div>
                    <div>
                      <p className="text-[10px] font-semibold uppercase tracking-wider text-slate-500">Chủ thể</p>
                      <p className="text-slate-300 truncate font-mono">{report.urlDetails.domainIntelligence.tls.subject || 'Không rõ'}</p>
                    </div>
                  </div>
                  <p className="mt-2 text-xs text-slate-400">{report.urlDetails.domainIntelligence.tls.message}</p>
                </div>

                {/* Risk signals */}
                {report.urlDetails.domainIntelligence.riskSignals.length > 0 && (
                  <div className="rounded-lg border border-white/10 bg-white/5 p-3 sm:p-4">
                    <p className="text-[10px] font-semibold uppercase tracking-wider text-slate-500 mb-2">Dấu hiệu rủi ro từ domain</p>
                    <div className="space-y-1">
                      {report.urlDetails.domainIntelligence.riskSignals.map((s, i) => (
                        <div key={i} className="flex items-center justify-between gap-3 px-2 py-1">
                          <span className="text-xs text-slate-300">{s.labelVi}</span>
                          <span className={`text-[10px] font-bold uppercase tracking-wider px-2 py-0.5 rounded ${s.severity === 'high' ? 'bg-red-500/20 text-red-400 border-red-500/30' : s.severity === 'medium' ? 'bg-amber-500/20 text-amber-400 border-amber-500/30' : 'bg-slate-500/20 text-slate-400 border-slate-500/30'}`}>
                            +{s.points}
                          </span>
                        </div>
                      ))}
                    </div>
                  </div>
                )}

                <p className="mt-2 text-xs text-slate-300 italic">{report.urlDetails.domainIntelligence.summaryVi}</p>
              </div>
            </section>
          )}
        </>
      )}
    </section>
  );
}
