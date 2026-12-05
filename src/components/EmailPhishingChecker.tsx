import { useState } from 'react';
import { Mail, SearchCheck, Eraser, ChevronDown, ShieldAlert, Info, Clock, Send, Link2 } from 'lucide-react';

const PROVIDER_NAMES: Record<string, string> = {
  'virustotal-v3': 'VirusTotal',
  urlhaus: 'URLhaus',
  'abuseipdb-v2': 'AbuseIPDB',
  'have-i-been-pwned': 'Have I Been Pwned',
};

const STATUS_LABELS: Record<string, { vi: string; color: string; dot: string }> = {
  match: { vi: 'Có dữ liệu phát hiện', color: 'bg-red-500/20 text-red-400 border-red-500/30', dot: 'bg-red-500' },
  no_match: { vi: 'Không tìm thấy dữ liệu khớp', color: 'bg-slate-500/20 text-slate-400 border-slate-500/30', dot: 'bg-slate-500' },
  unavailable: { vi: 'Chưa kiểm tra được', color: 'bg-slate-500/20 text-slate-400 border-slate-500/30', dot: 'bg-slate-500' },
  error: { vi: 'Kiểm tra gặp lỗi', color: 'bg-slate-500/20 text-slate-400 border-slate-500/30', dot: 'bg-slate-500' },
  insufficient_data: { vi: 'Chưa đủ dữ liệu', color: 'bg-amber-500/20 text-amber-400 border-amber-500/30', dot: 'bg-amber-500' },
};

const RISK_LEVELS: Record<string, { title: string; subtitle: string; dot: string; border: string; bg: string; text: string }> = {
  LEVEL_4_DANGER: {
    title: 'NGUY HIỂM CAO',
    subtitle: 'Email có dấu hiệu rủi ro nghiêm trọng. Không nên tương tác, không nhấp liên kết, không cung cấp thông tin.',
    dot: 'bg-red-500', border: 'border-red-500/35', bg: 'bg-red-900/20', text: 'text-red-400',
  },
  LEVEL_3_SUSPICIOUS: {
    title: 'CẢNH BÁO CẦN LƯU Ý',
    subtitle: 'Một hoặc nhiều nguồn bảo mật phát hiện dấu hiệu suspicious. Đây là cảnh báo cần kiểm tra thêm, không phải bằng chứng chắc chắn email độc hại.',
    dot: 'bg-amber-500', border: 'border-amber-500/35', bg: 'bg-amber-900/20', text: 'text-amber-400',
  },
  LEVEL_2_CAUTION: {
    title: 'CHƯA ĐỦ DỮ LIỆU',
    subtitle: 'Một số nguồn bảo mật chưa thể kiểm tra. Không thể kết luận về độ an toàn của email.',
    dot: 'bg-amber-500', border: 'border-amber-500/35', bg: 'bg-amber-900/20', text: 'text-amber-400',
  },
  LEVEL_1_SAFE_RELATIVE: {
    title: 'CHƯA PHÁT HIỆN MỐI ĐE DỌA',
    subtitle: 'Các nguồn bảo mật chưa ghi nhận dấu hiệu đáng ngờ. Điều này không đồng nghĩa với việc email an toàn tuyệt đối.',
    dot: 'bg-slate-500', border: 'border-slate-500/35', bg: 'bg-slate-900/20', text: 'text-slate-400',
  },
};

function friendlyProviderName(raw: string): string {
  return PROVIDER_NAMES[raw] || raw.replace(/[-_]/g, ' ').replace(/\b\w/g, (c) => c.toUpperCase());
}

interface ProviderRow {
  provider: string;
  status: string;
  message: string;
  details?: Record<string, unknown>;
}

interface EmailAnalysisResult {
  sender: string;
  recipient: string;
  subject: string;
  body: string;
  senderDomain: string;
  senderIp: string;
  urls: Array<{ url: string; [key: string]: unknown }>;
  urlResults: Array<{ url: string; results: ProviderRow[]; details?: unknown; signals?: unknown }>;
  ipResults: ProviderRow[];
  hibpResult: ProviderRow;
  authResults: {
    spf: { result: string; domain: string | null; message: string; checkedAt: string };
    dkim: { result: string; domain: string | null; selector: string | null; message: string; checkedAt: string };
    dmarc: { result: string; domain: string | null; policy: string | null; message: string; checkedAt: string };
    spoofing: {
      fromDomain: string | null;
      replyToDomain: string | null;
      returnPathDomain: string | null;
      domainsMatch: boolean;
      suspicious: boolean;
      message: string;
    };
  };
  heuristics: { signals: unknown[]; matchedPhrases: string[] };
  riskLevel: string;
  conclusion: string;
  checkedAt: string;
}

export function EmailPhishingChecker() {
  const [sender, setSender] = useState('');
  const [recipient, setRecipient] = useState('');
  const [subject, setSubject] = useState('');
  const [body, setBody] = useState('');
  const [userUrls, setUserUrls] = useState('');
  const [headers, setHeaders] = useState('');
  const [err, setErr] = useState<string | null>(null);
  const [result, setResult] = useState<EmailAnalysisResult | null>(null);
  const [loading, setLoading] = useState(false);
  const [showTechDetails, setShowTechDetails] = useState(false);

  const analyze = async () => {
    setErr(null);
    setResult(null);
    setShowTechDetails(false);

    const s = sender.trim();
    const sub = subject.trim();
    const b = body.trim();
    if (!s && !sub && !b) {
      setErr('Vui lòng nhập nội dung email cần phân tích.');
      return;
    }

    const urlList = userUrls.split(/\s+/).filter((u: string) => u.trim());

    setLoading(true);
    try {
      const res = await fetch('/api/analyze-email', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ sender: s, recipient: recipient.trim(), subject: sub, body: b, urls: urlList, headers: headers.trim() }),
      });
      if (!res.ok) throw new Error('request failed');
      const data = await res.json();
      setResult(data);
    } catch {
      setErr('Không thể kết nối đến dịch vụ phân tích email. Vui lòng thử lại sau.');
    } finally {
      setLoading(false);
    }
  };

  const reset = () => {
    setSender('');
    setRecipient('');
    setSubject('');
    setBody('');
    setUserUrls('');
    setHeaders('');
    setErr(null);
    setResult(null);
    setShowTechDetails(false);
  };

  if (!result) {
    return (
      <section className="mx-auto max-w-4xl space-y-6">
        <div>
          <h1 className="text-3xl font-bold tracking-tight text-white sm:text-4xl">Kiểm tra email lừa đảo</h1>
          <p className="mt-2 text-sm text-slate-300 max-w-xl leading-relaxed">
            Phân tích nội dung email và kiểm tra liên kết, tên miền, IP người gửi qua các nguồn Threat Intelligence.
          </p>
        </div>
        <div className="rounded-2xl border border-white/10 bg-white/5 p-5 sm:p-6 shadow-sm space-y-4">
          <div className="flex items-center gap-2 font-semibold text-slate-200">
            <Mail className="h-5 w-5 text-fscx-orange" /> Nhập thông tin email
          </div>
          <div className="space-y-3 sm:space-y-4">
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <input
                value={sender}
                onChange={(e) => setSender(e.target.value)}
                className="min-h-[48px] rounded-xl border border-white/10 bg-white/10 pl-4 pr-4 py-3 text-sm text-slate-100 placeholder:text-slate-500 focus:ring-1 focus:ring-fscx-orange focus:border-fscx-orange focus:outline-none"
                placeholder="nguoigui@example.com"
              />
              <input
                value={recipient}
                onChange={(e) => setRecipient(e.target.value)}
                className="min-h-[48px] rounded-xl border border-white/10 bg-white/10 pl-4 pr-4 py-3 text-sm text-slate-100 placeholder:text-slate-500 focus:ring-1 focus:ring-fscx-orange focus:border-fscx-orange focus:outline-none"
                placeholder="nguoinhan@example.com (tùy chọn)"
              />
            </div>
            <input
              value={subject}
              onChange={(e) => setSubject(e.target.value)}
              className="min-h-[48px] w-full rounded-xl border border-white/10 bg-white/10 pl-4 pr-4 py-3 text-sm text-slate-100 placeholder:text-slate-500 focus:ring-1 focus:ring-fscx-orange focus:border-fscx-orange focus:outline-none"
              placeholder="Tiêu đề email"
            />
            <textarea
              value={body}
              onChange={(e) => setBody(e.target.value)}
              className="w-full rounded-xl border border-white/10 bg-white/10 pl-4 pr-4 py-3 text-sm text-slate-100 placeholder:text-slate-500 focus:ring-1 focus:ring-fscx-orange focus:border-fscx-orange focus:outline-none"
              rows={5}
              placeholder="Nội dung email..."
            />
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <input
                value={userUrls}
                onChange={(e) => setUserUrls(e.target.value)}
                className="min-h-[48px] rounded-xl border border-white/10 bg-white/10 pl-4 pr-4 py-3 text-sm text-slate-100 placeholder:text-slate-500 focus:ring-1 focus:ring-fscx-orange focus:border-fscx-orange focus:outline-none"
                placeholder="https://example.com (liên kết trong email, cách nhau bởi khoảng trắng)"
              />
              <input
                value={headers}
                onChange={(e) => setHeaders(e.target.value)}
                className="min-h-[48px] rounded-xl border border-white/10 bg-white/10 pl-4 pr-4 py-3 text-sm font-mono text-slate-100 placeholder:text-slate-500 focus:ring-1 focus:ring-fscx-orange focus:border-fscx-orange focus:outline-none"
                placeholder="Raw email headers (tùy chọn, để kiểm tra SPF/DKIM/DMARC)"
              />
            </div>
            <div className="flex gap-2 sm:flex-col sm:items-start">
              <button
                onClick={analyze}
                disabled={loading}
                className="min-h-[48px] w-full sm:w-auto inline-flex items-center justify-center gap-2 rounded-xl bg-fscx-orange px-4 py-3 font-semibold text-white hover:bg-fscx-orange-hover disabled:opacity-60 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-fscx-orange focus-visible:ring-offset-2"
              >
                {loading ? <Clock className="h-4 w-4 animate-spin" /> : <SearchCheck className="h-4 w-4" />} {loading ? 'Đang phân tích...' : 'Phân tích email'}
              </button>
              <button
                onClick={reset}
                className="min-h-[48px] w-full sm:w-auto inline-flex items-center justify-center gap-2 rounded-xl border border-white/10 px-3 py-3 font-semibold text-white/90 hover:bg-white/10 disabled:opacity-60 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-white/30 focus-visible:ring-offset-2"
              >
                <Eraser className="h-4 w-4" />
              </button>
            </div>
            {err && <p className="rounded-md border border-red-500/30 bg-red-900/20 px-3 py-2 text-sm text-red-300">{err}</p>}
          </div>
        </div>
        <div className="rounded-lg border border-white/10 bg-white/5 p-4">
          <p className="text-xs text-slate-400">
            <Info className="h-3 w-3 inline mr-1" /> Nếu không cung cấp email headers, phân tích sẽ giới hạn ở nội dung và liên kết; không thể xác thực SPF/DKIM/DMARC.
          </p>
        </div>
      </section>
    );
  }

  const riskConfig = RISK_LEVELS[result?.riskLevel ?? 'LEVEL_1_SAFE_RELATIVE'] ?? RISK_LEVELS.LEVEL_1_SAFE_RELATIVE;
  const urlResults = result?.urlResults ?? [];
  const ipResults = result?.ipResults ?? [];
  const urls = result?.urls ?? [];
  const heuristics = result?.heuristics ?? { signals: [], matchedPhrases: [] };
  const hibpResult = result?.hibpResult ?? { provider: 'have-i-been-pwned', status: 'unavailable', message: 'Chưa kiểm tra được.' };
  const authResults = result?.authResults ?? {
    spf: { result: null, domain: null, message: 'Chưa kiểm tra được.', checkedAt: '' },
    dkim: { result: null, domain: null, selector: null, message: 'Chưa kiểm tra được.', checkedAt: '' },
    dmarc: { result: null, domain: null, policy: null, message: 'Chưa kiểm tra được.', checkedAt: '' },
    spoofing: { fromDomain: null, replyToDomain: null, returnPathDomain: null, domainsMatch: false, suspicious: false, message: 'Chưa kiểm tra được.' },
  };

  const hasMatch = urlResults.some(u => u.results?.some(r => r.status === 'match')) || ipResults.some(r => r.status === 'match');
  const hasUnavailable = urlResults.some(u => u.results?.some(r => r.status === 'unavailable')) ||
    ipResults.some(r => r.status === 'unavailable') ||
    hibpResult.status === 'unavailable';

  return (
    <section className="mx-auto max-w-4xl space-y-6">
      <div>
        <h1 className="text-3xl font-bold tracking-tight text-white sm:text-4xl">Kiểm tra email lừa đảo</h1>
        <p className="mt-2 text-sm text-slate-300 max-w-xl leading-relaxed">
          Phân tích nội dung email và kiểm tra liên kết, tên miền, IP người gửi qua các nguồn Threat Intelligence.
        </p>
      </div>

      {/* Input card */}
      <div className="rounded-2xl border border-white/10 bg-white/5 p-5 sm:p-6 shadow-sm space-y-4">
        <div className="flex items-center gap-2 font-semibold text-slate-200">
          <Mail className="h-5 w-5 text-fscx-orange" /> Nhập thông tin email
        </div>
        <div className="space-y-3 sm:space-y-4">
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <input
              value={sender}
              onChange={(e) => setSender(e.target.value)}
              className="min-h-[48px] rounded-xl border border-white/10 bg-white/10 pl-4 pr-4 py-3 text-sm text-slate-100 placeholder:text-slate-500 focus:ring-1 focus:ring-fscx-orange focus:border-fscx-orange focus:outline-none"
              placeholder="nguoigui@example.com"
            />
            <input
              value={recipient}
              onChange={(e) => setRecipient(e.target.value)}
              className="min-h-[48px] rounded-xl border border-white/10 bg-white/10 pl-4 pr-4 py-3 text-sm text-slate-100 placeholder:text-slate-500 focus:ring-1 focus:ring-fscx-orange focus:border-fscx-orange focus:outline-none"
              placeholder="nguoinhan@example.com (tùy chọn)"
            />
          </div>
          <input
            value={subject}
            onChange={(e) => setSubject(e.target.value)}
            className="min-h-[48px] w-full rounded-xl border border-white/10 bg-white/10 pl-4 pr-4 py-3 text-sm text-slate-100 placeholder:text-slate-500 focus:ring-1 focus:ring-fscx-orange focus:border-fscx-orange focus:outline-none"
            placeholder="Tiêu đề email"
          />
          <textarea
            value={body}
            onChange={(e) => setBody(e.target.value)}
            className="w-full rounded-xl border border-white/10 bg-white/10 pl-4 pr-4 py-3 text-sm text-slate-100 placeholder:text-slate-500 focus:ring-1 focus:ring-fscx-orange focus:border-fscx-orange focus:outline-none"
            rows={5}
            placeholder="Nội dung email..."
          />
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <input
              value={userUrls}
              onChange={(e) => setUserUrls(e.target.value)}
              className="min-h-[48px] rounded-xl border border-white/10 bg-white/10 pl-4 pr-4 py-3 text-sm text-slate-100 placeholder:text-slate-500 focus:ring-1 focus:ring-fscx-orange focus:border-fscx-orange focus:outline-none"
              placeholder="https://example.com (liên kết trong email, cách nhau bởi khoảng trắng)"
            />
            <input
              value={headers}
              onChange={(e) => setHeaders(e.target.value)}
              className="min-h-[48px] rounded-xl border border-white/10 bg-white/10 pl-4 pr-4 py-3 text-sm font-mono text-slate-100 placeholder:text-slate-500 focus:ring-1 focus:ring-fscx-orange focus:border-fscx-orange focus:outline-none"
              placeholder="Raw email headers (tùy chọn, để kiểm tra SPF/DKIM/DMARC)"
            />
          </div>
          <div className="flex gap-2 sm:flex-col sm:items-start">
            <button
              onClick={analyze}
              disabled={loading}
              className="min-h-[48px] w-full sm:w-auto inline-flex items-center justify-center gap-2 rounded-xl bg-fscx-orange px-4 py-3 font-semibold text-white hover:bg-fscx-orange-hover disabled:opacity-60 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-fscx-orange focus-visible:ring-offset-2"
            >
              {loading ? <Clock className="h-4 w-4 animate-spin" /> : <SearchCheck className="h-4 w-4" />} {loading ? 'Đang phân tích...' : 'Phân tích email'}
            </button>
            <button
              onClick={reset}
              className="min-h-[48px] w-full sm:w-auto inline-flex items-center justify-center gap-2 rounded-xl border border-white/10 px-3 py-3 font-semibold text-white/90 hover:bg-white/10 disabled:opacity-60 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-white/30 focus-visible:ring-offset-2"
            >
              <Eraser className="h-4 w-4" />
            </button>
          </div>
          {err && <p className="rounded-md border border-red-500/30 bg-red-900/20 px-3 py-2 text-sm text-red-300">{err}</p>}
        </div>
      </div>

      {/* Results */}
      {result && (
        <>
          {/* Summary card - prominent */}
          <section className="rounded-2xl border border-white/10 bg-white/5 p-5 sm:p-6 shadow-sm">
            <div className="flex flex-wrap items-center gap-2 mb-4">
              <span className={`inline-flex items-center gap-1 rounded-md px-2.5 py-1 text-[11px] font-semibold border-slate-600/40 bg-slate-900/40 text-slate-300`}>
                {result?.senderDomain ? `Tên miền: ${result.senderDomain}` : 'Không có tên miền'}
              </span>
              <span className="text-[11px] font-mono text-slate-500 tabular-nums">{result?.senderIp || 'Không có IP'}</span>
              <span className={`inline-flex items-center gap-1 rounded-md px-2.5 py-1 text-[11px] font-semibold border-slate-600/40 bg-slate-900/40 text-slate-300`}>
                {urls.length} liên kết
              </span>
            </div>

            {/* Risk conclusion - most prominent */}
            <div className={`flex items-center gap-3 rounded-lg border px-3 py-3 text-sm font-bold whitespace-nowrap ${riskConfig.border} ${riskConfig.bg} ${riskConfig.text}`}>
              <span className={`h-2.5 w-2.5 shrink-0 rounded-full ${riskConfig.dot}`} aria-hidden="true" />
              <span className="text-sm">{riskConfig.title}</span>
            </div>

            <p className={`mt-3 text-sm leading-relaxed text-slate-300`}>{riskConfig.subtitle}</p>

            {/* Auth results */}
            <div className="mt-5 sm:mt-6 rounded-lg border border-white/10 bg-white/5 p-3 sm:p-4">
                <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-400 mb-3">Xác thực email người gửi</h3>
                <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                  <div className="flex flex-col gap-1 p-2 rounded bg-white/5">
                    <span className="text-xs text-slate-400">SPF</span>
                    <span className={`text-xs font-bold ${authResults.spf.result === 'pass' ? 'text-emerald-400' : authResults.spf.result === 'fail' || authResults.spf.result === 'softfail' ? 'text-red-400' : authResults.spf.result === 'unavailable' ? 'text-amber-400' : 'text-slate-400'}`}>
                      {authResults.spf.result || 'Không có thông tin'}
                    </span>
                    <p className="text-[10px] text-slate-500">{authResults.spf.domain || 'Không có domain'}</p>
                  </div>
                  <div className="flex flex-col gap-1 p-2 rounded bg-white/5">
                    <span className="text-xs text-slate-400">DKIM</span>
                    <span className={`text-xs font-bold ${authResults.dkim.result === 'pass' ? 'text-emerald-400' : authResults.dkim.result === 'fail' ? 'text-red-400' : authResults.dkim.result === 'unavailable' ? 'text-amber-400' : 'text-slate-400'}`}>
                      {authResults.dkim.result || 'Không có thông tin'}
                    </span>
                    <p className="text-[10px] text-slate-500">{authResults.dkim.selector ? `Selector: ${authResults.dkim.selector}` : 'Không có selector'}</p>
                  </div>
                  <div className="flex flex-col gap-1 p-2 rounded bg-white/5">
                    <span className="text-xs text-slate-400">DMARC</span>
                    <span className={`text-xs font-bold ${authResults.dmarc.result === 'pass' ? 'text-emerald-400' : authResults.dmarc.result === 'fail' ? 'text-red-400' : authResults.dmarc.result === 'unavailable' ? 'text-amber-400' : 'text-slate-400'}`}>
                      {authResults.dmarc.result || 'Không có thông tin'}
                    </span>
                    <p className="text-[10px] text-slate-500">{authResults.dmarc.policy ? `Policy: ${authResults.dmarc.policy}` : 'Không có policy'}</p>
                  </div>
                </div>
                {authResults.spoofing.suspicious && (
                  <div className="mt-2 rounded-lg border border-red-500/30 bg-red-900/20 p-2">
                    <p className="text-xs text-red-400">
                      <ShieldAlert className="h-3 w-3 inline mr-1" /> {authResults.spoofing.message}
                    </p>
                  </div>
                )}
                {!authResults.spoofing.suspicious && authResults.spoofing.message && (
                  <div className="mt-2 rounded-lg border border-slate-500/30 bg-slate-900/20 p-2">
                    <p className="text-xs text-slate-400">{authResults.spoofing.message}</p>
                  </div>
                )}
              </div>

            {/* Analyzed URLs */}
            {urls.length > 0 && (
              <div className="mt-5 sm:mt-6">
                <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-400 mb-3">Liên kết đã phân tích</h3>
                <div className="space-y-2 sm:space-y-3">
                  {urls.map((u, i) => {
                    const urlResult = urlResults.find(ur => ur.url === u.url);
                    const providerResults = urlResult?.results || [];
                    const hasUrlMatch = providerResults.some(r => r.status === 'match');
                    const hasUrlUnavailable = providerResults.some(r => r.status === 'unavailable');
                    return (
                      <div key={i} className="flex items-center justify-between gap-3 rounded-lg border border-white/10 bg-white/5 p-3 sm:p-4">
                        <div className="flex-1 min-w-0">
                          <div className="flex items-center gap-1.5 mb-1">
                            <span className="text-sm font-semibold text-slate-200 truncate" title={u.url}>{u.url}</span>
                            {hasUrlMatch && <span className="text-[10px] font-bold text-red-400">PHÁT HIỆN</span>}
                          </div>
                          <div className="flex gap-2 sm:gap-3">
                            {providerResults.map((r, j) => {
                              const meta = STATUS_LABELS[r.status] || STATUS_LABELS.no_match;
                              return (
                                <span key={j} className={`text-[10px] font-bold uppercase tracking-wider px-2 py-0.5 rounded ${meta.color}`} title={`${friendlyProviderName(r.provider)}: ${r.message}`}>
                                  {meta.vi}
                                </span>
                              );
                            })}
                          </div>
                        </div>
                      </div>
                    );
                  })}
                </div>
              </div>
            )}

            {/* Suspicious patterns */}
            {heuristics.matchedPhrases.length > 0 && (
              <div className="mt-5 sm:mt-6 rounded-lg border border-white/10 bg-white/5 p-3 sm:p-4">
                <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-400 mb-3">Dấu hiệu đáng chú ý trong nội dung</h3>
                <div className="space-y-2 sm:space-y-3">
                  {heuristics.matchedPhrases.map((phrase, i) => (
                    <div key={i} className="flex items-start gap-2 p-2 rounded bg-white/5">
                      <ShieldAlert className="h-3.5 w-3.5 text-amber-400 mt-0.5 shrink-0" />
                      <p className="text-sm text-slate-300 leading-relaxed" title={phrase}>{phrase}</p>
                    </div>
                  ))}
                </div>
              </div>
            )}

            {/* Disclaimer */}
            <p className="mt-5 sm:mt-6 rounded-md border border-red-500/30 bg-red-900/20 px-3 py-2 text-sm text-red-300">
              Không tìm thấy dữ liệu khớp không đồng nghĩa với việc email an toàn tuyệt đối.
            </p>

            {/* Expandable tech details */}
            <div className="mt-5 sm:mt-6">
              <button
                type="button"
                onClick={() => setShowTechDetails((v) => !v)}
                className="inline-flex items-center gap-1 rounded-lg border border-white/10 bg-white/10 px-2.5 py-1.5 text-xs font-semibold text-slate-300 hover:bg-white/5"
              >
                {showTechDetails ? 'Ẩn chi tiết kỹ thuật' : 'Chi tiết kỹ thuật'}
                <ChevronDown className="h-3 w-3" />
              </button>
              {showTechDetails && (
                <div className="mt-3 rounded-lg border border-white/10 bg-white/5 p-4">
                  <h4 className="text-[10px] font-semibold uppercase tracking-wider text-slate-500 mb-3">Dữ liệu thô từ nhà cung cấp</h4>
                  <pre className="overflow-x-auto bg-white/5 rounded p-3 text-[10px] font-mono text-slate-400 break-all">
                    {JSON.stringify({ urlResults, ipResults, hibpResult }, null, 2)}
                  </pre>
                </div>
              )}
            </div>

            {/* Recommended actions */}
            <div className="mt-5 sm:mt-6 rounded-lg border border-white/10 bg-white/5 p-3 sm:p-4">
              <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-400 mb-3">Khuyến nghị hành động</h3>
              <ul className="space-y-2 sm:space-y-3 text-sm text-slate-300 leading-relaxed list-disc list-inside">
                <li>Không nhấp vào bất kỳ liên kết nào trong email nếu không chắc chắn về nguồn gốc.</li>
                <li>Không cung cấp mật khẩu, mã OTP, số thẻ tín dụng hoặc thông tin cá nhân qua email.</li>
                <li>Kiểm tra kỹ địa chỉ email người gửi - kẻ lừa đảo thường dùng tên miền giống nhưng khác một vài ký tự.</li>
                {authResults.spf.result !== 'pass' && <li>SPF chưa vượt - email có thể không được phép gửi từ tên miền này.</li>}
                {authResults.dmarc.result !== 'pass' && <li>DMARC chưa vượt - email có bị giả mạo tên miền người gửi.</li>}
                {hasUnavailable && <li>Một số nguồn bảo mật chưa thể kiểm tra - hãy cẩn thận trước khi tương tác.</li>}
                {hasMatch && <li>Có nguồn bảo mật phát hiện dấu hiệu suspicious - hãy liên hệ bộ phận bảo mật hoặc người lớn đáng tin cậy để kiểm tra thêm.</li>}
                <li>Khi sospech, hãy xóa email và không trả lời lại.</li>
              </ul>
            </div>
          </section>
        </>
      )}
    </section>
  );
}
