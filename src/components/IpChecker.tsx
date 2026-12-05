import { useState } from 'react';
import { parseIpAddress } from '../utils/ipAddress';
import { Globe, SearchCheck, Eraser, ChevronDown, ShieldAlert, Info, Clock } from 'lucide-react';

const PROVIDER_NAMES: Record<string, string> = {
  'virustotal-v3': 'VirusTotal',
  'abuseipdb-v2': 'AbuseIPDB',
  'alienvault-otx': 'AlienVault OTX',
};

const STATUS_LABELS: Record<string, { vi: string; color: string; dot: string }> = {
  match: { vi: 'Có phát hiện', color: 'bg-red-500/20 text-red-400 border-red-500/30', dot: 'bg-red-500' },
  malicious: { vi: 'Có phát hiện', color: 'bg-red-500/20 text-red-400 border-red-500/30', dot: 'bg-red-500' },
  no_match: { vi: 'Không có phát hiện', color: 'bg-slate-500/20 text-slate-400 border-slate-500/30', dot: 'bg-slate-500' },
  unavailable: { vi: 'Chưa kiểm tra được', color: 'bg-amber-500/20 text-amber-400 border-amber-500/30', dot: 'bg-amber-500' },
  error: { vi: 'Kiểm tra gặp lỗi', color: 'bg-amber-500/20 text-amber-400 border-amber-500/30', dot: 'bg-amber-500' },
  inconclusive: { vi: 'Thiếu dữ liệu', color: 'bg-amber-500/20 text-amber-400 border-amber-500/30', dot: 'bg-amber-500' },
  suspicious: { vi: 'Tín hiệu gián tiếp', color: 'bg-amber-500/20 text-amber-400 border-amber-500/30', dot: 'bg-amber-500' },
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

interface ConclusionConfig {
  title: string;
  subtitle: string;
  level: 'danger' | 'warning' | 'info';
  dot: string;
  border: string;
  bg: string;
  text: string;
}

const CONCLUSION_CONFIG: Record<string, ConclusionConfig> = {
  warning_match: {
    title: 'CÓ DẤU HIỆU CẦN LƯU Ý',
    subtitle: 'Một hoặc nhiều nguồn bảo mật phát hiện dấu hiệu trên địa chỉ IP này. Đây là cảnh báo cần kiểm tra thêm, không phải bằng chứng chắc chắn IP độc hại.',
    level: 'warning',
    dot: 'bg-amber-500', border: 'border-amber-500/35', bg: 'bg-amber-900/20', text: 'text-amber-400',
  },
  no_match: {
    title: 'KHÔNG TÌM THẤY DỮ LIỆU KHỚP',
    subtitle: 'Các nguồn bảo mật chưa ghi nhận dấu hiệu đáng ngờ. Điều này không đồng nghĩa với việc địa chỉ IP an toàn.',
    level: 'info',
    dot: 'bg-slate-500', border: 'border-slate-500/35', bg: 'bg-slate-900/20', text: 'text-slate-400',
  },
  indirect_match: {
    title: 'CÓ TÍN HIỆU CẦN XÁC MINH',
    subtitle: 'Một nguồn có tín hiệu reputation gián tiếp. Đây chưa phải xác nhận IP độc hại; hãy xem điểm số, số báo cáo và thời điểm dữ liệu.',
    level: 'warning',
    dot: 'bg-amber-500', border: 'border-amber-500/35', bg: 'bg-amber-900/20', text: 'text-amber-400',
  },
  insufficient: {
    title: 'CHƯA ĐỦ DỮ LIỆU',
    subtitle: 'Một số nguồn bảo mật chưa thể kiểm tra. Không thể kết luận về độ an toàn của địa chỉ IP.',
    level: 'warning',
    dot: 'bg-amber-500', border: 'border-amber-500/35', bg: 'bg-amber-900/20', text: 'text-amber-400',
  },
};

function determineConclusion(results: ProviderRow[]): ConclusionConfig {
  const hasMatch = results.some((r) => r.status === 'match' || r.status === 'malicious');
  const hasUnavailable = results.some((r) => r.status === 'unavailable' || r.status === 'error');
  const hasIndirect = results.some((r) => r.status === 'suspicious');
  const allNoMatch = results.length > 0 && results.every((r) => r.status === 'no_match');

  if (hasMatch) return CONCLUSION_CONFIG.warning_match;
  if (hasIndirect) return CONCLUSION_CONFIG.indirect_match;
  if (allNoMatch && !hasUnavailable) return CONCLUSION_CONFIG.no_match;
  return CONCLUSION_CONFIG.insufficient;
}

export function IpChecker() {
  const [ip, setIp] = useState('');
  const [err, setErr] = useState<string | null>(null);
  const [result, setResult] = useState<{ ip: string; type: string; class: string } | null>(null);
  const [providers, setProviders] = useState<ProviderRow[]>([]);
  const [loading, setLoading] = useState(false);
  const [showTechDetails, setShowTechDetails] = useState(false);

  const analyze = async () => {
    setErr(null);
    setResult(null);
    setProviders([]);
    setShowTechDetails(false);
    const v = ip.trim();
    if (!v) { setErr('Vui lòng nhập địa chỉ IP.'); return; }
    const parsedIp = parseIpAddress(v);
    if (!parsedIp) { setErr('Địa chỉ IPv4/IPv6 không hợp lệ. Vui lòng kiểm tra lại định dạng.'); return; }
    setIp(parsedIp.normalized);
    setResult({ ip: parsedIp.normalized, type: parsedIp.version === 6 ? 'IPv6' : 'IPv4', class: parsedIp.classification });
    setLoading(true);
    try {
      const res = await fetch('/api/threat-intelligence/unified', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ kind: 'ip', value: parsedIp.normalized }) });
      if (!res.ok) throw new Error('request failed');
      const data = await res.json();
      const results = Array.isArray(data.results) ? data.results : [];
      setProviders(results);
    } catch {
      setErr('Không thể kết nối đến dịch vụ kiểm tra IP. Vui lòng thử lại sau.');
    } finally {
      setLoading(false);
    }
  };

  const reset = () => {
    setIp('');
    setErr(null);
    setResult(null);
    setProviders([]);
    setShowTechDetails(false);
  };

  if (!result && !providers.length) {
    return (
      <section className="mx-auto max-w-3xl space-y-6">
        <div>
          <h1 className="text-3xl font-bold tracking-tight text-white sm:text-4xl">Kiểm tra địa chỉ IP</h1>
          <p className="mt-2 text-sm text-slate-300 max-w-xl leading-relaxed">
            Tra cứu thông tin bảo mật và phân loại địa chỉ IPv4 hoặc IPv6.
          </p>
        </div>
        <div className="rounded-2xl border border-white/10 bg-white/5 p-5 sm:p-6 shadow-sm space-y-4">
          <div className="flex items-center gap-2 font-semibold text-slate-200">
            <Globe className="h-5 w-5 text-fscx-orange" /> Nhập IPv4 hoặc IPv6
          </div>
          <div className="flex gap-2 sm:flex-col sm:items-start">
            <input value={ip} onChange={(e) => setIp(e.target.value)} className="min-h-[48px] w-full rounded-xl border border-white/10 bg-white/10 pl-4 pr-4 py-3 text-sm font-mono text-slate-100 placeholder:text-slate-500 focus:ring-1 focus:ring-fscx-orange focus:border-fscx-orange focus:outline-none" placeholder="192.168.1.1 hoặc 2001:db8::1" />
            <div className="flex gap-2 w-full sm:w-auto sm:flex-none">
              <button onClick={analyze} disabled={loading} className="min-h-[48px] w-full sm:w-auto inline-flex items-center justify-center gap-2 rounded-xl bg-fscx-orange px-4 py-3 font-semibold text-white hover:bg-fscx-orange-hover disabled:opacity-60 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-fscx-orange focus-visible:ring-offset-2">
                {loading ? <Globe className="h-4 w-4 animate-spin" /> : <SearchCheck className="h-4 w-4" />} {loading ? 'Đang kiểm tra...' : 'Kiểm tra'}
              </button>
              <button onClick={reset} className="min-h-[48px] w-full sm:w-auto inline-flex items-center justify-center gap-2 rounded-xl border border-white/10 px-3 py-3 font-semibold text-white/90 hover:bg-white/10 disabled:opacity-60 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-white/30 focus-visible:ring-offset-2">
                <Eraser className="h-4 w-4" />
              </button>
            </div>
          </div>
          {err && <p className="rounded-md border border-red-500/30 bg-red-900/20 px-3 py-2 text-sm text-red-300">{err}</p>}
        </div>
      </section>
    );
  }

  const conclusion = determineConclusion(providers);
  const hasMatch = providers.some((r) => r.status === 'match' || r.status === 'malicious');
  const hasUnavailable = providers.some((r) => r.status === 'unavailable' || r.status === 'error');

  return (
    <section className="mx-auto max-w-3xl space-y-6">
      <div>
        <h1 className="text-3xl font-bold tracking-tight text-white sm:text-4xl">Kiểm tra địa chỉ IP</h1>
        <p className="mt-2 text-sm text-slate-300 max-w-xl leading-relaxed">
          Tra cứu thông tin bảo mật và phân loại địa chỉ IPv4 hoặc IPv6.
        </p>
      </div>

      {/* Input card */}
      <div className="rounded-2xl border border-white/10 bg-white/5 p-5 sm:p-6 shadow-sm space-y-4">
        <div className="flex items-center gap-2 font-semibold text-slate-200">
          <Globe className="h-5 w-5 text-fscx-orange" /> Nhập IPv4 hoặc IPv6
        </div>
        <div className="flex gap-2 sm:flex-col sm:items-start">
          <input value={ip} onChange={(e) => setIp(e.target.value)} className="min-h-[48px] w-full rounded-xl border border-white/10 bg-white/10 pl-4 pr-4 py-3 text-sm font-mono text-slate-100 placeholder:text-slate-500 focus:ring-1 focus:ring-fscx-orange focus:border-fscx-orange focus:outline-none" placeholder="192.168.1.1 hoặc 2001:db8::1" />
          <div className="flex gap-2 w-full sm:w-auto sm:flex-none">
            <button onClick={analyze} disabled={loading} className="min-h-[48px] w-full sm:w-auto inline-flex items-center justify-center gap-2 rounded-xl bg-fscx-orange px-4 py-3 font-semibold text-white hover:bg-fscx-orange-hover disabled:opacity-60 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-fscx-orange focus-visible:ring-offset-2">
              {loading ? <Globe className="h-4 w-4 animate-spin" /> : <SearchCheck className="h-4 w-4" />} {loading ? 'Đang kiểm tra...' : 'Kiểm tra'}
            </button>
            <button onClick={reset} className="min-h-[48px] w-full sm:w-auto inline-flex items-center justify-center gap-2 rounded-xl border border-white/10 px-3 py-3 font-semibold text-white/90 hover:bg-white/10 disabled:opacity-60 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-white/30 focus-visible:ring-offset-2">
              <Eraser className="h-4 w-4" />
            </button>
          </div>
        </div>
        {err && <p className="rounded-md border border-red-500/30 bg-red-900/20 px-3 py-2 text-sm text-red-300">{err}</p>}
      </div>

      {/* Results */}
      {result && (
        <>
          {/* Summary card - prominent */}
          <section className="rounded-2xl border border-white/10 bg-white/5 p-5 sm:p-6 shadow-sm">
            <div className="flex flex-wrap items-center gap-2 mb-4">
              <span className={`inline-flex items-center gap-1 rounded-md px-2.5 py-1 text-[11px] font-semibold border-slate-600/40 bg-slate-900/40 text-slate-300`}>
                {result.type} · {result.class}
              </span>
              <span className="text-[11px] font-mono text-slate-500 tabular-nums">{result.ip}</span>
            </div>

            {/* Conclusion - most prominent */}
            <div className={`flex items-center gap-3 rounded-lg border px-3 py-3 text-sm font-bold whitespace-nowrap ${conclusion.border} ${conclusion.bg} ${conclusion.text}`}>
              <span className={`h-2.5 w-2.5 shrink-0 rounded-full ${conclusion.dot}`} aria-hidden="true" />
              <span className="text-sm">{conclusion.title}</span>
            </div>

            <p className={`mt-3 text-sm leading-relaxed text-slate-300 ${conclusion.level === 'info' ? 'text-slate-300' : 'text-slate-200'}`}>
              {conclusion.subtitle}
            </p>

            {/* Tóm tắt trạng thái từng nguồn */}
            {providers.length > 0 && (
              <div className="mt-4 sm:mt-5 flex flex-col sm:flex-row sm:items-center gap-3 rounded-lg border border-white/10 bg-white/5 p-3 sm:p-4">
                <span className="text-[10px] font-semibold uppercase tracking-wider text-slate-500">Tóm tắt nguồn:</span>
                {providers.filter((r) => r.status === 'match' || r.status === 'malicious').length > 0 && (
                  <span className={`inline-flex items-center gap-1 rounded-md px-2 py-0.5 text-[10px] font-bold border-red-500/30 bg-red-900/20 text-red-300`}>
                    <span className="h-1.5 w-1.5 rounded-full bg-red-400" aria-hidden="true" />
                    {providers.filter((r) => r.status === 'match' || r.status === 'malicious').length} nguồn phát hiện
                  </span>
                )}
                {providers.filter((r) => r.status === 'no_match').length > 0 && (
                  <span className={`inline-flex items-center gap-1 rounded-md px-2 py-0.5 text-[10px] font-bold border-slate-500/30 bg-slate-900/20 text-slate-300`}>
                    <span className="h-1.5 w-1.5 rounded-full bg-slate-400" aria-hidden="true" />
                    {providers.filter((r) => r.status === 'no_match').length} nguồn không phát hiện
                  </span>
                )}
                {(providers.filter((r) => r.status === 'unavailable' || r.status === 'error').length > 0) && (
                  <span className={`inline-flex items-center gap-1 rounded-md px-2 py-0.5 text-[10px] font-bold border-amber-500/30 bg-amber-900/20 text-amber-300`}>
                    <span className="h-1.5 w-1.5 rounded-full bg-amber-400" aria-hidden="true" />
                    {providers.filter((r) => r.status === 'unavailable' || r.status === 'error').length} nguồn chưa kiểm tra được
                  </span>
                )}
              </div>
            )}

            {/* Provider list */}
            {providers.length > 0 && (
              <div className="mt-5 sm:mt-6">
                <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-400 mb-3">Nguồn Threat Intelligence</h3>
                <div className="space-y-2 sm:space-y-3">
                  {providers.map((r, i) => {
                    const meta = STATUS_LABELS[r.status] || STATUS_LABELS.no_match;
                    return (
                      <div key={i} className="flex items-center justify-between gap-3 rounded-lg border border-white/10 bg-white/5 p-3 sm:p-4">
                        <div className="flex-1 min-w-0">
                          <div className="flex items-center gap-1.5">
                            <span className="text-sm font-semibold text-slate-200">{friendlyProviderName(r.provider)}</span>
                            <span className={`text-[10px] font-bold uppercase tracking-wider px-2 py-0.5 rounded ${meta.color}`}>
                              {meta.vi}
                            </span>
                          </div>
                          <p className="mt-1 text-xs text-slate-400 truncate max-w-xs sm:max-w-none" title={r.message}>{r.message}</p>
                        </div>
                      </div>
                    );
                  })}
                </div>
              </div>
            )}

            {/* Disclaimer */}
            <p className="mt-5 sm:mt-6 rounded-md border border-red-500/30 bg-red-900/20 px-3 py-2 text-sm text-red-300">
              Không tìm thấy dữ liệu khớp không đồng nghĩa với việc địa chỉ IP an toàn.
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
                    {JSON.stringify(providers, null, 2)}
                  </pre>
                </div>
              )}
            </div>
          </section>
        </>
      )}
    </section>
  );
}
