import { useRef, useState } from 'react';
import { Eraser, QrCode, Upload, Loader2, ShieldAlert, Info, Link2, Mail, Smartphone, Wifi, CreditCard } from 'lucide-react';
import jsQR from 'jsqr';
import { postJson } from '../utils/apiClient';
import { analyzeUrlStructure, evaluateMessageHeuristics, buildUnifiedRiskReport } from '../utils/riskEngine';
import type { RiskReport } from '../types/safety';

type QrDataType = 'url' | 'email' | 'tel' | 'wifi' | 'payment' | 'text' | 'unknown';

interface WifiInfo {
  ssid: string;
  security: 'WPA' | 'WEP' | 'nopass' | 'unknown';
  password: string | null;
  hidden: boolean;
}

interface PaymentInfo {
  type: string;
  raw: string;
}

function classifyQrData(value: string): QrDataType {
  const v = value.trim();
  if (/^https?:\/\//i.test(v)) return 'url';
  if (/^mailto:/i.test(v)) return 'email';
  if (/^tel:/i.test(v)) return 'tel';
  if (/^WIFI:/i.test(v)) return 'wifi';
  if (/^(WIFI|SMEMCOMAT|BITCOIN|ethereum|paypal|upi|venmo|cashapp):/i.test(v)) return 'payment';
  if (/^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$/.test(v)) return 'email';
  if (/^\+?[\d\s\-()]{7,}$/.test(v)) return 'tel';
  return 'text';
}

function dataTypeLabel(type: QrDataType): string {
  const labels: Record<QrDataType, string> = {
    url: 'Đường dẫn URL',
    email: 'Địa chỉ email',
    tel: 'Số điện thoại',
    wifi: 'Kết nối Wi-Fi',
    payment: 'Dữ liệu thanh toán',
    text: 'Văn bản',
    unknown: 'Nội dung khác',
  };
  return labels[type];
}

function parseWifi(value: string): WifiInfo | null {
  const m = value.match(/^WIFI:T:([^;]*);S:([^;]*);P:([^;]*);(H:true;)?.*;;$/i);
  if (!m) return null;
  const securityRaw = (m[1] || '').toLowerCase();
  let security: WifiInfo['security'] = 'unknown';
  if (securityRaw === 'wpa') security = 'WPA';
  else if (securityRaw === 'wep') security = 'WEP';
  else if (securityRaw === 'nopass') security = 'nopass';
  return {
    ssid: m[2] || '',
    security,
    password: m[3] || null,
    hidden: Boolean(m[4]),
  };
}

function parsePayment(value: string): PaymentInfo | null {
  const v = value.trim();
  const upiMatch = v.match(/^upi:\/\/pay\?(.*)$/i);
  if (upiMatch) return { type: 'UPI', raw: v };
  const btcMatch = v.match(/^bitcoin:([a-zA-Z0-9]{26,35})/i);
  if (btcMatch) return { type: 'Bitcoin', raw: v };
  const ethMatch = v.match(/^ethereum:([a-zA-Z0-9]{40,})/i);
  if (ethMatch) return { type: 'Ethereum', raw: v };
  if (/^paypal:/i.test(v)) return { type: 'PayPal', raw: v };
  if (/^venmo:/i.test(v)) return { type: 'Venmo', raw: v };
  if (/^cashapp:/i.test(v)) return { type: 'CashApp', raw: v };
  if (/^SMEMCOMAT:/i.test(v)) return { type: 'SMS Payment', raw: v };
  return null;
}

interface ProviderResult {
  provider: string;
  status: string;
  message: string;
  details?: Record<string, unknown>;
}

function providerDisplayName(raw: string): string {
  const names: Record<string, string> = {
    'virustotal-v3': 'VirusTotal',
    urlhaus: 'URLhaus',
    'alienvault-otx': 'AlienVault OTX',
    'abuseipdb-v2': 'AbuseIPDB',
  };
  return names[raw] || raw;
}

function providerStatusLabel(status: string): { vi: string; color: string; dot: string } {
  const map: Record<string, { vi: string; color: string; dot: string }> = {
    match: { vi: 'Có phát hiện', color: 'bg-red-500/20 text-red-400 border-red-500/30', dot: 'bg-red-500' },
    malicious: { vi: 'Phát hiện độc hại', color: 'bg-red-500/20 text-red-400 border-red-500/30', dot: 'bg-red-500' },
    suspicious: { vi: 'Đáng ngờ', color: 'bg-amber-500/20 text-amber-400 border-amber-500/30', dot: 'bg-amber-500' },
    no_match: { vi: 'Không có phát hiện', color: 'bg-slate-500/20 text-slate-400 border-slate-500/30', dot: 'bg-slate-500' },
    unavailable: { vi: 'Chưa kiểm tra được', color: 'bg-amber-500/20 text-amber-400 border-amber-500/30', dot: 'bg-amber-500' },
    error: { vi: 'Kiểm tra gặp lỗi', color: 'bg-amber-500/20 text-amber-400 border-amber-500/30', dot: 'bg-amber-500' },
    inconclusive: { vi: 'Thiếu dữ liệu', color: 'bg-amber-500/20 text-amber-400 border-amber-500/30', dot: 'bg-amber-500' },
  };
  return map[status] || map.no_match;
}

export function QrScanner() {
  const fileRef = useRef<HTMLInputElement>(null);
  const [img, setImg] = useState<string | null>(null);
  const [decoded, setDecoded] = useState<string>('');
  const [dataType, setDataType] = useState<QrDataType>('text');
  const [wifiInfo, setWifiInfo] = useState<WifiInfo | null>(null);
  const [paymentInfo, setPaymentInfo] = useState<PaymentInfo | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [report, setReport] = useState<RiskReport | null>(null);
  const [providerResults, setProviderResults] = useState<ProviderResult[]>([]);
  const [reportLoading, setReportLoading] = useState(false);
  const [apiAvailable, setApiAvailable] = useState<boolean | null>(null);

  const reset = () => {
    setImg(null);
    setDecoded('');
    setDataType('text');
    setWifiInfo(null);
    setPaymentInfo(null);
    setErr(null);
    setReport(null);
    setProviderResults([]);
    setReportLoading(false);
    setApiAvailable(null);
    if (fileRef.current) fileRef.current.value = '';
  };

  const decodeFromImage = async (imageEl: HTMLImageElement): Promise<string | null> => {
    const canvas = document.createElement('canvas');
    const ctx = canvas.getContext('2d');
    if (!ctx) return null;

    const maxDim = 1600;
    let { width, height } = imageEl;
    const scale = Math.min(1, maxDim / width, maxDim / height);
    canvas.width = Math.floor(width * scale);
    canvas.height = Math.floor(height * scale);
    ctx.drawImage(imageEl, 0, 0, canvas.width, canvas.height);

    const imageData = ctx.getImageData(0, 0, canvas.width, canvas.height);
    const code = jsQR(imageData.data, imageData.width, imageData.height, {
      inversionAttempts: 'attemptBoth',
    });
    return code ? code.data : null;
  };

  const onFile = async (f: File | null) => {
    setErr(null);
    setDecoded('');
    setDataType('text');
    setWifiInfo(null);
    setPaymentInfo(null);
    setReport(null);
    setProviderResults([]);
    setReportLoading(false);
    setImg(null);
    setApiAvailable(null);
    if (!f) return;
    if (!f.type.startsWith('image/')) { setErr('Chỉ chấp nhận tệp ảnh.'); return; }
    if (f.size > 8 * 1024 * 1024) { setErr('Ảnh quá lớn (tối đa 8MB).'); return; }

    const url = URL.createObjectURL(f);
    setImg(url);
    setLoading(true);

    const imageEl = new Image();
    imageEl.src = url;
    imageEl.onload = async () => {
      try {
        const data = await decodeFromImage(imageEl);
        if (!data) {
          setErr('Không tìm thấy mã QR trong ảnh.');
          setLoading(false);
          return;
        }
        setDecoded(data);
        setDataType(classifyQrData(data));
        if (dataType === 'wifi') {
          const wifi = parseWifi(data);
          setWifiInfo(wifi || null);
        }
        if (dataType === 'payment') {
          const pay = parsePayment(data);
          setPaymentInfo(pay || null);
        }
      } catch {
        setErr('Không thể đọc hoặc giải mã ảnh này.');
      } finally {
        setLoading(false);
        URL.revokeObjectURL(url);
      }
    };
    imageEl.onerror = () => {
      setErr('Không thể tải ảnh. Tệp ảnh có thể bị hỏng.');
      setLoading(false);
      URL.revokeObjectURL(url);
    };
  };

  const analyzeDecoded = async () => {
    if (!decoded.trim()) return;
    setReport(null);
    setProviderResults([]);
    setReportLoading(true);
    setApiAvailable(null);

    const type = dataType;
    const value = decoded.trim();

    // --- URL: gọi API phân tích liên kết + threat intelligence từng nguồn ---
    if (type === 'url') {
      try {
        const [linkRes, intelRes] = await Promise.all([
          postJson<{ report: RiskReport }>('/api/analyze-link', { url: value, language: 'vi' }, 'vi').catch(() => null),
          fetch('/api/threat-intelligence/unified', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ kind: 'url', value }),
          }).then(async (r) => {
            if (!r.ok) return null;
            const data = await r.json();
            return Array.isArray(data.results) ? data.results : [];
          }).catch(() => null),
        ]);

        setApiAvailable(Boolean(linkRes));

        if (linkRes?.report) {
          setReport(linkRes.report);
        }
        if (intelRes) {
          setProviderResults(intelRes as ProviderResult[]);
        }

        if (!linkRes) {
          const { details, signals } = analyzeUrlStructure(value);
          const localReport = buildUnifiedRiskReport({
            sourceType: 'link',
            signals,
            highlightedPhrases: [details.hostname, details.tld ? `.${details.tld}` : ''].filter(Boolean),
            explanationVi: signals.length > 0 ? 'Phát hiện đặc điểm đáng ngờ trong cấu trúc URL.' : 'Không phát hiện dấu hiệu nguy hiểm rõ ràng. Không thể xác minh danh tiếng URL do dịch vụ phân tích trực tuyến chưa sẵn sàng.',
            explanationEn: signals.length > 0 ? 'Suspicious structural traits detected.' : 'No immediate threat traits found. URL reputation cannot be verified because the online analysis service is unavailable.',
            recommendationsVi: ['Không nhấn vào liên kết trong mã QR nếu không chắc nguồn gốc.', 'Kiểm tra kỹ tên miền gốc trước khi truy cập.'],
            recommendationsEn: ['Do not tap links inside the QR code unless you trust the source.', 'Inspect the root domain carefully before visiting.'],
            extractedText: value,
            urlDetails: details,
            isDemo: false,
            analysisEngine: 'Local URL Engine (API không khả dụng)',
          });
          setReport(localReport);
        }
      } catch {
        setApiAvailable(false);
        const { details, signals } = analyzeUrlStructure(value);
        const localReport = buildUnifiedRiskReport({
          sourceType: 'link',
          signals,
          highlightedPhrases: [details.hostname, details.tld ? `.${details.tld}` : ''].filter(Boolean),
          explanationVi: signals.length > 0 ? 'Phát hiện đặc điểm đáng ngờ trong cấu trúc URL.' : 'Không phát hiện dấu hiệu nguy hiểm rõ ràng. Không thể xác minh danh tiếng URL do dịch vụ phân tích trực tuyến chưa sẵn sàng.',
          explanationEn: signals.length > 0 ? 'Suspicious structural traits detected.' : 'No immediate threat traits found. URL reputation cannot be verified because the online analysis service is unavailable.',
          recommendationsVi: ['Không nhấn vào liên kết trong mã QR nếu không chắc nguồn gốc.', 'Kiểm tra kỹ tên miền gốc trước khi truy cập.'],
          recommendationsEn: ['Do not tap links inside the QR code unless you trust the source.', 'Inspect the root domain carefully before visiting.'],
          extractedText: value,
          urlDetails: details,
          isDemo: false,
          analysisEngine: 'Local URL Engine (API không khả dụng)',
        });
        setReport(localReport);
      } finally {
        setReportLoading(false);
      }
      return;
    }

    // --- Văn bản: phân tích heuristic cục bộ, không cần API ---
    if (type === 'text') {
      const { signals, extractedUrls, matchedPhrases } = evaluateMessageHeuristics(value);
      const localReport = buildUnifiedRiskReport({
        sourceType: 'link',
        signals,
        highlightedPhrases: matchedPhrases,
        explanationVi: signals.length > 0 ? 'Phát hiện dấu hiệu đáng ngờ trong văn bản mã QR.' : 'Không phát hiện dấu hiệu nguy hiểm rõ ràng.',
        explanationEn: signals.length > 0 ? 'Suspicious traits detected in QR code text.' : 'No immediate threat traits found.',
        recommendationsVi: ['Không thực hiện theo chỉ thị trong mã QR nếu không chắc nguồn gốc.', 'Kiểm tra kỹ nội dung trước khi hành động.'],
        recommendationsEn: ['Do not follow instructions inside the QR code unless you trust the source.', 'Review the content carefully before acting.'],
        extractedText: value,
        isDemo: false,
        analysisEngine: 'Local Text Analyzer',
      });
      setReport(localReport);
      setApiAvailable(true);
      setReportLoading(false);
      return;
    }

    // --- Email, SĐT, Wi-Fi, thanh toán: chỉ nhận diện và hiển thị, không gọi API ---
    setReport(null);
    setApiAvailable(true);
    setReportLoading(false);
  };

  return (
    <section className="mx-auto max-w-3xl space-y-6">
      <div>
        <h1 className="text-3xl font-bold tracking-tight text-white sm:text-4xl">Quét và kiểm tra mã QR</h1>
        <p className="mt-2 text-sm text-slate-300 max-w-xl leading-relaxed">
          Giải mã nội dung QR trực tiếp trên trình duyệt. Không tự động mở liên kết.
        </p>
      </div>

      <div className="rounded-3xl border border-white/10 bg-white/5 p-6 sm:p-8 space-y-4 sm:space-y-6">
        <div className="flex items-center gap-2 font-semibold text-slate-200">
          <QrCode className="h-5 w-5 text-fscx-orange" /> Tải ảnh QR
        </div>

        <div className="border border-dashed border-white/10 rounded-2xl bg-white/5 p-6 sm:p-8 text-center hover:bg-white/10 transition-colors">
          <input
            ref={fileRef}
            type="file"
            accept="image/png,image/jpeg,image/jpg,image/webp"
            onChange={(e) => onFile(e.target.files?.[0] || null)}
            className="hidden"
          />
          <label
            onClick={() => fileRef.current?.click()}
            className="inline-flex items-center gap-2 cursor-pointer text-sm sm:text-base text-fscx-orange hover:text-fscx-orange-hover"
          >
            <Upload className="h-5 w-5 sm:h-6 sm:w-6" /> Chọn ảnh QR (PNG, JPG, WEBP)
          </label>
          <p className="mt-2 text-xs text-slate-400 max-w-xs mx-auto">
            Kích thước tối đa 8MB. Giải mã chạy cục bộ trên trình duyệt, không gửi ảnh lên server.
          </p>
        </div>

        {loading && (
          <div className="flex flex-col items-center gap-2 py-4">
            <Loader2 className="h-5 w-5 animate-spin text-fscx-orange" />
            <span className="text-sm text-slate-300">Đang giải mã mã QR…</span>
          </div>
        )}

        {img && !loading && (
          <div className="relative rounded-xl border border-white/10 bg-white/5 overflow-hidden">
            <img src={img} alt="QR preview" className="max-h-64 block mx-auto" />
            <button
              type="button"
              onClick={() => fileRef.current?.click()}
              className="absolute top-3 right-3 rounded-full bg-black/60 px-2 py-1 text-xs text-white hover:bg-white/10 backdrop-blur"
            >
              Tải ảnh khác
            </button>
          </div>
        )}

        {err && (
          <p className="rounded-md border border-red-500/30 bg-red-900/20 px-3 py-2 text-sm text-red-300 text-center">
            {err}
          </p>
        )}

        {decoded && !loading && (
          <section className="rounded-2xl border border-white/10 bg-white/5 p-5 sm:p-6 shadow-sm space-y-4">
            <div className="flex items-center justify-between gap-3">
              <div className="flex items-center gap-2">
                <ShieldAlert className="h-5 w-5 text-fscx-orange" />
                <span className="font-semibold text-white">Kết quả giải mã</span>
              </div>
              <span className={`inline-flex items-center gap-1 rounded-full px-2 py-0.5 text-[10px] font-bold bg-emerald-900/30 border border-emerald-500/30 text-emerald-300`}>
                Thành công
              </span>
            </div>

            <div className="flex items-center gap-3 rounded-lg border border-white/10 bg-white/5 p-3 sm:p-4">
              <div className="flex items-center gap-2">
                <Info className="h-4 w-4 text-slate-400" />
                <span className="text-xs font-semibold uppercase tracking-wider text-slate-500">Loại dữ liệu:</span>
              </div>
              <span className="text-sm font-semibold text-slate-200">{dataTypeLabel(dataType)}</span>
            </div>

            <div className="rounded-lg border border-white/10 bg-white/10 p-3 sm:p-4">
              <p className="text-[10px] font-semibold uppercase tracking-wider text-slate-500 mb-2">Nội dung giải mã:</p>
              <code className="block break-all text-sm font-mono text-slate-200 leading-relaxed">{decoded}</code>
            </div>

            {dataType === 'wifi' && wifiInfo && (
              <div className="rounded-lg border border-white/10 bg-white/5 p-3 sm:p-4">
                <p className="text-[10px] font-semibold uppercase tracking-wider text-slate-500 mb-2">Thông tin Wi-Fi:</p>
                <div className="space-y-1 text-sm text-slate-300">
                  <p><span className="font-semibold text-slate-100">SSID:</span> {wifiInfo.ssid}</p>
                  <p><span className="font-semibold text-slate-100">Kiểu bảo mật:</span> {wifiInfo.security}</p>
                  {wifiInfo.password && <p><span className="font-semibold text-slate-100">Mật khẩu:</span> {wifiInfo.password}</p>}
                  <p className="text-xs text-slate-500">Không tự động kết nối mạng. Hãy kiểm tra thông tin trước khi kết nối thủ công.</p>
                </div>
              </div>
            )}
            {dataType === 'wifi' && !wifiInfo && (
              <div className="rounded-lg border border-white/10 bg-white/5 p-3 sm:p-4">
                <p className="text-[10px] font-semibold uppercase tracking-wider text-slate-500 mb-2">Thông tin Wi-Fi:</p>
                <p className="text-sm text-slate-300 leading-relaxed">
                  Dữ liệu Wi-Fi được giải mã từ mã QR. Không tự động kết nối mạng.
                </p>
              </div>
            )}
            {dataType === 'payment' && paymentInfo && (
              <div className="rounded-lg border border-white/10 bg-white/5 p-3 sm:p-4">
                <p className="text-[10px] font-semibold uppercase tracking-wider text-slate-500 mb-2">Thông tin thanh toán:</p>
                <div className="space-y-1 text-sm text-slate-300">
                  <p><span className="font-semibold text-slate-100">Loại:</span> {paymentInfo.type}</p>
                  <p className="text-xs text-slate-500 truncate" title={paymentInfo.raw}>{paymentInfo.raw}</p>
                  <p className="text-xs text-slate-500">Không tự động thực hiện giao dịch. Hãy kiểm tra kỹ trước khi thanh toán.</p>
                </div>
              </div>
            )}
            {dataType === 'payment' && !paymentInfo && (
              <div className="rounded-lg border border-white/10 bg-white/5 p-3 sm:p-4">
                <p className="text-[10px] font-semibold uppercase tracking-wider text-slate-500 mb-2">Thông tin thanh toán:</p>
                <p className="text-sm text-slate-300 leading-relaxed">
                  Dữ liệu thanh toán được giải mã từ mã QR. Không tự động thực hiện giao dịch.
                </p>
              </div>
            )}

            <div className="flex gap-2 sm:gap-3">
              {(dataType === 'url' || dataType === 'text') && (
                <button
                  onClick={analyzeDecoded}
                  disabled={reportLoading}
                  className="inline-flex items-center gap-2 rounded-xl bg-fscx-orange px-4 py-2.5 text-sm font-semibold text-white hover:bg-fscx-orange-hover disabled:opacity-60 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-fscx-orange focus-visible:ring-offset-2"
                >
                  {reportLoading ? <Loader2 className="h-4 w-4 animate-spin" /> : <Link2 className="h-4 w-4" />}
                  {reportLoading ? 'Đang phân tích…' : 'Phân tích an toàn'}
                </button>
              )}
              <button
                onClick={reset}
                className="inline-flex items-center gap-2 rounded-xl border border-white/10 px-3 py-2.5 text-sm font-semibold text-white/80 hover:bg-white/10 disabled:opacity-60 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-white/30 focus-visible:ring-offset-2"
              >
                <Eraser className="h-4 w-4" /> Quét lại
              </button>
            </div>
          </section>
        )}

        {report && (
          <section className="rounded-2xl border border-white/10 bg-white/5 p-5 sm:p-6 shadow-sm space-y-4">
            <div className="flex items-center gap-3">
              <ShieldAlert className="h-5 w-5 text-red-400" />
              <span className="font-semibold text-white">
                Kết quả phân tích bảo mật{apiAvailable === false ? ' (phân tích cục bộ, chưa xác minh danh tiếng trực tuyến)' : ''}
              </span>
            </div>

            <div className={`flex items-center gap-2 rounded-lg border px-3 py-2.5 text-sm font-bold whitespace-nowrap ${
              report.conclusion === 'dangerous'
                ? 'border-red-500/35 bg-red-900/20 text-red-400'
                : report.conclusion === 'suspicious'
                  ? 'border-amber-500/35 bg-amber-900/20 text-amber-400'
                  : report.conclusion === 'no_threat_detected'
                    ? 'border-slate-500/35 bg-slate-900/20 text-slate-400'
                    : 'border-slate-500/35 bg-slate-900/20 text-slate-400'
            }`}>
              <span className={`h-2.5 w-2.5 shrink-0 rounded-full ${
                report.conclusion === 'dangerous' ? 'bg-red-500' :
                report.conclusion === 'suspicious' ? 'bg-amber-500' : 'bg-slate-500'
              }`} aria-hidden="true" />
              <span>
                {report.conclusion === 'dangerous' ? 'NGUY HIỂM' :
                 report.conclusion === 'suspicious' ? 'ĐÁNG NGỜ' :
                 report.conclusion === 'no_threat_detected' ? 'CHƯA PHÁT HIỆN MỐI ĐE DỌA' : 'CHƯA ĐỦ DỮ LIỆU'}
              </span>
            </div>

            <div className="flex items-baseline gap-1.5 mb-2">
              <span className={`text-3xl font-bold tracking-tight tabular-nums ${
                report.conclusion === 'dangerous' ? 'text-red-400' :
                report.conclusion === 'suspicious' ? 'text-amber-400' : 'text-slate-400'
              }`}>{report.score}</span>
              <span className="text-sm font-medium text-slate-400">/100</span>
            </div>

            <p className="text-sm text-slate-300">{report.summaryVi || report.summaryEn}</p>

            {providerResults.length > 0 && (
              <div className="space-y-2">
                <h4 className="text-[10px] font-semibold uppercase tracking-wider text-slate-500 mb-2">Kết quả từng nguồn Threat Intelligence</h4>
                <div className="space-y-2 sm:space-y-3">
                  {providerResults.map((r, i) => {
                    const meta = providerStatusLabel(r.status);
                    return (
                      <div key={i} className="flex items-center justify-between gap-3 rounded-lg border border-white/10 bg-white/5 p-3 sm:p-4">
                        <div className="flex-1 min-w-0">
                          <div className="flex items-center gap-1.5">
                            <span className="text-sm font-semibold text-slate-200">{providerDisplayName(r.provider)}</span>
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

            {report.urlDetails?.threatIntel && (
              <div className="space-y-2">
                <h4 className="text-[10px] font-semibold uppercase tracking-wider text-slate-500 mb-2">Tóm tắt Threat Intelligence</h4>
                <div className="rounded-lg border border-white/10 bg-white/5 p-3 sm:p-4">
                  <div className="flex items-center gap-3 text-sm mb-2">
                    <span className="font-semibold text-slate-100">Tin cậy:</span>
                    <span className={`font-mono tabular-nums ${report.urlDetails.threatIntel.confidenceScore >= 70 ? 'text-red-400' : report.urlDetails.threatIntel.confidenceScore >= 40 ? 'text-amber-400' : 'text-slate-400'}`}>
                      {report.urlDetails.threatIntel.confidenceScore}/100
                    </span>
                    <span className="text-xs text-slate-500">{report.urlDetails.threatIntel.summaryVi}</span>
                  </div>
                  <div className="space-y-1 text-xs text-slate-400">
                    <p><span className="font-semibold text-slate-100">Nguồn phát hiện trực tiếp:</span> {report.urlDetails.threatIntel.directEvidenceCount}</p>
                    <p><span className="font-semibold text-slate-100">Nguồn độc lập:</span> {report.urlDetails.threatIntel.independentSourceCount}</p>
                    <p><span className="font-semibold text-slate-100">Không phát hiện:</span> {report.urlDetails.threatIntel.noMatchCount}</p>
                    <p><span className="font-semibold text-slate-100">Không thể kiểm tra:</span> {report.urlDetails.threatIntel.unavailableCount}</p>
                  </div>
                </div>
              </div>
            )}

            {report.breakdown.length > 0 && (
              <div className="space-y-2">
                <h4 className="text-[10px] font-semibold uppercase tracking-wider text-slate-500 mb-2">Chi tiết quy tắc cục bộ</h4>
                <div className="space-y-2">
                  {report.breakdown.map((item) => (
                    <div key={item.id} className="flex items-center justify-between gap-3 rounded-lg border border-white/10 bg-white/5 p-2 text-sm">
                      <span className="text-slate-300">{item.labelVi}</span>
                      <span className="font-mono font-semibold tabular-nums text-slate-100">+{item.points}</span>
                    </div>
                  ))}
                </div>
              </div>
            )}

            {report.recommendationsVi.length > 0 && (
              <div className="rounded-lg border border-white/10 bg-white/5 p-3">
                <p className="text-[10px] font-semibold uppercase tracking-wider text-slate-500 mb-2">Lời khuyên:</p>
                <p className="text-sm text-slate-300 leading-relaxed">
                  {(report.recommendationsVi as string[]).map((rec, i) => (
                    <span key={i}>{i > 0 ? ' · ' : ''}{rec}</span>
                  ))}
                </p>
              </div>
            )}

            <p className="mt-3 rounded-md border border-red-500/30 bg-red-900/20 px-3 py-2 text-sm text-red-300 text-center">
              Không tìm thấy dữ liệu khớp không đồng nghĩa với việc mã QR an toàn.
            </p>
          </section>
        )}
      </div>

      {decoded && !loading && (
        <button onClick={reset} className="inline-flex items-center gap-2 rounded-xl border border-white/10 px-3 py-2 text-sm text-white/80 hover:bg-white/10 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-white/30 focus-visible:ring-offset-2">
          <Eraser className="h-4 w-4" /> Quét mã khác
        </button>
      )}
    </section>
  );
}
