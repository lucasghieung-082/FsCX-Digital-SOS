import { useState } from 'react';
import { Copy, Eraser, FileUp, Hash, Loader2, Shield, Upload } from 'lucide-react';

export function FileScanner() {
  const [file, setFile] = useState<File | null>(null);
  const [hash, setHash] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [drag, setDrag] = useState(false);
  const [copied, setCopied] = useState(false);
  const [vt, setVt] = useState<any>(null);

  const onFile = (f: File | null) => {
    setError(null);
    setHash('');
    if (!f) { setFile(null); return; }
    if (f.size > 10 * 1024 * 1024) { setError('Tệp quá lớn (tối đa 10MB).'); return; }
    setFile(f);
  };

  const scan = async () => {
    if (!file) return;
    setLoading(true);
    setError(null);
    try {
      const buf = await file.arrayBuffer();
      const digest = await crypto.subtle.digest('SHA-256', buf);
      const hex = Array.from(new Uint8Array(digest)).map((b) => b.toString(16).padStart(2, '0')).join('');
      setHash(hex);
      setVt(null);
      try {
        const res = await fetch('/api/threat-intelligence/unified', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ kind: 'hash', value: hex }) });
        if (res.ok) {
          const data = await res.json();
          const r = Array.isArray(data.results) ? data.results.find((x: any) => x.provider === 'virustotal-v3') : null;
          setVt(r || { status: 'unavailable', message: 'VirusTotal không trả về kết quả.' });
        } else {
          setVt({ status: 'unavailable', message: 'Không thể tra cứu VirusTotal.' });
        }
      } catch {
        setVt({ status: 'unavailable', message: 'Không thể tra cứu VirusTotal.' });
      }
    } catch {
      setError('Không thể tính hash của tệp.');
    } finally {
      setLoading(false);
    }
  };

  const copy = async () => {
    if (!hash) return;
    await navigator.clipboard.writeText(hash);
    setCopied(true);
    setTimeout(() => setCopied(false), 1500);
  };

  const reset = () => {
    setFile(null);
    setHash('');
    setError(null);
  };

  return (
    <section className="mx-auto max-w-4xl space-y-6">
      <div>
        <h1 className="text-3xl font-bold">Quét tệp tin</h1>
        <p className="mt-2 text-white/70">Tính hash SHA-256 cục bộ. Tệp không được tải lên máy chủ.</p>
      </div>
      <div className="rounded-3xl border border-white/10 bg-white/5 p-6 space-y-4">
        <div
          onDragOver={(e) => { e.preventDefault(); setDrag(true); }}
          onDragLeave={() => setDrag(false)}
          onDrop={(e) => { e.preventDefault(); setDrag(false); onFile(e.dataTransfer.files?.[0] || null); }}
          className={`rounded-2xl border-2 border-dashed p-8 text-center transition ${drag ? 'border-fscx-orange bg-fscx-orange/10' : 'border-white/20 bg-white/5'}`}
        >
          <Upload className="mx-auto mb-2 h-8 w-8 text-white/60" />
          <p className="text-white/70 text-sm">Kéo và thả tệp tin vào đây</p>
          <p className="mt-1 text-xs text-white/40">Hoặc chọn tệp từ thiết bị</p>
          <input type="file" onChange={(e) => onFile(e.target.files?.[0] || null)} className="mt-3 block w-full text-sm" />
        </div>

        {file && (
          <div className="rounded-2xl border border-white/10 bg-black/20 p-4 text-sm">
            <p><span className="text-white/50">Tên tệp:</span> {file.name}</p>
            <p><span className="text-white/50">Kích thước:</span> {(file.size / 1024).toFixed(1)} KB</p>
            <p><span className="text-white/50">Loại:</span> {file.type || 'Không xác định'}</p>
          </div>
        )}
        {error && <p className="text-red-400 text-sm">{error}</p>}

        <div className="flex gap-2">
          <button onClick={scan} disabled={!file || loading} className="inline-flex items-center gap-2 rounded-xl bg-fscx-orange px-4 py-2 font-semibold text-white hover:bg-fscx-orange-hover disabled:opacity-50">
            {loading && <Loader2 className="h-4 w-4 animate-spin" />} Quét
          </button>
          <button onClick={reset} className="rounded-xl border border-white/10 px-3 text-white/80 hover:bg-white/10">
            <Eraser className="h-4 w-4" />
          </button>
        </div>

        {hash && (
          <div className="rounded-2xl border border-white/10 bg-black/20 p-4">
            {vt && (
              <div className="mt-4 rounded-2xl border border-white/10 bg-black/20 p-4 text-sm space-y-2">
                <p className="font-semibold">
                  {vt.status === 'match' ? 'NGUY HIỂM' : vt.details?.stats?.suspicious > 0 ? 'ĐÁNG NGỜ' : vt.status === 'unavailable' ? 'CHƯA THỂ KẾT LUẬN' : 'CHƯA PHÁT HIỆN MỐI ĐE DỌA'}
                </p>
                <p>{vt.message}</p>
                {vt.details?.stats && (
                  <p>Phát hiện: {(vt.details.stats.malicious || 0) + (vt.details.stats.suspicious || 0)}/{Object.values(vt.details.stats).reduce((a: number, b: any) => a + (Number(b) || 0), 0)} công cụ kiểm tra.</p>
                )}
                {vt.details?.lastAnalysisDate && <p>Phân tích gần nhất: {new Date(vt.details.lastAnalysisDate * 1000).toLocaleString()}</p>}
              </div>
            )}
            <details className="mt-3">
              <summary className="cursor-pointer text-xs text-white/60">Thông tin kỹ thuật</summary>
              <code className="mt-2 block break-all text-xs">{hash}</code>
              <button onClick={copy} className="mt-3 inline-flex items-center gap-2 rounded-lg border border-white/10 px-3 py-1.5 text-xs hover:bg-white/10">
                <Copy className="h-3.5 w-3.5" /> {copied ? 'Đã sao chép' : 'Sao chép'}
              </button>
            </details>
          </div>
        )}
      </div>
    </section>
  );
}
