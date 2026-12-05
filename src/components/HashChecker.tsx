import { useState } from 'react';
import { Copy, Eraser, FileUp, Hash as HashIcon } from 'lucide-react';

const lengths: Record<string, number> = { MD5: 32, 'SHA-1': 40, 'SHA-224': 56, 'SHA-256': 64, 'SHA-384': 96, 'SHA-512': 128 };

function detect(h: string) {
  const len = h.length;
  for (const [name, l] of Object.entries(lengths)) if (l === len) return name;
  return null;
}

export function HashChecker() {
  const [hash, setHash] = useState('');
  const [result, setResult] = useState<string | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);

  const analyze = () => {
    setErr(null);
    setResult(null);
    const v = hash.trim().toLowerCase();
    if (!v) { setErr('Vui lòng nhập hash.'); return; }
    if (!/^[0-9a-f]+$/.test(v)) { setErr('Chỉ cho phép ký tự hex.'); return; }
    const algo = detect(v);
    if (!algo) { setErr('Độ dài hash không được hỗ trợ.'); return; }
    setResult(`${algo}: ${v}`);
  };

  const onFile = async (f: File | null) => {
    if (!f) return;
    if (f.size > 10 * 1024 * 1024) { setErr('Tệp quá lớn.'); return; }
    const buf = await f.arrayBuffer();
    const dig = await crypto.subtle.digest('SHA-256', buf);
    const hex = Array.from(new Uint8Array(dig)).map((b) => b.toString(16).padStart(2, '0')).join('');
    setHash(hex);
    setErr(null);
    setResult(null);
  };

  const copy = async () => {
    if (!result) return;
    await navigator.clipboard.writeText(result);
    setCopied(true);
    setTimeout(() => setCopied(false), 1500);
  };

  const reset = () => {
    setHash('');
    setResult(null);
    setErr(null);
  };

  return (
    <section className="mx-auto max-w-3xl space-y-6">
      <div>
        <h1 className="text-3xl font-bold">Kiểm tra mã Hash</h1>
        <p className="mt-2 text-white/70">Xác định thuật toán hash theo độ dài và tính hash SHA-256 từ tệp. Reputation lookup chưa được tích hợp.</p>
      </div>
      <div className="rounded-3xl border border-white/10 bg-white/5 p-6 space-y-4">
        <div className="flex items-center gap-2 font-semibold">
          <HashIcon className="h-5 w-5 text-fscx-orange" /> Nhập hash
        </div>
        <div className="flex gap-2">
          <input value={hash} onChange={(e) => setHash(e.target.value)} className="flex-1 rounded-xl bg-white/90 px-4 py-3 text-slate-900 placeholder:text-slate-500" placeholder="Nhập hash hex" />
          <button onClick={analyze} className="rounded-xl bg-fscx-orange px-4 py-3 font-semibold text-white hover:bg-fscx-orange-hover">Kiểm tra</button>
          <button onClick={reset} className="rounded-xl border border-white/10 px-3 text-white/80 hover:bg-white/10"><Eraser className="h-4 w-4" /></button>
        </div>
        <div className="flex items-center gap-2 text-sm text-white/60">
          <FileUp className="h-4 w-4" />
          <input type="file" onChange={(e) => onFile(e.target.files?.[0] || null)} className="block w-full text-sm" />
        </div>
        {err && <p className="text-red-400 text-sm">{err}</p>}
        {result && (
          <div className="rounded-2xl border border-white/10 bg-black/20 p-4 text-sm">
            <p className="font-mono break-all">{result}</p>
            <button onClick={copy} className="mt-3 inline-flex items-center gap-2 rounded-lg border border-white/10 px-3 py-1.5 text-xs hover:bg-white/10">
              <Copy className="h-3.5 w-3.5" /> {copied ? 'Đã sao chép' : 'Sao chép'}
            </button>
            <p className="mt-3 text-xs text-white/45">Chỉ xác định thuật toán theo độ dài. Không có dữ liệu reputation; không kết luận hash an toàn.</p>
          </div>
        )}
      </div>
    </section>
  );
}
