import { useMemo, useState } from 'react';
import { Eye, EyeOff, KeyRound, ShieldCheck } from 'lucide-react';

export function PasswordChecker() {
  const [pwd, setPwd] = useState('');
  const [show, setShow] = useState(false);

  const analysis = useMemo(() => {
    if (!pwd) return null;
    let score = 0;
    const issues: string[] = [];
    const categories = {
      length: pwd.length >= 8,
      long: pwd.length >= 12,
      upper: /[A-Z]/.test(pwd),
      lower: /[a-z]/.test(pwd),
      number: /[0-9]/.test(pwd),
      special: /[^A-Za-z0-9]/.test(pwd),
    };

    if (categories.length) score += 1; else issues.push('Quá ngắn (>= 8 ký tự).');
    if (categories.long) score += 1;
    if (categories.upper) score += 1; else issues.push('Thiếu chữ hoa.');
    if (categories.lower) score += 1; else issues.push('Thiếu chữ thường.');
    if (categories.number) score += 1; else issues.push('Thiếu số.');
    if (categories.special) score += 1; else issues.push('Thiếu ký tự đặc biệt.');
    if (/(.)\1{2,}/.test(pwd)) { score -= 1; issues.push('Lặp lại ký tự.'); }
    if (/012|123|abc|qwerty/i.test(pwd)) { score -= 1; issues.push('Mẫu dễ đoán.'); }
    const common = ['password', '123456', 'qwerty', 'admin', 'letmein'];
    if (common.includes(pwd.toLowerCase())) { score = 0; issues.push('Mật khẩu phổ biến.'); }

    const levels = ['Rất yếu', 'Yếu', 'Trung bình', 'Mạnh', 'Rất mạnh'];
    const idx = Math.max(0, Math.min(levels.length - 1, score));
    const entropy = Math.round(pwd.length * Math.log2(
      (categories.upper ? 26 : 0) + (categories.lower ? 26 : 0) + (categories.number ? 10 : 0) + (categories.special ? 32 : 0) || 1
    ));

    return { level: levels[idx], issues, score: idx, entropy, categories };
  }, [pwd]);

  const reset = () => {
    setPwd('');
    setShow(false);
  };

  const strengthColor = analysis
    ? ['text-red-400', 'text-orange-400', 'text-yellow-400', 'text-green-400', 'text-emerald-400'][analysis.score]
    : 'text-white/50';

  return (
    <section className="mx-auto max-w-3xl space-y-6">
      <div>
        <h1 className="text-3xl font-bold">Kiểm tra độ an toàn mật khẩu</h1>
        <p className="mt-2 text-white/70">Phân tích cục bộ trên trình duyệt. Mật khẩu không được gửi đi hoặc lưu trữ.</p>
      </div>
      <div className="rounded-3xl border border-white/10 bg-white/5 p-6">
        <div className="flex items-center gap-2 font-semibold">
          <KeyRound className="h-5 w-5 text-fscx-orange" /> Nhập mật khẩu cần kiểm tra
        </div>
        <div className="mt-4 flex gap-2">
          <input
            type={show ? 'text' : 'password'}
            value={pwd}
            onChange={(e) => setPwd(e.target.value)}
            className="flex-1 rounded-xl bg-white/90 px-4 py-3 text-slate-900 placeholder:text-slate-500"
            placeholder="Nhập mật khẩu"
            autoComplete="off"
          />
          <button onClick={() => setShow((s) => !s)} className="rounded-xl border border-white/10 px-3 text-white/80 hover:bg-white/10" aria-label="Hiện hoặc ẩn mật khẩu">
            {show ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
          </button>
          <button onClick={reset} className="rounded-xl border border-white/10 px-3 text-white/80 hover:bg-white/10">Xóa</button>
        </div>

        {analysis && (
          <div className="mt-6 space-y-4">
            <div className="flex items-center justify-between">
              <span className="text-sm text-white/70">Mức độ</span>
              <span className={`font-bold ${strengthColor}`}>{analysis.level}</span>
            </div>
            <div className="h-2 rounded-full bg-white/10">
              <div className={`h-2 rounded-full transition-all ${['bg-red-500','bg-orange-500','bg-yellow-500','bg-green-500','bg-emerald-500'][analysis.score]}`} style={{ width: `${(analysis.score + 1) * 20}%` }} />
            </div>
            <div className="grid gap-2 text-sm text-white/75 sm:grid-cols-2">
              <p>Độ dài: {pwd.length} ký tự</p>
              <p>Entropy ước tính: ~{analysis.entropy} bits</p>
              <p>Chữ hoa: {analysis.categories.upper ? 'Có' : 'Thiếu'}</p>
              <p>Chữ thường: {analysis.categories.lower ? 'Có' : 'Thiếu'}</p>
              <p>Số: {analysis.categories.number ? 'Có' : 'Thiếu'}</p>
              <p>Ký tự đặc biệt: {analysis.categories.special ? 'Có' : 'Thiếu'}</p>
            </div>
            {analysis.issues.length > 0 && (
              <div className="rounded-2xl border border-amber-500/30 bg-amber-500/10 p-4 text-sm text-amber-100">
                <p className="font-semibold">Gợi ý cải thiện</p>
                <p className="mt-1">{analysis.issues.join(' ')}</p>
              </div>
            )}
          </div>
        )}
      </div>
      <p className="flex items-center gap-2 text-xs text-white/45">
        <ShieldCheck className="h-4 w-4" /> Phân tích cục bộ, không gửi mật khẩu đi.
      </p>
    </section>
  );
}
