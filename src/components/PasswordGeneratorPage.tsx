import { useCallback, useState } from 'react';
import { Copy, Eye, EyeOff, RefreshCw } from 'lucide-react';

const UPPER = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
const LOWER = 'abcdefghijklmnopqrstuvwxyz';
const NUMS = '0123456789';
const SPECIAL = '!@#$%^&*()_+-=[]{}|;:,.<>?';

function randomIndex(max: number): number {
  if (max <= 0) return 0;
  const limit = Math.floor(0x100000000 / max) * max;
  const buf = new Uint32Array(1);
  let value = 0;
  do {
    crypto.getRandomValues(buf);
    value = buf[0];
  } while (value >= limit);
  return value % max;
}

function generatePassword(length: number, opts: { upper: boolean; lower: boolean; nums: boolean; special: boolean }) {
  const pools: string[] = [];
  if (opts.upper) pools.push(UPPER);
  if (opts.lower) pools.push(LOWER);
  if (opts.nums) pools.push(NUMS);
  if (opts.special) pools.push(SPECIAL);
  if (pools.length === 0) return '';
  const all = pools.join('');
  let pwd = '';
  for (const pool of pools) {
    pwd += pool[randomIndex(pool.length)];
  }
  for (let i = pwd.length; i < length; i++) {
    pwd += all[randomIndex(all.length)];
  }
  const chars = pwd.split('');
  for (let i = chars.length - 1; i > 0; i--) {
    const j = randomIndex(i + 1);
    [chars[i], chars[j]] = [chars[j], chars[i]];
  }
  return chars.join('');
}

type Options = { upper: boolean; lower: boolean; nums: boolean; special: boolean };

export function PasswordGeneratorPage() {
  const [length, setLength] = useState(16);
  const [upper, setUpper] = useState(true);
  const [lower, setLower] = useState(true);
  const [nums, setNums] = useState(true);
  const [special, setSpecial] = useState(true);
  const [pwd, setPwd] = useState(() => generatePassword(16, { upper: true, lower: true, nums: true, special: true }));
  const [show, setShow] = useState(false);
  const [copied, setCopied] = useState(false);

  const opts: Options = { upper, lower, nums, special };
  const hasOption = upper || lower || nums || special;

  const regen = useCallback(() => {
    if (!hasOption) return;
    setPwd(generatePassword(length, opts));
  }, [hasOption, length, opts]);

  const copy = async () => {
    if (!pwd) return;
    try {
      await navigator.clipboard.writeText(pwd);
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    } catch {}
  };

  const entropy = Math.round(length * Math.log2((upper ? 26 : 0) + (lower ? 26 : 0) + (nums ? 10 : 0) + (special ? SPECIAL.length : 0) || 1));

  return (
    <section className="mx-auto max-w-4xl space-y-6">
      <div>
        <h1 className="text-3xl font-bold">Tạo mật khẩu an toàn</h1>
        <p className="mt-2 text-white/70">Tạo mật khẩu ngẫu nhiên trực tiếp trên thiết bị. Không gửi mật khẩu đi.</p>
      </div>
      <div className="grid gap-6 md:grid-cols-2">
        <div className="rounded-3xl border border-white/10 bg-white/5 p-6">
          <p className="text-xs uppercase tracking-widest text-white/50">Mật khẩu được tạo</p>
          <div className="mt-3 rounded-2xl bg-black/20 p-4">
            <p className="break-all font-mono text-lg">{show ? pwd : '•'.repeat(pwd.length)}</p>
          </div>
          <div className="mt-4 flex gap-2">
            <button onClick={() => setShow((s) => !s)} className="rounded-xl border border-white/10 px-3 py-2 text-sm hover:bg-white/10">{show ? 'Ẩn' : 'Hiện'}</button>
            <button onClick={regen} className="flex-1 rounded-xl bg-white/10 px-3 py-2 text-sm hover:bg-white/20">
              <RefreshCw className="mr-2 inline h-4 w-4" /> Tạo mới
            </button>
            <button onClick={copy} className="flex-1 rounded-xl bg-fscx-orange px-3 py-2 text-sm font-semibold text-white hover:bg-fscx-orange-hover">
              <Copy className="mr-2 inline h-4 w-4" /> {copied ? 'Đã sao chép' : 'Sao chép'}
            </button>
          </div>
          <p className="mt-4 text-xs text-white/45">Entropy ước tính: ~{entropy} bits</p>
        </div>

        <div className="rounded-3xl border border-white/10 bg-white/5 p-6 space-y-5">
          <div>
            <div className="flex items-center justify-between text-sm">
              <span>Độ dài</span>
              <span className="font-mono">{length}</span>
            </div>
            <input type="range" min={4} max={128} value={length} onChange={(e) => setLength(Number(e.target.value))} className="mt-2 w-full" />
            <div className="mt-3 flex flex-wrap gap-2">
              {[12, 16, 24, 32].map((n) => (
                <button key={n} onClick={() => setLength(n)} className={`rounded-lg border px-3 py-1 text-sm ${length === n ? 'border-fscx-orange bg-fscx-orange/20 text-white' : 'border-white/20 text-white/70'}`}>
                  {n}
                </button>
              ))}
            </div>
          </div>

          <div>
            <p className="mb-2 text-sm">Gồm các ký tự</p>
            <div className="grid grid-cols-2 gap-2">
              {[
                ['ABC', 'Chữ hoa', upper, setUpper],
                ['abc', 'Chữ thường', lower, setLower],
                ['123', 'Chữ số', nums, setNums],
                ['#$&', 'Ký tự đặc biệt', special, setSpecial],
              ].map(([label, desc, value, setter]) => (
                <button
                  key={label as string}
                  onClick={() => (setter as (v: boolean) => void)(!(value as boolean))}
                  className={`rounded-xl border p-3 text-left text-sm ${value ? 'border-fscx-orange bg-fscx-orange/15' : 'border-white/20 bg-white/5'}`}
                >
                  <div className="font-bold">{label as string}</div>
                  <div className="text-xs text-white/60">{desc as string}</div>
                </button>
              ))}
            </div>
            {!hasOption && <p className="mt-2 text-sm text-red-300">Chọn ít nhất một loại ký tự.</p>}
          </div>
          <p className="text-xs text-white/45">Mật khẩu được tạo trực tiếp trên thiết bị. FsCX không lưu trữ mật khẩu.</p>
        </div>
      </div>
    </section>
  );
}
