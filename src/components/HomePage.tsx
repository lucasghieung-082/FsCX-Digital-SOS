import { useState } from 'react';
import { Link } from 'react-router-dom';
import { motion } from 'motion/react';
import { analyzeUrlStructure } from '../utils/riskEngine';
import { Shield, Link2, Lock, QrCode, ArrowRight, Search, type LucideIcon } from 'lucide-react';
import shieldImg from '../assets/images/digital_safety_shield_1794988463207.jpg';
import { scrollToSection } from './Navbar';

const tools: [string, string, string, LucideIcon][] = [
  ['Kiểm tra URL', 'Phân tích liên kết đáng ngờ và tên miền giả mạo.', '/tools/url-checker', Link2],
  ['Kiểm tra mật khẩu', 'Đánh giá độ mạnh và nguy cơ rò rỉ mật khẩu.', '/tools/password-checker', Lock],
  ['Kiểm tra tệp tin', 'Quét hash và tệp tin đáng ngờ.', '/tools/file-scanner', Shield],
  ['Kiểm tra Email', 'Phân tích email phishing và mạo danh.', '/tools/email-checker', Shield],
  ['Kiểm tra QR', 'Phân tích mã QR đáng ngờ.', '/tools/qr-scanner', QrCode],
  ['Tạo mật khẩu', 'Tạo mật khẩu mạnh ngẫu nhiên.', '/tools/password-generator', Lock],
];

const faqs: { q: string; a: string }[] = [
  {
    q: 'DIGITAL SOS là gì?',
    a: 'DIGITAL SOS là bộ công cụ an toàn số miễn phí của FsCX (FPT School Code X), giúp bạn kiểm tra liên kết, tin nhắn, email, tệp tin, mã QR và mật khẩu đáng ngờ trước khi truy cập hoặc chia sẻ. Các công cụ bao gồm kiểm tra URL, kiểm tra mật khẩu, quét tệp tin, kiểm tra email, quét mã QR và tạo mật khẩu mạnh.',
  },
  {
    q: 'Kết quả kiểm tra có chính xác tuyệt đối không?',
    a: 'Không. DIGITAL SOS kết hợp quy tắc kiểm tra cục bộ, thông tin từ các nhà cung cấp threat intelligence (khi đã cấu hình) và phân tích bằng AI. Tuy không có hệ thống tự động nào có thể đảm bảo chính xác tuyệt đối, kết quả giúp bạn nhận diện các dấu hiệu đáng ngờ để đưa ra quyết định cẩn thận.',
  },
  {
    q: 'Nếu hệ thống không phát hiện nguy cơ thì có nghĩa là an toàn không?',
    a: 'Không. Không phát hiện nguy cơ có nghĩa là các nguồn dữ liệu và quy tắc hiện tại chưa ghi nhận dấu hiệu lừa đảo đối với nội dung bạn kiểm tra. Điều này không đồng nghĩa với an toàn tuyệt đối, vì kẻ tấn công có thể sử dụng tên miền mới hoặc thủ đoạn chưa có trong cơ sở dữ liệu. Bạn nên luôn cẩn thận trước khi nhập thông tin cá nhân hoặc OTP.',
  },
  {
    q: 'Thông tin tôi nhập có được lưu lại không?',
    a: 'DIGITAL SOS phân tích phần lớn nội dung cục bộ trên trình duyệt của bạn. Mật khẩu được kiểm tra cục bộ và không được gửi đi. Các liên kết và nội dung bạn gửi qua công cụ kiểm tra có thể được xử lý bởi máy chủ DIGITAL SOS và các nhà cung cấp threat intelligence bên thứ ba (khi được cấu hình) để tra cứu thông tin uy tín. Báo cáo cộng đồng được lưu lại để hỗ trợ cộng đồng cảnh giác. Bạn không bắt buộc tạo tài khoản để sử dụng nhiều công cụ.',
  },
];

export function HomePage() {
  const [input, setInput] = useState('');
  const [result, setResult] = useState<ReturnType<typeof analyzeUrlStructure> | null>(null);

  const submit = (e: React.FormEvent) => {
    e.preventDefault();
    if (!input.trim()) return;
    setResult(analyzeUrlStructure(input.trim()));
  };

  return (
    <div className="space-y-20">
      <section className="grid items-center gap-10 md:grid-cols-2">
        <motion.div initial={{ opacity: 0, y: 16 }} animate={{ opacity: 1, y: 0 }} transition={{ duration: 0.4 }} className="rounded-3xl bg-gradient-to-r from-slate-950/70 via-slate-950/40 to-transparent p-6">
          <p className="text-sm font-semibold uppercase tracking-widest text-fscx-orange">FsCX DIGITAL SOS</p>
          <h1 className="mt-3 text-4xl font-extrabold leading-tight md:text-5xl">
            Dừng một nhịp trước khi truy cập
          </h1>
          <p className="mt-4 text-lg text-white/75">
            Kiểm tra liên kết, tin nhắn và nội dung đáng ngờ trong vài giây. DIGITAL SOS giúp bạn nhận diện lừa đảo và biết nên làm gì tiếp theo.
          </p>
          <div className="mt-6 flex flex-wrap gap-3">
            <button
              type="button"
              onClick={() => scrollToSection('#security-tools')}
              className="rounded-xl bg-fscx-orange px-5 py-3 font-semibold text-white hover:bg-fscx-orange-hover"
            >
              Kiểm tra ngay
            </button>
            <Link to="/how-it-works" className="rounded-xl border border-white/20 px-5 py-3 font-semibold text-white hover:bg-white/10">
              Cách hoạt động
            </Link>
          </div>
        </motion.div>
        <motion.div initial={{ opacity: 0, scale: 0.96 }} animate={{ opacity: 1, scale: 1 }} transition={{ duration: 0.45 }} className="rounded-3xl border border-white/15 bg-slate-900/60 p-4 shadow-2xl backdrop-blur-sm">
          <img src={shieldImg} alt="DIGITAL SOS shield" className="w-full rounded-2xl object-cover" />
        </motion.div>
      </section>

      <section className="rounded-3xl border border-white/10 bg-white/5 p-6 md:p-8">
        <h2 className="text-2xl font-bold">Kiểm tra nhanh</h2>
        <p className="mt-2 text-white/65">Dán liên kết, tên miền, IP, mã băm, mật khẩu hoặc tin nhắn để phân tích.</p>
        <form onSubmit={submit} className="mt-5 flex flex-col gap-3 sm:flex-row">
          <input
            value={input}
            onChange={(e) => setInput(e.target.value)}
            placeholder="Dán nội dung cần kiểm tra..."
            className="flex-1 rounded-xl bg-white/90 px-4 py-3 text-slate-900 placeholder:text-slate-500"
          />
          <button type="submit" className="inline-flex items-center justify-center gap-2 rounded-xl bg-fscx-orange px-6 py-3 font-semibold text-white hover:bg-fscx-orange-hover">
            <Search className="h-4 w-4" /> Kiểm tra
          </button>
        </form>
        {result && (
          <div className="mt-5 rounded-2xl border border-white/10 bg-black/20 p-4">
            <p className="font-semibold text-fscx-orange">Đã phân tích cấu trúc URL.</p>
            <p className="mt-1 text-sm text-white/70">Số tín hiệu phát hiện: {result.signals.length}</p>
            <Link to="/tools/url-checker" className="mt-3 inline-block text-sm text-cyan-300 hover:underline">
              Mở công cụ đầy đủ
            </Link>
          </div>
        )}
      </section>

      <section>
        <p className="text-sm font-semibold uppercase tracking-widest text-fscx-orange">START WITH YOUR SITUATION</p>
        <h2 className="mt-2 text-3xl font-bold">Bạn đang gặp tình huống nào?</h2>
        <div className="mt-6 grid gap-4 md:grid-cols-2">
          {[
            ['Bạn vừa nhận một đường link lạ?', 'Kiểm tra tên miền và đường link để tìm dấu hiệu phishing.', '/tools/url-checker'],
            ['Mật khẩu của bạn có đủ an toàn?', 'Kiểm tra độ mạnh và nguy cơ rò rỉ mật khẩu.', '/tools/password-checker'],
          ].map(([title, desc, href]) => (
            <motion.div key={title} whileHover={{ y: -4 }} className="rounded-2xl border border-white/10 bg-white/5 p-6">
              <h3 className="text-xl font-semibold">{title}</h3>
              <p className="mt-2 text-white/65">{desc}</p>
              <Link to={href} className="mt-4 inline-flex items-center gap-2 text-fscx-orange hover:underline">
                Kiểm tra ngay
              </Link>
            </motion.div>
          ))}
        </div>
      </section>

      <section id="security-tools">
        <p className="text-sm font-semibold uppercase tracking-widest text-fscx-orange">SECURITY TOOLS</p>
        <h2 className="mt-2 text-3xl font-bold">Công cụ bảo mật</h2>
        <div className="mt-6 grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
          {tools.map(([name, desc, href, Icon]) => (
            <Link key={name} to={href} className="rounded-2xl border border-white/10 bg-white/5 p-5 transition hover:bg-white/10">
              <Icon className="h-6 w-6 text-fscx-orange" />
              <h3 className="mt-3 font-semibold">{name}</h3>
              <p className="mt-1 text-sm text-white/65">{desc}</p>
            </Link>
          ))}
        </div>
      </section>

      <section className="rounded-3xl border border-white/10 bg-white/5 p-6 md:p-8">
        <h2 className="text-2xl font-bold">Câu hỏi thường gặp</h2>
        <div className="mt-4 space-y-2">
          {faqs.map(({ q, a }, i) => (
            <div key={i} className="rounded-xl bg-white/5 p-3">
              <p className="font-semibold text-white">{q}</p>
              <p className="mt-1 text-sm text-white/70">{a}</p>
            </div>
          ))}
        </div>
        <Link to="/faq" className="mt-4 inline-block text-cyan-300 hover:underline">Xem tất cả câu hỏi</Link>
      </section>

      <section className="rounded-3xl border border-white/10 bg-white/5 p-6 md:p-8">
        <h2 className="text-2xl font-bold">Cách DIGITAL SOS hoạt động</h2>
        <div className="mt-4 grid gap-4 md:grid-cols-4">
          {['Chọn nội dung', 'Cung cấp thông tin', 'Phân tích', 'Xem kết quả'].map((s, i) => (
            <div key={i} className="rounded-xl bg-white/5 p-4 text-center"><div className="text-fscx-orange font-bold">Bước {i + 1}</div><p className="mt-2 text-sm">{s}</p></div>
          ))}
        </div>
        <Link to="/how-it-works" className="mt-4 inline-block text-cyan-300 hover:underline">Tìm hiểu thêm</Link>
      </section>

      <section className="rounded-3xl border border-white/10 bg-white/5 p-6 md:p-8">
        <h2 className="text-2xl font-bold">DIGITAL SOS dành cho ai?</h2>
        <p className="mt-2 text-white/70">Dành cho học sinh, phụ huynh, giáo viên, người dùng Internet và cộng đồng.</p>
        <Link to="/for-who" className="mt-4 inline-block text-cyan-300 hover:underline">Tìm hiểu thêm</Link>
      </section>

      <section className="rounded-3xl border border-white/10 bg-white/5 p-6 md:p-8">
        <h2 className="text-2xl font-bold">Về FsCX</h2>
        <p className="mt-2 text-white/70">Tìm hiểu về FsCX và DIGITAL SOS.</p>
        <Link to="/about" className="mt-4 inline-block text-cyan-300 hover:underline">Về FsCX</Link>
      </section>

      <section className="rounded-3xl bg-gradient-to-r from-fscx-orange to-orange-600 p-8 text-center">
        <h2 className="text-3xl font-bold">Có điều gì khiến bạn nghi ngờ?</h2>
        <p className="mt-3 text-white/90">Đừng vội tin tưởng. Hãy kiểm tra trước khi truy cập, chia sẻ hoặc cung cấp thông tin cá nhân.</p>
        <button
          type="button"
          onClick={() => scrollToSection('#security-tools')}
          className="mt-6 inline-block rounded-xl bg-white px-6 py-3 font-semibold text-slate-900 hover:bg-white/90"
        >
          Kiểm tra ngay
        </button>
      </section>
    </div>
  );
}