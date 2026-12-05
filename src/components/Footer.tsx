import { Link } from 'react-router-dom';

const toolLinks = [
  ['Password Checker', '/tools/password-checker'],
  ['URL Checker', '/tools/url-checker'],
  ['File Scanner', '/tools/file-scanner'],
  ['Email Phishing', '/tools/email-checker'],
];

export function Footer() {
  return (
    <footer className="border-t border-white/10 bg-[#020617]/80">
      <div className="mx-auto grid max-w-7xl gap-8 px-6 py-12 md:grid-cols-4">
        <div>
          <div className="mb-3 flex items-center gap-3">
            <img src="/assets/fpt-school-logo.png" alt="FsCX" className="h-8 object-contain" />
            <span className="font-bold text-white">DIGITAL SOS</span>
          </div>
          <p className="text-sm text-white/60">
            Bộ công cụ an toàn số miễn phí của FsCX — FPT School Code X, giúp mọi người nhận diện lừa đảo và bảo vệ bản thân trên không gian mạng.
          </p>
        </div>
        <div>
          <h3 className="mb-3 text-sm font-semibold text-white">Điều hướng</h3>
          <div className="space-y-2 text-sm text-white/60">
            <Link to="/" className="block hover:text-white">Trang chủ</Link>
            <Link to="/#security-tools" className="block hover:text-white">Công cụ</Link>
            <Link to="/news" className="block hover:text-white">Tin tức</Link>
            <Link to="/for-who" className="block hover:text-white">Dành cho ai?</Link>
            <Link to="/about" className="block hover:text-white">Về FsCX</Link>
          </div>
        </div>
        <div>
          <h3 className="mb-3 text-sm font-semibold text-white">Công cụ bảo mật</h3>
          <div className="space-y-2 text-sm text-white/60">
            {toolLinks.map(([name, href]) => (
              <Link key={name} to={href} className="block hover:text-white">{name}</Link>
            ))}
          </div>
        </div>
        <div>
          <h3 className="mb-3 text-sm font-semibold text-white">Tài nguyên</h3>
          <div className="space-y-2 text-sm text-white/60">
            <Link to="/how-it-works" className="block hover:text-white">Cách hoạt động</Link>
            <Link to="/faq" className="block hover:text-white">FAQ</Link>
            <Link to="/news" className="block hover:text-white">Cẩm nang bảo mật</Link>
          </div>
        </div>
      </div>
      <div className="border-t border-white/10 px-6 py-4 text-center text-xs text-white/40">
        © {new Date().getFullYear()} FsCX — FPT School Code X. DIGITAL SOS.
      </div>
    </footer>
  );
}