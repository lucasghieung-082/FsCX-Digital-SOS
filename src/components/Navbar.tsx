import { useEffect, useRef, useState } from 'react';
import { Link, NavLink, useLocation } from 'react-router-dom';
import { ChevronDown, Menu, X } from 'lucide-react';
import { motion, AnimatePresence } from 'motion/react';

const toolLinks: [string, string][] = [
  ['Kiểm tra URL', '/tools/url-checker'],
  ['Kiểm tra mật khẩu', '/tools/password-checker'],
  ['URL Checker', '/tools/url-checker'],
  ['IP Checker', '/tools/ip-checker'],
  ['File Scanner', '/tools/file-scanner'],
  ['Email Phishing', '/tools/email-checker'],
  ['QR Scanner', '/tools/qr-scanner'],
];

const knowledgeLinks: [string, string][] = [
  ['Hướng dẫn an toàn số', '/news'],
  ['Nhận diện lừa đảo', '/news'],
  ['Bảo vệ tài khoản', '/news'],
  ['Cẩm nang bảo mật', '/news'],
];

export function scrollToSection(hash: string) {
  const id = hash.replace('#', '');
  const el = document.getElementById(id);
  if (!el) return;

  const headerEl = document.querySelector('header');
  const headerHeight = headerEl ? headerEl.getBoundingClientRect().height : 64;
  const viewportHeight = window.innerHeight;
  const availableHeight = viewportHeight - headerHeight;
  const rect = el.getBoundingClientRect();
  const sectionHeight = rect.height;
  const absoluteTop = rect.top + window.pageYOffset;

  let targetTop: number;
  if (sectionHeight <= availableHeight) {
    // Section fits below the header: center it vertically in the available space
    const offset = (availableHeight - sectionHeight) / 2;
    targetTop = absoluteTop - headerHeight - offset;
  } else {
    // Section is taller than the viewport: show its top just below the header
    targetTop = absoluteTop - headerHeight;
  }

  window.scrollTo({ top: targetTop, behavior: 'smooth' });
}

function useScrollToHash() {
  useEffect(() => {
    const hash = window.location.hash;
    if (hash) {
      const timer = setTimeout(() => scrollToSection(hash), 50);
      return () => clearTimeout(timer);
    }
  }, []);
}

function Dropdown({ label, items }: { label: string; items: [string, string][] }) {
  const [open, setOpen] = useState(false);
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    const onClick = (e: MouseEvent) => {
      if (!ref.current?.contains(e.target as Node)) setOpen(false);
    };
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setOpen(false);
    };
    document.addEventListener('mousedown', onClick);
    document.addEventListener('keydown', onKey);
    return () => {
      document.removeEventListener('mousedown', onClick);
      document.removeEventListener('keydown', onKey);
    };
  }, []);
  return (
    <div ref={ref} className="relative">
      <button
        type="button"
        aria-haspopup="menu"
        aria-expanded={open}
        onClick={() => setOpen((v) => !v)}
        className="flex items-center gap-1 text-white/70 hover:text-white transition"
      >
        {label}
        <ChevronDown className={`h-4 w-4 transition ${open ? 'rotate-180' : ''}`} />
      </button>
      <AnimatePresence>
        {open && (
          <motion.div
            initial={{ opacity: 0, y: 8 }}
            animate={{ opacity: 1, y: 0 }}
            exit={{ opacity: 0, y: 8 }}
            transition={{ duration: 0.16 }}
            className="absolute left-0 top-full z-50 mt-3 min-w-56 rounded-2xl border border-white/10 bg-[#0b1220]/95 p-2 shadow-2xl backdrop-blur-xl"
          >
            {items.map(([name, href]) => (
              <Link
                key={name + href}
                to={href}
                onClick={() => setOpen(false)}
                className="block rounded-xl px-3 py-2 text-sm text-white/75 hover:bg-white/10 hover:text-white"
              >
                {name}
              </Link>
            ))}
          </motion.div>
        )}
      </AnimatePresence>
    </div>
  );
}

export function Navbar() {
  const [mobileOpen, setMobileOpen] = useState(false);
  const location = useLocation();
  useEffect(() => setMobileOpen(false), [location.pathname]);
  useScrollToHash();

  return (
    <header className="sticky top-0 z-40 border-b border-white/10 bg-[#0b1220]/85 backdrop-blur-xl">
      <div className="mx-auto flex h-16 max-w-7xl items-center justify-between px-6">
        <Link to="/" className="flex items-center gap-3">
          <img src="/assets/fpt-school-logo.png" alt="FsCX" className="h-8 object-contain" />
          <span className="font-bold tracking-tight text-white">DIGITAL SOS</span>
        </Link>

        <nav className="hidden items-center gap-6 text-sm md:flex">
          <NavLink to="/" className={({ isActive }) => (isActive ? 'text-white' : 'text-white/70 hover:text-white')}>
            Trang chủ
          </NavLink>
          <Dropdown label="Công cụ" items={toolLinks} />
          <NavLink to="/news" className={({ isActive }) => (isActive ? 'text-white' : 'text-white/70 hover:text-white')}>
            Tin tức
          </NavLink>
          <NavLink to="/for-who" className={({ isActive }) => (isActive ? 'text-white' : 'text-white/70 hover:text-white')}>
            Dành cho ai?
          </NavLink>
          <NavLink to="/about" className={({ isActive }) => (isActive ? 'text-white' : 'text-white/70 hover:text-white')}>
            Về FsCX
          </NavLink>
        </nav>

        <div className="hidden items-center gap-3 md:flex">
          <button
            type="button"
            onClick={() => scrollToSection('#security-tools')}
            className="rounded-xl bg-fscx-orange px-4 py-2 text-sm font-semibold text-white transition hover:bg-fscx-orange-hover"
          >
            Kiểm tra ngay
          </button>
        </div>

        <button
          type="button"
          className="md:hidden text-white/80"
          onClick={() => setMobileOpen((v) => !v)}
          aria-label="Toggle menu"
        >
          {mobileOpen ? <X className="h-6 w-6" /> : <Menu className="h-6 w-6" />}
        </button>
      </div>

      <AnimatePresence>
        {mobileOpen && (
          <motion.div
            initial={{ height: 0, opacity: 0 }}
            animate={{ height: 'auto', opacity: 1 }}
            exit={{ height: 0, opacity: 0 }}
            className="overflow-hidden border-t border-white/10 md:hidden"
          >
            <div className="space-y-2 px-6 py-4 text-sm">
              <Link to="/" className="block text-white/80">Trang chủ</Link>
              <button
                type="button"
                onClick={() => { setMobileOpen(false); scrollToSection('#security-tools'); }}
                className="block w-full text-left text-white/80"
              >
                Công cụ
              </button>
              <Link to="/news" className="block text-white/80">Tin tức</Link>
              <Link to="/for-who" className="block text-white/80">Dành cho ai?</Link>
              <Link to="/about" className="block text-white/80">Về FsCX</Link>
              <button
                type="button"
                onClick={() => { setMobileOpen(false); scrollToSection('#security-tools'); }}
                className="mt-3 block w-full text-left rounded-xl bg-fscx-orange px-4 py-2 text-center font-semibold text-white"
              >
                Kiểm tra ngay
              </button>
            </div>
          </motion.div>
        )}
      </AnimatePresence>
    </header>
  );
}
