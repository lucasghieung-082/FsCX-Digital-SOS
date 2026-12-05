import { useEffect, useMemo, useState } from 'react';
import { Link } from 'react-router-dom';
import { applyImageFallback } from '../utils/imageFallback';

type Article = { title: string; link: string; desc: string; pubDate: string; category: string; publisher?: string; image?: string | null };

const categories = ['Tất cả tin tức', 'Cảnh báo lừa đảo', 'An ninh mạng', 'Phishing & Website giả mạo', 'AI & Deepfake', 'Bảo mật dữ liệu', 'Bảo vệ tài khoản', 'Chính sách & Cảnh báo chính thức'];

function strip(s: string) {
  return s.normalize('NFD').replace(/[\u0300-\u036f]/g, '').toLowerCase().trim();
}

export function NewsPage() {
  const [articles, setArticles] = useState<Article[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [query, setQuery] = useState('');
  const [cat, setCat] = useState('Tất cả tin tức');
  const [pub, setPub] = useState('Tất cả nguồn');
  const [page, setPage] = useState(1);
  const pageSize = 6;

  useEffect(() => {
    fetch('/api/news').then(r => r.json()).then(d => {
      setArticles(d.articles || []);
      setLoading(false);
    }).catch(() => { setError('Không thể tải tin tức.'); setLoading(false); });
  }, []);

  const publishers = useMemo(() => ['Tất cả nguồn', ...Array.from(new Set(articles.map(a => a.publisher).filter(Boolean)))], [articles]);

  const filtered = useMemo(() => {
    const q = strip(query);
    let list = articles.filter(a => (cat === 'Tất cả tin tức' || a.category === cat) && (pub === 'Tất cả nguồn' || a.publisher === pub));
    if (q) list = list.filter(a => strip(a.title || '').includes(q) || strip(a.desc || '').includes(q));
    list = [...list].sort((a, b) => {
      const da = new Date(a.pubDate).getTime() || 0;
      const db = new Date(b.pubDate).getTime() || 0;
      return db - da;
    });
    return list;
  }, [articles, cat, pub, query]);

  useEffect(() => { setPage(1); }, [query, cat, pub]);

  const visible = filtered.slice(0, page * pageSize);
  const hasMore = visible.length < filtered.length;

  const reset = () => { setQuery(''); setCat('Tất cả tin tức'); setPub('Tất cả nguồn'); };

  return (
    <div className="space-y-10">
      <section className="text-center">
        <h1 className="text-4xl font-bold">TIN TỨC & CẢNH BÁO AN TOÀN SỐ</h1>
        <p className="mt-3 text-slate-300 max-w-3xl mx-auto">Cập nhật những nguy cơ trên không gian mạng, cảnh báo thủ đoạn lừa đảo và kiến thức giúp bạn bảo vệ bản thân trong môi trường số.</p>
        <input value={query} onChange={e => setQuery(e.target.value)} placeholder="Tìm kiếm bài báo..." className="mt-5 w-full max-w-xl rounded-xl border border-white/10 bg-white/10 px-4 py-3 text-slate-100 placeholder:text-slate-500 focus:ring-1 focus:ring-fscx-orange focus:border-fscx-orange focus:outline-none" />
      </section>
      <div className="flex flex-wrap gap-2 items-center">
        {categories.map(c => (
          <button key={c} onClick={() => setCat(c)} className={`rounded-full px-4 py-2 text-sm ${cat === c ? 'bg-fscx-orange text-white' : 'bg-white/10 text-white/80 hover:bg-white/20'}`}>{c}</button>
        ))}
        <select value={pub} onChange={e => setPub(e.target.value)} className="rounded-full px-4 py-2 text-sm bg-white/10 text-white border border-white/10">
          {publishers.map(p => <option key={p} value={p}>{p}</option>)}
        </select>
        <button onClick={reset} className="rounded-full px-4 py-2 text-sm bg-white/10 text-white hover:bg-white/20">Đặt lại</button>
      </div>
      <p className="text-slate-400 text-sm">{filtered.length} bài viết phù hợp</p>
      {loading && <p className="text-slate-400">Đang tải...</p>}
      {error && <p className="text-red-400 text-sm">{error}</p>}
      {!loading && filtered.length === 0 && <p className="text-slate-400">Không có bài viết phù hợp.</p>}

      {visible.length > 0 && (
        <section>
          <h2 className="text-2xl font-bold mb-4">Tin tức mới nhất</h2>
          <div className="grid gap-6 md:grid-cols-2 lg:grid-cols-3">
            {visible.map((a, i) => (
              <a key={i} href={a.link} target="_blank" rel="noopener noreferrer" className="flex flex-col rounded-2xl border border-white/10 bg-white/5 overflow-hidden hover:bg-white/8 transition">
                <div className="relative h-48 md:h-56 w-full overflow-hidden">
                  {a.image ? (
                    <img src={a.image} alt="" className="h-full w-full object-cover object-center" loading="lazy" onError={applyImageFallback} />
                  ) : (
                    <div className="h-full w-full bg-white/10 flex items-center justify-center">
                      <span className="text-xs text-white/40 font-medium">Không có hình ảnh</span>
                    </div>
                  )}
                </div>
                <div className="p-4 sm:p-5 flex-1 flex flex-col">
                  <p className="text-xs font-semibold text-fscx-orange uppercase tracking-wider">{a.category}</p>
                  <p className="mt-1 text-xs text-slate-400">{a.publisher}</p>
                  <h3 className="mt-2 font-semibold leading-tight line-clamp-2 text-slate-200">{a.title}</h3>
                  <p className="mt-3 text-sm text-slate-400 line-clamp-3">{a.desc.replace(/<[^>]+>/g, '')}</p>
                  <p className="mt-auto text-xs text-slate-500">{a.pubDate}</p>
                </div>
              </a>
            ))}
          </div>
          {hasMore && <button onClick={() => setPage(p => p + 1)} className="mt-6 inline-flex rounded-xl bg-fscx-orange px-5 py-2 text-sm font-semibold text-white hover:bg-fscx-orange-hover">Xem thêm</button>}
        </section>
      )}
    </div>
  );
}
