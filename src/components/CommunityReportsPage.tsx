import { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';

type Report = { id: string; type: string; value: string; description: string; status: string; createdAt: string };

export function CommunityReportsPage() {
  const [query, setQuery] = useState('');
  const [reports, setReports] = useState<Report[]>([]);
  const [loading, setLoading] = useState(false);

  const load = async () => {
    setLoading(true);
    const res = await fetch(`/api/community-reports?q=${encodeURIComponent(query)}`);
    const data = await res.json();
    setReports(data.reports || []);
    setLoading(false);
  };

  useEffect(() => { load(); }, []);

  return (
    <section className="mx-auto max-w-5xl space-y-6">
      <div className="flex items-center justify-between gap-4">
        <div>
          <h1 className="text-3xl font-bold">Cảnh báo cộng đồng</h1>
          <p className="mt-2 text-white/70">Tìm kiếm báo cáo lừa đảo từ cộng đồng. Báo cáo chưa xác minh không được coi là cảnh báo chính thức.</p>
        </div>
        <Link to="/community/report" className="rounded-xl bg-fscx-orange px-4 py-2 font-semibold text-white">Gửi báo cáo</Link>
      </div>
      <div className="flex gap-2">
        <input value={query} onChange={(e) => setQuery(e.target.value)} className="flex-1 rounded-xl bg-white/90 px-4 py-3 text-slate-900" placeholder="Tìm theo URL, số điện thoại, email, tài khoản..." />
        <button onClick={load} className="rounded-xl bg-fscx-orange px-4 py-3 font-semibold text-white">Tìm</button>
      </div>
      {loading ? <p>Đang tải...</p> : (
        <div className="space-y-3">
          {reports.length === 0 && <p className="text-white/60">Không có báo cáo phù hợp. Không kết luận đối tượng an toàn.</p>}
          {reports.map((r) => (
            <div key={r.id} className="rounded-2xl border border-white/10 bg-white/5 p-4">
              <p className="font-semibold">{r.type}: {r.value}</p>
              <p className="text-sm text-white/65">{r.description}</p>
              <p className="mt-2 text-xs text-white/45">Trạng thái: {r.status} · {new Date(r.createdAt).toLocaleString('vi-VN')}</p>
            </div>
          ))}
        </div>
      )}
    </section>
  );
}
