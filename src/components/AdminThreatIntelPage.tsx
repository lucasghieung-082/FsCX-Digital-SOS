import { useState } from 'react';

export function AdminThreatIntelPage() {
  const [token, setToken] = useState('');
  const [status, setStatus] = useState<any>(null);
  const [loading, setLoading] = useState(false);

  const load = async () => {
    setLoading(true);
    const res = await fetch('/api/threat-intelligence/status', { headers: { 'X-Moderation-Token': token } });
    setStatus(await res.json());
    setLoading(false);
  };

  const health = async () => {
    setLoading(true);
    const res = await fetch('/api/threat-intelligence/health', { headers: { 'X-Moderation-Token': token } });
    setStatus(await res.json());
    setLoading(false);
  };

  return (
    <section className="mx-auto max-w-4xl space-y-6">
      <h1 className="text-3xl font-bold">Admin Threat Intelligence</h1>
      <input value={token} onChange={(e) => setToken(e.target.value)} className="w-full rounded-xl bg-white/90 px-4 py-3 text-slate-900" placeholder="Moderation token" type="password" />
      <div className="flex gap-2">
        <button onClick={load} className="rounded-xl bg-fscx-orange px-4 py-3 font-semibold text-white">Status</button>
        <button onClick={health} className="rounded-xl border border-white/10 px-4 py-3 text-white/80">Health check</button>
      </div>
      {loading && <p>Đang tải...</p>}
      {status && <pre className="rounded-2xl border border-white/10 bg-black/20 p-4 text-xs overflow-auto">{JSON.stringify(status, null, 2)}</pre>}
    </section>
  );
}
