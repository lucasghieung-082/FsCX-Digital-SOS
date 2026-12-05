import { useState } from 'react';
import { Link } from 'react-router-dom';

export function CommunityReportPage() {
  const [type, setType] = useState('url');
  const [value, setValue] = useState('');
  const [description, setDescription] = useState('');
  const [status, setStatus] = useState('');

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    setStatus('');
    if (!value.trim() || !description.trim()) {
      setStatus('Vui lòng nhập đầy đủ thông tin.');
      return;
    }
    const res = await fetch('/api/community-reports', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ type, value: value.trim(), description: description.trim() }),
    });
    const data = await res.json();
    if (!res.ok) {
      setStatus(data.error || 'Gửi báo cáo thất bại.');
      return;
    }
    setStatus('Đã gửi báo cáo. Báo cáo ở trạng thái chờ kiểm duyệt.');
    setValue('');
    setDescription('');
  };

  return (
    <section className="mx-auto max-w-3xl space-y-6">
      <div>
        <h1 className="text-3xl font-bold">Tố cáo lừa đảo</h1>
        <p className="mt-2 text-white/70">Gửi báo cáo về URL, số điện thoại, email hoặc tài khoản đáng ngờ. Không gửi mật khẩu, OTP hay thông tin đăng nhập.</p>
      </div>
      <form onSubmit={submit} className="rounded-3xl border border-white/10 bg-white/5 p-6 space-y-4">
        <select value={type} onChange={(e) => setType(e.target.value)} className="w-full rounded-xl bg-white/90 px-4 py-3 text-slate-900">
          <option value="url">URL</option>
          <option value="phone">Số điện thoại</option>
          <option value="email">Email</option>
          <option value="bank">Tài khoản ngân hàng</option>
        </select>
        <input value={value} onChange={(e) => setValue(e.target.value)} className="w-full rounded-xl bg-white/90 px-4 py-3 text-slate-900" placeholder="Giá trị cần báo cáo" />
        <textarea value={description} onChange={(e) => setDescription(e.target.value)} rows={5} className="w-full rounded-xl bg-white/90 px-4 py-3 text-slate-900" placeholder="Mô tả sự việc" />
        <button type="submit" className="rounded-xl bg-fscx-orange px-4 py-3 font-semibold text-white">Gửi báo cáo</button>
        {status && <p className="text-sm text-white/80">{status}</p>}
      </form>
      <Link to="/community/reports" className="text-fscx-orange hover:underline">Xem cảnh báo cộng đồng</Link>
    </section>
  );
}
