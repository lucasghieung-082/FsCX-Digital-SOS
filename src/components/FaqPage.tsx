import { useState, useMemo } from 'react';
import { Link } from 'react-router-dom';
import { motion, AnimatePresence } from 'motion/react';

const categories = ['Tổng quan', 'Hướng dẫn sử dụng', 'Kết quả kiểm tra', 'Quyền riêng tư', 'Công nghệ và AI', 'Báo cáo lừa đảo'];

const faqs: { cat: string; q: string; a: string; link?: string }[] = [
  { cat: 'Tổng quan', q: 'DIGITAL SOS là gì?', a: 'DIGITAL SOS là công cụ hỗ trợ kiểm tra liên kết, tệp tin, mật khẩu, email, số điện thoại và các dấu hiệu lừa đảo trực tuyến.' },
  { cat: 'Tổng quan', q: 'DIGITAL SOS có miễn phí không?', a: 'Công cụ hiện tại được cung cấp miễn phí cho người dùng.' },
  { cat: 'Tổng quan', q: 'Tôi có cần tạo tài khoản không?', a: 'Không bắt buộc. Nhiều công cụ có thể sử dụng ngay mà không cần đăng nhập.' },
  { cat: 'Tổng quan', q: 'Ai có thể sử dụng DIGITAL SOS?', a: 'Mọi người dùng Internet, đặc biệt là học sinh, sinh viên, phụ huynh và giáo viên.' },
  { cat: 'Hướng dẫn sử dụng', q: 'Làm thế nào để kiểm tra một đường link đáng ngờ?', a: 'Dán đường link vào công cụ kiểm tra URL và xem kết quả phân tích cấu trúc và cảnh báo.' },
  { cat: 'Hướng dẫn sử dụng', q: 'Có thể kiểm tra tệp tin không?', a: 'Có, công cụ quét tệp tin hỗ trợ kiểm tra hash và tệp tin đáng ngờ.' },
  { cat: 'Hướng dẫn sử dụng', q: 'DIGITAL SOS có hỗ trợ điện thoại không?', a: 'Giao diện responsive, có thể sử dụng trên điện thoại.' },
  { cat: 'Hướng dẫn sử dụng', q: 'Tôi nên làm gì nếu phát hiện dấu hiệu lừa đảo?', a: 'Ngừng truy cập, không nhập thông tin, và báo cáo cho cơ quan chức năng nếu cần.' },
  { cat: 'Kết quả kiểm tra', q: 'Kết quả kiểm tra có chính xác tuyệt đối không?', a: 'Không. Kết quả chỉ mang tính tham khảo và hỗ trợ ra quyết định.' },
  { cat: 'Kết quả kiểm tra', q: 'Nếu hệ thống không phát hiện nguy cơ thì có nghĩa là an toàn không?', a: 'Không. Không phát hiện nguy cơ không đồng nghĩa với an toàn tuyệt đối.' },
  { cat: 'Kết quả kiểm tra', q: 'Kết quả kiểm tra có thể sai không?', a: 'Có thể. Các công cụ tự động có thể bỏ sót hoặc báo động giả.' },
  { cat: 'Kết quả kiểm tra', q: 'Tôi nên làm gì sau khi xem kết quả?', a: 'Đọc khuyến nghị và thực hiện các bước bảo vệ tài khoản nếu cần.' },
  { cat: 'Quyền riêng tư', q: 'Thông tin tôi nhập có được lưu lại không?', a: 'Một số dữ liệu có thể được lưu cục bộ hoặc trên server tùy công cụ; chi tiết cần xác nhận từ chủ dự án.' },
  { cat: 'Quyền riêng tư', q: 'DIGITAL SOS có chia sẻ dữ liệu của tôi không?', a: 'Chưa có thông tin chính thức; cần xác nhận từ chủ dự án.' },
  { cat: 'Quyền riêng tư', q: 'Có thể xóa dữ liệu đã nhập không?', a: 'Một số dữ liệu có thể xóa cục bộ; chi tiết cần xác nhận.' },
  { cat: 'Quyền riêng tư', q: 'DIGITAL SOS có yêu cầu quyền truy cập thiết bị không?', a: 'Một số công cụ như quét QR cần quyền camera; người dùng có thể từ chối.' },
  { cat: 'Công nghệ và AI', q: 'DIGITAL SOS có sử dụng AI không?', a: 'Một số tính năng có thể sử dụng AI nếu đã cấu hình API key; hiện trạng cần xác nhận.' },
  { cat: 'Công nghệ và AI', q: 'Công cụ sử dụng những nguồn nào?', a: 'Sử dụng kiểm tra cục bộ và các nhà cung cấp threat intelligence khi được cấu hình.' },
  { cat: 'Công nghệ và AI', q: 'AI có thể thay thế chuyên gia an ninh mạng không?', a: 'Không. AI chỉ hỗ trợ, không thay thế chuyên gia.' },
  { cat: 'Công nghệ và AI', q: 'Dữ liệu có được gửi đến AI không?', a: 'Cần xác nhận từ chủ dự án về dữ liệu gửi đến AI.' },
  { cat: 'Báo cáo lừa đảo', q: 'Tôi có thể gửi báo cáo về một trường hợp lừa đảo không?', a: 'Có, có trang báo cáo cộng đồng để gửi thông tin lừa đảo.' },
  { cat: 'Báo cáo lừa đảo', q: 'Báo cáo có được duyệt không?', a: 'Có thể có bước duyệt/moderation; chi tiết cần xác nhận.' },
  { cat: 'Báo cáo lừa đảo', q: 'Tôi có thể xem các báo cáo khác không?', a: 'Có, có trang danh sách báo cáo cộng đồng.' },
  { cat: 'Báo cáo lừa đảo', q: 'Báo cáo có được bảo mật không?', a: 'Chi tiết bảo mật báo cáo cần xác nhận từ chủ dự án.' },
];

export function FaqPage() {
  const [query, setQuery] = useState('');
  const [cat, setCat] = useState('Tất cả');
  const [open, setOpen] = useState<number | null>(null);

  const filtered = useMemo(() => {
    return faqs.filter(f => (cat === 'Tất cả' || f.cat === cat) && (f.q.toLowerCase().includes(query.toLowerCase()) || f.a.toLowerCase().includes(query.toLowerCase())));
  }, [query, cat]);

  return (
    <div className="space-y-8">
      <section className="text-center">
        <h1 className="text-4xl font-bold">Câu hỏi thường gặp</h1>
        <p className="mt-3 text-white/75">Tìm câu trả lời nhanh cho các thắc mắc về DIGITAL SOS.</p>
      </section>
      <div className="flex flex-col gap-3 sm:flex-row sm:items-center">
        <input value={query} onChange={e => setQuery(e.target.value)} placeholder="Tìm kiếm câu hỏi..." className="flex-1 rounded-xl bg-white/90 px-4 py-3 text-slate-900" />
      </div>
      <div className="flex flex-wrap gap-2">
        {['Tất cả', ...categories].map(c => (
          <button key={c} onClick={() => setCat(c)} className={`rounded-full px-4 py-2 text-sm ${cat === c ? 'bg-fscx-orange text-white' : 'bg-white/10 text-white/80 hover:bg-white/20'}`}>{c}</button>
        ))}
      </div>
      {filtered.length === 0 && <p className="text-white/60">Không tìm thấy câu hỏi phù hợp.</p>}
      <div className="space-y-3">
        {filtered.map((f, i) => (
          <div key={i} className="rounded-2xl border border-white/10 bg-white/5 p-4">
            <button className="w-full text-left font-semibold" onClick={() => setOpen(open === i ? null : i)}>{f.q}</button>
            <AnimatePresence>
              {open === i && (
                <motion.p initial={{ height: 0, opacity: 0 }} animate={{ height: 'auto', opacity: 1 }} exit={{ height: 0, opacity: 0 }} className="mt-2 text-white/75 overflow-hidden">
                  {f.a}
                </motion.p>
              )}
            </AnimatePresence>
          </div>
        ))}
      </div>
      <div className="text-center">
        <Link to="/#security-tools" className="text-cyan-300 hover:underline">Xem các công cụ →</Link>
      </div>
    </div>
  );
}
