import { Link } from 'react-router-dom';
import { motion } from 'motion/react';

const steps = [
  { title: 'Chọn nội dung cần kiểm tra', desc: 'Chọn công cụ phù hợp: URL, email, số điện thoại, IP, tệp tin, QR, mật khẩu hoặc tin nhắn.' },
  { title: 'Cung cấp thông tin cần thiết', desc: 'Nhập hoặc dán thông tin được yêu cầu. Một số công cụ chỉ cần dữ liệu cục bộ.' },
  { title: 'Hệ thống tiến hành phân tích', desc: 'Thực hiện kiểm tra cục bộ và, nếu được cấu hình, truy vấn các nguồn threat intelligence.' },
  { title: 'Xem kết quả và hướng xử lý', desc: 'Đọc phân loại, bằng chứng và khuyến nghị. Không có kết quả nào đảm bảo an toàn tuyệt đối.' },
];

export function HowItWorksPage() {
  return (
    <div className="space-y-10">
      <section className="text-center">
        <h1 className="text-4xl font-bold">DIGITAL SOS hoạt động như thế nào?</h1>
        <p className="mt-3 text-white/75 max-w-3xl mx-auto">Khám phá cách DIGITAL SOS hỗ trợ bạn kiểm tra thông tin đáng ngờ, nhận diện dấu hiệu lừa đảo và đưa ra hướng xử lý phù hợp.</p>
      </section>
      <section className="grid gap-6 md:grid-cols-2">
        {steps.map((s, i) => (
          <motion.div key={i} initial={{ opacity: 0, y: 12 }} whileInView={{ opacity: 1, y: 0 }} viewport={{ once: true }} className="rounded-2xl border border-white/10 bg-white/5 p-6">
            <div className="text-fscx-orange font-bold">Bước {i + 1}</div>
            <h3 className="mt-2 text-xl font-semibold">{s.title}</h3>
            <p className="mt-2 text-white/70">{s.desc}</p>
          </motion.div>
        ))}
      </section>
      <section className="rounded-3xl border border-white/10 bg-white/5 p-6">
        <h2 className="text-2xl font-bold">Giới hạn</h2>
        <ul className="mt-3 list-disc pl-5 text-white/70 space-y-1">
          <li>Không công cụ nào đảm bảo chính xác tuyệt đối.</li>
          <li>Dữ liệu từ nhà cung cấp có thể không đầy đủ.</li>
          <li>Kết quả sạch không đồng nghĩa với an toàn tuyệt đối.</li>
        </ul>
      </section>
      <div className="flex flex-wrap gap-3">
        <Link to="/#security-tools" className="rounded-xl bg-fscx-orange px-5 py-3 font-semibold text-white hover:bg-fscx-orange-hover">Công cụ</Link>
        <Link to="/news" className="rounded-xl border border-white/20 px-5 py-3 font-semibold text-white hover:bg-white/10">Tin tức</Link>
        <Link to="/faq" className="rounded-xl border border-white/20 px-5 py-3 font-semibold text-white hover:bg-white/10">FAQ</Link>
      </div>
    </div>
  );
}
