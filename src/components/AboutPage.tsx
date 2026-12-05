import { Link } from 'react-router-dom';

export function AboutPage() {
  return (
    <div className="space-y-10">
      <section className="text-center">
        <h1 className="text-4xl font-bold">Về FsCX</h1>
        <p className="mt-3 text-white/75 max-w-3xl mx-auto">FsCX — FPT School Code X là đơn vị phát triển dự án DIGITAL SOS, nền tảng hỗ trợ nhận diện và xử lý các dấu hiệu lừa đảo trực tuyến.</p>
      </section>
      <section className="rounded-3xl border border-white/10 bg-white/5 p-6">
        <h2 className="text-2xl font-bold">GIỚI THIỆU FsCX</h2>
        <p className="mt-3 text-white/70">FsCX là đơn vị phát triển DIGITAL SOS, nền tảng hỗ trợ nhận diện và xử lý các dấu hiệu lừa đảo trực tuyến, nâng cao nhận thức an toàn số cho người dùng.</p>
      </section>
      <section className="grid gap-6 md:grid-cols-2">
        <div className="rounded-2xl border border-white/10 bg-white/5 p-6">
          <h3 className="text-xl font-semibold text-fscx-orange">Sứ mệnh</h3>
          <p className="mt-2 text-white/70">Giúp người dùng nhận diện các nguy cơ lừa đảo và hình thành thói quen an toàn số.</p>
        </div>
        <div className="rounded-2xl border border-white/10 bg-white/5 p-6">
          <h3 className="text-xl font-semibold text-fscx-orange">Tầm nhìn</h3>
          <p className="mt-2 text-white/70">Làm cho kiến thức an toàn số và công cụ kiểm tra dễ tiếp cận hơn với mọi người.</p>
        </div>
      </section>
      <section className="rounded-3xl border border-white/10 bg-white/5 p-6">
        <h2 className="text-2xl font-bold">Giá trị cốt lõi</h2>
        <ul className="mt-3 list-disc pl-5 text-white/70 space-y-1">
          <li>An toàn và trách nhiệm.</li>
          <li>Minh bạch và chính xác.</li>
          <li>Dễ tiếp cận.</li>
          <li>Học hỏi và đổi mới.</li>
          <li>Vì cộng đồng.</li>
        </ul>
      </section>
      <section className="rounded-3xl border border-white/10 bg-white/5 p-6">
        <h2 className="text-2xl font-bold">DIGITAL SOS là gì?</h2>
        <p className="mt-3 text-white/70">DIGITAL SOS cung cấp các công cụ kiểm tra liên kết, tệp tin, mật khẩu, email, số điện thoại, QR và cộng đồng báo cáo lừa đảo. Kết quả chỉ mang tính hỗ trợ, không phải bằng chứng tuyệt đối.</p>
      </section>
      <div className="flex flex-wrap gap-3">
        <Link to="/#security-tools" className="rounded-xl bg-fscx-orange px-5 py-3 font-semibold text-white hover:bg-fscx-orange-hover">Công cụ</Link>
        <Link to="/news" className="rounded-xl border border-white/20 px-5 py-3 font-semibold text-white hover:bg-white/10">Tin tức</Link>
        <Link to="/how-it-works" className="rounded-xl border border-white/20 px-5 py-3 font-semibold text-white hover:bg-white/10">Cách hoạt động</Link>
        <Link to="/community/report" className="rounded-xl border border-white/20 px-5 py-3 font-semibold text-white hover:bg-white/10">Báo cáo</Link>
      </div>
    </div>
  );
}
