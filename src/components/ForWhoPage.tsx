import { Link } from 'react-router-dom';
import { applyImageFallback } from '../utils/imageFallback';

const groups = [
  {
    title: 'Học sinh, sinh viên',
    desc: 'Nhận biết đường link giả mạo, tin nhắn lừa đảo và những rủi ro khi sử dụng Internet hằng ngày.',
    help: 'DIGITAL SOS giúp bạn kiểm tra thông tin đáng ngờ trước khi click hoặc chia sẻ, đồng thời cung cấp kiến thức an toàn số dễ hiểu.',
    cta: 'Khám phá cách bảo vệ bản thân',
    to: '/news',
    img: 'https://images.pexels.com/photos/35108631/pexels-photo-35108631.jpeg?auto=compress&cs=tinysrgb&w=1200',
    credit: 'ANH LÊ',
    source: 'https://www.pexels.com/photo/young-vietnamese-student-in-classroom-setting-35108631/',
    objectPosition: 'center center',
  },
  {
    title: 'Phụ huynh',
    desc: 'Đối mặt với mạo danh, tin nhắn khẩn cấp giả và yêu cầu thanh toán đáng ngờ.',
    help: 'DIGITAL SOS giúp bạn kiểm tra thông tin trước khi hành động và hiểu rõ các dấu hiệu cảnh báo.',
    cta: 'Tìm hiểu thêm',
    to: '/how-it-works',
    img: 'https://images.pexels.com/photos/16526197/pexels-photo-16526197.jpeg?auto=compress&cs=tinysrgb&w=1200',
    credit: 'Quyển Phạm Xuân Lang Thang',
    source: 'https://www.pexels.com/photo/young-family-with-a-son-walking-in-a-market-and-taking-a-selfie-with-a-smartphone-16526197/',
    objectPosition: 'center 40%',
  },
  {
    title: 'Giáo viên và nhà trường',
    desc: 'Mạo danh nhà trường, thông báo giả và liên kết đáng ngờ trong môi trường giáo dục.',
    help: 'DIGITAL SOS hỗ trợ xây dựng thói quen an toàn số và nhận diện nguy cơ cho học sinh.',
    cta: 'Tìm hiểu thêm',
    to: '/about',
    img: 'https://images.pexels.com/photos/35131382/pexels-photo-35131382.jpeg?auto=compress&cs=tinysrgb&w=1200',
    credit: 'ANH LÊ',
    source: 'https://www.pexels.com/photo/vietnamese-school-classroom-with-students-and-teachers-35131382/',
    objectPosition: 'center center',
  },
  {
    title: 'Người dùng Internet',
    desc: 'Website giả mạo, email phishing, số điện thoại đáng ngờ và tài khoản mạng xã hội giả.',
    help: 'DIGITAL SOS giúp bạn chủ động kiểm tra và nhận diện dấu hiệu trước khi truy cập hoặc chia sẻ.',
    cta: 'Bắt đầu kiểm tra',
    to: '/#security-tools',
    img: 'https://images.pexels.com/photos/37559654/pexels-photo-37559654.jpeg?auto=compress&cs=tinysrgb&w=1200',
    credit: 'nhavantuonglai',
    source: 'https://www.pexels.com/photo/focused-woman-working-on-laptop-in-vietnamese-cafe-37559654/',
    objectPosition: 'center 30%',
  },
  {
    title: 'Cộng đồng và tổ chức',
    desc: 'Chia sẻ thông tin về các trường hợp lừa đảo để cộng đồng cùng cảnh giác.',
    help: 'DIGITAL SOS cung cấp kênh báo cáo cộng đồng; báo cáo có thể cần kiểm duyệt trước khi hiển thị.',
    cta: 'Gửi báo cáo',
    to: '/community/report',
    img: 'https://images.pexels.com/photos/33488285/pexels-photo-33488285.jpeg?auto=compress&cs=tinysrgb&w=1200',
    credit: 'Anh Lee',
    source: 'https://www.pexels.com/photo/casual-classroom-gathering-in-ha-n-i-vietnam-33488285/',
    objectPosition: 'center center',
  },
];

export function ForWhoPage() {
  return (
    <div className="space-y-10">
      <section className="text-center">
        <h1 className="text-3xl font-bold tracking-tight text-white sm:text-4xl">DIGITAL SOS dành cho ai?</h1>
        <p className="mt-3 text-slate-300 max-w-3xl mx-auto">DIGITAL SOS hỗ trợ nhiều nhóm người dùng trong việc nhận diện và xử lý các dấu hiệu lừa đảo trực tuyến.</p>
      </section>
      <div className="grid gap-6 sm:gap-8 md:grid-cols-2 lg:grid-cols-3">
        {groups.map((g) => (
          <div key={g.title} className="flex flex-col rounded-2xl border border-white/10 bg-white/5 overflow-hidden hover:bg-white/8 transition">
            <div className="relative h-48 md:h-56 w-full overflow-hidden">
              <img
                src={g.img}
                alt={g.title}
                className="h-full w-full object-cover"
                style={{ objectPosition: g.objectPosition }}
                loading="lazy"
                onError={applyImageFallback}
              />
            </div>
            <div className="p-4 sm:p-5 flex-1 flex flex-col">
              <p className="text-xs font-semibold text-fscx-orange uppercase tracking-wider">{g.desc}</p>
              <h3 className="mt-2 text-lg font-semibold leading-tight text-white">{g.title}</h3>
              <p className="mt-3 text-sm text-slate-400 leading-relaxed line-clamp-3">{g.help}</p>
              <p className="mt-auto text-xs text-slate-500">Ảnh: <a href={g.source} target="_blank" rel="noopener noreferrer" className="underline hover:text-fscx-orange">{g.credit}</a></p>
              <Link to={g.to} className="mt-4 inline-flex items-center justify-center gap-2 rounded-xl bg-fscx-orange px-4 py-2 text-sm font-semibold text-white hover:bg-fscx-orange-hover">{g.cta}</Link>
            </div>
          </div>
        ))}
      </div>
    </div>
  );
}