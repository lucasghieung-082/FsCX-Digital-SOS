import { useState } from 'react';
import { ArrowRight, CheckCircle2, HelpCircle, ShieldAlert, Volume2 } from 'lucide-react';
import type { Language, NavSection, UserProfile } from '../types/safety';

interface UserGuideViewProps {
  lang: Language;
  profile: UserProfile;
  onNavigate: (section: NavSection) => void;
  onUpdateProfile: (patch: Partial<UserProfile>) => void;
  onOpenQuickAiHelper: (initialQuestion?: string) => void;
}

type GuideAudienceTab = 'youth' | 'senior';

export function UserGuideView({
  lang,
  profile,
  onNavigate,
  onUpdateProfile,
  onOpenQuickAiHelper,
}: UserGuideViewProps) {
  const [audienceTab, setAudienceTab] = useState<GuideAudienceTab>('youth');

  const steps: Array<{
    emoji: string;
    titleVi: string;
    titleEn: string;
    descVi: string;
    descEn: string;
    tipVi: string;
    tipEn: string;
    actionLabelVi: string;
    actionLabelEn: string;
    target: NavSection;
  }> = [
    {
      emoji: '🏠',
      titleVi: '1. Trang chủ — Kiểm tra nhanh trong 3 giây',
      titleEn: '1. Home — Check Anything in 3 Seconds',
      descVi:
        'Ngay khi mở DIGITAL SOS, bạn chỉ cần dán tin nhắn lạ hoặc đường link vào ô lớn ở đầu trang rồi bấm "Kiểm tra ngay".',
      descEn:
        'Right when you open DIGITAL SOS, paste any strange message or link into the top box and tap "Check Now".',
      tipVi: 'Mẹo: Nếu bạn lỡ bấm vào link xấu, hãy bấm ngay nút đỏ 🆘 ở góc phải Trang chủ!',
      tipEn: 'Tip: If you clicked a bad link, tap the red 🆘 button on Home right away!',
      actionLabelVi: 'Về Trang chủ',
      actionLabelEn: 'Go to Home',
      target: 'home',
    },
    {
      emoji: '💬',
      titleVi: '2. Kiểm tra Tin nhắn, Email & Ảnh chụp màn hình',
      titleEn: '2. Check SMS, Emails & Screenshots',
      descVi:
        'Không cần rành công nghệ! Bạn có thể dán chữ tin nhắn SMS, tiêu đề Email, hoặc bấm nút "Tải ảnh chụp" để AI tự đọc chữ trên ảnh và chỉ ra câu dụ dỗ.',
      descEn:
        'No tech skills needed! Paste SMS text, email subject/body, or upload a screenshot image so AI reads the text (OCR) and highlights suspicious phrases.',
      tipVi: 'Có sẵn 3 tin nhắn mẫu để bạn bấm thử trước cho quen tay.',
      tipEn: 'Try the 3 built-in sample messages to practice safely.',
      actionLabelVi: 'Mở Kiểm tra tin nhắn',
      actionLabelEn: 'Open Message Scanner',
      target: 'scanner',
    },
    {
      emoji: '🔗',
      titleVi: '3. Kiểm tra Đường link lạ trước khi bấm',
      titleEn: '3. Inspect Strange Links Before Tapping',
      descVi:
        'Dán địa chỉ website (http://... hoặc link rút gọn) để xem tên miền thật, khóa bảo mật HTTPS và dấu hiệu giả mạo ngân hàng, trường học hay quà tặng.',
      descEn:
        'Paste any URL (or short link) to reveal its true root domain, HTTPS lock status, and lookalike bank or prize impersonation signs.',
      tipVi: 'Lưu ý: Chỉ vì chưa thấy dấu hiệu xấu không có nghĩa an toàn 100%, hãy luôn thận trọng.',
      tipEn: 'Note: Clean checks mean "Relatively Safe", never 100% guaranteed.',
      actionLabelVi: 'Mở Kiểm tra đường link',
      actionLabelEn: 'Open Link Checker',
      target: 'link',
    },
    {
      emoji: '🤖',
      titleVi: '4. Hỏi SOS & Bạn nhỏ AI ở góc phải dưới',
      titleEn: '4. Ask SOS & Bottom-Right AI Buddy',
      descVi:
        'Bất cứ lúc nào thấy từ ngữ khó hiểu hoặc bối rối, hãy bấm vào biểu tượng 🧑‍🎓 ở góc dưới bên phải màn hình để hỏi AI giải thích ngay tại chỗ, hoặc mở mục Hỏi SOS để trò chuyện chi tiết.',
      descEn:
        'Whenever a word or situation feels confusing, tap the 🧑‍🎓 buddy icon at the bottom-right corner for quick AI explanations anywhere, or open Ask SOS for full step-by-step advice.',
      tipVi: 'Phù hợp cho cả học sinh hỏi bài lẫn cô bác lớn tuổi hỏi cách xử lý bình tĩnh.',
      tipEn: 'Great for both young students and older adults seeking calm guidance.',
      actionLabelVi: 'Mở Hỏi SOS',
      actionLabelEn: 'Open Ask SOS',
      target: 'assistant',
    },
    {
      emoji: '🎓',
      titleVi: '5. Học An toàn mạng qua 10 màn chơi vui',
      titleEn: '5. Practice with 10 Fun Safety Levels',
      descVi:
        'Vào mục "Học an toàn mạng" để vừa chơi vừa luyện phản xạ chống tin nhắn rác, học bài ngắn 1 phút, làm trắc nghiệm và xem bảng xếp hạng lớp.',
      descEn:
        'Open Safety Academy to practice 10 interactive levels, read 1-minute lessons, take quizzes, and climb the class leaderboard.',
      tipVi: 'Hoàn thành bài học và màn chơi sẽ cộng điểm XP vào hồ sơ của bạn!',
      tipEn: 'Every completed lesson and scenario adds XP to your profile!',
      actionLabelVi: 'Vào Học an toàn mạng',
      actionLabelEn: 'Open Safety Academy',
      target: 'academy',
    },
    {
      emoji: '👤',
      titleVi: '6. Đổi Tên, Avatar & Bật Chữ lớn cho người lớn tuổi',
      titleEn: '6. Edit Name, Avatar & Enable Large Text',
      descVi:
        'Bấm vào tên của bạn ở góc trên bên phải (hoặc mục Hồ sơ & Cài đặt) để đổi tên hiển thị, chọn/tải ảnh đại diện, chọn độ tuổi giải thích và bật Chế độ chữ lớn.',
      descEn:
        'Click your name at the top-right (or Profile & Settings) to update your display name, upload a photo avatar, switch reading age level, and turn on Large Text mode.',
      tipVi: 'Bạn cũng có thể lấy mã nhúng hoặc link chia sẻ công khai ngay trong mục này.',
      tipEn: 'You can also copy embed snippets or your public Shared App URL here.',
      actionLabelVi: 'Mở Hồ sơ & Cài đặt',
      actionLabelEn: 'Open Profile & Settings',
      target: 'profile',
    },
  ];

  const riskLevels = [
    {
      emoji: '🟢',
      badge: lang === 'vi' ? 'Cấp 1 · An toàn tương đối' : 'Level 1 · Relatively Safe',
      desc:
        lang === 'vi'
          ? 'Chưa phát hiện dấu hiệu lừa đảo rõ ràng, nhưng vẫn kiểm tra kỹ trước khi nhập mật khẩu.'
          : 'No clear scam signs found yet, though you should still double-check before entering passwords.',
      style: 'border-teal-200 bg-teal-50/70 text-teal-950',
    },
    {
      emoji: '🟡',
      badge: lang === 'vi' ? 'Cấp 2 · Cần chú ý' : 'Level 2 · Needs Attention',
      desc:
        lang === 'vi'
          ? 'Có vài điểm hơi lạ (như link rút gọn hoặc thiếu HTTPS). Nên chậm lại kiểm tra.'
          : 'A few unusual traits (shortened URL or missing HTTPS). Slow down and verify.',
      style: 'border-amber-200 bg-amber-50/80 text-amber-950',
    },
    {
      emoji: '🟠',
      badge: lang === 'vi' ? 'Cấp 3 · Đáng ngờ' : 'Level 3 · Suspicious',
      desc:
        lang === 'vi'
          ? 'Xuất hiện nhiều chiêu hối thúc hoặc giả danh. Không bấm link, không trả lời vội.'
          : 'Multiple urgency or impersonation tactics found. Do not click or reply quickly.',
      style: 'border-orange-200 bg-orange-50/80 text-orange-950',
    },
    {
      emoji: '🔴',
      badge: lang === 'vi' ? 'Cấp 4 · Nguy hiểm' : 'Level 4 · Danger',
      desc:
        lang === 'vi'
          ? 'Nguy cơ lừa đảo rất cao (đòi OTP, giả mạo ngân hàng). Dừng lại ngay và hỏi người thân!'
          : 'Very high scam risk (OTP demand, fake bank domain). Stop immediately and ask family!',
      style: 'border-red-200 bg-red-50/80 text-red-950',
    },
  ];

  return (
    <div className="space-y-8" data-testid="user-guide-view">
      {/* Friendly Welcome Hero */}
      <section className="rounded-2xl border border-slate-700 bg-slate-950 p-6 text-white sm:p-8">
        <div className="flex flex-col gap-5 lg:flex-row lg:items-center lg:justify-between">
          <div className="space-y-3">
            <span className="inline-flex items-center gap-2 rounded-full border border-cyan-500/40 bg-cyan-950/80 px-3 py-1 text-xs font-semibold text-cyan-200">
              <span>📖</span>
              <span>
                {lang === 'vi'
                  ? 'Cẩm nang sử dụng dễ hiểu cho mọi lứa tuổi'
                  : 'Friendly Step-by-Step Guide for Everyone'}
              </span>
            </span>
            <h1 className="text-2xl font-bold tracking-tight text-white sm:text-3xl">
              {lang === 'vi'
                ? 'Hướng dẫn sử dụng DIGITAL SOS 🛡️'
                : 'How to Use DIGITAL SOS 🛡️'}
            </h1>
            <p className="max-w-2xl text-sm leading-relaxed text-slate-300">
              {lang === 'vi'
                ? 'Dù bạn là học sinh mới làm quen Internet 🎒 hay cô bác, phụ huynh ít dùng công nghệ 👵👴, bạn chỉ cần làm theo vài bước đơn giản dưới đây để kiểm tra tin nhắn và đường link an toàn.'
                : 'Whether you are a young student 🎒 or a parent/senior less familiar with technology 👵👴, follow these simple steps to check messages and links safely.'}
            </p>
          </div>

          <div className="flex flex-wrap gap-2.5 shrink-0">
            <button
              type="button"
              onClick={() =>
                onUpdateProfile({ largeTextMode: !profile.largeTextMode })
              }
              className={`inline-flex items-center gap-2 rounded-xl border px-4 py-2.5 text-xs font-semibold transition-colors ${
                profile.largeTextMode
                  ? 'border-cyan-400 bg-cyan-600 text-white'
                  : 'border-slate-700 bg-slate-900 text-slate-200 hover:border-cyan-500'
              }`}
            >
              <span>🔍</span>
              <span>
                {lang === 'vi'
                  ? profile.largeTextMode
                    ? 'Đang bật: Chữ lớn dễ đọc ✓'
                    : 'Bật Chữ lớn cho người lớn tuổi'
                  : profile.largeTextMode
                    ? 'Large Text Mode: ON ✓'
                    : 'Enable Large Text Mode'}
              </span>
            </button>

            <button
              type="button"
              onClick={() =>
                onOpenQuickAiHelper(
                  lang === 'vi'
                    ? 'Hãy hướng dẫn mình cách dùng DIGITAL SOS thật ngắn gọn và dễ hiểu nhé!'
                    : 'Explain how to use DIGITAL SOS simply in 3 quick steps!'
                )
              }
              className="inline-flex items-center gap-2 rounded-xl bg-surface-2 px-4 py-2.5 text-xs font-bold text-slate-950 transition-colors hover:bg-cyan-50"
            >
              <span>🧑‍🎓</span>
              <span>
                {lang === 'vi' ? 'Nhờ AI giải thích nhanh' : 'Ask AI Buddy to Explain'}
              </span>
            </button>
          </div>
        </div>
      </section>

      {/* Audience Switcher: Youth vs Elderly / Parents */}
      <section className="rounded-xl border border-slate-700 bg-surface-2 p-5 sm:p-6">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-700 pb-4">
          <div>
            <h2 className="text-base font-bold text-slate-100">
              {lang === 'vi'
                ? '✨ Lời khuyên dành riêng cho bạn'
                : '✨ Tailored Tips for Your Needs'}
            </h2>
            <p className="mt-0.5 text-xs text-slate-300">
              {lang === 'vi'
                ? 'Chọn nhóm phù hợp để xem cách dùng thuận tiện nhất.'
                : 'Choose the group that fits you best.'}
            </p>
          </div>
          <div className="flex gap-2">
            <button
              type="button"
              onClick={() => setAudienceTab('youth')}
              className={`inline-flex items-center gap-1.5 rounded-lg px-3.5 py-2 text-xs font-semibold transition-colors ${
                audienceTab === 'youth'
                  ? 'bg-slate-900 text-white'
                  : 'border border-slate-700 bg-surface-1 text-slate-200 hover:bg-slate-100'
              }`}
            >
              <span>🎒</span>
              <span>{lang === 'vi' ? 'Bạn trẻ & Học sinh' : 'Students & Youth'}</span>
            </button>
            <button
              type="button"
              onClick={() => setAudienceTab('senior')}
              className={`inline-flex items-center gap-1.5 rounded-lg px-3.5 py-2 text-xs font-semibold transition-colors ${
                audienceTab === 'senior'
                  ? 'bg-slate-900 text-white'
                  : 'border border-slate-700 bg-surface-1 text-slate-200 hover:bg-slate-100'
              }`}
            >
              <span>👵</span>
              <span>{lang === 'vi' ? 'Cô bác & Phụ huynh' : 'Seniors & Parents'}</span>
            </button>
          </div>
        </div>

        {audienceTab === 'youth' ? (
          <div className="mt-4 grid grid-cols-1 gap-3 text-xs leading-relaxed text-slate-200 md:grid-cols-3">
            <div className="rounded-lg border border-cyan-100 bg-cyan-50/50 p-4">
              <p className="font-bold text-slate-100">🎮 {lang === 'vi' ? 'Thấy link nhận skin / quà miễn phí?' : 'Free game skin or gift links?'}</p>
              <p className="mt-1.5">
                {lang === 'vi'
                  ? 'Đừng đăng nhập tài khoản game hay Facebook vào link lạ! Hãy copy link dán vào mục 🔗 Kiểm tra đường link trước.'
                  : 'Never log into your game or social account on strange links! Paste it into Check Link first.'}
              </p>
            </div>
            <div className="rounded-lg border border-cyan-100 bg-cyan-50/50 p-4">
              <p className="font-bold text-slate-100">📸 {lang === 'vi' ? 'Lười gõ chữ? Chụp màn hình gửi AI!' : 'Too long to type? Upload a screenshot!'}</p>
              <p className="mt-1.5">
                {lang === 'vi'
                  ? 'Chụp ảnh tin nhắn TikTok, Zalo, Messenger rồi tải lên tab "Ảnh chụp", SOSI sẽ tự đọc chữ và báo nguy cơ giúp bạn.'
                  : 'Take a screenshot of any chat and upload it under Screenshot tab—SOSI reads and inspects it automatically.'}
              </p>
            </div>
            <div className="rounded-lg border border-cyan-100 bg-cyan-50/50 p-4">
              <p className="font-bold text-slate-100">🏆 {lang === 'vi' ? 'Cày XP trong Học viện An toàn mạng' : 'Earn XP in Safety Academy'}</p>
              <p className="mt-1.5">
                {lang === 'vi'
                  ? 'Đổi tên & avatar ngầu trong Hồ sơ, sau đó chơi 10 màn "Chơi để bảo vệ" để leo top bảng xếp hạng lớp nhé!'
                  : 'Customize your name & avatar, then play the 10-level game to top your class leaderboard!'}
              </p>
            </div>
          </div>
        ) : (
          <div className="mt-4 grid grid-cols-1 gap-3 text-xs leading-relaxed text-slate-200 md:grid-cols-3">
            <div className="rounded-lg border border-amber-200 bg-amber-50/60 p-4">
              <p className="font-bold text-slate-100">🔍 {lang === 'vi' ? 'Bật Chữ lớn & Nghe đọc to' : 'Large Text & Voice Read-Aloud'}</p>
              <p className="mt-1.5">
                {lang === 'vi'
                  ? 'Cô bác có thể bấm nút "Bật Chữ lớn" ở ngay phía trên, và sau mỗi lần kiểm tra có thể bấm nút 🔊 "Nghe SOSI đọc kết quả" cho đỡ mỏi mắt.'
                  : 'Tap "Enable Large Text Mode" above, and after any scan use the 🔊 "Listen to SOSI read aloud" button.'}
              </p>
            </div>
            <div className="rounded-lg border border-amber-200 bg-amber-50/60 p-4">
              <p className="font-bold text-slate-100">🏦 {lang === 'vi' ? 'Tin nhắn giả công an, ngân hàng, điện lực' : 'Fake police, bank, or utility texts'}</p>
              <p className="mt-1.5">
                {lang === 'vi'
                  ? 'Gặp tin nhắn dọa khóa tài khoản, đòi chuyển tiền hay bấm link cập nhật VNeID/ngân hàng: tuyệt đối không làm theo, hãy dán vào DIGITAL SOS kiểm tra ngay.'
                  : 'Never rush when a message threatens to freeze your bank account. Paste it into DIGITAL SOS first.'}
              </p>
            </div>
            <div className="rounded-lg border border-amber-200 bg-amber-50/60 p-4">
              <p className="font-bold text-slate-100">🧑‍🎓 {lang === 'vi' ? 'Cần hỏi gì, bấm bạn nhỏ góc dưới phải' : 'Tap the bottom-right buddy anytime'}</p>
              <p className="mt-1.5">
                {lang === 'vi'
                  ? 'Góc dưới bên phải luôn có bạn nhỏ AI sẵn sàng trả lời thật chậm rãi, dễ hiểu mọi thắc mắc của cô bác.'
                  : 'The 🧑‍🎓 AI helper at the bottom-right corner is always ready to answer calmly in plain language.'}
              </p>
            </div>
          </div>
        )}
      </section>

      {/* 6 Step-by-Step Feature Cards */}
      <section aria-label={lang === 'vi' ? 'Các bước sử dụng từng mục' : 'Feature walkthrough'}>
        <h2 className="text-base font-bold text-slate-100">
          {lang === 'vi'
            ? '🧭 Hướng dẫn từng khu vực trong MAIN MENU'
            : '🧭 Step-by-Step Guide to Every Menu Section'}
        </h2>
        <div className="mt-3 grid grid-cols-1 gap-4 md:grid-cols-2">
          {steps.map((step) => (
            <article
              key={step.target}
              className="flex flex-col justify-between rounded-xl border border-slate-700 bg-surface-2 p-5 transition-colors hover:border-cyan-600"
            >
              <div>
                <div className="flex items-start gap-3">
                  <span
                    aria-hidden="true"
                    className="flex h-11 w-11 shrink-0 items-center justify-center rounded-xl border border-slate-700 bg-surface-1 text-xl"
                  >
                    {step.emoji}
                  </span>
                  <div>
                    <h3 className="text-sm font-bold text-slate-100">
                      {lang === 'vi' ? step.titleVi : step.titleEn}
                    </h3>
                    <p className="mt-1.5 text-xs leading-relaxed text-slate-300">
                      {lang === 'vi' ? step.descVi : step.descEn}
                    </p>
                  </div>
                </div>
                <p className="mt-3 rounded-lg border border-slate-100 bg-surface-1 px-3 py-2 text-xs text-slate-200">
                  💡 {lang === 'vi' ? step.tipVi : step.tipEn}
                </p>
              </div>
              <div className="mt-4 pt-2">
                <button
                  type="button"
                  onClick={() => onNavigate(step.target)}
                  className="inline-flex items-center gap-1.5 text-xs font-semibold text-cyan-700 hover:text-cyan-800"
                >
                  <span>{lang === 'vi' ? step.actionLabelVi : step.actionLabelEn}</span>
                  <ArrowRight className="h-3.5 w-3.5" />
                </button>
              </div>
            </article>
          ))}
        </div>
      </section>

      {/* 4 Risk Colors Reference */}
      <section className="rounded-xl border border-slate-700 bg-surface-2 p-6">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h2 className="text-base font-bold text-slate-100">
            {lang === 'vi'
              ? '🚦 Cách đọc 4 mức cảnh báo khi có kết quả'
              : '🚦 Understanding the 4 Safety Levels'}
          </h2>
          <span className="inline-flex items-center gap-1 text-xs text-slate-500">
            <Volume2 className="h-3.5 w-3.5" />
            <span>
              {lang === 'vi'
                ? 'Mỗi báo cáo đều có nút nghe đọc to'
                : 'Every report includes audio read-aloud'}
            </span>
          </span>
        </div>

        <div className="mt-4 grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
          {riskLevels.map((lvl) => (
            <div key={lvl.badge} className={`rounded-xl border p-4 text-xs ${lvl.style}`}>
              <p className="font-bold">
                {lvl.emoji} {lvl.badge}
              </p>
              <p className="mt-1.5 leading-relaxed opacity-90">{lvl.desc}</p>
            </div>
          ))}
        </div>
      </section>

      {/* Golden 3-NO Rules */}
      <section className="rounded-xl border border-red-200 bg-red-50/70 p-6">
        <div className="flex items-center gap-2 text-red-900">
          <ShieldAlert className="h-5 w-5" />
          <h2 className="text-base font-bold">
            {lang === 'vi'
              ? '🛡️ Nguyên tắc 3 KHÔNG để luôn an toàn trên mạng'
              : '🛡️ Golden 3-NO Rules to Stay Safe Online'}
          </h2>
        </div>
        <div className="mt-4 grid grid-cols-1 gap-3 text-xs leading-relaxed text-slate-800 md:grid-cols-3">
          <div className="flex items-start gap-2.5 rounded-lg border border-red-200 bg-surface-2 p-4">
            <span aria-hidden="true" className="text-lg">🚫</span>
            <p>
              {lang === 'vi'
                ? 'KHÔNG đọc mã OTP, mật khẩu hay số thẻ ngân hàng cho bất kỳ ai (kể cả người tự xưng công an, nhân viên ngân hàng).'
                : 'NEVER share OTP codes, passwords, or bank PINs with anyone—even callers claiming to be police or bank staff.'}
            </p>
          </div>
          <div className="flex items-start gap-2.5 rounded-lg border border-red-200 bg-surface-2 p-4">
            <span aria-hidden="true" className="text-lg">⏳</span>
            <p>
              {lang === 'vi'
                ? 'KHÔNG vội chuyển tiền hay bấm link nhận quà khi thấy lời hối thúc "còn 5 phút", "khóa tài khoản ngay".'
                : 'DO NOT rush to transfer money or claim prizes when pressured with urgent deadlines.'}
            </p>
          </div>
          <div className="flex items-start gap-2.5 rounded-lg border border-red-200 bg-surface-2 p-4">
            <span aria-hidden="true" className="text-lg">📞</span>
            <p>
              {lang === 'vi'
                ? 'LUÔN kiểm tra lại bằng DIGITAL SOS, hỏi người thân đáng tin cậy hoặc gọi số hotline chính thức.'
                : 'ALWAYS check with DIGITAL SOS, ask a trusted family member, or call the official hotline.'}
            </p>
          </div>
        </div>
        <div className="mt-4 flex flex-wrap items-center gap-3">
          <button
            type="button"
            onClick={() => onNavigate('scanner')}
            className="inline-flex items-center gap-1.5 rounded-lg bg-slate-900 px-4 py-2 text-xs font-semibold text-white hover:bg-slate-800"
          >
            <CheckCircle2 className="h-3.5 w-3.5" />
            <span>{lang === 'vi' ? 'Thực hành kiểm tra tin nhắn ngay' : 'Try Checking a Message Now'}</span>
          </button>
          <button
            type="button"
            onClick={() =>
              onOpenQuickAiHelper(
                lang === 'vi'
                  ? 'Khi nhận tin nhắn lạ đòi mã OTP thì mình phải làm gì?'
                  : 'What should I do if a strange message asks for my OTP?'
              )
            }
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-surface-2 px-4 py-2 text-xs font-semibold text-slate-800 hover:bg-surface-1"
          >
            <HelpCircle className="h-3.5 w-3.5 text-cyan-700" />
            <span>{lang === 'vi' ? 'Thử hỏi bạn AI góc dưới phải' : 'Try Bottom-Right AI Helper'}</span>
          </button>
        </div>
      </section>
    </div>
  );
}

