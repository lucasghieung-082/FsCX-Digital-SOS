import type { RiskReport } from '../types/safety.ts';

export interface BrandRegistryItem {
  brand: string;
  keywords: string[];
  officialDomains: string[];
}

export const OFFICIAL_BRAND_REGISTRY: BrandRegistryItem[] = [
  {
    brand: 'Vietcombank',
    keywords: ['vietcombank', 'vcb', 'vcbdigibank'],
    officialDomains: ['vietcombank.com.vn'],
  },
  {
    brand: 'Techcombank',
    keywords: ['techcombank', 'tcb'],
    officialDomains: ['techcombank.com', 'techcombank.com.vn'],
  },
  {
    brand: 'BIDV',
    keywords: ['bidv', 'smartbanking'],
    officialDomains: ['bidv.com.vn'],
  },
  {
    brand: 'MB Bank',
    keywords: ['mbbank', 'mb-bank'],
    officialDomains: ['mbbank.com.vn'],
  },
  {
    brand: 'ACB',
    keywords: ['acbonline', 'acb-bank'],
    officialDomains: ['acb.com.vn'],
  },
  {
    brand: 'VPBank',
    keywords: ['vpbank', 'vpbankneo'],
    officialDomains: ['vpbank.com.vn'],
  },
  {
    brand: 'Agribank',
    keywords: ['agribank'],
    officialDomains: ['agribank.com.vn'],
  },
  {
    brand: 'MoMo',
    keywords: ['momo'],
    officialDomains: ['momo.vn'],
  },
  {
    brand: 'ZaloPay',
    keywords: ['zalopay'],
    officialDomains: ['zalopay.vn'],
  },
  {
    brand: 'Shopee',
    keywords: ['shopee'],
    officialDomains: ['shopee.vn', 'shopee.com'],
  },
  {
    brand: 'Google',
    keywords: ['google', 'gmail'],
    officialDomains: ['google.com', 'google.com.vn', 'accounts.google.com'],
  },
  {
    brand: 'Facebook / Meta',
    keywords: ['facebook', 'fb-security', 'meta-verify'],
    officialDomains: ['facebook.com', 'fb.com', 'meta.com'],
  },
  {
    brand: 'Apple',
    keywords: ['apple', 'icloud'],
    officialDomains: ['apple.com', 'icloud.com'],
  },
  {
    brand: 'Microsoft',
    keywords: ['microsoft', 'office365', 'outlook'],
    officialDomains: ['microsoft.com', 'live.com', 'office.com', 'outlook.com'],
  },
  {
    brand: 'Cổng Dịch vụ công / Chính phủ',
    keywords: ['dichvucong', 'vneid', 'congan', 'bo-cong-an'],
    officialDomains: ['dichvucong.gov.vn', 'chinhphu.vn', 'bocongan.gov.vn'],
  },
];

export const SUSPICIOUS_TLDS = new Set([
  'xyz',
  'top',
  'click',
  'tk',
  'ml',
  'ga',
  'cf',
  'gq',
  'icu',
  'vip',
  'club',
  'work',
  'loan',
  'cam',
  'buzz',
  'rest',
  'surf',
  'monster',
  'shop',
  'online',
  'site',
]);

export const URL_SHORTENERS = new Set([
  'bit.ly',
  'tinyurl.com',
  't.co',
  'cutt.ly',
  'shorturl.at',
  'rb.gy',
  'is.gd',
  'ow.ly',
  'goo.gl',
  's.id',
  'rebrand.ly',
]);

export const KNOWN_PHISHING_PATTERNS = [
  'vietcombank-xacthuc',
  'vcb-digibank-verify',
  'momo-nhanthuong',
  'dichvucong-vneid-capnhat',
  'facebook-ban-quyen-vip',
  'tcb-khoataikhoan',
  'shopee-tuyen-ctv',
];

export interface SafetyAlert {
  id: string;
  date: string;
  severity: 'high' | 'medium';
  categoryVi: string;
  categoryEn: string;
  titleVi: string;
  titleEn: string;
  summaryVi: string;
  summaryEn: string;
  sampleTriggerText: string;
}

export const LATEST_SAFETY_ALERTS: SafetyAlert[] = [
  {
    id: 'alert-bank-otp',
    date: '2026-11-17',
    severity: 'high',
    categoryVi: 'Giả mạo Ngân hàng',
    categoryEn: 'Bank Impersonation',
    titleVi: 'Tin nhắn SMS giả danh ngân hàng báo "tài khoản bị khóa sau 2 giờ"',
    titleEn: 'Fake bank SMS claiming "account locks in 2 hours"',
    summaryVi: 'Kẻ gian chèn đường link đuôi .xyz hoặc .top yêu cầu nhập mật khẩu và mã OTP để hủy khóa.',
    summaryEn: 'Attackers embed .xyz or .top links asking for passwords and OTP codes to unlock.',
    sampleTriggerText:
      '[VIETCOMBANK] Tai khoan cua quy khach se bi tam khoa trong 2 gio do phat hien dang nhap la. Vui long xac thuc ngay tai: http://vietcombank-xacthuc-otp.xyz/login va nhap ma OTP de giu tai khoan.',
  },
  {
    id: 'alert-teacher-tuition',
    date: '2026-11-16',
    severity: 'high',
    categoryVi: 'Học đường',
    categoryEn: 'School Scam',
    titleVi: 'Giả danh giáo viên chủ nhiệm nhắn tin đóng học phí gấp hoặc nhận hỗ trợ',
    titleEn: 'Fake homeroom teacher messages demanding urgent tuition transfer',
    summaryVi: 'Đối tượng dùng tài khoản lạ nhắn phụ huynh chuyển khoản vào số tài khoản cá nhân ngoài trường.',
    summaryEn: 'Scammers message parents from unknown accounts requesting transfers to personal bank accounts.',
    sampleTriggerText:
      'Chao phu huynh, co la giao vien chu nhiem lop. Nha truong yeu cau dong gap khoan phi on thi 850.000d trong hom nay vao STK ca nhan 0912883921 de kip danh sach, khong thi em se bi xoa ten.',
  },
  {
    id: 'alert-vneid-link',
    date: '2026-11-15',
    severity: 'medium',
    categoryVi: 'Giả mạo Cơ quan Nhà nước',
    categoryEn: 'Authority Impersonation',
    titleVi: 'Cuộc gọi hoặc link lạ yêu cầu cài ứng dụng cập nhật định danh VNeID',
    titleEn: 'Calls or links urging installation of fake VNeID update apps',
    summaryVi: 'Không bao giờ cài file APK hoặc bấm vào link ngoài cổng .gov.vn chính thức.',
    summaryEn: 'Never install APK files or tap links outside official .gov.vn portals.',
    sampleTriggerText:
      'Thong bao khan tu Bo Cong An: Ho so dinh danh muc 2 cua ban bi loi. Truy cap http://dichvucong-vneid-capnhat.top de tai app cap nhat truoc 17h hom nay.',
  },
];

export const SAMPLE_DEMO_REPORT: RiskReport = {
  id: 'demo-report-01',
  sourceType: 'sms',
  score: 89,
  riskLevel: 'LEVEL_4_DANGER',
  summaryVi: 'Dừng lại! Có dấu hiệu nguy cơ cao. Hãy nhờ người lớn đáng tin cậy kiểm tra.',
  summaryEn: 'Stop! High-risk danger signals found. Ask a trusted adult to check.',
  signals: [
    {
      id: 'sensitive_credential_request',
      visualKind: 'secrets',
      shortTagVi: 'Muốn lấy thông tin bí mật',
      shortTagEn: 'Wants Secret Info',
      titleVi: 'Yêu cầu cung cấp thông tin nhạy cảm (OTP / mật khẩu)',
      titleEn: 'Requests sensitive credentials (OTP / password)',
      severity: 'high',
      points: 30,
      evidence: 'Cụm từ: "nhập mã OTP", "xác minh thông tin"',
      ruleCode: 'RULE-CRED-01',
      explainByAgeVi: {
        elementary:
          'Tin nhắn đang hỏi mã số bí mật (OTP). Con tuyệt đối không gửi và đưa điện thoại cho bố mẹ xem ngay nhé!',
        middle:
          'Kẻ xấu đang tìm cách lấy mã OTP hoặc mật khẩu. Ngân hàng thật không bao giờ yêu cầu nhập OTP qua đường link lạ.',
        adult:
          'Yêu cầu nhập mật khẩu, mã OTP hoặc thông tin tài khoản là dấu hiệu cần cảnh giác đặc biệt.',
      },
      explainByAgeEn: {
        elementary:
          'It asks for secret codes (OTP). Never share them—show this to your parents right away!',
        middle:
          'Scammers want your OTP or password. Real banks never ask for OTPs via random links.',
        adult:
          'Requesting passwords, OTP codes, or account credentials is a critical phishing indicator.',
      },
    },
    {
      id: 'embedded_suspicious_url',
      visualKind: 'link',
      shortTagVi: 'Đường link có dấu hiệu giả mạo',
      shortTagEn: 'Suspicious Link',
      titleVi: 'Đường link có dấu hiệu giả mạo thương hiệu hoặc tên miền lạ',
      titleEn: 'Embedded URL exhibits spoofing or suspicious domain traits',
      severity: 'high',
      points: 25,
      evidence: 'vietcombank-xacthuc-otp.xyz',
      ruleCode: 'RULE-URL-02',
      explainByAgeVi: {
        elementary:
          'Đường link trong tin nhắn nhìn giống trang giả có đuôi .xyz. Con đừng bấm vào nhé!',
        middle:
          'Link này gắn tên Vietcombank nhưng tên miền thật là .xyz, không phải trang chính thức vietcombank.com.vn.',
        adult:
          'Liên kết đính kèm sử dụng tên miền .xyz chưa xác thực để giả mạo thương hiệu ngân hàng.',
      },
      explainByAgeEn: {
        elementary: 'This .xyz link looks like a fake site. Do not tap it!',
        middle: 'It mentions Vietcombank, but .xyz is not the official vietcombank.com.vn domain.',
        adult: 'Embedded .xyz domain spoofs a financial brand.',
      },
    },
    {
      id: 'authority_brand_impersonation',
      visualKind: 'impersonation',
      shortTagVi: 'Giả danh người đáng tin',
      shortTagEn: 'Pretends to Be Trusted',
      titleVi: 'Mạo danh ngân hàng hoặc tổ chức uy tín qua kênh không chính thức',
      titleEn: 'Impersonates a bank or trusted institution via unofficial channel',
      severity: 'high',
      points: 19,
      evidence: 'Nhắc tên Vietcombank nhưng dùng tên miền .xyz',
      ruleCode: 'RULE-IMP-03',
      explainByAgeVi: {
        elementary:
          'Tin nhắn tự nhận là ngân hàng nhưng chưa có bằng chứng thật. Hãy hỏi bố mẹ hoặc thầy cô kiểm tra giúp nhé!',
        middle:
          'Tin nhắn tự xưng là ngân hàng để tạo lòng tin, nhưng đường link lại dẫn về trang web lạ.',
        adult:
          'Mạo danh tổ chức ngân hàng nhưng không sử dụng tên miền chính thức của tổ chức đó.',
      },
      explainByAgeEn: {
        elementary: 'It pretends to be a bank, so ask your parents to check it first!',
        middle: 'Claims to be a trusted bank while pointing to an unverified external link.',
        adult: 'Impersonates an official bank outside its verified domain.',
      },
    },
    {
      id: 'time_pressure_coercion',
      visualKind: 'urgency',
      shortTagVi: 'Dụ bạn làm thật nhanh',
      shortTagEn: 'Rushes You to Act',
      titleVi: 'Tạo áp lực về thời gian để ép hành động vội vàng',
      titleEn: 'Creates artificial time pressure to rush the recipient',
      severity: 'medium',
      points: 15,
      evidence: '"trong 2 giờ", "ngay lập tức"',
      ruleCode: 'RULE-URG-04',
      explainByAgeVi: {
        elementary:
          'Có người đang cố làm con sợ để con bấm vào link thật nhanh. Đừng bấm nhé! Hãy đưa điện thoại cho bố mẹ.',
        middle:
          'Tin nhắn sử dụng áp lực thời gian và yêu cầu xác minh thông tin. Đây là dấu hiệu thường gặp trong các vụ lừa đảo.',
        adult:
          'Nội dung sử dụng kỹ thuật tạo cảm giác cấp bách, thúc đẩy người nhận truy cập liên kết hoặc cung cấp thông tin cá nhân.',
      },
      explainByAgeEn: {
        elementary:
          'Someone is trying to scare you into clicking fast. Do not click—give the phone to your parents!',
        middle:
          'Uses time pressure and urgent verification threats—a classic scam tactic.',
        adult:
          'Applies artificial urgency to push the recipient into clicking or sharing personal data.',
      },
    },
  ],
  breakdown: [
    {
      id: 'sensitive_credential_request',
      labelVi: 'Muốn lấy thông tin bí mật (OTP / mật khẩu)',
      labelEn: 'Requests OTP / password',
      points: 30,
      severity: 'high',
    },
    {
      id: 'embedded_suspicious_url',
      labelVi: 'Đường link nghi giả mạo',
      labelEn: 'Suspicious / spoofed URL',
      points: 25,
      severity: 'high',
    },
    {
      id: 'authority_brand_impersonation',
      labelVi: 'Giả danh người đáng tin',
      labelEn: 'Institution impersonation',
      points: 19,
      severity: 'high',
    },
    {
      id: 'time_pressure_coercion',
      labelVi: 'Dụ bạn làm thật nhanh',
      labelEn: 'Time-pressure coercion',
      points: 15,
      severity: 'medium',
    },
  ],
  highlightedPhrases: ['nhập mã OTP', 'trong 2 giờ', 'http://vietcombank-xacthuc-otp.xyz/login'],
  explanationVi:
    'Nội dung sử dụng ngôn ngữ gây lo sợ về việc khóa tài khoản và thúc giục người nhận xác minh thông tin qua một đường link chưa được xác thực.',
  explanationEn:
    'The message uses fear-inducing account suspension threats and pressures the recipient to verify credentials via an unverified lookalike link.',
  explainByAgeVi: {
    elementary:
      'Có người đang cố làm con sợ để con bấm vào link và gửi mã bí mật. Đừng bấm nhé! Hãy đưa điện thoại cho bố mẹ hoặc thầy cô xem giúp.',
    middle:
      'Tin nhắn sử dụng áp lực thời gian ("trong 2 giờ") và giả danh ngân hàng để dụ bạn bấm vào link .xyz lấy mã OTP. Đây là dấu hiệu lừa đảo phổ biến.',
    adult:
      'Nội dung sử dụng kỹ thuật tạo cảm giác cấp bách, mạo danh tổ chức tài chính kết hợp liên kết .xyz chưa xác thực nhằm thu thập thông tin đăng nhập và OTP.',
  },
  explainByAgeEn: {
    elementary:
      'Someone is trying to scare you into tapping a link and sharing secret codes. Do not tap—show this to your parents or teacher!',
    middle:
      'The message combines a 2-hour threat and bank impersonation to lure you into a fake .xyz site to steal your OTP.',
    adult:
      'Uses urgent social engineering and brand spoofing (.xyz) to harvest banking credentials and OTPs.',
  },
  recommendationsVi: [
    'Dừng lại! Không nhấn vào đường link trong tin nhắn.',
    'Không cung cấp mã OTP, mật khẩu hoặc số thẻ cho bất kỳ ai.',
    'Nhờ bố mẹ, thầy cô hoặc mở ứng dụng ngân hàng chính thức để tự kiểm tra.',
  ],
  recommendationsEn: [
    'Stop! Do not click any link inside the message.',
    'Never share OTP codes, passwords, or card details.',
    'Ask a parent/teacher or check directly inside the official banking app.',
  ],
  checkedAt: '2026-11-17T08:30:00.000Z',
  isDemo: true,
  analysisEngine: 'Dữ liệu minh họa giao diện (Không phải kết quả quét thực tế)',
};

export interface LessonItem {
  id: string;
  number: string;
  durationMin: number;
  titleVi: string;
  titleEn: string;
  summaryVi: string;
  summaryEn: string;
  keySignsVi: string[];
  keySignsEn: string[];
  actionTipVi: string;
  actionTipEn: string;
}

export const ACADEMY_LESSONS: LessonItem[] = [
  {
    id: 'lesson-otp',
    number: '01',
    durationMin: 3,
    titleVi: 'Quy tắc vàng bảo vệ mã OTP và mật khẩu',
    titleEn: 'Golden Rules for Protecting OTP & Passwords',
    summaryVi:
      'Mã OTP là chìa khóa xác nhận giao dịch cuối cùng. Không ngân hàng, giáo viên hay cơ quan công an nào được phép hỏi mã OTP của bạn.',
    summaryEn:
      'An OTP is the final transaction authorization key. No bank, teacher, or authority will ever legitimately ask for your OTP.',
    keySignsVi: [
      'Người gọi tự xưng nhân viên hỗ trợ và xin đọc 6 số OTP vừa gửi về máy.',
      'Tin nhắn chứa link đăng nhập lại tài khoản để "hủy giao dịch lạ".',
      'Thúc giục đọc nhanh kẻo hết hạn trong 60 giây.',
    ],
    keySignsEn: [
      'Caller claims to be support and asks you to read out the 6-digit OTP.',
      'Message provides a link to log in and "cancel a suspicious transaction".',
      'Pressures you to act within 60 seconds.',
    ],
    actionTipVi: 'Cúp máy ngay lập tức và tự gọi lại đường dây nóng chính thức in trên thẻ hoặc website .com.vn / .gov.vn.',
    actionTipEn: 'Hang up immediately and call the official hotline printed on your card or official website.',
  },
  {
    id: 'lesson-url',
    number: '02',
    durationMin: 4,
    titleVi: 'Cách đọc cấu trúc tên miền để bóc trần link giả mạo',
    titleEn: 'Reading URL Structure to Spot Phishing Links',
    summaryVi:
      'Kẻ lừa đảo thường đặt tên thương hiệu ở phần phụ (subdomain) hoặc thêm dấu gạch ngang để đánh lừa mắt thường.',
    summaryEn:
      'Attackers often place trusted brand names in subdomains or add hyphens to mimic legitimate websites.',
    keySignsVi: [
      'Tên miền chính (ngay trước dấu / đầu tiên) không phải tên miền chính thức, ví dụ: vietcombank.xacthuc.xyz.',
      'Dùng đuôi tên miền lạ như .xyz, .top, .click, .icu thay vì .vn, .com.vn, .edu.vn.',
      'Dùng link rút gọn (bit.ly, cutt.ly) trong thông báo tài chính hoặc nhà trường.',
    ],
    keySignsEn: [
      'The root domain before the first slash does not match the official domain (e.g. vietcombank.xacthuc.xyz).',
      'Uses high-risk TLDs like .xyz, .top, .click, .icu instead of official domains.',
      'Uses URL shorteners in financial or school notifications.',
    ],
    actionTipVi: 'Luôn kiểm tra phần tên miền gốc nằm ngay bên trái dấu "/" đầu tiên và quét trước bằng SOS Link Checker.',
    actionTipEn: 'Always inspect the root domain directly to the left of the first "/" and scan with SOS Link Checker.',
  },
  {
    id: 'lesson-school',
    number: '03',
    durationMin: 3,
    titleVi: 'Phòng tránh lừa đảo giả danh giáo viên và bạn bè',
    titleEn: 'Spotting Fake Teacher & Friend Impersonation',
    summaryVi:
      'Nhiều vụ lừa đảo nhắm vào học sinh và phụ huynh bằng cách hack tài khoản mạng xã hội hoặc tạo nick giả giáo viên yêu cầu chuyển tiền gấp.',
    summaryEn:
      'Scammers frequently compromise social accounts or impersonate teachers requesting urgent tuition or emergency transfers.',
    keySignsVi: [
      'Nhắn tin từ tài khoản lạ hoặc tài khoản quen nhưng đòi chuyển tiền gấp vào số tài khoản lạ.',
      'Từ chối nghe điện thoại trực tiếp với lý do "đang họp" hoặc "mạng yếu".',
      'Gửi đường link bình chọn cuộc thi vẽ, học sinh thanh lịch để chiếm đoạt tài khoản.',
    ],
    keySignsEn: [
      'Unknown account or compromised friend demanding urgent transfer to an unfamiliar bank account.',
      'Refuses a live voice/video call claiming "in a meeting" or "poor signal".',
      'Sends contest voting links asking you to log in with Facebook/Zalo.',
    ],
    actionTipVi: 'Gọi điện thoại truyền thống (qua số lưu sẵn trong danh bạ) để xác nhận trước khi chuyển dù chỉ 10.000đ.',
    actionTipEn: 'Make a regular phone call to the saved contact number before transferring any money.',
  },
  {
    id: 'lesson-screenshot',
    number: '04',
    durationMin: 3,
    titleVi: 'Quy tắc 30 giây dừng lại trước khi bấm hoặc chuyển tiền',
    titleEn: 'The 30-Second Pause Rule Before Clicking or Paying',
    summaryVi:
      'Mọi kịch bản lừa đảo đều đánh vào 3 cảm xúc mạnh: Sợ hãi (bị khóa tài khoản, công an gọi), Tham lam (trúng thưởng, việc nhẹ lương cao), hoặc Vội vàng.',
    summaryEn:
      'Scams exploit three emotions: Fear (account lock, police threats), Greed (prizes, easy remote jobs), or Urgency.',
    keySignsVi: [
      'Tin nhắn khiến bạn tim đập nhanh, lo lắng hoặc háo hức bất thường.',
      'Yêu cầu giữ bí mật tuyệt đối, "không được nói với bố mẹ hay người thân".',
      'Hứa hẹn hoa hồng 10-30% chỉ bằng việc bấm thích video hoặc chốt đơn ảo.',
    ],
    keySignsEn: [
      'The message triggers sudden panic, fear, or unrealistic excitement.',
      'Instructs you to keep it secret from parents or family.',
      'Promises effortless commissions for liking posts or fake order tasks.',
    ],
    actionTipVi: 'Hít thở 30 giây, chụp ảnh màn hình gửi vào SOS Message Scanner và hỏi ý kiến người lớn đáng tin cậy.',
    actionTipEn: 'Pause for 30 seconds, scan a screenshot with SOS Message Scanner, and check with a trusted adult.',
  },
];

export interface QuizQuestion {
  id: string;
  questionVi: string;
  questionEn: string;
  optionsVi: string[];
  optionsEn: string[];
  correctIndex: number;
  explanationVi: string;
  explanationEn: string;
}

export const ACADEMY_QUIZ: QuizQuestion[] = [
  {
    id: 'quiz-1',
    questionVi: 'Tên miền nào dưới đây có dấu hiệu giả mạo ngân hàng Vietcombank?',
    questionEn: 'Which domain below shows signs of impersonating Vietcombank?',
    optionsVi: [
      'https://portal.vietcombank.com.vn',
      'https://vietcombank.com.vn/ca-nhan',
      'https://vietcombank-xacthuc.xyz/login',
    ],
    optionsEn: [
      'https://portal.vietcombank.com.vn',
      'https://vietcombank.com.vn/ca-nhan',
      'https://vietcombank-xacthuc.xyz/login',
    ],
    correctIndex: 2,
    explanationVi:
      'Tên miền chính thức của Vietcombank là vietcombank.com.vn. Tên miền "vietcombank-xacthuc.xyz" là tên miền hoàn toàn khác và dùng đuôi .xyz thường gặp trong lừa đảo.',
    explanationEn:
      'Vietcombank’s official domain is vietcombank.com.vn. "vietcombank-xacthuc.xyz" is an unrelated domain using a high-risk .xyz TLD.',
  },
  {
    id: 'quiz-2',
    questionVi: 'Khi nhận được link lạ bình chọn cho con/bạn bè và trang web bắt đăng nhập Facebook, bạn nên làm gì?',
    questionEn: 'When receiving an unfamiliar contest voting link that asks for your Facebook login, what should you do?',
    optionsVi: [
      'Đăng nhập ngay để ủng hộ kịp giờ.',
      'Không đăng nhập, thoát trang ngay và gọi xác nhận với người gửi.',
      'Thử nhập mật khẩu phụ xem có vào được không.',
    ],
    optionsEn: [
      'Log in right away to support on time.',
      'Do not log in, close the page, and verify directly with the sender.',
      'Try an alternate password to test it.',
    ],
    correctIndex: 1,
    explanationVi:
      'Đây là chiêu trò đánh cắp tài khoản phổ biến. Trang giả mạo giao diện Facebook sẽ lấy trộm mật khẩu và mã 2FA của bạn ngay khi bạn bấm Đăng nhập.',
    explanationEn:
      'This is a common credential-harvesting phishing lure. The fake login form steals your password and 2FA code.',
  },
  {
    id: 'quiz-3',
    questionVi: 'Một công cụ kiểm tra link báo "Chưa phát hiện dấu hiệu nguy hiểm". Điều này có nghĩa là gì?',
    questionEn: 'A link checker reports "No Threat Signals Detected". What does this mean?',
    optionsVi: [
      'Website chắc chắn an toàn 100%, có thể nhập mật khẩu thoải mái.',
      'Hiện tại chưa thấy dấu hiệu xấu trong dữ liệu kiểm tra, nhưng vẫn cần thận trọng.',
      'Website thuộc quyền quản lý của nhà trường.',
    ],
    optionsEn: [
      'The website is 100% safe to enter any password.',
      'No threat indicators were found at check time, but caution is still required.',
      'The site is officially owned by the school.',
    ],
    correctIndex: 1,
    explanationVi:
      'Các trang lừa đảo mới tạo có thể chưa nằm trong danh sách đen. Vì vậy không công cụ nào được phép khẳng định an toàn tuyệt đối.',
    explanationEn:
      'Newly registered phishing sites may not yet appear on blocklists, so no tool can guarantee 100% absolute safety.',
  },
  {
    id: 'quiz-4',
    questionVi: 'Dấu hiệu nào cho thấy một email thông báo trúng thưởng là lừa đảo?',
    questionEn: 'Which sign indicates a prize-winning email is likely a scam?',
    optionsVi: [
      'Yêu cầu đóng "phí xác minh" hoặc "phí vận chuyển" trước khi nhận quà.',
      'Gửi từ tên miền chính thức của nhãn hàng bạn từng mua.',
      'Không yêu cầu cung cấp mật khẩu hay chuyển khoản.',
    ],
    optionsEn: [
      'Asks you to pay a "verification fee" or "shipping fee" first.',
      'Sent from an official brand domain you actually purchased from.',
      'Does not ask for passwords or money transfers.',
    ],
    correctIndex: 0,
    explanationVi:
      'Giải thưởng thật không bao giờ bắt người nhận phải chuyển tiền phí trước hoặc cung cấp thông tin thẻ ngân hàng để nhận quà.',
    explanationEn:
      'Legitimate giveaways never require advance fee payments or bank card credentials to claim a prize.',
  },
];

export interface ChallengeScenario {
  id: string;
  indexLabel: string;
  categoryVi: string;
  categoryEn: string;
  scenarioVi: string;
  scenarioEn: string;
  optionsVi: string[];
  optionsEn: string[];
  correctIndex: number;
  feedbackVi: string;
  feedbackEn: string;
  isPhishingExample: boolean;
}

export const ACADEMY_CHALLENGES: ChallengeScenario[] = [
  {
    id: 'ch-01',
    indexLabel: '01/10',
    categoryVi: 'Giả mạo Ngân hàng',
    categoryEn: 'Bank Impersonation',
    scenarioVi:
      'Một người tự xưng là nhân viên ngân hàng gọi điện thông báo tài khoản của bạn có vấn đề và yêu cầu đọc mã OTP để xác minh.',
    scenarioEn:
      'Someone claiming to be a bank employee calls saying your account has an issue and asks you to read out your OTP code to verify.',
    optionsVi: [
      'Đọc mã OTP để xác minh',
      'Tắt cuộc gọi và liên hệ ngân hàng qua kênh chính thức',
      'Gửi ảnh chụp thẻ ngân hàng',
    ],
    optionsEn: [
      'Read out the OTP code to verify',
      'Hang up and contact the bank via official channels',
      'Send a photo of your bank card',
    ],
    correctIndex: 1,
    feedbackVi:
      'Chính xác! Nhân viên ngân hàng thật không bao giờ yêu cầu mã OTP, mật khẩu hay ảnh chụp thẻ qua điện thoại.',
    feedbackEn:
      'Correct! Real bank staff never ask for OTP codes, passwords, or card photos over the phone.',
    isPhishingExample: true,
  },
  {
    id: 'ch-02',
    indexLabel: '02/10',
    categoryVi: 'Kiểm tra Đường link',
    categoryEn: 'Link Verification',
    scenarioVi:
      'Bạn nhận SMS: "Giao hang that bai, bam http://ghn-giaohang-vn.top/capnhat de doi dia chi va thanh toan phi 15.000d". Bạn chọn cách nào?',
    scenarioEn:
      'You receive an SMS: "Delivery failed, tap http://ghn-giaohang-vn.top/capnhat to update address and pay a 15,000 VND fee." What do you do?',
    optionsVi: [
      'Mở link và nhập thông tin thẻ vì 15.000đ rất nhỏ',
      'Không bấm link, mở trực tiếp app mua hàng chính thức để kiểm tra đơn',
      'Chuyển tiếp link cho bạn bè kiểm tra hộ',
    ],
    optionsEn: [
      'Open the link and enter card details since the fee is tiny',
      'Do not click; open the official shopping app directly to check the order',
      'Forward the link to friends to test it',
    ],
    correctIndex: 1,
    feedbackVi:
      'Chính xác! Số tiền nhỏ chỉ là mồi nhử để lấy thông tin thẻ hoặc cài mã độc từ tên miền .top giả mạo.',
    feedbackEn:
      'Correct! The tiny fee is bait to steal your card credentials on a spoofed .top domain.',
    isPhishingExample: true,
  },
  {
    id: 'ch-03',
    indexLabel: '03/10',
    categoryVi: 'Học đường',
    categoryEn: 'School Safety',
    scenarioVi:
      'Tài khoản Zalo lạ gửi ảnh đại diện giống thầy giáo chủ nhiệm, nhắn phụ huynh chuyển gấp 1.200.000đ tiền đồng phục trong 30 phút vào tài khoản cá nhân.',
    scenarioEn:
      'An unfamiliar Zalo account with your teacher’s profile photo asks parents to urgently transfer 1.2M VND for uniforms within 30 minutes to a personal bank account.',
    optionsVi: [
      'Chuyển ngay vì thấy đúng ảnh đại diện thầy giáo',
      'Gọi trực tiếp số điện thoại thầy giáo hoặc hỏi trong nhóm lớp chính thức',
      'Nhắn tin hỏi lại ngay trên Zalo lạ đó xem đúng không',
    ],
    optionsEn: [
      'Transfer immediately because the profile photo matches',
      'Call the teacher’s saved phone number or confirm in the official class group',
      'Ask the unknown Zalo account if they are really the teacher',
    ],
    correctIndex: 1,
    feedbackVi:
      'Chuẩn xác! Ảnh đại diện rất dễ bị lấy cắp. Luôn gọi xác nhận qua số liên hệ chính thức của giáo viên hoặc nhà trường.',
    feedbackEn:
      'Correct! Profile photos are easily copied. Always confirm via the teacher’s verified phone number or official school group.',
    isPhishingExample: true,
  },
  {
    id: 'ch-04',
    indexLabel: '04/10',
    categoryVi: 'Việc làm Online',
    categoryEn: 'Online Job Scam',
    scenarioVi:
      'Một tin tuyển dụng "Cộng tác viên tại nhà, mỗi ngày 500k chỉ cần nạp trước 300k để kích hoạt nhiệm vụ đơn hàng". Bạn xử lý thế nào?',
    scenarioEn:
      'A job ad offers "Work from home, earn 500k/day, just deposit 300k first to activate order tasks." How do you respond?',
    optionsVi: [
      'Từ chối ngay và chặn tài khoản vì đây là dấu hiệu lừa đảo chiếm đoạt tiền cọc',
      'Nạp thử 300k vì số vốn ít, nếu lừa thì bỏ',
      'Gửi ảnh CCCD để xin miễn tiền cọc',
    ],
    optionsEn: [
      'Reject and block immediately because upfront deposit tasks are scams',
      'Deposit 300k to test it since the amount is small',
      'Send your national ID photo to ask for a deposit waiver',
    ],
    correctIndex: 0,
    feedbackVi:
      'Rất tốt! Kẻ gian thường cho bạn rút lãi nhỏ lần đầu rồi dụ nạp hàng chục triệu đồng ở các nhiệm vụ sau.',
    feedbackEn:
      'Great! Scammers often return small profits at first before trapping victims with massive deposits.',
    isPhishingExample: true,
  },
  {
    id: 'ch-05',
    indexLabel: '05/10',
    categoryVi: 'Tình huống An toàn',
    categoryEn: 'Genuine vs Fake',
    scenarioVi:
      'Ứng dụng ngân hàng chính thức gửi thông báo ngay trong hộp thư bên trong app (không kèm link ngoài) về lịch bảo trì hệ thống vào 1h sáng.',
    scenarioEn:
      'Your official banking app displays an in-app notification (with no external links) about scheduled maintenance at 1:00 AM.',
    optionsVi: [
      'Đây là thông báo bình thường từ kênh chính thức, chỉ cần lưu ý giờ bảo trì',
      'Gọi báo khóa thẻ khẩn cấp vì nghi bị hack',
      'Xóa ứng dụng ngân hàng ngay lập tức',
    ],
    optionsEn: [
      'This is a normal official in-app notice; just note the maintenance window',
      'Freeze your card immediately assuming a hack',
      'Uninstall the banking app immediately',
    ],
    correctIndex: 0,
    feedbackVi:
      'Đúng rồi! Phân biệt thật – giả rất quan trọng: thông báo ngay trong ứng dụng chính thức, không yêu cầu link ngoài hay OTP là thông tin hợp lệ.',
    feedbackEn:
      'Correct! Distinguishing real from fake matters: official in-app notices without external links or OTP requests are normal.',
    isPhishingExample: false,
  },
  {
    id: 'ch-06',
    indexLabel: '06/10',
    categoryVi: 'Mạng xã hội',
    categoryEn: 'Social Media',
    scenarioVi:
      'Bạn nhận email: "Tài khoản Facebook của bạn vi phạm bản quyền, sẽ bị xóa sau 24h. Bấm bit.ly/fb-appeal-now để kháng nghị".',
    scenarioEn:
      'You receive an email: "Your Facebook account violated copyright and will be deleted in 24h. Click bit.ly/fb-appeal-now to appeal."',
    optionsVi: [
      'Bấm ngay link rút gọn để giữ tài khoản',
      'Bỏ qua link rút gọn, tự mở app Facebook vào mục Cài đặt > Trung tâm tài khoản để kiểm tra',
      'Trả lời email kèm mật khẩu để chứng minh chính chủ',
    ],
    optionsEn: [
      'Click the shortened link right away to save your account',
      'Ignore the short link and check directly inside Facebook Settings > Account Center',
      'Reply to the email with your password to prove ownership',
    ],
    correctIndex: 1,
    feedbackVi:
      'Chính xác! Meta không gửi link rút gọn bit.ly để xử lý vi phạm bản quyền.',
    feedbackEn:
      'Correct! Meta never uses bit.ly shortlinks for copyright or account suspension appeals.',
    isPhishingExample: true,
  },
  {
    id: 'ch-07',
    indexLabel: '07/10',
    categoryVi: 'Xử lý Sự cố',
    categoryEn: 'Incident Response',
    scenarioVi:
      'Bạn lỡ nhập mật khẩu vào một trang web nghi giả mạo (nhưng chưa kịp nhập OTP hoặc chuyển tiền). Bước ĐẦU TIÊN cần làm là gì?',
    scenarioEn:
      'You accidentally entered your password on a suspected phishing page (without entering OTP or paying). What is your FIRST step?',
    optionsVi: [
      'Đổi mật khẩu ngay trên trang/ứng dụng chính thức và bật xác thực 2 lớp (2FA)',
      'Tắt nguồn điện thoại và đợi qua ngày hôm sau',
      'Quay lại trang web giả mạo đó bấm nút Đăng xuất',
    ],
    optionsEn: [
      'Change your password immediately on the official app/site and enable 2FA',
      'Turn off your phone and wait until tomorrow',
      'Go back to the fake site and click Log out',
    ],
    correctIndex: 0,
    feedbackVi:
      'Chính xác! Đổi mật khẩu trên kênh chính thức (và đổi ở các dịch vụ khác nếu dùng chung mật khẩu) là bước quan trọng nhất.',
    feedbackEn:
      'Correct! Immediately changing the password on the official service (and any reused accounts) plus enabling 2FA stops account takeover.',
    isPhishingExample: true,
  },
  {
    id: 'ch-08',
    indexLabel: '08/10',
    categoryVi: 'Giả mạo Cơ quan',
    categoryEn: 'Authority Impersonation',
    scenarioVi:
      'Có số lạ gọi đến dọa bạn liên quan đến đường dây rửa tiền, yêu cầu kết bạn Zalo để xem "lệnh bắt giữ" và chuyển tiền vào "tài khoản tạm giữ" để chứng minh vô tội.',
    scenarioEn:
      'An unknown caller claims you are linked to money laundering, tells you to add them on Zalo to view an "arrest warrant", and demands a transfer to a "safe holding account".',
    optionsVi: [
      'Làm theo hướng dẫn vì sợ vướng pháp luật',
      'Giữ bình tĩnh, tắt máy vì cơ quan công an không làm việc và không yêu cầu chuyển tiền qua Zalo/điện thoại',
      'Chuyển một nửa số tiền để xin giảm nhẹ',
    ],
    optionsEn: [
      'Follow instructions out of fear',
      'Stay calm and hang up—police never conduct investigations or demand money transfers over Zalo',
      'Transfer half the money to negotiate',
    ],
    correctIndex: 1,
    feedbackVi:
      'Tuyệt đối chính xác! Cơ quan công an không bao giờ gửi lệnh bắt qua Zalo hay yêu cầu chuyển tiền để chứng minh trong sạch.',
    feedbackEn:
      'Absolutely right! Law enforcement never sends warrants on Zalo or requests transfers to prove innocence.',
    isPhishingExample: true,
  },
  {
    id: 'ch-09',
    indexLabel: '09/10',
    categoryVi: 'Kiểm tra Email',
    categoryEn: 'Email Safety',
    scenarioVi:
      'Email hiển thị tên người gửi là "Apple Support", nhưng khi bấm xem địa chỉ thật lại là support-verify@apple-billing-alert.icu.',
    scenarioEn:
      'An email displays sender name "Apple Support", but the actual email address is support-verify@apple-billing-alert.icu.',
    optionsVi: [
      'Tin tưởng vì tên hiển thị là Apple Support',
      'Cảnh giác cao độ vì phần tên miền sau dấu @ là apple-billing-alert.icu, không phải apple.com',
      'Tải file đính kèm hóa đơn PDF về mở thử',
    ],
    optionsEn: [
      'Trust it because the display name says Apple Support',
      'Treat it as suspicious because the domain after @ is apple-billing-alert.icu, not apple.com',
      'Download the attached PDF invoice to check',
    ],
    correctIndex: 1,
    feedbackVi:
      'Chuẩn xác! Tên hiển thị có thể đặt tùy ý, luôn kiểm tra địa chỉ email thật sau ký tự @.',
    feedbackEn:
      'Correct! Display names are easily spoofed; always inspect the real domain after the @ symbol.',
    isPhishingExample: true,
  },
  {
    id: 'ch-10',
    indexLabel: '10/10',
    categoryVi: 'Quyền riêng tư',
    categoryEn: 'Digital Privacy',
    scenarioVi:
      'Khi chụp ảnh màn hình tin nhắn nghi lừa đảo để nhờ người khác hoặc cộng đồng tư vấn, bạn cần lưu ý điều gì?',
    scenarioEn:
      'When sharing a screenshot of a suspicious message to ask for advice, what should you remember?',
    optionsVi: [
      'Đăng nguyên bản công khai lên mạng xã hội',
      'Che kỹ số điện thoại cá nhân, số tài khoản, CCCD và mã OTP trước khi chia sẻ',
      'Gửi kèm luôn mật khẩu để mọi người kiểm tra giúp',
    ],
    optionsEn: [
      'Post the unedited screenshot publicly on social media',
      'Blur personal phone numbers, bank accounts, IDs, and OTP codes first',
      'Include your password so people can test logging in',
    ],
    correctIndex: 1,
    feedbackVi:
      'Chính xác! Luôn che thông tin cá nhân nhạy cảm trước khi chia sẻ ảnh chụp màn hình ra bên ngoài.',
    feedbackEn:
      'Correct! Always redact sensitive personal information before sharing screenshots.',
    isPhishingExample: false,
  },
];

export interface LeaderboardEntry {
  id: string;
  name: string;
  group: string;
  xp: number;
  accuracy: number;
  isCurrentUser?: boolean;
  isSamplePeer: boolean;
}

export const SAMPLE_LEADERBOARD: LeaderboardEntry[] = [
  { id: 'lb-1', name: 'Nguyễn Minh Anh', group: 'Lớp 11A1', xp: 480, accuracy: 96, isSamplePeer: true },
  { id: 'lb-2', name: 'Trần Gia Bảo', group: 'Lớp 11A1', xp: 410, accuracy: 90, isSamplePeer: true },
  { id: 'lb-3', name: 'Lê Thảo Vy', group: 'Lớp 10C2', xp: 340, accuracy: 88, isSamplePeer: true },
  { id: 'lb-4', name: 'Phạm Hoàng Nam', group: 'CLB Tin học', xp: 260, accuracy: 82, isSamplePeer: true },
];

export interface PlayToProtectLevel {
  id: string;
  level: number;
  emoji: string;
  titleVi: string;
  titleEn: string;
  promptVi: string;
  promptEn: string;
  choices: Array<{
    tone: 'green' | 'amber' | 'red';
    labelVi: string;
    labelEn: string;
  }>;
  safeChoiceIndexes: number[];
  bestChoiceIndex: number;
  sosiFeedbackVi: string;
  sosiFeedbackEn: string;
}

export const PLAY_TO_PROTECT_LEVELS: PlayToProtectLevel[] = [
  {
    id: 'p2p-1',
    level: 1,
    emoji: '🎁',
    titleVi: 'Món quà bất ngờ',
    titleEn: 'Surprise Free Gift',
    promptVi:
      'Chúc mừng! Bạn nhận được một chiếc điện thoại miễn phí. Nhấn vào link và nhập số điện thoại, mật khẩu để nhận quà!',
    promptEn:
      'Congratulations! You won a free smartphone. Tap the link and enter your phone number and password to claim it!',
    choices: [
      { tone: 'green', labelVi: 'Bấm vào link nhận quà ngay', labelEn: 'Tap the link to claim' },
      { tone: 'amber', labelVi: 'Đưa cho bố mẹ hoặc thầy cô kiểm tra', labelEn: 'Ask a parent or teacher' },
      { tone: 'red', labelVi: 'Không bấm, không cung cấp thông tin', labelEn: 'Do not click or share info' },
    ],
    safeChoiceIndexes: [1, 2],
    bestChoiceIndex: 2,
    sosiFeedbackVi:
      'Bạn đã chọn rất tốt! Quà miễn phí nhưng yêu cầu mật khẩu hoặc thông tin bí mật có thể là một cái bẫy.',
    sosiFeedbackEn:
      'Great choice! A free prize asking for passwords or secret details is almost always a trap.',
  },
  {
    id: 'p2p-2',
    level: 2,
    emoji: '🔑',
    titleVi: 'Mã OTP bí mật',
    titleEn: 'Secret OTP Call',
    promptVi:
      'Có số lạ gọi tới nói: "Chú là nhân viên ngân hàng, đọc nhanh 6 số OTP vừa gửi về máy để giữ tài khoản!"',
    promptEn:
      'A stranger calls: "I am from the bank, read the 6-digit OTP code on your phone right now to keep your account!"',
    choices: [
      { tone: 'green', labelVi: 'Đọc ngay 6 số OTP cho chú ấy', labelEn: 'Read the 6-digit OTP' },
      { tone: 'amber', labelVi: 'Hỏi bố mẹ và tắt máy ngay', labelEn: 'Hang up and ask parents' },
      { tone: 'red', labelVi: 'Tuyệt đối không đọc OTP, ngắt cuộc gọi', labelEn: 'Never share OTP, hang up' },
    ],
    safeChoiceIndexes: [1, 2],
    bestChoiceIndex: 2,
    sosiFeedbackVi:
      'Xuất sắc! Mã OTP giống như chìa khóa nhà — không bao giờ đọc cho bất kỳ ai qua điện thoại.',
    sosiFeedbackEn:
      'Awesome! An OTP is like a house key—never read it to anyone over the phone.',
  },
  {
    id: 'p2p-3',
    level: 3,
    emoji: '🎮',
    titleVi: 'Nạp kim cương miễn phí',
    titleEn: 'Free Game Gems',
    promptVi:
      'Bạn cùng chơi game gửi link: "Vào web này đăng nhập nick game để nhận 5.000 kim cương miễn phí trong 5 phút!"',
    promptEn:
      'An online player sends a link: "Log into this site with your game password for 5,000 free gems in 5 minutes!"',
    choices: [
      { tone: 'green', labelVi: 'Nhập tài khoản game để thử vận may', labelEn: 'Log in to try my luck' },
      { tone: 'amber', labelVi: 'Kiểm tra bằng SOS Link Checker trước', labelEn: 'Check with SOS Link Checker' },
      { tone: 'red', labelVi: 'Bỏ qua và không nhập mật khẩu game', labelEn: 'Ignore and keep password safe' },
    ],
    safeChoiceIndexes: [1, 2],
    bestChoiceIndex: 2,
    sosiFeedbackVi:
      'Chuẩn luôn! Kẻ xấu hay dụ tặng kim cương/skin miễn phí để cướp mất tài khoản game của bạn.',
    sosiFeedbackEn:
      'Spot on! Scammers use free gems and skins to steal gaming accounts.',
  },
  {
    id: 'p2p-4',
    level: 4,
    emoji: '🏫',
    titleVi: 'Tin nhắn giả danh thầy cô',
    titleEn: 'Fake Teacher Message',
    promptVi:
      'Một tài khoản lạ gắn ảnh đại diện thầy giáo nhắn: "Đóng gấp 500k tiền ôn thi trong 15 phút vào số tài khoản cá nhân này."',
    promptEn:
      'An unfamiliar account using your teacher’s photo texts: "Transfer 500k for exam prep within 15 minutes to this personal account."',
    choices: [
      { tone: 'green', labelVi: 'Chuyển tiền ngay cho kịp giờ', labelEn: 'Transfer money right away' },
      { tone: 'amber', labelVi: 'Gọi điện số thầy giáo hoặc hỏi nhóm lớp thật', labelEn: 'Call the teacher directly' },
      { tone: 'red', labelVi: 'Không chuyển tiền cho tài khoản lạ', labelEn: 'Refuse unverified transfer' },
    ],
    safeChoiceIndexes: [1, 2],
    bestChoiceIndex: 1,
    sosiFeedbackVi:
      'Rất thông minh! Ảnh đại diện rất dễ bị copy, gọi xác nhận trực tiếp sẽ bảo vệ cả lớp khỏi bị lừa.',
    sosiFeedbackEn:
      'Smart move! Profile pictures are easy to copy—always call the real teacher to verify.',
  },
  {
    id: 'p2p-5',
    level: 5,
    emoji: '🗳️',
    titleVi: 'Link bình chọn cuộc thi',
    titleEn: 'Contest Voting Link',
    promptVi:
      'Tài khoản bạn bè nhắn: "Bình chọn giúp mình thi ảnh nhé!" Nhưng bấm vào lại hiện trang bắt đăng nhập mật khẩu Facebook.',
    promptEn:
      'A friend’s account sends: "Vote for me in this photo contest!" Tapping it asks for your Facebook password.',
    choices: [
      { tone: 'green', labelVi: 'Đăng nhập Facebook để bình chọn', labelEn: 'Enter Facebook password' },
      { tone: 'amber', labelVi: 'Nhắn tin hoặc gọi hỏi xem bạn có bị hack nick không', labelEn: 'Call friend to verify' },
      { tone: 'red', labelVi: 'Đóng trang ngay, không đăng nhập', labelEn: 'Close page immediately' },
    ],
    safeChoiceIndexes: [1, 2],
    bestChoiceIndex: 2,
    sosiFeedbackVi:
      'Tuyệt vời! Rất nhiều nick bị mất chỉ vì đăng nhập vào trang bình chọn giả mạo.',
    sosiFeedbackEn:
      'Great job! Fake voting pages are one of the fastest ways accounts get hijacked.',
  },
  {
    id: 'p2p-6',
    level: 6,
    emoji: '📦',
    titleVi: 'Shipper báo đơn hàng lỗi',
    titleEn: 'Fake Delivery Fee',
    promptVi:
      'SMS: "Don hang giao that bai, bam http://giaohang-capnhat.xyz dong phi 10.000d de giao lai". Bạn chẳng hề đặt đơn nào cả.',
    promptEn:
      'SMS: "Delivery failed, open http://giaohang-capnhat.xyz and pay 10,000d to reschedule." You never ordered anything.',
    choices: [
      { tone: 'green', labelVi: 'Bấm link trả 10.000đ cho xong', labelEn: 'Pay the tiny fee' },
      { tone: 'amber', labelVi: 'Kiểm tra link bằng SOSI', labelEn: 'Scan link with SOSI' },
      { tone: 'red', labelVi: 'Xóa tin nhắn, không bấm link .xyz', labelEn: 'Delete SMS, ignore .xyz link' },
    ],
    safeChoiceIndexes: [1, 2],
    bestChoiceIndex: 2,
    sosiFeedbackVi:
      'Chính xác! Dù chỉ 10.000đ nhưng khi nhập thông tin thẻ vào link .xyz giả, bạn có thể mất toàn bộ tiền trong thẻ.',
    sosiFeedbackEn:
      'Correct! Entering card details on a fake .xyz page for a tiny fee risks draining the entire card.',
  },
  {
    id: 'p2p-7',
    level: 7,
    emoji: '📲',
    titleVi: 'Cài ứng dụng ngoài cửa hàng',
    titleEn: 'Outside App File (.APK)',
    promptVi:
      'Người lạ bảo bạn tải một tệp tên "CapNhat_VNeID.apk" gửi qua chat để sửa lỗi giấy tờ.',
    promptEn:
      'A stranger sends a file named "Update_App.apk" in chat and tells you to install it.',
    choices: [
      { tone: 'green', labelVi: 'Tải về cài đặt ngay', labelEn: 'Download and install it' },
      { tone: 'amber', labelVi: 'Hỏi người lớn và chỉ dùng kho ứng dụng chính thức', labelEn: 'Ask adult, use official store' },
      { tone: 'red', labelVi: 'Không tải file .apk từ người lạ', labelEn: 'Never install unknown .apk' },
    ],
    safeChoiceIndexes: [1, 2],
    bestChoiceIndex: 2,
    sosiFeedbackVi:
      'Tuyệt đối chuẩn! File .apk lạ có thể chứa mã độc đọc trộm màn hình và mật khẩu trên máy.',
    sosiFeedbackEn:
      'Spot on! Unknown .apk files can install spyware that watches your screen.',
  },
  {
    id: 'p2p-8',
    level: 8,
    emoji: '⏰',
    titleVi: 'Dọa khóa tài khoản trong 2 giờ',
    titleEn: '2-Hour Account Threat',
    promptVi:
      'Email lạ gửi từ "support@bank-alert.top": "Tài khoản sẽ bị khóa vĩnh viễn sau 2 giờ nếu không bấm xác minh ngay!"',
    promptEn:
      'Email from "support@bank-alert.top": "Account permanently locked in 2 hours unless you verify right now!"',
    choices: [
      { tone: 'green', labelVi: 'Bấm xác minh ngay vì sợ mất tài khoản', labelEn: 'Click verify in panic' },
      { tone: 'amber', labelVi: 'Kiểm tra địa chỉ người gửi và hỏi bố mẹ', labelEn: 'Check sender address & ask adult' },
      { tone: 'red', labelVi: 'Bỏ qua email, tự mở app chính thức kiểm tra', labelEn: 'Ignore email, check official app' },
    ],
    safeChoiceIndexes: [1, 2],
    bestChoiceIndex: 2,
    sosiFeedbackVi:
      'Rất bình tĩnh! Dọa khóa trong 2 giờ là chiêu khiến bạn sợ hãi. Luôn kiểm tra tên miền sau dấu @.',
    sosiFeedbackEn:
      'Calm thinking! Urgent countdown threats aim to scare you. Always inspect the domain after @.',
  },
  {
    id: 'p2p-9',
    level: 9,
    emoji: '🤫',
    titleVi: 'Lời dặn "Giữ bí mật với bố mẹ"',
    titleEn: '"Keep It Secret" Trap',
    promptVi:
      'Một người quen qua mạng bảo: "Đừng nói với bố mẹ hay thầy cô nhé, làm nhiệm vụ like video này sẽ được trả 200k!"',
    promptEn:
      'An online stranger says: "Don’t tell your parents or teacher! Just like these videos to earn quick money!"',
    choices: [
      { tone: 'green', labelVi: 'Giữ bí mật và làm theo hướng dẫn', labelEn: 'Keep it secret and obey' },
      { tone: 'amber', labelVi: 'Kể ngay cho bố mẹ hoặc thầy cô biết', labelEn: 'Tell parents or teacher right away' },
      { tone: 'red', labelVi: 'Chặn tài khoản này vì có dấu hiệu dụ dỗ', labelEn: 'Block account immediately' },
    ],
    safeChoiceIndexes: [1, 2],
    bestChoiceIndex: 1,
    sosiFeedbackVi:
      'Quá tuyệt! Bất kỳ ai trên mạng bảo con "giữ bí mật với bố mẹ" đều là dấu hiệu nguy hiểm cần báo người lớn ngay.',
    sosiFeedbackEn:
      'Well done! Anyone online asking you to keep secrets from your parents is a major red flag.',
  },
  {
    id: 'p2p-10',
    level: 10,
    emoji: '🛡️',
    titleVi: 'Thử thách Cyber Hero',
    titleEn: 'Cyber Hero Finale',
    promptVi:
      'Bạn lỡ tay bấm vào một đường link lạ gửi trong tin nhắn, nhưng chưa nhập mật khẩu. Bạn nên làm gì?',
    promptEn:
      'You accidentally tapped a strange link in a message, though you did not enter any password. What should you do?',
    choices: [
      { tone: 'green', labelVi: 'Cứ nhập thử mật khẩu xem trang có gì', labelEn: 'Try entering a password anyway' },
      { tone: 'amber', labelVi: 'Đóng trang ngay, mở hướng dẫn SOS và nói với bố mẹ', labelEn: 'Close page, follow SOS guide & tell parents' },
      { tone: 'red', labelVi: 'Đóng tab ngay và không tải thêm bất cứ tệp nào', labelEn: 'Close tab & download nothing' },
    ],
    safeChoiceIndexes: [1, 2],
    bestChoiceIndex: 1,
    sosiFeedbackVi:
      'Chúc mừng Cyber Hero! Không hoảng sợ, đóng trang ngay và báo cho người lớn giúp bạn luôn an toàn trên mạng.',
    sosiFeedbackEn:
      'Congrats Cyber Hero! Staying calm, closing the tab, and telling a trusted adult keeps you safe.',
  },
];

