import {
  KNOWN_PHISHING_PATTERNS,
  OFFICIAL_BRAND_REGISTRY,
  SUSPICIOUS_TLDS,
  URL_SHORTENERS,
} from '../data/threatIntel.ts';
import { normalizeUrl } from '../../server/services/threat-intelligence/urlNormalizer.ts';
import { decodeHostname, hasMixedScripts } from './unicode';
import type {
  AgeAudience,
  RiskReport,
  SafetyLevel,
  ScoreBreakdownItem,
  ThreatSignal,
  ThreatVisualKind,
  UrlInspectionDetails,
  Conclusion,
} from '../types/safety.ts';

export interface VerifiableScoreResult {
  score: number;
  riskLevel: SafetyLevel;
  breakdown: ScoreBreakdownItem[];
}

export interface RuleDefinition {
  visualKind: ThreatVisualKind;
  shortTagVi: string;
  shortTagEn: string;
  titleVi: string;
  titleEn: string;
  severity: 'high' | 'medium' | 'low';
  points: number;
  ruleCode: string;
  explainByAgeVi: Record<AgeAudience, string>;
  explainByAgeEn: Record<AgeAudience, string>;
}

export const VERIFIABLE_RULE_CATALOG: Record<string, RuleDefinition> = {
  sensitive_credential_request: {
    visualKind: 'secrets',
    shortTagVi: 'Muốn lấy thông tin bí mật',
    shortTagEn: 'Wants Secret Info',
    titleVi: 'Yêu cầu cung cấp mã OTP, mật khẩu, mã PIN hoặc CCCD',
    titleEn: 'Requests OTP, password, PIN, or ID credentials',
    severity: 'high',
    points: 30,
    ruleCode: 'RULE-CRED-01',
    explainByAgeVi: {
      elementary:
        'Tin nhắn này đang hỏi mật khẩu hoặc mã số bí mật của nhà mình. Con tuyệt đối không gửi và đưa điện thoại cho bố mẹ xem nhé!',
      middle:
        'Kẻ xấu đang tìm cách lấy mã OTP hoặc mật khẩu để chiếm quyền tài khoản. Ngân hàng và nhà trường thật không bao giờ hỏi thông tin này.',
      adult:
        'Nội dung yêu cầu thông tin xác thực nhạy cảm (OTP/mật khẩu/CCCD), đây là dấu hiệu đặc trưng của tấn công đánh cắp tài khoản.',
    },
    explainByAgeEn: {
      elementary:
        'This message is asking for secret passwords or codes. Never share them—show this to your parents right away!',
      middle:
        'Scammers try to steal OTP codes or passwords to hijack accounts. Real banks and schools never ask for them.',
      adult:
        'Requests sensitive authentication credentials (OTP/password/ID), a primary indicator of credential harvesting.',
    },
  },
  financial_transfer_urgency: {
    visualKind: 'money',
    shortTagVi: 'Đòi chuyển tiền hoặc đóng phí',
    shortTagEn: 'Asks for Money',
    titleVi: 'Yêu cầu chuyển khoản, nộp phí gấp hoặc dọa khóa tài khoản',
    titleEn: 'Demands money transfer, fee payment, or threatens account lock',
    severity: 'high',
    points: 25,
    ruleCode: 'RULE-FIN-02',
    explainByAgeVi: {
      elementary:
        'Có người đang đòi chuyển tiền hoặc dọa sẽ khóa tài khoản. Con không tự làm theo mà hãy hỏi bố mẹ hoặc thầy cô ngay nhé!',
      middle:
        'Chiêu trò dọa khóa tài khoản hoặc đòi đóng phí gấp thường dùng để lừa chuyển tiền vào tài khoản cá nhân của kẻ gian.',
      adult:
        'Nội dung thúc ép giao dịch tài chính hoặc đe dọa phong tỏa tài khoản nhằm tạo áp lực khiến người nhận chuyển tiền ngoài kênh chính thức.',
    },
    explainByAgeEn: {
      elementary:
        'Someone is asking for money or threatening to lock an account. Do not pay—tell a trusted adult immediately!',
      middle:
        'Threats of account suspension or urgent fees are used to trick victims into sending money to scammer accounts.',
      adult:
        'Combines financial transfer requests with account-freeze coercion to bypass normal verification.',
    },
  },
  embedded_suspicious_url: {
    visualKind: 'link',
    shortTagVi: 'Chứa đường link đáng ngờ',
    shortTagEn: 'Suspicious Link',
    titleVi: 'Chứa đường link nghi giả mạo thương hiệu hoặc tên miền lạ',
    titleEn: 'Contains suspicious or potentially spoofed URL',
    severity: 'high',
    points: 25,
    ruleCode: 'RULE-URL-03',
    explainByAgeVi: {
      elementary:
        'Đường link trong tin nhắn này nhìn giống trang giả. Con đừng bấm vào kẻo bị đưa đến trang web xấu nhé!',
      middle:
        'Đường link đi kèm có tên miền lạ hoặc cố tình viết giống tên ngân hàng/tổ chức uy tín để đánh lừa người bấm vào.',
      adult:
        'Liên kết đính kèm sử dụng tên miền chưa xác thực hoặc giả mạo thương hiệu, có nguy cơ dẫn tới trang thu thập dữ liệu trái phép.',
    },
    explainByAgeEn: {
      elementary:
        'The link in this message looks tricky. Do not tap it—it could open a fake website!',
      middle:
        'The embedded URL uses an unfamiliar domain or mimics a trusted brand to mislead visitors.',
      adult:
        'Embedded link displays unverified or spoofed domain characteristics typical of phishing landing pages.',
    },
  },
  embedded_shortlink: {
    visualKind: 'link',
    shortTagVi: 'Link rút gọn che địa chỉ thật',
    shortTagEn: 'Hidden Short Link',
    titleVi: 'Sử dụng đường link rút gọn che giấu địa chỉ trang web đích',
    titleEn: 'Uses a URL shortener hiding the true destination',
    severity: 'medium',
    points: 15,
    ruleCode: 'RULE-URL-04',
    explainByAgeVi: {
      elementary:
        'Đường link này bị giấu tên thật bên trong. Con không nên bấm vào khi chưa biết chắc nó dẫn đi đâu!',
      middle:
        'Link rút gọn (như bit.ly) làm bạn không nhìn thấy tên website thật trước khi bấm, dễ bị dẫn sang trang lừa đảo.',
      adult:
        'Sử dụng dịch vụ rút gọn liên kết trong thông báo quan trọng làm che khuất tên miền đích, làm tăng rủi ro chuyển hướng độc hại.',
    },
    explainByAgeEn: {
      elementary:
        'This link hides where it really goes. Do not tap it unless a trusted adult checks it first!',
      middle:
        'Shortened URLs hide the real destination domain, making it easy to disguise phishing links.',
      adult:
        'URL shorteners obscure the destination domain in sensitive communications, increasing redirection risk.',
    },
  },
  authority_brand_impersonation: {
    visualKind: 'impersonation',
    shortTagVi: 'Giả danh người đáng tin',
    shortTagEn: 'Pretends to Be Trusted',
    titleVi: 'Tự xưng là ngân hàng, công an, nhà trường hoặc giáo viên',
    titleEn: 'Claims to be a bank, police, school, or teacher',
    severity: 'high',
    points: 20,
    ruleCode: 'RULE-IMP-05',
    explainByAgeVi: {
      elementary:
        'Tin nhắn này tự nhận là ngân hàng, công an hoặc thầy cô, nhưng chưa chắc đã là thật. Con hãy gọi hỏi bố mẹ hoặc thầy cô để kiểm tra lại nhé!',
      middle:
        'Kẻ lừa đảo hay đóng giả ngân hàng, công an hoặc giáo viên chủ nhiệm để khiến bạn tin tưởng và làm theo yêu cầu.',
      adult:
        'Nội dung mạo danh tổ chức uy tín hoặc cơ quan chức năng qua kênh liên lạc chưa xác thực để tạo lòng tin giả.',
    },
    explainByAgeEn: {
      elementary:
        'This message pretends to be a bank, police officer, or teacher. Always check with your parents or real teacher first!',
      middle:
        'Scammers often pretend to be banks, police, or teachers so you trust them without checking.',
      adult:
        'Impersonates trusted institutions or authorities over an unverified channel to establish false credibility.',
    },
  },
  time_pressure_coercion: {
    visualKind: 'urgency',
    shortTagVi: 'Dụ bạn làm thật nhanh',
    shortTagEn: 'Rushes You to Act',
    titleVi: 'Tạo áp lực thời gian khẩn cấp để thúc ép hành động ngay',
    titleEn: 'Creates urgent time pressure to rush your decision',
    severity: 'medium',
    points: 15,
    ruleCode: 'RULE-URG-06',
    explainByAgeVi: {
      elementary:
        'Có người đang cố làm con sợ và bắt bấm thật nhanh. Con hãy dừng lại, hít thở sâu và đưa điện thoại cho bố mẹ nhé!',
      middle:
        'Tin nhắn dùng áp lực thời gian ("trong 2 giờ", "khẩn cấp") để bạn hoảng sợ và không kịp suy nghĩ hay kiểm chứng.',
      adult:
        'Nội dung sử dụng kỹ thuật tạo cảm giác cấp bách giả tạo nhằm thúc đẩy người nhận hành động vội vàng trước khi kịp xác minh.',
    },
    explainByAgeEn: {
      elementary:
        'Someone is trying to scare you into clicking fast. Stop, take a breath, and show a parent or teacher!',
      middle:
        'Urgent countdowns like "within 2 hours" are designed to make you panic so you skip checking.',
      adult:
        'Applies artificial urgency cues to provoke impulsive compliance before verification.',
    },
  },
  reward_lure_scam: {
    visualKind: 'lure',
    shortTagVi: 'Dụ nhận quà hoặc việc nhẹ',
    shortTagEn: 'Too-Good-to-Be-True Offer',
    titleVi: 'Hứa hẹn trúng thưởng, quà miễn phí hoặc việc nhẹ lương cao',
    titleEn: 'Promises free prizes, gifts, or effortless high pay',
    severity: 'medium',
    points: 18,
    ruleCode: 'RULE-LURE-07',
    explainByAgeVi: {
      elementary:
        'Quà tặng miễn phí trên mạng mà đòi nhập thông tin hoặc chuyển tiền là cái bẫy đấy! Con đừng bấm nhận nhé.',
      middle:
        'Các tin nhắn báo trúng điện thoại miễn phí hay việc nhẹ lương cao thường là mồi nhử để lấy thông tin cá nhân hoặc dụ nộp tiền cọc.',
      adult:
        'Sử dụng mồi nhử phần thưởng hoặc thu nhập bất thường để dẫn dụ nạn nhân cung cấp dữ liệu hoặc chuyển khoản đặt cọc.',
    },
    explainByAgeEn: {
      elementary:
        'Free online prizes that ask for passwords or money are traps! Do not tap them.',
      middle:
        'Fake giveaways and easy-money job lures are bait to harvest personal data or steal deposits.',
      adult:
        'Uses unrealistic rewards or commissions as social engineering bait.',
    },
  },
  remote_apk_install: {
    visualKind: 'app',
    shortTagVi: 'Dụ cài ứng dụng lạ',
    shortTagEn: 'Asks to Install Unofficial App',
    titleVi: 'Yêu cầu tải ứng dụng ngoài kho chính thức hoặc tệp .APK',
    titleEn: 'Instructs downloading unofficial apps or .APK files',
    severity: 'high',
    points: 25,
    ruleCode: 'RULE-APP-08',
    explainByAgeVi: {
      elementary:
        'Tin nhắn bảo con tải phần mềm lạ ngoài CH Play / App Store. Con tuyệt đối không tải nhé, rất dễ hỏng máy và mất thông tin!',
      middle:
        'Tệp .APK gửi qua link lạ có thể chứa mã độc theo dõi màn hình và đánh cắp mã OTP trong điện thoại của bạn.',
      adult:
        'Hướng dẫn cài đặt tệp ứng dụng ngoài cửa hàng chính thức tiềm ẩn nguy cơ mã độc chiếm quyền điều khiển thiết bị.',
    },
    explainByAgeEn: {
      elementary:
        'It asks you to install an app outside the official store. Never install it—it can harm your device!',
      middle:
        'Unknown .APK files can install spyware that reads your screen and steals banking OTPs.',
      adult:
        'Side-loading applications outside official stores carries severe malware and device-takeover risk.',
    },
  },
};

function makeUrlSignal(params: {
  id: string;
  visualKind: ThreatVisualKind;
  shortTagVi: string;
  shortTagEn: string;
  titleVi: string;
  titleEn: string;
  severity: 'high' | 'medium' | 'low';
  points: number;
  evidence: string;
  ruleCode: string;
  elementaryVi: string;
  middleVi: string;
  adultVi: string;
  elementaryEn: string;
  middleEn: string;
  adultEn: string;
}): ThreatSignal {
  return {
    id: params.id,
    visualKind: params.visualKind,
    shortTagVi: params.shortTagVi,
    shortTagEn: params.shortTagEn,
    titleVi: params.titleVi,
    titleEn: params.titleEn,
    severity: params.severity,
    points: params.points,
    evidence: params.evidence,
    ruleCode: params.ruleCode,
    explainByAgeVi: {
      elementary: params.elementaryVi,
      middle: params.middleVi,
      adult: params.adultVi,
    },
    explainByAgeEn: {
      elementary: params.elementaryEn,
      middle: params.middleEn,
      adult: params.adultEn,
    },
  };
}

export function extractUrlsFromText(text: string): string[] {
  const matches = text.match(/(?:https?:\/\/|www\.)[^\s<>"')]+/gi) || [];
  const bareDomains =
    text.match(
      /\b[a-z0-9-]+(?:\.[a-z0-9-]+)*\.(?:xyz|top|click|tk|ml|ga|cf|gq|icu|vip|club|com|vn|com\.vn|gov\.vn|edu\.vn)(?:\/[^\s<>"')]*)?/gi
    ) || [];
  const combined = [...matches, ...bareDomains].map((u) => u.replace(/[.,;!?]+$/, ''));
  return Array.from(new Set(combined));
}

export function analyzeUrlStructure(rawInput: string): {
  details: UrlInspectionDetails;
  signals: ThreatSignal[];
} {
  const trimmed = rawInput.trim();
  const checkedAt = new Date().toISOString();

  // Use shared normalization (percent-decodes, handles multi-part TLDs, detects homographs)
  const normalized = normalizeUrl(trimmed);

  const rawHost = normalized.hostname;
  const hostLabels = rawHost.split('.');
  const hasEmptyLabel = hostLabels.some((p) => p.length === 0);
  const hasHyphenEdgeLabel = hostLabels.some((p) => p.startsWith('-') || p.endsWith('-'));

  if (
    !rawHost ||
    !rawHost.includes('.') ||
    hasEmptyLabel ||
    hasHyphenEdgeLabel
  ) {
    return {
      details: {
        originalUrl: rawInput,
        normalizedUrl: normalized.normalized,
        isValidUrl: false,
        protocol: normalized.protocol,
        hostname: '',
        subdomain: '',
        rootDomain: '',
        tld: '',
        path: '',
        queryParamsCount: 0,
        isOfficialVerifiedDomain: false,
        matchedBrandName: null,
        lookupSource: 'Digital SOS URL Structure Engine + Pattern Registry',
        checkedAt,
      },
      signals: [
        makeUrlSignal({
          id: 'url_malformed',
          visualKind: 'link',
          shortTagVi: 'Đường link không bình thường',
          shortTagEn: 'Malformed Link',
          titleVi: 'Đường link không đúng định dạng địa chỉ web chuẩn',
          titleEn: 'URL structure is malformed or incomplete',
          severity: 'medium',
          points: 20,
          evidence: rawInput.slice(0, 80),
          ruleCode: 'URL-FMT-01',
          elementaryVi: 'Địa chỉ web này nhìn bị sai dạng, con đừng mở thử nhé!',
          middleVi: 'Đường link không tuân theo cấu trúc chuẩn, có thể bị cắt ghép hoặc làm rối mắt.',
          adultVi: 'Cấu trúc URL không hợp lệ hoặc bị che khuất định dạng chuẩn.',
          elementaryEn: 'This web address looks broken—do not try opening it!',
          middleEn: 'This URL does not match a valid web address format.',
          adultEn: 'Malformed or incomplete URL syntax detected.',
        }),
      ],
    };
  }

  const hostname = normalized.hostname;
  const protocol = normalized.protocol;
  const parts = hostname.split('.').filter(Boolean);
  const rootDomain = normalized.rootDomain;
  const subdomain = normalized.subdomain;
  const tld = normalized.tld;
  const queryParamsCount = 0;

  let isOfficialVerifiedDomain = false;
  let matchedBrandName: string | null = null;

  for (const item of OFFICIAL_BRAND_REGISTRY) {
    if (item.officialDomains.includes(rootDomain)) {
      isOfficialVerifiedDomain = true;
      matchedBrandName = item.brand;
      break;
    }
  }

  const signals: ThreatSignal[] = [];

  if (protocol === 'http') {
    signals.push(
      makeUrlSignal({
        id: 'url_insecure_http',
        visualKind: 'link',
        shortTagVi: 'Trang không có khóa bảo mật HTTPS',
        shortTagEn: 'No HTTPS Lock',
        titleVi: 'Sử dụng giao thức HTTP không mã hóa (thiếu HTTPS)',
        titleEn: 'Uses unencrypted HTTP protocol instead of HTTPS',
        severity: 'medium',
        points: 15,
        evidence: `http://${hostname}`,
        ruleCode: 'URL-TLS-01',
        elementaryVi: 'Trang web này không có ổ khóa an toàn (HTTPS). Con không nhập bất kỳ thông tin gì vào đây nhé!',
        middleVi: 'Kết nối HTTP không được mã hóa, dữ liệu gửi đi dễ bị xem trộm.',
        adultVi: 'Website thiếu mã hóa TLS/HTTPS, không đảm bảo an toàn khi truyền tải thông tin cá nhân.',
        elementaryEn: 'This site has no safety lock (HTTPS). Never type personal details here!',
        middleEn: 'Unencrypted HTTP connections leave submitted data exposed.',
        adultEn: 'Lacks TLS/HTTPS encryption for safe credential or form transmission.',
      })
    );
  }

  if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(hostname)) {
    signals.push(
      makeUrlSignal({
        id: 'url_ip_host',
        visualKind: 'link',
        shortTagVi: 'Link dùng dãy số lạ thay tên web',
        shortTagEn: 'Raw IP Address',
        titleVi: 'Dùng địa chỉ IP trực tiếp thay cho tên miền chính thức',
        titleEn: 'Uses a raw IP address instead of a domain name',
        severity: 'high',
        points: 30,
        evidence: hostname,
        ruleCode: 'URL-IP-02',
        elementaryVi: 'Link dùng toàn số thay vì tên trang web quen thuộc — rất đáng ngờ, con đừng bấm nhé!',
        middleVi: 'Trang web thật của ngân hàng hoặc nhà trường không dùng địa chỉ IP số trần để đăng nhập.',
        adultVi: 'Truy cập qua địa chỉ IP trực tiếp thường được dùng để né bộ lọc tên miền.',
        elementaryEn: 'This link uses numbers instead of a normal site name—do not click!',
        middleEn: 'Legitimate services never ask you to log in via a raw IP address.',
        adultEn: 'Direct IP hosting bypasses domain-level reputation checks.',
      })
    );
  }

  // Punycode (xn--): flag ONLY when it is a genuine confusable (mixed
  // Latin/Cyrillic/Greek), a brand homograph, or an invalid/opaque punycode label.
  // Legitimate single-script IDN (münchen, bücher, 例え, naïve) is NOT flagged —
  // being punycode alone is not a risk signal.
  if (hostname.includes('xn--')) {
    const decoded = decodeHostname(hostname);
    const decodedMixed = hasMixedScripts(decoded.unicode);
    const decodedBrand =
      !isOfficialVerifiedDomain &&
      OFFICIAL_BRAND_REGISTRY.some((item) =>
        item.keywords.some((k) => decoded.unicode.includes(k)),
      );
    if (decoded.invalidPunycode || decodedMixed || decodedBrand) {
      signals.push(
        makeUrlSignal({
          id: 'url_punycode',
          visualKind: 'impersonation',
          shortTagVi: 'Tên miền dùng ký tự đánh lừa mắt',
          shortTagEn: 'Lookalike Characters',
          titleVi: 'Tên miền mã hóa Punycode (nguy cơ giả mạo ký tự tương đồng)',
          titleEn: 'Uses Punycode encoding (potential homograph spoofing)',
          severity: 'high',
          points: 25,
          evidence: `${hostname} -> ${decoded.unicode}`,
          ruleCode: 'URL-HOMO-03',
          elementaryVi: 'Tên trang web này cố tình dùng chữ viết giống hệt trang thật để đánh lừa mắt mình.',
          middleVi: 'Tên miền mã hóa Punycode (xn--) có thể thay chữ cái thông thường bằng ký tự trông giống nhau.',
          adultVi: 'Tên miền Punycode tiềm ẩn tấn công giả mạo ký tự đồng hình (homograph attack).',
          elementaryEn: 'This website uses lookalike letters to trick your eyes.',
          middleEn: 'Punycode (xn--) domains can swap normal letters for deceptive lookalike characters.',
          adultEn: 'Punycode encoding indicates potential internationalized domain homograph spoofing.',
        })
      );
    }
  }

  if (normalized.isHomographSuspicious) {
    signals.push(
      makeUrlSignal({
        id: 'url_homograph_mixed_script',
        visualKind: 'impersonation',
        shortTagVi: 'Tên miền trộn nhiều hệ chữ',
        shortTagEn: 'Mixed Script Domain',
        titleVi: 'Tên miền chứa ký tự từ nhiều hệ viết khác nhau (nguy cơ homograph)',
        titleEn: 'Domain contains characters from multiple writing systems (homograph risk)',
        severity: 'high',
        points: 30,
        evidence: hostname,
        ruleCode: 'URL-HOMO-04',
        elementaryVi: 'Tên trang web này dùng chữ từ nhiều hệ viết khác nhau để đánh lừa mắt.',
        middleVi: 'Tên-domain trộn ký tự Latin và Cyrillic (hoặc Hy Lạp) có thể tạo trang web giả mạo.',
        adultVi: 'Tên miền trộn hệ chữ khác nhau là dấu hiệu tấn công giả mạo ký tự đồng hình (homograph attack).',
        elementaryEn: 'This website uses characters from different writing systems to trick your eyes.',
        middleEn: 'Domains mixing Latin and Cyrillic/Greek characters can create deceptive lookalike sites.',
        adultEn: 'Mixed-script domain indicates potential internationalized domain homograph spoofing.',
      })
    );
  }

  const trimmedForAtCheck = trimmed;
  if (trimmedForAtCheck.includes('@')) {
    signals.push(
      makeUrlSignal({
        id: 'url_at_symbol',
        visualKind: 'link',
        shortTagVi: 'Link chứa ký tự "@" đánh lừa',
        shortTagEn: 'Deceptive "@" Symbol',
        titleVi: 'Chứa ký tự "@" nhằm đánh lừa điểm đến thực sự của URL',
        titleEn: 'Contains "@" obfuscation to disguise real destination host',
        severity: 'high',
        points: 30,
        evidence: trimmedForAtCheck.slice(0, 80),
        ruleCode: 'URL-OBF-04',
        elementaryVi: 'Link có dấu "@" ở giữa để giấu trang web thật phía sau. Con đừng bấm vào nhé!',
        middleVi: 'Trình duyệt sẽ bỏ qua phần trước dấu "@" và đưa bạn tới tên miền phía sau.',
        adultVi: 'Kỹ thuật chèn "@" trong URL nhằm che giấu máy chủ đích thực tế.',
        elementaryEn: 'This link hides its real destination behind an "@" sign. Do not tap it!',
        middleEn: 'Browsers ignore everything before "@" and redirect to the domain after it.',
        adultEn: 'Uses "@" authority-prefix obfuscation to disguise the real host.',
      })
    );
  }

  if (URL_SHORTENERS.has(rootDomain)) {
    signals.push(
      makeUrlSignal({
        id: 'url_shortener',
        visualKind: 'link',
        shortTagVi: 'Link rút gọn giấu tên thật',
        shortTagEn: 'Shortened Link',
        titleVi: 'Đường link rút gọn che giấu tên miền đích thực sự',
        titleEn: 'URL shortener hides the true destination domain',
        severity: 'medium',
        points: 20,
        evidence: rootDomain,
        ruleCode: 'URL-SHORT-05',
        elementaryVi: 'Link ngắn này đang giấu địa chỉ thật bên trong. Con hãy hỏi bố mẹ trước khi mở nhé!',
        middleVi: 'Link rút gọn khiến bạn không thể kiểm tra tên miền thật trước khi bấm.',
        adultVi: 'Liên kết rút gọn che khuất địa chỉ đích, cần thận trọng khi đi kèm thông báo tài chính hoặc tài khoản.',
        elementaryEn: 'This short link hides where it really leads. Ask a parent before opening!',
        middleEn: 'URL shorteners hide the actual target website until you click.',
        adultEn: 'Shortened URL masks destination domain; avoid opening from unsolicited messages.',
      })
    );
  }

  if (SUSPICIOUS_TLDS.has(tld)) {
    signals.push(
      makeUrlSignal({
        id: 'url_suspicious_tld',
        visualKind: 'link',
        shortTagVi: `Đuôi web lạ (.${tld})`,
        shortTagEn: `Unusual Ending (.${tld})`,
        titleVi: `Sử dụng đuôi tên miền .${tld} thường bị lạm dụng trong lừa đảo`,
        titleEn: `Uses .${tld} top-level domain frequently abused in phishing`,
        severity: 'high',
        points: 25,
        evidence: `.${tld}`,
        ruleCode: 'URL-TLD-06',
        elementaryVi: `Trang web có đuôi .${tld} rất lạ, không giống các trang uy tín như .vn hay .com.vn.`,
        middleVi: `Đuôi tên miền .${tld} giá rất rẻ và thường bị kẻ xấu mua để tạo trang web giả mạo.`,
        adultVi: `Tên miền cấp cao .${tld} có tỷ lệ lạm dụng cao trong các chiến dịch lừa đảo trực tuyến.`,
        elementaryEn: `The .${tld} ending looks unusual compared to official .vn or .com.vn websites.`,
        middleEn: `The .${tld} domain ending is inexpensive and frequently abused for scam pages.`,
        adultEn: `The .${tld} top-level domain carries elevated phishing prevalence.`,
      })
    );
  }

  if (subdomain.split('.').filter(Boolean).length >= 2) {
    signals.push(
      makeUrlSignal({
        id: 'url_excessive_subdomains',
        visualKind: 'link',
        shortTagVi: 'Tên miền chia nhiều tầng bất thường',
        shortTagEn: 'Deep Subdomain Chain',
        titleVi: 'Cấu trúc nhiều tên miền phụ bất thường',
        titleEn: 'Unusually deep subdomain chain',
        severity: 'medium',
        points: 15,
        evidence: subdomain,
        ruleCode: 'URL-SUB-07',
        elementaryVi: 'Địa chỉ web này dài và có nhiều dấu chấm lạ ở đầu để làm mình nhìn nhầm.',
        middleVi: 'Kẻ xấu ghép nhiều tên miền phụ phía trước để đẩy tên miền thật ra phía sau.',
        adultVi: 'Cấu trúc nhiều subdomain lồng nhau thường được dùng để ngụy trang tên miền gốc.',
        elementaryEn: 'This web address has lots of extra dots at the front to confuse readers.',
        middleEn: 'Deep subdomains push the true root domain to the right to deceive users.',
        adultEn: 'Nested subdomains are often used to obscure the true root domain.',
      })
    );
  }

  if (!isOfficialVerifiedDomain) {
    const fullLower = `${hostname}`.toLowerCase();
    for (const item of OFFICIAL_BRAND_REGISTRY) {
      const hit = item.keywords.find((kw) => fullLower.includes(kw));
      if (hit) {
        matchedBrandName = item.brand;
        signals.push(
          makeUrlSignal({
            id: 'url_brand_spoofing',
            visualKind: 'impersonation',
            shortTagVi: `Giả danh tên ${item.brand}`,
            shortTagEn: `Mimics ${item.brand}`,
            titleVi: `Chứa tên "${item.brand}" nhưng tên miền gốc (${rootDomain}) không phải trang chính thức`,
            titleEn: `Mentions "${item.brand}" while root domain (${rootDomain}) is not official`,
            severity: 'high',
            points: 35,
            evidence: `${hit} -> ${rootDomain} (Chính thức: ${item.officialDomains[0]})`,
            ruleCode: 'URL-SPOOF-08',
            elementaryVi: `Trang web này gắn chữ "${item.brand}" nhưng không phải trang thật của ${item.brand}. Con dừng lại ngay nhé!`,
            middleVi: `Tên miền chính thức của ${item.brand} là ${item.officialDomains[0]}, còn link này dùng tên miền khác (${rootDomain}).`,
            adultVi: `Phát hiện dấu hiệu mạo danh thương hiệu ${item.brand}: từ khóa xuất hiện trên tên miền không thuộc hệ thống ${item.officialDomains[0]}.`,
            elementaryEn: `This link uses "${item.brand}" in the name, but it is not the real ${item.brand} website!`,
            middleEn: `${item.brand}'s official domain is ${item.officialDomains[0]}, whereas this link goes to ${rootDomain}.`,
            adultEn: `Brand impersonation detected: references ${item.brand} outside its official domain (${item.officialDomains[0]}).`,
          })
        );
        break;
      }
    }
  }

  const phishingKeywordMatch = KNOWN_PHISHING_PATTERNS.find((pat) =>
    hostname.includes(pat)
  );
  if (phishingKeywordMatch) {
    signals.push(
      makeUrlSignal({
        id: 'url_known_pattern',
        visualKind: 'impersonation',
        shortTagVi: 'Trùng mẫu cảnh báo lừa đảo',
        shortTagEn: 'Matches Scam Pattern',
        titleVi: 'Trùng khớp mẫu tên miền giả mạo trong danh sách cảnh báo',
        titleEn: 'Matches known phishing domain pattern in threat registry',
        severity: 'high',
        points: 35,
        evidence: phishingKeywordMatch,
        ruleCode: 'URL-INTEL-09',
        elementaryVi: 'Địa chỉ web này giống hệt mẫu trang lừa đảo đã từng bị cảnh báo!',
        middleVi: 'Tên miền trùng khớp với mẫu đường link lừa đảo phổ biến trong cơ sở dữ liệu.',
        adultVi: 'Tên miền trùng khớp mẫu nhận diện trang giả mạo đã được ghi nhận.',
        elementaryEn: 'This web address matches a known scam pattern!',
        middleEn: 'Domain matches a known phishing pattern in the safety registry.',
        adultEn: 'Hostname matches a documented phishing pattern signature.',
      })
    );
  }

  const pathSuspiciousTokens = [
    'xacthuc',
    'xac-thuc',
    'otp',
    'khoataikhoan',
    'khoa-tai-khoan',
    'nhanthuong',
    'capnhat',
    'verify',
    'signin',
    'banking',
    'secure-update',
  ];
  const matchedPathToken = pathSuspiciousTokens.find((tok) =>
    `${hostname}`.toLowerCase().includes(tok)
  );
  if (matchedPathToken && !isOfficialVerifiedDomain) {
    signals.push(
      makeUrlSignal({
        id: 'url_suspicious_tokens',
        visualKind: 'secrets',
        shortTagVi: 'Dụ xác thực hoặc đăng nhập',
        shortTagEn: 'Login / Verify Lure',
        titleVi: `Đường dẫn chứa từ khóa nhạy cảm ("${matchedPathToken}") trên tên miền chưa xác thực`,
        titleEn: `URL contains sensitive keyword ("${matchedPathToken}") on an unverified domain`,
        severity: 'medium',
        points: 15,
        evidence: matchedPathToken,
        ruleCode: 'URL-PATH-10',
        elementaryVi: 'Đường link có chữ bảo "xác thực" hoặc "đăng nhập" nhưng trang web chưa đáng tin cậy.',
        middleVi: 'Trang chưa xác thực nhưng chứa từ khóa nhạy cảm về xác minh/đăng nhập tài khoản.',
        adultVi: 'Đường dẫn sử dụng từ khóa xác thực tài khoản trên tên miền chưa được xác minh.',
        elementaryEn: 'The link says "verify" or "login" on an untrusted site.',
        middleEn: 'Unverified domain includes login/verification keywords often used to steal accounts.',
        adultEn: 'Contains credential-action keywords on an unverified domain.',
      })
    );
  }

  // Open redirect: an external destination embedded in a redirect-like query
  // parameter. Internal redirects (same registrable domain) are ignored; only a
  // target on a DIFFERENT root domain is flagged. Nested/percent-encoding is
  // decoded (up to 2 layers). The target is never fetched.
  try {
    const parsedUrl = new URL(normalized.normalized);
    const REDIRECT_PARAMS = new Set([
      'redirect', 'redirect_url', 'redirect_uri', 'redirecturl', 'redirect-url',
      'next', 'nexturl', 'next_url', 'url', 'to', 'return', 'returnurl',
      'return_url', 'returnurl', 'continue', 'dest', 'destination', 'goto',
      'target', 'link', 'out', 'r', 'u', 'image_url',
    ]);
    const MULTI = new Set(['co.uk', 'gov.uk', 'ac.uk', 'org.uk', 'gov.vn']);
    const registrable = (host: string): string => {
      const p = host.split('.').filter(Boolean);
      if (p.length >= 3 && MULTI.has(p.slice(-3).join('.'))) return p.slice(-3).join('.');
      return p.length >= 2 ? p.slice(-2).join('.') : '';
    };
    for (const [key, rawVal] of parsedUrl.searchParams) {
      if (!REDIRECT_PARAMS.has(key.toLowerCase())) continue;
      let val = rawVal;
      for (let d = 0; d < 2; d++) {
        try {
          const dec = decodeURIComponent(val);
          if (dec === val) break;
          val = dec;
        } catch {
          break;
        }
      }
      val = val.trim();
      let targetHost = '';
      try {
        if (/^https?:\/\//i.test(val)) targetHost = new URL(val).hostname.toLowerCase();
        else if (/^\/\//.test(val)) targetHost = new URL(`http:${val}`).hostname.toLowerCase();
      } catch {
        targetHost = '';
      }
      if (!targetHost) continue;
      const targetRoot = registrable(targetHost);
      if (targetRoot && targetRoot !== normalized.rootDomain) {
        signals.push(
          makeUrlSignal({
            id: 'url_open_redirect',
            visualKind: 'link',
            shortTagVi: 'Chuyển hướng ra tên miền khác',
            shortTagEn: 'External Redirect',
            titleVi: 'Đường link chuyển hướng sang một tên miền khác',
            titleEn: 'URL redirects to a different domain',
            severity: 'medium',
            points: 20,
            evidence: `${key}=${val}`,
            ruleCode: 'URL-REDIR-11',
            elementaryVi: 'Đường link sẽ đưa con sang một trang web khác — hãy kiểm tra kỹ trước khi bấm.',
            middleVi: 'Tham số chuyển hướng trỏ tới tên miền khác với tên miền đang mở.',
            adultVi: 'Open redirect: tham số chuyển hướng tới tên miền ngoài, thường bị lạm dụng để che URL phishing.',
            elementaryEn: 'This link will send you to a different website — check carefully before clicking.',
            middleEn: 'A redirect parameter points to a different domain than the one shown.',
            adultEn: 'Open redirect to an external domain, commonly abused to disguise phishing URLs.',
          })
        );
        break;
      }
    }
  } catch {
    /* ignore query parse errors */
  }

  return {
    details: {
      originalUrl: rawInput,
      normalizedUrl: normalized.normalized,
      isValidUrl: true,
      protocol,
      hostname,
      subdomain,
      rootDomain,
      tld,
      path: normalized.path,
      queryParamsCount,
      isOfficialVerifiedDomain,
      matchedBrandName,
      lookupSource: 'Digital SOS URL Structure Engine + Pattern Registry',
      checkedAt,
      isSuspiciousTld: SUSPICIOUS_TLDS.has(tld),
      isUrlShortener: URL_SHORTENERS.has(rootDomain),
    },
    signals,
  };
}

export function evaluateMessageHeuristics(
  text: string,
  subject = '',
  aiTacticIds: string[] = []
): { signals: ThreatSignal[]; extractedUrls: string[]; matchedPhrases: string[] } {
  const combined = `${subject} ${text}`.trim();
  const lower = combined.toLowerCase();
  const matchedRuleIds = new Set<string>();
  const evidenceMap = new Map<string, string>();
  const matchedPhrases: string[] = [];

  const checkPatterns = (ruleId: string, patterns: RegExp[]) => {
    for (const re of patterns) {
      const m = combined.match(re);
      if (m && m[0]) {
        matchedRuleIds.add(ruleId);
        if (!evidenceMap.has(ruleId)) {
          evidenceMap.set(ruleId, m[0]);
        }
        matchedPhrases.push(m[0]);
      }
    }
  };

  checkPatterns('sensitive_credential_request', [
    /\b(?:mã\s*otp|ma\s*otp|otp|mật\s*khẩu|mat\s*khau|password|mã\s*pin|ma\s*pin|cvv|cccd|cmnd|số\s*thẻ|so\s*the)\b/i,
  ]);

  checkPatterns('financial_transfer_urgency', [
    /\b(?:chuyển\s*khoản|chuyen\s*khoan|chuyển\s*tiền|chuyen\s*tien|đóng\s*phí|dong\s*phi|nạp\s*tiền|nap\s*tien|khóa\s*tài\s*khoản|khoa\s*tai\s*khoan|tạm\s*khóa|tam\s*khoa|tài\s*khoản\s*tạm\s*giữ)\b/i,
  ]);

  checkPatterns('time_pressure_coercion', [
    /\b(?:ngay\s*lập\s*tức|ngay\s*lap\s*tuc|khẩn\s*cấp|khan\s*cap|trong\s*(?:vòng\s*)?\d+\s*(?:giờ|gio|phút|phut|h)|hạn\s*chót|han\s*chot|immediately|within\s*\d+\s*(?:hours?|minutes?)|urgent|suspend(?:ed)?|xóa\s*tên|xoa\s*ten)\b/i,
  ]);

  checkPatterns('authority_brand_impersonation', [
    /\b(?:vietcombank|techcombank|bidv|mbbank|vpbank|agribank|momo|zalopay|công\s*an|cong\s*an|bộ\s*công\s*an|viện\s*kiểm\s*sát|tòa\s*án|giáo\s*viên\s*chủ\s*nhiệm|giao\s*vien\s*chu\s*nhiem|nhà\s*trường|nha\s*truong|vneid|dịch\s*vụ\s*công)\b/i,
  ]);

  checkPatterns('reward_lure_scam', [
    /\b(?:trúng\s*thưởng|trung\s*thuong|nhận\s*quà|nhan\s*qua|việc\s*nhẹ\s*lương\s*cao|cộng\s*tác\s*viên|cong\s*tac\s*vien|hoa\s*hồng|free\s*gift|miễn\s*phí|jackpot)\b/i,
  ]);

  checkPatterns('remote_apk_install', [
    /\b(?:\.apk|cài\s*đặt\s*ứng\s*dụng\s*ngoài|tải\s*app\s*cập\s*nhật|tai\s*app\s*cap\s*nhat)\b/i,
  ]);

  const extractedUrls = extractUrlsFromText(combined);
  for (const url of extractedUrls) {
    matchedPhrases.push(url);
    const urlResult = analyzeUrlStructure(url);
    if (urlResult.signals.some((s) => s.id === 'url_shortener')) {
      matchedRuleIds.add('embedded_shortlink');
      evidenceMap.set('embedded_shortlink', url);
    }
    if (
      urlResult.signals.some((s) =>
        [
          'url_brand_spoofing',
          'url_suspicious_tld',
          'url_ip_host',
          'url_known_pattern',
          'url_at_symbol',
          'url_insecure_http',
        ].includes(s.id)
      )
    ) {
      matchedRuleIds.add('embedded_suspicious_url');
      evidenceMap.set('embedded_suspicious_url', url);
    }
  }

  for (const tacticId of aiTacticIds) {
    if (VERIFIABLE_RULE_CATALOG[tacticId] && !matchedRuleIds.has(tacticId)) {
      matchedRuleIds.add(tacticId);
      evidenceMap.set(tacticId, lower.slice(0, 60));
    }
  }

  const signals: ThreatSignal[] = [];
  for (const ruleId of matchedRuleIds) {
    const def = VERIFIABLE_RULE_CATALOG[ruleId];
    if (def) {
      signals.push({
        id: ruleId,
        visualKind: def.visualKind,
        shortTagVi: def.shortTagVi,
        shortTagEn: def.shortTagEn,
        titleVi: def.titleVi,
        titleEn: def.titleEn,
        severity: def.severity,
        points: def.points,
        evidence: evidenceMap.get(ruleId) || '',
        ruleCode: def.ruleCode,
        explainByAgeVi: def.explainByAgeVi,
        explainByAgeEn: def.explainByAgeEn,
      });
    }
  }

  return {
    signals,
    extractedUrls,
    matchedPhrases: Array.from(new Set(matchedPhrases)),
  };
}

export function calculateVerifiableRiskScore(signals: ThreatSignal[]): VerifiableScoreResult {
  const seen = new Set<string>();
  const breakdown: ScoreBreakdownItem[] = [];
  let rawTotal = 0;

  for (const sig of signals) {
    if (seen.has(sig.id)) continue;
    seen.add(sig.id);
    rawTotal += sig.points;
    breakdown.push({
      id: sig.id,
      labelVi: sig.shortTagVi,
      labelEn: sig.shortTagEn,
      points: sig.points,
      severity: sig.severity,
    });
  }

  const score = Math.max(0, Math.min(100, rawTotal));
  const riskLevel: SafetyLevel =
    score >= 70
      ? 'LEVEL_4_DANGER'
      : score >= 45
        ? 'LEVEL_3_SUSPICIOUS'
        : score >= 20
          ? 'LEVEL_2_CAUTION'
          : 'LEVEL_1_SAFE_RELATIVE';

  return { score, riskLevel, breakdown };
}

export function buildUnifiedRiskReport(params: {
  sourceType: 'sms' | 'email' | 'screenshot' | 'link';
  signals: ThreatSignal[];
  highlightedPhrases?: string[];
  explanationVi: string;
  explanationEn: string;
  explainByAgeVi?: Partial<Record<AgeAudience, string>>;
  explainByAgeEn?: Partial<Record<AgeAudience, string>>;
  recommendationsVi: string[];
  recommendationsEn: string[];
  extractedText?: string;
  urlDetails?: UrlInspectionDetails;
  isDemo?: boolean;
  analysisEngine: string;
  hasInsufficientData?: boolean;
  providerResults?: Array<{ status?: string; provider?: string; sourceGroup?: string }>;
}): RiskReport {
  const { score, riskLevel, breakdown } = calculateVerifiableRiskScore(params.signals);

  const providerResults = params.providerResults || [];
  const hasMatch = providerResults.some((r) => r.status === 'match' || r.status === 'malicious');
  const hasSuspicious = providerResults.some((r) => r.status === 'suspicious');
  // Count INDEPENDENT direct-match sources (dedupe correlated providers that share
  // a sourceGroup), so correlated feeds cannot inflate the verdict to 'dangerous'.
  const matchSourceKeys = new Set(
    providerResults
      .filter((r) => r.status === 'match' || r.status === 'malicious')
      .map((r) => r.sourceGroup || r.provider),
  );
  const matchCount = matchSourceKeys.size;
  const hasUnavailableOrError = providerResults.some((r) => r.status === 'unavailable' || r.status === 'error');
  const noMatchCount = providerResults.filter((r) => r.status === 'no_match').length;
  const sufficientNoMatch = providerResults.length > 0 && !hasUnavailableOrError && noMatchCount === providerResults.length && providerResults.length >= 2;

  const hasStaticSignal = (params.signals || []).length > 0;

  // Verdict must be consistent with the score's evidence basis:
  //  - 'dangerous'  : >=2 independent direct provider matches (strong evidence).
  //  - 'suspicious' : a single direct provider match, OR >=1 scored static signal.
  //  - 'insufficient_data' : provider *indirect* suspicion only (no scored static
  //    signal and no direct match) -> NOT enough to call it 'suspicious' with 0/100.
  //  - 'no_threat_detected' : enough independent providers all returned no_match.
  const conclusion: Conclusion =
    params.hasInsufficientData
      ? 'insufficient_data'
      : hasMatch && matchCount >= 2
        ? 'dangerous'
        : hasMatch
          ? 'suspicious'
          : hasStaticSignal
            ? 'suspicious'
            : hasSuspicious
              ? 'insufficient_data'
              : sufficientNoMatch
                ? 'no_threat_detected'
                : 'insufficient_data';

  const summaryMapVi: Record<SafetyLevel, string> = {
    LEVEL_4_DANGER: 'Dừng lại! Có dấu hiệu nguy cơ cao. Hãy nhờ người lớn đáng tin cậy kiểm tra.',
    LEVEL_3_SUSPICIOUS:
      'Không nhấn link, không cung cấp thông tin. Có nhiều dấu hiệu liên quan đến lừa đảo.',
    LEVEL_2_CAUTION: 'Chậm lại, kiểm tra kỹ. Thông tin có một số dấu hiệu bất thường.',
    LEVEL_1_SAFE_RELATIVE:
      'Chưa phát hiện dấu hiệu đáng ngờ rõ ràng. Không có nghĩa là chắc chắn an toàn.',
  };

  const summaryMapEn: Record<SafetyLevel, string> = {
    LEVEL_4_DANGER: 'Stop! High-risk danger signals found. Ask a trusted adult to check.',
    LEVEL_3_SUSPICIOUS:
      'Do not click links or share info. Multiple scam-related signs detected.',
    LEVEL_2_CAUTION: 'Slow down and check carefully. Some unusual signs were found.',
    LEVEL_1_SAFE_RELATIVE:
      'No clear suspicious signs found yet. Never assume 100% absolute safety.',
  };

  const defaultAgeVi: Record<AgeAudience, string> =
    params.signals.length > 0
      ? {
          elementary:
            params.explainByAgeVi?.elementary ||
            params.signals.map((s) => s.explainByAgeVi.elementary).slice(0, 2).join(' '),
          middle:
            params.explainByAgeVi?.middle ||
            params.signals.map((s) => s.explainByAgeVi.middle).slice(0, 2).join(' '),
          adult: params.explainByAgeVi?.adult || params.explanationVi,
        }
      : {
          elementary:
            'SOSI chưa thấy dấu hiệu xấu trong tin nhắn này, nhưng con vẫn hỏi bố mẹ nếu còn thấy lạ nhé!',
          middle:
            'Chưa phát hiện dấu hiệu lừa đảo rõ ràng, nhưng luôn kiểm tra lại nguồn gửi trước khi tin tưởng.',
          adult: params.explanationVi,
        };

  const defaultAgeEn: Record<AgeAudience, string> =
    params.signals.length > 0
      ? {
          elementary:
            params.explainByAgeEn?.elementary ||
            params.signals.map((s) => s.explainByAgeEn.elementary).slice(0, 2).join(' '),
          middle:
            params.explainByAgeEn?.middle ||
            params.signals.map((s) => s.explainByAgeEn.middle).slice(0, 2).join(' '),
          adult: params.explainByAgeEn?.adult || params.explanationEn,
        }
      : {
          elementary:
            'SOSI did not spot danger signs yet, but always check with a parent if anything feels strange!',
          middle:
            'No clear scam signals were detected, though you should still verify the sender.',
          adult: params.explanationEn,
        };

  return {
    id: `rep-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
    sourceType: params.sourceType,
    score,
    riskLevel,
    conclusion,
    summaryVi: summaryMapVi[riskLevel],
    summaryEn: summaryMapEn[riskLevel],
    signals: params.signals,
    breakdown,
    highlightedPhrases: Array.from(new Set(params.highlightedPhrases || [])),
    explanationVi: params.explanationVi,
    explanationEn: params.explanationEn,
    explainByAgeVi: defaultAgeVi,
    explainByAgeEn: defaultAgeEn,
    recommendationsVi: params.recommendationsVi,
    recommendationsEn: params.recommendationsEn,
    extractedText: params.extractedText,
    urlDetails: params.urlDetails,
    checkedAt: new Date().toISOString(),
    isDemo: Boolean(params.isDemo),
    analysisEngine: params.analysisEngine,
  };
}

export function detectPersonalSecretInput(text: string): boolean {
  const hasOtpPattern = /(?:^|\s)\d{6}(?:\s|$)/.test(text) && /otp|mã|code/i.test(text);
  const hasCccdPattern = /\b0\d{11}\b/.test(text);
  const hasPassPhrase = /(?:mật\s*khẩu\s*(?:của\s*)?(?:con|tôi|em|mình)\s*(?:là|:))/i.test(text);
  return hasOtpPattern || hasCccdPattern || hasPassPhrase;
}

export function redactSensitiveData(input: string, maxLength = 90): string {
  const redacted = input
    .replace(/\b\d{4,16}\b/g, (m) => (m.length >= 6 ? `${m.slice(0, 2)}****${m.slice(-2)}` : '****'))
    .replace(/[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/g, '[email-đã-ẩn]')
    .replace(/\s+/g, ' ')
    .trim();

  if (redacted.length <= maxLength) return redacted;
  return `${redacted.slice(0, maxLength)}…`;
}
