# DIGITAL_SOS_FULL_DOCUMENTATION

# TÀI LIỆU TOÀN DIỆN DIGITAL SOS

**Phiên bản:** 1.0  
**Ngày cập nhật:** 04/12/2026  
**Dự án:** DIGITAL SOS — Bộ công cụ an toàn số miễn phí của FsCX (FPT School Code X)  
**Ngôn ngữ:** Tiếng Việt / Tiếng Anh (đa ngôn ngữ)

---

## 1. MỞ ĐẦU VÀ TỔNG QUAN DỰ ÁN

### 1.1 DIGITAL SOS là gì?

DIGITAL SOS là một ứng dụng web an toàn số miễn phí, được phát triển bởi **FsCX (FPT School Code X)**, nhằm giúp học sinh, phụ huynh, giáo viên và cộng đồng kiểm tra các liên kết, tin nhắn, email, tệp tin, mã QR và mật khẩu đáng ngờ trước khi truy cập hoặc chia sẻ thông tin cá nhân.

Ứng dụng kết hợp:
- Bộ máy kiểm tra quy tắc cục bộ (Deterministic Risk Engine) — không cần API key
- Threat Intelligence tổng hợp từ nhiều nguồn uy tín (khi đã cấu hình)
- Phân tích bằng AI qua Google Gemini (phía máy chủ)
- Học viện an toàn mạng với 10 cấp độ chơi và bài học ngắn

### 1.2 Mục tiêu chính

- Giúp người dùng nhận diện lừa đảo trực tuyến (phishing, scam)
- Bảo vệ OTP, mật khẩu và thông tin tài khoản ngân hàng
- Cung cấp giải thích phù hợp theo độ tuổi (tiểu học, trung học, người lớn)
- Lưu lịch sử quét tóm tắt (đã che thông tin nhạy cảm) trên trình duyệt
- Tích hợp dễ dàng vào các trang web bên ngoài qua script, iframe hoặc API

### 1.3 Người dùng mục tiêu

| Nhóm | Đặc điểm |
|------|----------|
| Học sinh / Sinh viên | Kiểm tra link quà tặng, game, video bình chọn |
| Phụ huynh | Phát hiện tin nhắn giả thầy cô, ngân hàng, công an |
| Giáo viên | Hướng dẫn an toàn mạng cho lớp học |
| Người dùng phổ thông | Kiểm tra email giả, link chuyển tiền, OTP |

### 1.4 Ngôn ngữ hỗ trợ

- **Tiếng Việt (vi)** — ngôn ngữ chính
- **Tiếng Anh (en)** — dịch song song mọi nội dung hiển thị

---

## 2. KIẾN TRÚC HỆ THỐNG (ARCHITECTURE OVERVIEW)

### 2.1 Tổng quan kiến trúc

```
┌─────────────────────────────────────────────────────────────┐
│                    KHÁCH HÀNG (React + Vite)                │
│  Trang chủ ▸ Công cụ ▸ Học viện ▸ Hồ sơ ▸ Tin tức ▸ FAQ     │
└─────────────────────────────────────────────────────────────┘
                              │ HTTP/JSON
┌─────────────────────────────────────────────────────────────┐
│                  MÁY CHỦ (Express + Node.js)                │
│  /api/analyze-message ▸ /api/analyze-link ▸ /api/chat       │
│  /api/analyze-email ▸ /api/threat-intelligence/unified      │
│  /api/news ▸ /api/community-reports ▸ /api/health           │
└─────────────────────────────────────────────────────────────┘
                              │ API calls
┌─────────────────────────────────────────────────────────────┐
│              NGOẠI THAM CHIẾU (External Services)            │
│  Google Gemini AI ▸ VirusTotal ▸ URLhaus ▸ OTX ▸ ThreatFox  │
│  OpenPhish ▸ urlscan.io ▸ AbuseIPDB ▸ RSS News Feeds         │
└─────────────────────────────────────────────────────────────┘
```

### 2.2 Ngăn xếp công nghệ (Tech Stack)

| Lớp | Công nghệ | Phiên bản |
|-----|-----------|-----------|
| Frontend | React | 19.0.1 |
| Frontend Router | react-router-dom | 7.18.7 |
| Build Tool | Vite | 8.3.0 |
| Styling | Tailwind CSS | 4.3.3 |
| Animation | motion | 12.23.24 |
| Icons | lucide-react | 0.546.0 |
| Backend | Express | 4.21.2 |
| Runtime | Node.js (tsx) | 22.x |
| AI | @google/genai | 3.6.0 |
| Env | dotenv | 17.2.3 |
| Database | pg / @types/pg | 8.23.1 |
| Type checking | TypeScript | 7.0.2 |

### 2.3 Cấu trúc thư mục

```
digital-sos/
├── server.ts                 # Express server + tất cả API routes
├── vite.config.ts            # Cấu hình Vite
├── tsconfig.json             # Cấu hình TypeScript
├── package.json              # Dependencies & scripts
├── .env                      # Biến môi trường (không commit)
├── .env.example              # Mẫu biến môi trường
├── .gitignore                # Loại trừ .env*, node_modules, dist
├── vercel.json               # Cấu hình triển khai Vercel
├── index.html                # Trang HTML vào điểm
├── public/                   # Tài nguyên tĩnh
├── dist/                     # Kết quả build producción
├── data/                     # Dữ liệu bài viết, báo cáo cộng đồng
├── migrations/               # Cơ sở dữ liệu di chuyển
├── scripts/                  # Các script hỗ trợ
├── server/
│   ├── services/
│   │   ├── threat-intelligence/   # 13 nhà cung cấp TI
│   │   ├── domain-intelligence/   # RDAP, DNS, TLS
│   │   ├── email-auth/            # SPF, DKIM, DMARC
│   │   ├── health.ts              # Báo cáo sức khỏe hệ thống
│   │   └── storage/               # Lưu trữ cục bộ
│   └── ...
├── src/
│   ├── App.tsx               # Định tuyến React Router
│   ├── main.tsx              # Điểm vào React
│   ├── index.css             # CSS toàn cầu + Tailwind
│   ├── components/           # 34 thành phần React
│   │   ├── HomePage.tsx
│   │   ├── Navbar.tsx        # Xuất hàm scrollToSection()
│   │   ├── Footer.tsx
│   │   ├── LinkChecker.tsx
│   │   ├── PasswordChecker.tsx
│   │   ├── IpChecker.tsx
│   │   ├── QrScanner.tsx
│   │   ├── FileScanner.tsx
│   │   ├── EmailPhishingChecker.tsx
│   │   ├── PasswordGeneratorPage.tsx
│   │   ├── NewsPage.tsx
│   │   ├── AboutPage.tsx
│   │   ├── ForWhoPage.tsx
│   │   ├── HowItWorksPage.tsx
│   │   ├── FaqPage.tsx
│   │   ├── AdminThreatIntelPage.tsx
│   │   ├── CommunityReportsPage.tsx
│   │   ├── CommunityReportPage.tsx
│   │   ├── AiAssistant.tsx
│   │   ├── FloatingAiHelper.tsx
│   │   ├── RiskReportCard.tsx
│   │   ├── EmbedGuidePanel.tsx
│   │   ├── ErrorBoundary.tsx
│   │   ├── UserAvatar.tsx
│   │   ├── UserGuideView.tsx
│   │   ├── HistoryView.tsx
│   │   ├── ProfileView.tsx
│   │   ├── CyberAcademy.tsx
│   │   └── ...
│   ├── data/
│   │   ├── threatIntel.ts    # Bản thương hiệu, TLD, mẫu lừa đảo
│   │   ├── articles.ts       # Dữ liệu bài viết tin tức
│   │   └── benchmarkDataset.ts
│   ├── i18n/
│   │   └── translations.ts   # Bản dịch tiếng Việt / tiếng Anh
│   ├── types/
│   │   └── safety.ts         # Các định nghĩa kiểu TypeScript
│   └── utils/
│       └── riskEngine.ts     # Bộ máy tính điểm rủi ro cốt lõi
```

---

## 3. CÁC TÍNH NĂNG CHÍNH

### 3.1 Kiểm tra tin nhắn, email và ảnh chụp màn hình (Message Scanner)

- Nhập văn bản tin nhắn SMS, tiêu đề/nội dung email, hoặc tải ảnh chụp màn hình
- Phân tích OCR (đọc chữ từ ảnh) qua Gemini AI
- Phát hiện 8 quy tắc rủi ro xác minh được:
  1. Yêu cầu mã OTP / mật khẩu / PIN / CCCD
  2. Yêu cầu chuyển khoản / nộp phí gấp
  3. Đường link giả mạo thương hiệu
  4. Link rút gọn che địa chỉ thật
  5. Giả danh ngân hàng / công an / nhà trường
  6. Áp lực thời gian khẩn cấp
  7. Mồi nhử trúng thưởng / việc nhẹ lương cao
  8. Yêu cầu cài ứng dụng ngoài kho chính thức (.APK)
- Giải thích theo 3 độ tuổi: tiểu học, trung học, người lớn

### 3.2 Kiểm tra đường link (Link Checker)

- Phân tích cấu trúc URL: hostname, root domain, subdomain, TLD, giao thức
- Phát hiện HTTP không mã hóa, địa chỉ IP thô, Punycode homograph
- Kiểm tra tên miền lâm thời, ký tự "@" chiêu trò, subdomain quá sâu
- Phát hiện giả mạo thương hiệu (ví dụ: vietcombank trên .xyz)
- Kiểm tra token đường dẫn nhạy cảm (otp, verify, xacthuc...)
- Phát hiện open redirect sang tên miền khác
- Tra cứu Threat Intelligence từ nhiều nhà cung cấp
- Thông tin domain: RDAP, DNS (MX/SPF/DMARC), TLS/SSL

### 3.3 Kiểm tra mật khẩu (Password Checker)

- Đánh giá độ mạnh của mật khẩu cục bộ trên trình duyệt
- Không gửi mật khẩu nào lên máy chủ
- Kiểm tra độ dài, ký tự đặc biệt, số, hoa/thường

### 3.4 Tạo mật khẩu (Password Generator)

- Tạo mật khẩu ngẫu nhiên mạnh
- Tuỳ chọn độ dài, bao gồm ký tự đặc biệt, số, chữ hoa/thường

### 3.5 Kiểm tra IP (IP Checker)

- Tra cứu thông tin địa chỉ IP qua Threat Intelligence
- Kiểm tra IP bịリンク với hoạt động độc hại

### 3.6 Quét tệp tin (File Scanner)

- Kiểm tra hash của tệp tin đáng ngờ
- Phân tích metadata cơ bản

### 3.7 Kiểm tra mã QR (QR Scanner)

- Quét và phân tích nội dung mã QR
- Phát hiện URL đáng ngờ trong mã QR

### 3.8 Kiểm tra email lừa đảo (Email Phishing Checker)

- Phân tích địa chỉ người gửi, chủ đề, nội dung email
- Trích xuất URL từ email và tra cứu TI
- Kiểm tra xác thực email: SPF, DKIM, DMARC qua DNS
- Phát hiện địa chỉ gửi giả mạo (spoofed display name)

### 3.9 Trợ lý AI SOS (AI Assistant)

- Trò chuyện với trợ lý AI về an toàn số
- Ngữ cảnh bảo mật từ kết quả quét vừa qua
- Không khẳng định an toàn tuyệt đối 100%
- Trả lời 4-5 câu, tiếng Việt rõ ràng, bình tĩnh

### 3.10 Học viện An toàn mạng (Safety Academy)

- 4 bài học ngắn (OTP, cấu trúc URL, giả danh thầy cô, quy tắc 30 giây)
- 4 câu hỏi trắc nghiệm
- 10 cấp độ thử thách "Chơi để bảo vệ" (Play to Protect)
- Bảng xếp hạng lớp học mẫu
- Cộng điểm XP khi hoàn thành bài học

### 3.11 Hồ sơ người dùng (Profile)

- Đổi tên hiển thị, avatar (mẫu hoặc tải lên custom)
- Chọn vai trò: học sinh, phụ huynh, giáo viên, cộng đồng
- Chọn mức giải thích: tiểu học / trung học / người lớn
- Bật chế độ chữ lớn cho người lớn tuổi
- Lưu lịch sử quét tóm tắt (đã che OTP, số tài khoản, email)
- Xóa toàn bộ dữ liệu cục bộ khi cần

### 3.12 Lịch sử quét (History)

- Xem danh sách các bản ghi quét đã lưu
- Lọc theo: tất cả, nguy cơ cao, tin nhắn, đường link
- Xóa từng bản ghi hoặc xóa tất cả
- Hỏi AI về bản ghi lịch sử
- Đồng ý/không đồng ý lưu lịch sử

### 3.13 Tin tức an ninh mạng (News)

- Tổng hợp RSS từ các nguồn uy tín (VnExpress, Thanh Nien, Tuoi Tre, Dan Tri, VietNamNet, The Hacker News, BleepingComputer, Krebs on Security)
- Phân loại tự động: lừa đảo, AI & Deepfake, bảo mật dữ liệu, bảo vệ tài khoản, v.v.
- Đồng bộ mỗi 30 phút

### 3.14 Báo cáo cộng đồng (Community Reports)

- Gửi báo cáo về URL, số điện thoại, email, tài khoản ngân hàng đáng ngờ
- Trạng thái: chờ kiểm duyệt (pending)
- Xem danh sách báo cáo cộng đồng

### 3.15 Tích hợp nhúng vào website (Embed)

- 3 phương pháp: script (nút nổi góc màn hình), iframe (nhúng trực tiếp), REST API
- Shared App URL công khai
- Tuỳ chọn tab mở mặc định và ngôn ngữ
- Sao chép đoạn mã nhúng

---

## 4. HƯỚNG DẪN CÀI ĐẶT VÀ KHỞI ĐỘNG

### 4.1 Yêu cầu hệ thống

- Node.js phiên bản 20 trở lên
- npm hoặc yarn
- API key Google Gemini (tùy chọn, cho tính năng AI)

### 4.2 Cài đặtdependencies

```bash
cd digital-sos
npm install
```

### 4.3 Cấu hình biến môi trường

Tạo file `.env` từ mẫu `.env.example`:

```
# Bắt buộc cho tính năng AI
GEMINI_API_KEY=your_gemini_api_key_here

# Threat Intelligence API keys (tùy chọn)
VIRUSTOTAL_API_KEY=your_virustotal_key
URLHAUS_AUTH_KEY=your_urlhaus_key
OTX_API_KEY=your_otx_key
THREATFOX_API_KEY=your_threatfox_key
URLSCAN_API_KEY=your_urlscan_key
ABUSEIPDB_API_KEY=your_abuseipdb_key

# Cấu hình máy chủ
PORT=3000
NODE_ENV=development

# CORS allowlist (phân tách bằng dấu phẩy)
ALLOWED_ORIGINS=http://localhost:5173,https://your-domain.com

# Trusted proxy IPs (phân tách bằng dấu phẩy)
TRUSTED_PROXY_IPS=10.0.0.0/8,172.16.0.0/12,192.168.0.0/16

# Giới hạn yêu cầu TI mỗi phút
TI_RATE_LIMIT_MAX=30
```

> **Lưu ý bảo mật:** File `.env` không được commit lên Git (đã được liệt kê trong `.gitignore`). Chỉ commit file `.env.example`.

### 4.4 Chạy ở môi trường phát triển

```bash
# Chạy cùng lúc máy chủ và ứng dụng khách
npm run dev

# Hoặc chạy riêng lẻ
npm run dev:server   # Express server tại cổng 3000
npm run dev:client   # Vite dev server
```

### 4.5 Build cho sản xuất

```bash
npm run build        # Tạo thư mục dist/
npm run preview      # Xem trước bản build sản xuất
npm start            # Chạy máy chủ sản xuất (node server.ts --prod)
```

### 4.6 Triển khai trên Vercel

Dự án hỗ trợ triển khai serverless trên Vercel qua `api/index.ts` (xuất đối tượng `app` làm handler). Biến môi trường được cấu hình trong bảng điều khiển Vercel.

---

## 5. CÁC ENDPOINT API (SERVER)

Tất cả endpoint có tiền tố `/api`. Máy chủ lắng nghe tại cổng `PORT` (mặc định 3000).

### 5.1 Kiểm tra sức khỏe

**GET** `/api/health`

Trả về trạng thái hệ thống và danh sách 13 nhà cung cấp Threat Intelligence đã cấu hình/chưa cấu hình (không để lộ giá trị API key).

**Phản hồi mẫu:**
```json
{
  "status": "ok",
  "timestamp": "2026-12-04T09:00:00.000Z",
  "environment": "development",
  "providers": [
    {"name": "virustotal-v3", "configured": true, "type": "api"},
    {"name": "urlhaus", "configured": true, "type": "api"},
    ...
  ],
  "summary": {"total": 13, "configured": 7, "unconfigured": 6}
}
```

### 5.2 Phân tích tin nhắn / email / ảnh chụp

**POST** `/api/analyze-message`

Tham số đầu vào:
| Trường | Kiểu | Bắt buộc | Mô tả |
|--------|------|----------|-------|
| inputType | string | Không | 'sms' \| 'email' \| 'screenshot' (mặc định 'sms') |
| text | string | Có (trừ screenshot) | Nội dung tin nhắn |
| subject | string | Không | Tiêu đề email |
| imageBase64 | string | Có (nếu screenshot) | Ảnh chụp màn hình base64 |
| mimeType | string | Không | Kiểu MIME của ảnh |
| language | string | Không | 'vi' hoặc 'en' (mặc định 'vi') |

Giới hạn: 20.000 ký tự. Chạy phân tích heuristic cục bộ trước, sau đó gọi Gemini nếu có API key.

### 5.3 Phân tích đường link

**POST** `/api/analyze-link`

Tham số đầu vào:
| Trường | Kiểu | Bắt buộc | Mô tả |
|--------|------|----------|-------|
| url | string | Có | Đường link cần kiểm tra |
| language | string | Không | 'vi' hoặc 'en' |

Bảo vệ SSRF: kiểm tra định dạng URL, phân giải DNS, loại trừ địa chỉ IP nội bộ/riêng.

### 5.4 Trò chuyện với trợ lý AI

**POST** `/api/chat`

Tham số đầu vào:
| Trường | Kiểu | Bắt buộc | Mô tả |
|--------|------|----------|-------|
| messages | array | Có | Danh sách tin nhắn {role, content} |
| scanContext | object | Không | Ngữ cảnh kết quả quét vừa qua |
| pageContext | string | Không | Ngữ cảnh trang web |
| language | string | Không | 'vi' hoặc 'en' |

Nếu không có API key Gemini, trả về phản hồi fallback ngoại tuyến.

### 5.4 Tra cứu Threat Intelligence tổng hợp

**POST** `/api/threat-intelligence/unified`

Tham số đầu vào:
| Trường | Kiểu | Bắt buộc | Mô tả |
|--------|------|----------|-------|
| kind | string | Có | 'url' \| 'ip' \| 'domain' \| 'hash' |
| value | string | Có | Giá trị cần tra cứu |

### 5.5 Phân tích email chi tiết

**POST** `/api/analyze-email`

Phân tích người gửi, người nhận, chủ đề, nội dung, header, URL trích xuất, xác thực SPF/DKIM/DMARC.

### 5.6 Tin tức

**GET** `/api/news`

Trả về danh sách bài viết tin tức đã phân loại từ các nguồn RSS.

### 5.7 Báo cáo cộng đồng

**GET** `/api/community-reports`

Tham số truy vấn: `q` (tùy chọn, lọc theo giá trị hoặc mô tả)

**POST** `/api/community-reports`

Tham số đầu vào:
| Trường | Kiểu | Bắt buộc | Mô tả |
|--------|------|----------|-------|
| type | string | Có | 'url' \| 'phone' \| 'email' \| 'bank' \| 'other' |
| value | string | Có | Giá trị cần báo cáo (1-500 ký tự) |
| description | string | Có | Mô tả sự việc (1-2000 ký tự) |

### 5.8 Widget nhúng

**GET** `/embed-widget.js`

Trả về script JavaScript để nhúng nút nổi DIGITAL SOS vào trang web bên ngoài.

---

## 6. BỘ MÁY TÍNH ĐIỂM RỦI RO (RISK ENGINE)

File cốt lõi: `src/utils/riskEngine.ts`

### 6.1 Nguyên tắc tính điểm

Điểm rủi ro (0–100) được tính cộng dồn từ các tín hiệu xác minh được, không do AI bịa đặt. Mức an toàn luôn dùng từ khóa "An toàn tương đối / Chưa phát hiện dấu hiệu nguy hiểm" thay vì khẳng định an toàn tuyệt đối.

### 6.2 Ngưỡng mức rủi ro

| Điểm | Mức rủi ro | Ý nghĩa |
|------|-----------|---------|
| 0–19 | LEVEL_1_SAFE_RELATIVE | Cấp 1 · An toàn tương đối |
| 20–44 | LEVEL_2_CAUTION | Cấp 2 · Cần chú ý |
| 45–69 | LEVEL_3_SUSPICIOUS | Cấp 3 · Đáng ngờ |
| 70–100 | LEVEL_4_DANGER | Cấp 4 · Nguy hiểm |

### 6.3 Katalog 8 quy tắc kiểm tra tin nhắn

| Mã quy tắc | Tên | Điểm | Mức độ |
|-----------|-----|------|--------|
| RULE-CRED-01 | Yêu cầu OTP/mật khẩu/PIN/CCCD | 30 | Cao |
| RULE-FIN-02 | Yêu cầu chuyển khoản/nộp phí gấp | 25 | Cao |
| RULE-URL-03 | Đường link giả mạo thương hiệu | 25 | Cao |
| RULE-URL-04 | Link rút gọn che địa chỉ | 15 | Trung bình |
| RULE-IMP-05 | Giả danh ngân hàng/công an/trường | 20 | Cao |
| RULE-URG-06 | Áp lực thời gian khẩn cấp | 15 | Trung bình |
| RULE-LURE-07 | Mồi nhử trúng thưởng/việc nhẹ | 18 | Trung bình |
| RULE-APP-08 | Yêu cầu cài .APK ngoài kho chính thức | 25 | Cao |

### 6.4 Tín hiệu cấu trúc URL

| Mã tín hiệu | Tên | Điểm |
|------------|-----|------|
| URL-FMT-01 | URL sai định dạng | 20 |
| URL-TLS-01 | Thiếu HTTPS (HTTP) | 15 |
| URL-IP-02 | Dùng địa chỉ IP thô | 30 |
| URL-HOMO-03 | Punycode homograph | 25 |
| URL-HOMO-04 | Trộn hệ chữ nhiều nền escritura | 30 |
| URL-OBF-04 | Ký tự "@" chiêu trò | 30 |
| URL-SHORT-05 | URL shortener | 20 |
| URL-TLD-06 | TLD đáng ngờ (.xyz, .top, ...) | 25 |
| URL-SUB-07 | Subdomain quá sâu | 15 |
| URL-SPOOF-08 | Giả mạo thương hiệu | 35 |
| URL-INTEL-09 | Trùng mẫu lừa đạo đã知 | 35 |
| URL-PATH-10 | Từ khóa nhạy cảm trong đường dẫn | 15 |
| URL-REDIR-11 | Chuyển hướng ra tên miền khác | 20 |

### 6.5 Bản thương hiệu chính thức (15 thương hiệu)

Vietcombank, Techcombank, BIDV, MB Bank, ACB, VPBank, Agribank, MoMo, ZaloPay, Shopee, Google, Facebook/Meta, Apple, Microsoft, Cổng Dịch vụ công/Chính phủ.

### 6.6 TLD đáng ngờ (18 đuôi)

xyz, top, click, tk, ml, ga, cf, gq, icu, vip, club, work, loan, cam, buzz, rest, surf, monster, shop, online, site.

### 6.7 Dịch vụ rút gọn URL (13 dịch vụ)

bit.ly, tinyurl.com, t.co, cutt.ly, shorturl.at, rb.gy, is.gd, ow.ly, goo.gl, s.id, rebrand.ly.

### 6.8 Mẫu lừa đảo đã ghi nhận (7 mẫu)

vietcombank-xacthuc, vcb-digibank-verify, momo-nhanthuong, dichvucong-vneid-capnhat, facebook-ban-quyen-vip, tcb-khoataikhoan, shopee-tuyen-ctv.

---

## 7. THREAT INTELLIGENCE (TI)

### 7.1 Danh sách nhà cung cấp (13 provider)

| Tên | Kiểu | Cấu hình qua |
|-----|------|-------------|
| virustotal-v3 | API | VIRUSTOTAL_API_KEY |
| urlhaus | API | URLHAUS_AUTH_KEY |
| alienvault-otx | API | OTX_API_KEY |
| threatfox-abusech | API | THREATFOX_API_KEY |
| openphish-community | Feed | OPENPHISH_ENABLED |
| phishstats | Feed | Không cần khóa |
| phishunt | Feed | Không cần khóa |
| threatview-url | Feed | Không cần khóa |
| threatview-domain | Feed | Không cần khóa |
| urlscan-io | API | URLSCAN_API_KEY |
| phishing-database | Feed | Không cần khóa |
| feodo-tracker | Feed | Không cần khóa |
| abuseipdb-v2 | API | ABUSEIPDB_API_KEY |

### 7.2 Trạng thái tra cứu

- `match` / `malicious`: phù hợp trực tiếp (rủi ro cao)
- `suspicious`: đáng ngờ
- `no_match`: không phù hợp (an toàn theo nguồn này)
- `unavailable`: dịch vụ không khả dụng
- `error`: lỗi khi tra cứu
- `inconclusive`: chưa khẳng định được

### 7.3 Quy tắc kết luận

- **dangerous**: ≥2 nguồn độc lập trả về match/malicious
- **suspicious**: 1 nguồn match, hoặc có ít nhất 1 tín hiệu tĩnh được đánh điểm
- **insufficient_data**: chỉ có nghi ngờ gián tiếp, không có tín hiệu tĩnh
- **no_threat_detected**: đủ nguồn độc lập đều trả về no_match

### 7.4 Bảo vệ SSRF

- Kiểm tra định dạng hostname
- Loại trừ địa chỉ IP nội bộ (RFC 1918), localhost, liên multiples
- Phân giải DNS và kiểm tra từng địa chỉ IP đã phân giải
- Giới hạn kích thước tải xuống và thời gian chờ

---

## 8. DOMAIN INTELLIGENCE

File: `server/services/domain-intelligence/unifiedDomainIntelligence.ts`

### 8.1 RDAP (Thông tin đăng ký tên miền)

- Ngày đăng ký, ngày cập nhật
- Nhà registrar
- Tuổi tên domain (số ngày)
- Tên miền mới (isNewDomain)
- Trạng thái domain

### 8.2 DNS (Hệ thống phân giải tên)

- Bản ghi MX (mail exchange)
- Bản ghi SPF ( Sender Policy Framework)
- Bản ghi DMARC
- Bản ghi AAAA (IPv6)
- Địa chỉ IP đã phân giải

### 8.3 TLS/SSL

- Có TLS hay không
- Chứng chỉ hợp lệ/hết hạn
- Ngày hết hạn chứng chỉ
- Nhà cấp chứng chỉ (issuer)
- Chủ thể chứng chỉ (subject)
- Số ngày đến hết hạn

### 8.4 Tín hiệu rủi ro domain

Danh sách các tín hiệu rủi ro với loại, mức độ, nhãn tiếng Việt/tiếng Anh và điểm số.

---

## 9. EMAIL AUTHENTICATION (SPF/DKIM/DMARC)

File: `server/services/email-auth/emailAuthProvider.ts`

- Kiểm tra bản ghi SPF của domain người gửi
- Kiểm tra bản ghi DKIM
- Kiểm tra bản ghi DMARC
- Trích xuất domain người gửi từ địa chỉ email
- Trích xuất IP người gửi từ header Received

---

## 10. GIAO DIỆN NGƯỜI DÙNG (FRONTEND)

### 10.1 Trang chủ (HomePage)

- Hero section với thông điệp "Dừng một nhịp trước khi truy cập"
- Ô kiểm tra nhanh nhập nội dung cần phân tích
- Câu hỏi thường gặp (FAQ) hiển thị câu trả lời ngay
- Phân vùng Công cụ bảo mật (id="security-tools") với 6 công cụ
- Cuộn trượt mượt mà đến phần công cụ qua `scrollToSection()`

### 10.2 Thanh điều hướng (Navbar)

- Logo FsCX + tên DIGITAL SOS
- Menu: Trang chủ, Công cụ (dropdown), Tin tức (/news), Dành cho ai? (/for-who), Về FsCX (/about)
- Nút "Kiểm tra ngay" cuộn đến phần công cụ
- Menu di động (mobile) có thể thu/mở
- Xuất hàm `scrollToSection(hash)` để cuộn đến phần có ID tương ứng

### 10.3 Chân trang (Footer)

- Liên kết đến các trang chính
- Thông tin bản quyền FsCX

### 10.4 Các trang công cụ

| Đường dẫn | Thành phần | Mô tả |
|-----------|-----------|-------|
| /tools/url-checker | LinkChecker | Phân tích liên kết đáng ngờ |
| /tools/password-checker | PasswordChecker | Đánh giá độ mạnh mật khẩu |
| /tools/password-generator | PasswordGeneratorPage | Tạo mật khẩu ngẫu nhiên |
| /tools/ip-checker | IpChecker | Tra cứu thông tin IP |
| /tools/email-checker | EmailPhishingChecker | Phân tích email lừa đảo |
| /tools/qr-scanner | QrScanner | Quét mã QR |
| /tools/file-scanner | FileScanner | Quét hash tệp tin |

> Lưu ý: Trang `/tools` đã bị xóa, tất cả liên kết `/tools/*` chuyển hướng đến phần `#security-tools` trên trang chủ (trừ các công cụ cụ thể vẫn hoạt động qua route riêng).

### 10.5 Các trang thông tin

| Đường dẫn | Thành phần | Mô tả |
|-----------|-----------|-------|
| /news | NewsPage | Tin tức an ninh mạng |
| /for-who | ForWhoPage | Dành cho đối tượng nào? |
| /how-it-works | HowItWorksPage | Cách hoạt động |
| /faq | FaqPage | Câu hỏi thường gặp đầy đủ |
| /about | AboutPage | Về FsCX |
| /community/report | CommunityReportPage | Gửi báo cáo cộng đồng |
| /community/reports | CommunityReportsPage | Xem cảnh báo cộng đồng |
| /admin/threat-intelligence | AdminThreatIntelPage | Quản lý TI (admin) |

### 10.6 Thành phần hỗ trợ

| Thành phần | Mô tả |
|-----------|-------|
| AiAssistant | Trợ lý AI chat |
| FloatingAiHelper | Nút trợ lý AI góc phải dưới màn hình |
| RiskReportCard | Thẻ hiển thị kết quả kiểm tra rủi ro |
| EmbedGuidePanel | Hướng dẫn nhúng vào website |
| ErrorBoundary | Xử lý lỗi React, hiển thị nút tải lại trang |
| UserAvatar | Hiển thị và tải lên ảnh đại diện |
| UserGuideView | Hướng dẫn sử dụng từng bước cho mọi lứa tuổi |
| HistoryView | Xem lịch sử quét |
| ProfileView | Hồ sơ người dùng & cài đặt |
| CyberAcademy | Học viện an toàn mạng |
| DigitalWaveBackground | Hình nền động |
| LiquidHolographicBackground | Hình nền hiện đại |
| MouseGlow | Hiệu ứng chuột phát sáng |

---

## 11. ĐƯỜNG DẪN (ROUTING)

File: `src/App.tsx`

| Đường dẫn | Thành phần | Ghi chú |
|-----------|-----------|---------|
| / | Layout > HomePage | Trang chủ |
| /tools | Navigate → /#security-tools | Chuyển hướng đến phần công cụ |
| /tools/url-checker | Layout > LinkChecker | Kiểm tra URL |
| /tools/file-scanner | Layout > FileScanner | Quét tệp tin |
| /tools/password-checker | Layout > PasswordChecker | Kiểm tra mật khẩu |
| /tools/password-generator | Layout > PasswordGeneratorPage | Tạo mật khẩu |
| /tools/ip-checker | Layout > IpChecker | Kiểm tra IP |
| /tools/email-checker | Layout > EmailPhishingChecker | Kiểm tra email |
| /tools/qr-scanner | Layout > QrScanner | Quét mã QR |
| /knowledge | Navigate → /news | Chuyển hướng đến tin tức |
| /knowledge/* | Navigate → /news | Chuyển hướng tất cả con路径 |
| /how-it-works | Layout > HowItWorksPage | Cách hoạt động |
| /for-whom | Layout > ForWhoPage | Dành cho ai? (alias) |
| /for-who | Layout > ForWhoPage | Dành cho ai? |
| /faq | Layout > FaqPage | Câu hỏi thường gặp |
| /about | Layout > AboutPage | Về FsCX |
| /community/reports | Layout > CommunityReportsPage | Cảnh báo cộng đồng |
| /community/report | Layout > CommunityReportPage | Gửi báo cáo |
| /admin/threat-intelligence | Layout > AdminThreatIntelPage | Quản lý TI |
| /news | Layout > NewsPage | Tin tức |

Tất cả trang được bọc trong `Layout` có chứa: `LiquidHolographicBackground`, `MouseGlow`, `Navbar`, `main`, `Footer`.

---

## 12. QUYỀN RIÊNG TƯ VÀ BẢO MẬT

### 12.1 Nguyên tắc bảo mật cốt lõi

- **Trình duyệt không bao giờ giữ khóa API.** Mọi yêu cầu phân tích tin nhắn, OCR ảnh và chatbot đi qua 3 endpoint Express trong `server.ts`: `/api/analyze-message`, `/api/analyze-link`, `/api/chat`.
- Mật khẩu được kiểm tra cục bộ trên trình duyệt, không gửi đi.
- Dữ liệu nhạy cảm (OTP, số tài khoản, email) được che trong lịch sử lưu trữ cục bộ.
- Mặc định tắt lưu lịch sử nhạy cảm; người dùng phải đồng ý rõ ràng.
- Mọi dữ liệu minh họa giao diện đều có nhãn cảnh báo tách biệt với kết quả quét thật.

### 12.2 Bảo vệ SSRF

- Kiểm tra hostname và phân giải DNS trước khi gọi API bên ngoài
- Loại trừ địa chỉ IP nội bộ và localhost
- Giới hạn kích thước tải xuống (15MB) và thời gian chờ

### 12.3 CORS và Security Headers

- CORS chỉ cho phép origins trong danh sách trắng (không dùng wildcard `*`)
- Security headers: `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: strict-origin-when-cross-origin`, `Strict-Transport-Security` (trong production)

### 12.4 Giới hạn tốc độ (Rate Limiting)

- 30 yêu cầu mỗi phút trên mỗi IP (có thể tuỳ chỉnh qua `TI_RATE_LIMIT_MAX`)
- Lưu trữ trong bộ nhớ, dọn dẹp định kỳ mỗi 5 phút

### 12.5 Lưu trữ cục bộ

- Lịch sử quét được lưu trong `localStorage` của trình duyệt
- Dữ liệu đã được che (redacted): OTP, số tài khoản, email
- Người dùng có thể xóa toàn bộ dữ liệu cục bộ trong hồ sơ

---

## 13. ĐA NGÔN NGỮ (I18N)

File: `src/i18n/translations.ts`

- Hỗ trợ 2 ngôn ngữ: `vi` (Tiếng Việt) và `en` (Tiếng Anh)
- Mọi chuỗi hiển thị trong giao diện đều được dịch song song
- Giải thích rủi ro có 3 phiên bản theo độ âges: elementary, middle, adult (cả hai ngôn ngữ)
- Không có hệ thống tự động phát hiện ngôn ngữ; người dùng chọn qua hồ sơ

---

## 14. CÁC LOẠI DỮ LIỆU VÀ KIỂU TYPE (TYPES)

File: `src/types/safety.ts`

### 14.1 Kiểu chính

| Kiểu | Mô tả |
|------|-------|
| `Language` | 'vi' \| 'en' |
| `ThreatStatus` | 'unavailable' \| 'inconclusive' \| 'no_match' \| 'match' \| 'error' \| 'malicious' \| 'suspicious' |
| `SafetyLevel` | 'LEVEL_1_SAFE_RELATIVE' \| 'LEVEL_2_CAUTION' \| 'LEVEL_3_SUSPICIOUS' \| 'LEVEL_4_DANGER' |
| `Conclusion` | 'dangerous' \| 'suspicious' \| 'no_threat_detected' \| 'insufficient_data' |
| `AgeAudience` | 'elementary' \| 'middle' \| 'adult' |
| `ThreatVisualKind` | 'urgency' \| 'impersonation' \| 'secrets' \| 'money' \| 'link' \| 'lure' \| 'app' |
| `UserRole` | 'student' \| 'parent' \| 'teacher' \| 'community' |
| `NavSection` | 'home' \| 'scanner' \| 'link' \| 'assistant' \| 'academy' \| 'guide' \| 'history' \| 'profile' |

### 14.2 Giao diện chính

- `ThreatSignal`: tín hiệu rủi ro (id, loại hình ảnh, nhãn, tiêu đề, mức độ, điểm, bằng chứng, mã quy tắc, giải thích theo độ tuổi)
- `RiskReport`: báo cáo kiểm tra hoàn chỉnh (điểm, mức rủi ro, kết luận, tín hiệu, phân tích điểm, khuyến nghị, v.v.)
- `UrlInspectionDetails`: chi tiết kiểm tra URL (hostname, root domain, TLD, giao thức, v.v.)
- `UserProfile`: hồ sơ người dùng (tên, avatar, vai trò, độ tuổi giải thích, chữ lớn, đồng ý lưu lịch sử)
- `AcademyProgress`: tiến độ học viện (XP, bài học hoàn thành, thử thách, v.v.)
- `ScanHistoryEntry`: bản ghi lịch sử quét

---

## 15. DỮ LIỆU VÀ THÔNG BÁO AN TOÀN (DATA)

File: `src/data/threatIntel.ts`

### 15.1 Cảnh báo an toàn gần đây (3 cảnh báo)

| ID | Ngày | Mức độ | Danh mục | Tiêu đề |
|----|------|--------|----------|---------|
| alert-bank-otp | 2026-11-17 | Cao | Giả mạo Ngân hàng | Tin nhắn SMS giả danh ngân hàng báo "tài khoản bị khóa sau 2 giờ" |
| alert-teacher-tuition | 2026-11-16 | Cao | Học đường | Giả danh giáo viên chủ nhiệm nhắn tin đóng học phí gấp |
| alert-vneid-link | 2026-11-15 | Trung bình | Giả mạo Cơ quan Nhà nước | Cuộc gọi hoặc link lạ yêu cầu cài ứng dụng cập nhật VNeID |

### 15.2 Báo cáo demo mẫu

Báo cáo demo với điểm 89/100 (Cấp 4 - Nguy hiểm), chứa 4 tín hiệu: yêu cầu OTP, đường link giả mạo, giả danh thương hiệu, áp lực thời gian.

### 15.3 Bài học Học viện (4 bài)

1. Quy tắc vàng bảo vệ mã OTP và mật khẩu (3 phút)
2. Cách đọc cấu trúc tên miền để bóc trần link giả mạo (4 phút)
3. Phòng tránh lừa đảo giả danh giáo viên và bạn bè (3 phút)
4. Quy tắc 30 giây dừng lại trước khi bấm hoặc chuyển tiền (3 phút)

### 15.4 Câu hỏi trắc nghiệm (4 câu)

4 câu hỏi về giả mạo tên miền, đăng nhập Facebook giả, hiểu biết về kết quả "không phát hiện dấu hiệu", email trúng thưởng lừa đảo.

### 15.5 Thử thách Chơi để bảo vệ (10 cấp độ)

10 tình huống tương tác: món quà bất ngờ, mã OTP bí mật, kim cương miễn phí, tin nhắn giả thầy cô, link bình chọn, shipper báo đơn lỗi, cài .APK, dọa khóa tài khoản, bẫy "giữ bí mật", thử thách Cyber Hero finale.

---

## 16. PHÂN TIẾCH TIN NHẮN VÀ HEURISTICS

File: `src/utils/riskEngine.ts` — hàm `evaluateMessageHeuristics()`

### 16.1 Quy tắc kiểm tra tin nhắn

Mỗi quy tắc sử dụng biểu thức chính quy (regex) để tìm mẫu trong văn bản:

| Quy tắc | Mẫu chính |
|---------|-----------|
| sensitive_credential_request | OTP, mật khẩu, PIN, CCCD, CVV, số thẻ |
| financial_transfer_urgency | chuyển khoản, nộp phí, khóa tài khoản |
| time_pressure_coercion | ngay lập tức, khẩn cấp, trong X giờ/phút, hạn chót |
| authority_brand_impersonation | vietcombank, techcombank, bidv, công an, giáo viên chủ nhiệm, vneid |
| reward_lure_scam | trúng thưởng, nhận quà, việc nhẹ lương cao, miễn phí |
| remote_apk_install | .apk, cài đặt ứng dụng ngoài, tải app cập nhật |

### 16.2 Tích hợp AI tactic IDs

Nếu Gemini AI trả về danh sách tactic IDs, chúng được hợp nhất vào kết quả heuristic cục bộ để tính điểm chính xác hơn.

### 16.3 Trích xuất URL từ văn bản

Hàm `extractUrlsFromText()` trích xuất URL và domain trần từ văn bản, sau đó phân tích từng URL bằng `analyzeUrlStructure()`.

---

## 17. CÁCH SỬ DỤNG ỨNG DỤNG

### 17.1 Kiểm tra tin nhắn疑 ngờ

1. Mở trang chủ DIGITAL SOS
2. Dán nội dung tin nhắn SMS hoặc email vào ô kiểm tra nhanh
3. Nhấn "Kiểm tra ngay"
4. Xem kết quả: điểm rủi ro, mức an toàn, tín hiệu phát hiện, giải thích theo độ tuổi, khuyến nghị hành động
5. Nếu cần, nhấn "Hỏi SOS" để trò chuyện với trợ lý AI

### 17.2 Kiểm tra đường link trước khi bấm

1. Vào trang Kiểm tra URL (/tools/url-checker) hoặc phần Công cụ trên trang chủ
2. Nhập đường link (http://... hoặc link rút gọn)
3. Xem chi tiết: tên miền gốc, HTTPS, TLD, phụ domain, tín hiệu rủi ro
4. Xem kết quả tra cứu Threat Intelligence (nếu đã cấu hình)
5. Quyết định có nên truy cập hay không

### 17.3 Kiểm tra mật khẩu

1. Vào trang Kiểm tra mật khẩu (/tools/password-checker)
2. Nhập mật khẩu cần đánh giá
3. Xem điểm mạnh và khuyến nghị cải thiện (toàn bộ diễn ra cục bộ trên trình duyệt)

### 17.4 Tìm hiểu an toàn mạng

1. Vào trang Học viện An toàn mạng
2. Đọc 4 bài học ngắn (1-4 phút mỗi bài)
3. Làm 4 câu hỏi trắc nghiệm
4. Chơi 10 cấp độ thử thách "Chơi để bảo vệ"
5. Xem bảng xếp hạng và tích lũy XP

### 17.5 Quản lý hồ sơ cá nhân

1. Vào mục Hồ sơ & Cài đặt (góc trên phải)
2. Đổi tên hiển thị, avatar, vai trò, nhóm lớp
3. Chọn mức giải thích (tiểu học / trung học / người lớn)
4. Bật chế độ chữ lớn nếu cần
5. Bật/tắt lưu lịch sử quét

---

## 18. TRIỂN KHAI VÀ CẤU HÌNH SẢN XUẤT

### 18.1 Biến môi trường cần thiết cho sản xuất

| Biến | Mô tả | Bắt buộc |
|------|-------|----------|
| NODE_ENV | production | Có |
| PORT | Cổng máy chủ (mặc định 3000) | Không |
| GEMINI_API_KEY | Khóa Google Gemini AI | Không (tính năng AI sẽ bị tắt) |
| VIRUSTOTAL_API_KEY | Khóa VirusTotal | Không |
| URLHAUS_AUTH_KEY | Khóa URLhaus | Không |
| OTX_API_KEY | Khóa AlienVault OTX | Không |
| THREATFOX_API_KEY | Khóa ThreatFox | Không |
| URLSCAN_API_KEY | Khóa urlscan.io | Không |
| ABUSEIPDB_API_KEY | Khóa AbuseIPDB | Không |
| ALLOWED_ORIGINS | Danh sách origin được phép (CORS) | Có (không để trống) |
| TRUSTED_PROXY_IPS | Danh sách proxy đáng tin (CIDR) | Không |
| TI_RATE_LIMIT_MAX | Giới hạn yêu cầu TI/phút/IP | Không (mặc định 30) |

### 18.2 Triển khai trên Vercel

- Sử dụng `api/index.ts` làm serverless function handler
- Cấu hình biến môi trường trong bảng điều khiển Vercel
- File `vercel.json` đã được cấu hình sẵn

### 18.3 Triển khai tự_host (Docker/VPS)

```bash
npm run build          # Build frontend
npm start              # Chạy server sản xuất
# Hoặc sử dụng process manager như PM2
```

---

## 19. KIỂM THỬ VÀ CHẤT LƯỢNG MÃ NGUỒN

### 19.1 Lệnh kiểm thử

| Lệnh | Mô tả |
|------|-------|
| `npm test` | Chạy toàn bộ unit tests (tsx --test src/utils/*.test.ts) |
| `npm run lint` | Kiểm tra kiểu TypeScript (tsc --noEmit) |
| `npm run build` | Build sản xuất qua Vite |
| `npm run preview` | Xem trước bản build |

### 19.2 Kết quả kiểm thử (từng ngày 04/12/2026)

- **253 unit tests** — tất cả pass, 0 thất bại
- **TypeScript `tsc --noEmit`** — sạch, không có lỗi kiểu
- **Vite production build** — thành công
- **Live API audit** — tất cả nhà cung cấp TI đã kết nối (VirusTotal, URLhaus, OTX, ThreatFox, AbuseIPDB, OpenPhish, urlscan.io tùy chọn, Gemini AI)

### 19.3 Tiêu chuẩn mã nguồn

- Sử dụng TypeScript với chế độ nghiêm ngặt
- Không được có chú thích trong mã nguồn (theo quy ước dự án)
- Tuân thủ Tailwind CSS cho định kiểu
- Sử dụng lucide-react cho biểu tượng
- Sử dụng motion cho hoạt hình

---

## 20. TÍNH NĂNG ĐÃ THAY ĐỔI (REFACTORING & FIXES)

### 20.1 Frontend refactoring (đã hoàn thành)

- **Xóa trang `/tools`**: tất cả liên kết `/tools/*` chuyển hướng đến phần `#security-tools` trên trang chủ
- **Công cụ tập trung trên trang chủ**: 6 công cụ bảo mật hiển thị trên trang chủ
- **Sửa ảnh `/for-who`**: mỗi ảnh sử dụng `object-position` riêng để hiển thị đúng
- **Xóa trang `/knowledge`**: chuyển hướng đến `/news`, các trang KnowledgePage.tsx và KnowledgeArticlePage.tsx đã bị xóa
- **Xây dựng lại FAQ trên trang chủ**: câu trả lời hiển thị mặc định (không cần ấn mở)
- **Sửa vị trí cuộn (scroll position)**: hàm `scrollToSection()` xuất ra từ Navbar.tsx, được HomePage.tsx nhập và sử dụng; cuộn giữa phần khi nó vừa vặn, neo ngay dưới header khi quá cao

### 20.2 Xóa nhà cung cấp đã ngừng sử dụng

- Xóa Google Safe Browsing và Web Risk khỏi mã nguồn và file `.env`
- Xóa các tệp cung cấp chết (dead provider files)

---

## 21. HƯỚNG DẪN PHÁT TRIỂN (FOR STUDENT TEAM)

File chi tiết: `ARCHITECTURE_GUIDE.md`

### 21.1 4 mô-đun cốt lõi để sinh viên hiểu

1. **Bộ máy tính điểm minh bạch** — `src/utils/riskEngine.ts`: tính điểm 0–100 từ các tiêu chí kiểm chứng được (yêu cầu OTP +30, link giả mạo thương hiệu +35, TLD .xyz/.top +25, thúc ép thời gian +15)
2. **Bảo mật Gemini API phía máy chủ** — `server.ts`: trình duyệt không giữ khóa API; mọi yêu cầu đi qua 3 endpoint Express
3. **Liên kết ngữ cảnh giữa Scanner và SOS AI Assistant** — chỉ chuyển phần tóm tắt đã che thông tin nhạy cảm (`redactSensitiveData`) sang chatbot
4. **Quyền riêng tư mặc định** — tắt lưu lịch sử nhạy cảm; dữ liệu minh họa có nhãn cảnh báo

### 21.2 Nguyên tắc Golden 3-NO

1. **KHÔNG** đọc mã OTP, mật khẩu hoặc số thẻ ngân hàng cho bất kỳ ai (kể cả người tự xưng công an, nhân viên ngân hàng)
2. **KHÔNG** vội chuyển tiền hay bấm link nhận quà khi thấy lời hối thúc "còn 5 phút", "khóa tài khoản ngay"
3. **LUÔN** kiểm tra lại bằng DIGITAL SOS, hỏi người thân đáng tin cậy hoặc gọi số hotline chính thức

---

## 22. TÍCH HỢP NHÙNG VÀO WEBSITE BÊN NGOÀI

File: `src/components/EmbedGuidePanel.tsx`

### 22.1 3 phương pháp tích hợp

| Phương pháp | Mô tả | Đối tượng lý tưởng |
|-----------|-------|-------------------|
| Script (`<script>`) | Dán 1 dòng trước `</body>`, mở cửa sổ kiểm tra mọi nơi | Bất kỳ trang web HTML |
| Iframe (`<iframe>`) | Nhúng trực tiếp trang DIGITAL SOS | WordPress, Google Sites, trang trường học |
| REST API | Gọi endpoint `/api/analyze-link` từ backend riêng | React, Next.js, ứng dụng tùy chỉnh |

### 22.2 Đoạn mã script mẫu

```html
<script src="https://ais-pre-xgy67d774dmbczarnlay7g-888551488877.asia-northeast1.run.app/embed-widget.js" data-tab="scanner" data-lang="vi" defer></script>
```

### 22.3 Đoạn mã API mẫu

```javascript
const res = await fetch('https://your-app-url/api/analyze-link', {
  method: 'POST',
  headers: { 'Content-Type: application/json' },
  body: JSON.stringify({
    url: 'http://vietcombank-xacthuc-otp.xyz/login',
    language: 'vi'
  })
});
const { report } = await res.json();
console.log(report.score, report.riskLevel, report.signals);
```

---

## 23. BÁO CÁO VÀ TÀI LIỆU THAM KHẢO

| Tệp | Mô tả |
|-----|-------|
| `ARCHITECTURE_GUIDE.md` | Hướng dẫn kiến trúc chi tiết cho nhóm sinh viên |
| `BAO_CAO_CUOI_CUNG_VIETNAM.md` | Báo cáo cuối dự án (tiếng Việt) |
| `BAO_CAO_PHASE6_VIETNAM.md` | Báo cáo Phase 6 (tiếng Việt) |
| `DEPLOYMENT.md` | Hướng dẫn triển khai |
| `DEVELOPMENT_PROGRESS.md` | Tiến độ phát triển |
| `PHASE_3_*` | Các báo cáo kiểm tra giai đoạn 3 (độc lập, bảo mật, độ chính xác, sẵn sàng sản xuất, smoke test, phát hiện toàn diện, kiểm tra ảnh) |
| `PHASE_4_*` | Báo cáo cứng nhắc phát hiện và sửa lỗi IP API |
| `RISK_SCORE_VERDICT_CONSISTENCY_REPORT.md` | Báo cáo tính nhất quán điểm rủi ro và kết luận |

---

## 24. TÓM TẮT VÀ LIÊN HỆ

### 24.1 Điểm mạnh của DIGITAL SOS

- Toàn diện: kiểm tra URL, tin nhắn, email, tệp tin, mã QR, mật khẩu
- Đa ngôn ngữ: tiếng Việt và tiếng Anh
- Giải thích theo độ tuổi: phù hợp từ học sinh tiểu học đến người lớn
- Bảo mật: API key ở phía máy chủ, không lưu mật khẩu, che dữ liệu nhạy cảm
- Miễn phí và mã mở: sử dụng được bởi mọi trường học, gia đình, cộng đồng
- Dễ tích hợp: script, iframe, hoặc REST API vào bất kỳ trang web nào

### 24.2 Giới hạn hiện tại

- Cần cấu hình API key Gemini để sử dụng tính năng AI hoàn chỉnh
- Threat Intelligence chỉ hoạt động khi đã cấu hình khóa API tương ứng
- Lịch sử quét chỉ lưu cục bộ trên trình duyệt (không đồng bộ đa thiết bị)
- Rate limiting in-memory (bị reset khi khởi động lại máy chủ)

### 24.3 Liên hệ và đóng góp

- Dự án: DIGITAL SOS — FsCX (FPT School Code X)
- Website: DIGITAL SOS (Shared App URL công khai)
- Góp ý lỗi: Gửi báo cáo qua trang `/community/report`
- Tài liệu kỹ thuật: Xem `ARCHITECTURE_GUIDE.md`

---

**Kết thúc tài liệu.**  
*Tài liệu này được tạo tự động từ kiểm tra toàn bộ mã nguồn DIGITAL SOS vào ngày 04/12/2026. Không chứa bất kỳ giá trị bí mật (API keys) nào.*