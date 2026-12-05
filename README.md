# DIGITAL SOS

Trợ lý AI phát hiện nguy cơ lừa đảo qua tin nhắn, email, ảnh chụp màn hình và đường link đáng ngờ.
Giao diện React + Tailwind, máy chủ Express giữ khóa Gemini ở phía server.

Xem thêm cách tính điểm rủi ro và cấu trúc mã nguồn trong [ARCHITECTURE_GUIDE.md](./ARCHITECTURE_GUIDE.md).

## Chạy trên máy cá nhân

Yêu cầu: Node.js 22.18 trở lên.

```bash
npm install
cp .env.example .env.local   # rồi điền GEMINI_API_KEY thật vào .env.local
npm run dev                  # http://localhost:3000
```

Không có `GEMINI_API_KEY`, các nút phân tích AI sẽ báo lỗi cấu hình rõ ràng; bộ quy tắc cục bộ
(chấm điểm không dùng AI) vẫn hoạt động.

## Các lệnh

| Lệnh | Tác dụng |
| :--- | :--- |
| `npm run dev` | Server Express + Vite ở chế độ phát triển |
| `npm run build` | Build giao diện vào `dist/` |
| `npm start` | Chạy server ở chế độ production (cần `npm run build` trước) |
| `npm run lint` | Kiểm tra kiểu TypeScript (`tsc --noEmit`) |
| `npm test` | Chạy unit test (`riskEngine`, `apiClient`) |

## Triển khai lên Vercel

1. Đẩy mã nguồn lên GitHub và import dự án vào Vercel (preset **Vite** sẽ tự nhận).
2. Thêm biến môi trường `GEMINI_API_KEY` trong **Settings > Environment Variables**.
3. Deploy. `vercel.json` chuyển `/api/*` và `/embed-widget.js` tới `api/index.ts`, nơi dùng lại
   toàn bộ ứng dụng Express trong `server.ts`.

Lưu ý: Vercel giới hạn body của hàm serverless khoảng 4,5 MB, vì vậy giao diện chỉ nhận ảnh
chụp màn hình tối đa 3 MB.

## Bảo mật

- `GEMINI_API_KEY` chỉ được đọc trong `server.ts`, không có trong mã giao diện.
- `.env*` đã nằm trong `.gitignore` (trừ `.env.example`, chỉ chứa tên biến).
