// Điểm vào serverless cho Vercel: toàn bộ ứng dụng Express (server.ts) được dùng làm handler.
// Các đường dẫn /api/* và /embed-widget.js được chuyển tới đây qua `rewrites` trong vercel.json.
import app from '../server.ts';

export default app;
