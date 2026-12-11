# VietMeet Realtime — Video Call & Chia sẻ màn hình WebRTC

Ứng dụng họp trực tuyến thời gian thực dùng **WebRTC (Unified Plan)** + **Socket.IO**, hỗ trợ video call, micro/loa, chia sẻ màn hình, chat chữ & ảnh, giơ tay, thả cảm xúc.

## Cấu trúc dự án

- `server.js` — Express + Socket.IO signaling server + API `/api/ice-config` cấp cấu hình STUN/TURN an toàn từ biến môi trường.
- `public/index.html` — Giao diện phòng họp và logic WebRTC phía trình duyệt.
- `.env.example` — File mẫu cấu hình biến môi trường (TURN server).

## Cài đặt & chạy local

```bash
npm install
cp .env.example .env
# Điền thông tin TURN vào file .env
npm start
```

Mở trình duyệt tại `http://localhost:3000`.

## Cấu hình TURN Server để gọi khác mạng (rất quan trọng)

Khi 2 người ở khác Wi-Fi hoặc dùng 4G/5G (khác NAT), WebRTC **bắt buộc** cần máy chủ TURN để truyền âm thanh/hình ảnh ổn định.

### Khi deploy lên Render / Railway / Fly.io
Vào mục **Environment Variables** của dịch vụ và thêm **1 trong 3 cách** (server ưu tiên theo thứ tự):

1. **Cách 1 (Khuyên dùng nhất — Cloudflare Realtime TURN, miễn phí 1.000 GB/tháng):**
   - `CF_TURN_KEY_ID` = `<TURN Token ID>`
   - `CF_TURN_API_TOKEN` = `<API Token>`
2. **Cách 2 (Metered Dynamic API):**
   - `METERED_DOMAIN` = `<ten-app>.metered.live`
   - `METERED_API_KEY` = `<api-key-của-bạn>`
3. **Cách 3 (Static TURN credentials):**
   - `TURN_USER` = `<username>`
   - `TURN_PASS` = `<credential>`
   - (Tùy chọn) `TURN_URLS` = danh sách URL ngăn cách bởi dấu phẩy.

> **Bảo mật:** Không bao giờ dán `TURN_USER`, `TURN_PASS` hay `METERED_API_KEY` trực tiếp vào `public/index.html` trên repo GitHub public.

## Chẩn đoán khi không nghe được tiếng

Trong phòng họp, bấm biểu tượng **Cài đặt (bánh răng)** và xem dòng trạng thái ở dưới cùng:
- `Gửi đi: X KB | Nhận về: Y KB` — nếu `Gửi đi = 0 KB`, kiểm tra lại Micro đang chọn.
- `ICE: connected(relay↔...)` — đang kết nối qua TURN thành công.
- Nếu thấy `TURN chưa cấu hình` hoặc `TURN lỗi: 401/403` — kiểm tra lại biến môi trường TURN trên server.
- Có thể bấm nút **Kết nối lại âm thanh (ICE)** trong modal Cài đặt để làm mới kết nối ngay lập tức mà không cần thoát phòng.
