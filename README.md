# Noa Access

Giao diện tiếng Việt tại / và /admin chạy trên Cloudflare Workers. Worker chuyển /api và /raw tới Render. PostgreSQL lưu key, phiên đăng nhập, danh sách chặn, nhật ký và nội dung file. Không cần Docker hay ổ đĩa Render.

## 1. Render

1. Giải nén và đưa nội dung vào gốc repo Git. package.json, package-lock.json và render.yaml phải nằm ngay ở gốc.
2. Chuẩn bị một database PostgreSQL trống dành riêng cho ứng dụng. Với Render Postgres cùng vùng, dùng Internal Database URL. Với dịch vụ khác, dùng URL kết nối an toàn do nhà cung cấp cấp cho Node pg. Kiểm tra thời hạn, phí và sao lưu của gói bạn chọn.
3. Trong Render chọn New → Blueprint và chọn repo. Điền ADMIN_PASSWORD (12–512 ký tự, dùng mật khẩu dài ngẫu nhiên, không thêm khoảng trắng đầu/cuối) và DATABASE_URL. Blueprint tạo EDGE_SECRET tự động. Nếu tên noa-api đã có người dùng, sửa name trong render.yaml. Blueprint chỉ tạo web service.
4. Nếu tạo bằng New → Web Service, chọn Node, Build Command `npm ci --omit=dev`, Start Command `npm start`. Đặt cả ba biến trên trong Environment, tự tạo EDGE_SECRET bằng `openssl rand -hex 32`. Không đặt LOCAL trên Render.
5. Mở https://TEN-API.onrender.com/health để xem {"ok":true}. Đường dẫn / trên Render trả 403 là bình thường. Sao chép EDGE_SECRET từ phần Environment để đặt vào Worker. Không đưa bí mật vào repo, trình duyệt người dùng hoặc mã client.

## 2. Cloudflare

1. Trong Workers & Pages, tạo Worker (ví dụ noa-access), đăng ký subdomain workers.dev nếu được yêu cầu. Chọn Edit code, thay toàn bộ mã mẫu bằng nội dung worker.js ở gốc repo rồi Deploy. File này đã chứa HTML, CSS, JS.
2. Trong Settings → Variables and Secrets thêm API_ORIGIN loại Text với giá trị https://TEN-API.onrender.com (lấy đúng URL Render, không thêm /api). Thêm EDGE_SECRET loại Secret, giống hệt Render. Lưu và deploy lại. Không đặt ADMIN_PASSWORD hay DATABASE_URL ở Cloudflare.
3. Mở https://noa-access.SUBDOMAIN.workers.dev/admin và đăng nhập. Dùng URL thật hiển thị trong Workers. Nếu báo 403 Forbidden ngay khi mở admin, kiểm tra EDGE_SECRET. Nếu báo 502, kiểm tra /health và Render Logs.
4. Tạo một key thử, lưu key ngay. Dùng / để kiểm tra, rồi gọi /api/verify từ ứng dụng. Kiểm tra lại từ HWID khác phải nhận 403. Xóa key thử sau khi xong.

Khi đổi giao diện, sửa ui/ hoặc worker-source.js, chạy npm run build rồi cập nhật lại worker.js. Có thể dùng Wrangler với wrangler.toml thay cho dashboard. Đặt hai biến bằng npx wrangler secret put API_ORIGIN và npx wrangler secret put EDGE_SECRET, sau đó npx wrangler deploy.

## 3. Cách dùng

- Tạo 1–50 key mỗi lần. 0 ngày là vĩnh viễn. Đổi hạn tính từ thời điểm lưu. Key chỉ hiện đầy đủ một lần, DB chỉ giữ SHA-256 và 8 ký tự cuối để tra cứu. Nếu mất key, xóa và cấp mới.
- Một key dùng một HWID. Chỉ định trước hoặc để trống. Chọn Quản lý để đặt hoặc reset. Chặn HWID áp dụng cho mọi key. Whitelist một key không bỏ chặn thiết bị và không gia hạn key hết hạn. Danh sách hiển thị mã băm HWID, ô nhập dùng HWID gốc.
- HWID do ứng dụng cung cấp và có thể bị giả mạo. Trang web không tự đọc mã phần cứng. Dùng định danh ổn định, có sự đồng ý của người dùng. Người có key có thể đăng ký trước nếu bạn chưa chỉ định HWID.
- File raw là văn bản UTF-8 tối đa 1 MiB, có thể dán, upload, sửa và xóa. Sửa giữ nguyên URL. Trình soạn thảo có thể chuẩn hóa xuống dòng. File công khai cho phép GET không cần key. File riêng cho phép mọi key hợp lệ của hệ thống qua POST và gắn HWID nếu còn trống. Không lưu bí mật trong file. Người đã tải nội dung có thể sao chép lại.
- Phiên quản trị 8 giờ. Đổi ADMIN_PASSWORD làm mất hiệu lực phiên cũ. Giới hạn 8 lần đăng nhập và 180 yêu cầu mỗi phút mỗi IP ở từng tiến trình. Nhật ký hiển thị 100 thao tác gần nhất. Bảng quản lý tải toàn bộ danh sách, phù hợp quy mô nhỏ.

## 4. API

Dùng URL Worker. Không truyền key trong URL. Thay các giá trị mẫu dưới đây.

```sh
BASE=https://noa-access.SUBDOMAIN.workers.dev
DATA='{"key":"NOA-THAY_KEY","hwid":"device-001"}'
curl -i "$BASE/api/check" -H 'Content-Type: application/json' -d "$DATA"
curl -i "$BASE/api/verify" -H 'Content-Type: application/json' -d "$DATA"
curl -i "$BASE/raw/THAY_ID_FILE_RIENG" -H 'Content-Type: application/json' -d "$DATA"
curl -i "$BASE/raw/THAY_ID_FILE_CONG_KHAI"
```

check không gắn thiết bị. verify gắn lần đầu và tăng lượt dùng. Kết quả thành công HTTP 200 với {"valid":true,"expiry":0}, trong đó expiry là mili giây Unix hoặc 0. Raw trả text/plain. Lỗi trả JSON với trường error. Mã 400 là dữ liệu sai, 401 cần đăng nhập, 403 từ chối, 404 không tồn tại, 409 xung đột chỉnh sửa, 413 quá lớn, 429 quá nhiều yêu cầu. Chỉ cấp quyền khi xác thực thành công.

## 5. Chạy thử cục bộ

Node 24, Bash, không cần Postgres khi LOCAL=1.

```sh
npm test
read -rs -p 'Mật khẩu admin: ' ADMIN_PASSWORD
export ADMIN_PASSWORD
LOCAL=1 npm start
```

Mở http://127.0.0.1:3000/admin. Dữ liệu local nằm trong local.sqlite và không tự chuyển lên Render. npm test dùng database tạm. Khi thay đổi ui/ chạy npm run build trước khi test Worker.

Tài liệu tham khảo
- https://render.com/docs/blueprint-spec
- https://render.com/docs/postgresql-creating-connecting
- https://developers.cloudflare.com/workers/configuration/routing/workers-dev/
- https://developers.cloudflare.com/workers/configuration/secrets/
