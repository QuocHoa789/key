# Noa Access · MongoDB Atlas

Cloudflare Workers phục vụ trang / và /admin. Worker chuyển /api và /raw đến Node.js trên Render. Backend dùng driver mongodb, tự tạo collection và index trong database noa. Không cần Docker. Bản này bắt đầu với database riêng, không tự chuyển dữ liệu PostgreSQL cũ. Nếu đã có dữ liệu, giữ bản sao và dịch vụ cũ đến khi hoàn tất việc di chuyển.

## 1. Tạo database trên Atlas

1. Vào https://cloud.mongodb.com/ tạo project, chọn Create Cluster, chọn Free M0 nếu muốn thử. Chọn vùng gần Render, ví dụ Singapore khi có sẵn.
2. Vào Database Access (Database & Network Access → Database Users). Tạo database user dùng Password, ví dụ noa_app. Chọn Specific Privileges → readWrite cho database noa, để trống collection để áp dụng toàn bộ database này. Dùng mật khẩu riêng, ngẫu nhiên. Có thể dùng chuỗi chữ và số dài để dễ đưa vào URI.
3. Mở cluster → Connect → Drivers → Node.js. Sao chép URI do Atlas cung cấp, điền tên và mật khẩu database user. Bỏ cả dấu < >. Nếu mật khẩu có ký tự đặc biệt, mã hóa phần mật khẩu bằng encodeURIComponent trước khi ghép vào URI. Giữ hostname và phần tham số của Atlas. Không gửi URI vào chat, không commit lên GitHub.
4. Ví dụ minh họa (phải thay bằng URI thật)

```text
mongodb+srv://noa_app:MAT_KHAU@cluster0.xxxxx.mongodb.net/?retryWrites=true&w=majority
```

Ứng dụng gọi client.db("noa") trực tiếp. Không cần thêm tên DB vào URI. Nếu Atlas yêu cầu chọn IP trước khi lấy URI, có thể thêm IP hiện tại tạm thời rồi gỡ khi đã thêm IP của Render.

## 2. Deploy Render

1. Giải nén và đưa nội dung vào gốc repo GitHub. Khi mở repo phải thấy ngay server.js, package.json, package-lock.json và render.yaml.
2. Vào https://dashboard.render.com/ → New → Web Service → chọn repo. Chọn Node, region gần cluster, Root Directory trống. Build Command là `npm ci --omit=dev`, Start Command là `npm start`, Health Check Path là `/health`. Có thể chọn Free để thử.
3. Trong Environment đặt ba biến sau, mỗi biến một dòng riêng, không thêm dấu nháy.

| Tên | Giá trị |
|---|---|
| MONGODB_URI | URI bước 1 |
| ADMIN_PASSWORD | Mật khẩu admin riêng, 12–512 ký tự |
| EDGE_SECRET | Chuỗi ngẫu nhiên riêng từ 32 ký tự. Có thể tạo bằng Generate hoặc openssl rand -hex 32. Giữ bản sao cho Worker. |

4. Tạo service. Mở Connect → Outbound. Sao chép tất cả dải IP hiển thị, gồm phần /xx. Trên Atlas vào Network Access → IP Access List → Add IP Address và thêm từng dải. Không cần mở 0.0.0.0/0. Khi các mục Active, nếu lần deploy đầu lỗi thì chọn Manual Deploy → Deploy latest commit.
5. Mở https://key-98a9.onrender.com/health. Phản hồi {"ok":true} nghĩa là backend kết nối được MongoDB. Đường dẫn gốc Render trả 403 là bình thường. Trang web mở qua Worker.
6. Nếu đã có backend cũ, cập nhật code và lockfile, thay MONGODB_URI bằng MONGODB_URI, giữ nguyên EDGE_SECRET và ADMIN_PASSWORD. Không đặt LOCAL trên Render. Nếu URL và EDGE_SECRET không đổi, Worker cũ vẫn dùng được.
7. Có thể chọn New → Blueprint thay cho Web Service. render.yaml tạo web service và EDGE_SECRET tự động. Nhập ADMIN_PASSWORD và MONGODB_URI, thực hiện bước IP như trên rồi lấy EDGE_SECRET trong Environment. Chỉ dùng một cách deploy.

## 3. Cloudflare

1. Vào Workers & Pages → key → Settings → Builds. Kết nối repo GitHub có worker.js và wrangler.toml ở gốc. Nếu đã kết nối thì cập nhật hai file trong repo. Để trống Build command nếu dùng repo riêng cho Worker. Deploy command là npx wrangler deploy. Giữ tên Worker key.
2. Trong Settings → Variables and Secrets thêm API_ORIGIN loại Text với giá trị https://key-98a9.onrender.com (lấy đúng URL Render, không thêm /api). Thêm EDGE_SECRET loại Secret, giống hệt Render. Lưu và deploy lại. Không đặt ADMIN_PASSWORD hay MONGODB_URI ở Cloudflare.
3. Mở https://key.qh123.workers.dev/admin và đăng nhập. Dùng URL thật hiển thị trong Workers. Nếu báo 403 Forbidden ngay khi mở admin, kiểm tra EDGE_SECRET. Nếu báo 502, kiểm tra /health và Render Logs.
4. Tạo một key thử, lưu key ngay. Dùng / để kiểm tra, rồi gọi /api/verify từ ứng dụng. Kiểm tra lại từ HWID khác phải nhận 403. Xóa key thử sau khi xong.

Khi đổi giao diện, sửa ui/ hoặc worker-source.js, chạy npm run build rồi cập nhật lại worker.js. Có thể dùng Wrangler với wrangler.toml thay cho dashboard. Đặt hai biến bằng npx wrangler secret put API_ORIGIN và npx wrangler secret put EDGE_SECRET, sau đó npx wrangler deploy.

## 4. Cách dùng

- Tạo 1–50 key mỗi lần. 0 ngày là vĩnh viễn. Đổi hạn tính từ thời điểm lưu. Key chỉ hiện đầy đủ một lần, DB chỉ giữ SHA-256 và 8 ký tự cuối để tra cứu. Nếu mất key, xóa và cấp mới.
- Một key dùng một HWID. Chỉ định trước hoặc để trống. Chọn Quản lý để đặt hoặc reset. Chặn HWID áp dụng cho mọi key. Whitelist một key không bỏ chặn thiết bị và không gia hạn key hết hạn. Danh sách hiển thị mã băm HWID, ô nhập dùng HWID gốc.
- HWID do ứng dụng cung cấp và có thể bị giả mạo. Trang web không tự đọc mã phần cứng. Dùng định danh ổn định, có sự đồng ý của người dùng. Người có key có thể đăng ký trước nếu bạn chưa chỉ định HWID.
- File raw là văn bản UTF-8 tối đa 1 MiB, có thể dán, upload, sửa và xóa. Sửa giữ nguyên URL. Trình soạn thảo có thể chuẩn hóa xuống dòng. File công khai cho phép GET không cần key. File riêng cho phép mọi key hợp lệ của hệ thống qua POST và gắn HWID nếu còn trống. Không lưu bí mật trong file. Người đã tải nội dung có thể sao chép lại.
- Phiên quản trị 8 giờ. Đổi ADMIN_PASSWORD làm mất hiệu lực phiên cũ. Giới hạn 8 lần đăng nhập và 180 yêu cầu mỗi phút mỗi IP ở từng tiến trình. Nhật ký hiển thị 100 thao tác gần nhất. Bảng quản lý tải toàn bộ danh sách, phù hợp quy mô nhỏ.

## 5. API

Dùng URL Worker. Không truyền key trong URL. Thay các giá trị mẫu dưới đây.

```sh
BASE=https://key.qh123.workers.dev
DATA='{"key":"NOA-THAY_KEY","hwid":"device-001"}'
curl -i "$BASE/api/check" -H 'Content-Type: application/json' -d "$DATA"
curl -i "$BASE/api/verify" -H 'Content-Type: application/json' -d "$DATA"
curl -i "$BASE/raw/THAY_ID_FILE_RIENG" -H 'Content-Type: application/json' -d "$DATA"
curl -i "$BASE/raw/THAY_ID_FILE_CONG_KHAI"
```

check không gắn thiết bị. verify gắn lần đầu và tăng lượt dùng. Kết quả thành công HTTP 200 với {"valid":true,"expiry":0}, trong đó expiry là mili giây Unix hoặc 0. Raw trả text/plain. Lỗi trả JSON với trường error. Mã 400 là dữ liệu sai, 401 cần đăng nhập, 403 từ chối, 404 không tồn tại, 409 xung đột chỉnh sửa, 413 quá lớn, 429 quá nhiều yêu cầu. Chỉ cấp quyền khi xác thực thành công.

## 6. Chạy thử và xử lý lỗi

Node 24. Lệnh npm ci rồi npm test khởi động MongoDB tạm trên máy, tự tải binary lần đầu. Test không ghi vào Atlas. Để chạy web local, tạo file .env dựa trên .env.example và chạy `node --env-file=.env server.js`. Dùng cluster thử nghiệm, cho phép IP máy dev trong Atlas nếu cần. Truy cập http://127.0.0.1:3000/admin. LOCAL=1 chỉ dùng trên máy cá nhân.

| Hiện tượng | Kiểm tra |
|---|---|
| MongoServerError 18 | Database user, password, ký tự đặc biệt trong URI |
| MongoServerError 13 | readWrite trên database noa |
| MongoServerSelectionError | Trạng thái cluster, hostname, toàn bộ dải Outbound của Render trong Atlas |
| 403 trên /api qua Worker | EDGE_SECRET ở hai nơi phải giống hệt |
| 503 trên Worker | API_ORIGIN đúng https://ten-service.onrender.com và EDGE_SECRET đủ dài |
| 502 | Render Logs và /health |

Tài liệu
- https://www.mongodb.com/docs/atlas/driver-connection/
- https://www.mongodb.com/docs/atlas/security-add-mongodb-users/
- https://render.com/docs/outbound-ip-addresses
- https://developers.cloudflare.com/workers/configuration/secrets/
