# Network Engineer Agent - NEA V2

Kho lưu trữ chính thức tại [PHtai16/Network_agent](https://github.com/PHtai16/Network_agent).

NEA V2 là bộ công cụ trợ lý AI chuyên mạng chạy Local-First trên Windows, phục vụ trực tiếp một kỹ sư mạng hoặc IT helpdesk ngoài hiện trường. Hệ thống kết hợp kho sổ tay cấu hình chính hãng với lớp thực thi mạng an toàn trên Python, dùng chung một lõi bảo mật cho mọi giao diện.

## Ba Chế độ Vận hành

1. **Antigravity Plugin và Field MCP Server**: Chế độ chính khi có kết nối mạng. Antigravity suy luận tiếng Việt, tra cứu [references/vendors/](references/vendors/) và gọi các tool MCP tại `apps/mcp_server/server.py` qua JSON-RPC 2.0 `stdio`.
2. **Offline Field CLI `nea`**: Chế độ dự phòng khi ở trong phòng server hoặc tầng hầm mất sóng 4G. Lệnh `nea` hỗ trợ dò cổng COM, thu thập gói chẩn đoán `triage`, sao lưu diff, bootstrap switch mới qua Console và đẩy bộ file cấu hình nhiều tầng từ manifest YAML.
3. **Local Web GUI tùy chọn**: Giao diện web trong `apps/desktop` khởi chạy qua `nea ui` khi cần xem sơ đồ Topology, đối chiếu diff dài hoặc tải báo cáo bàn giao DOCX, PDF và Excel.

## Hai Kịch bản Thực chiến Trọng tâm

### Kịch bản 1 - Tìm lỗi sự cố không rõ nguyên nhân
Cắm dây USB-to-Serial vào Core Switch hoặc kết nối SSH. NEA tự dò cổng COM và cảnh báo nếu PuTTY hay Tera Term đang giữ cổng, tắt phân trang, nhận diện hãng/model rồi chạy chuỗi lệnh chỉ đọc từ L1 tới L4. Khi cần kiểm tra switch tầng, công cụ hỗ trợ mở SSH trực tiếp hoặc SSH Jump ngay từ phiên CLI trên Core, tự thoát về dấu nhắc Core sau khi xong.

### Kịch bản 2 - Triển khai cấu hình nhiều tầng hàng loạt
Từ bản thiết kế hoặc sơ đồ IP/VLAN/PoE Camera/NVR, AI sinh từng file `.cfg` riêng theo từng thiết bị kèm manifest YAML quy định thứ tự phụ thuộc giữa các tầng. Trước khi đẩy lệnh, hệ thống kiểm cú pháp, tự động sao lưu `running-config`, chạy phân tích chống tự khóa quản trị `AntiLockoutAnalyzer`, hiện diff và chờ đúng một bước xác nhận từ người dùng, sau đó mới triển khai theo DAG và chạy lệnh kiểm tra sau cài đặt.

## Bảo mật và Kiểm soát Thay đổi

- **Tách rạch ròi Read và Write**: Mọi lệnh đọc đi qua `ReadOnlyCommandGuard` để chặn lệnh ghi, xóa flash, khởi động lại hoặc thoát shell hệ điều hành. Mọi lệnh ghi phải có auto-backup, kiểm tra diff hash SHA-256 và xác nhận tường minh.
- **Không lưu mật khẩu plaintext**: Metadata thiết bị lưu tại `.runtime/devices.yaml`; mật khẩu đăng nhập và `enable` lưu trong Windows Credential Vault qua `keyring` và được lọc qua `SecretRedactor` trước khi ghi log, transcript hay gửi cho AI.

## Chạy nhanh

```powershell
# 1. Kiểm tra môi trường, thư viện thật và sổ tay hãng
.venv\Scripts\nea.exe --check

# 2. Liệt kê cổng COM Windows hoặc chẩn đoán thiết bị
.venv\Scripts\nea.exe ports
.venv\Scripts\nea.exe triage --com COM3

# 3. Đẩy kế hoạch nhiều tầng offline, mô phỏng 47 kịch bản hoặc mở Web GUI khi cần
.venv\Scripts\nea.exe deploy --plan examples/multi_floor_camera/manifest.yaml --dry-run
.venv\Scripts\nea.exe train --all --no-record
.venv\Scripts\nea.exe ui
```

Tài liệu theo dõi tiến độ V2 nằm tại [docs/PROGRESS_V2.md](docs/PROGRESS_V2.md). Lịch sử Phase 0-14 trước đây nằm tại [docs/PROGRESS.md](docs/PROGRESS.md).
