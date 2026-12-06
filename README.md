# Network Engineer Agent - NEA V2

Kho lưu trữ chính thức tại [PHtai16/Network_agent](https://github.com/PHtai16/Network_agent).

NEA V2/V3 là bộ công cụ chuyên gia mạng chạy Local-First trên Windows qua MCP Server và Portable Skills, phục vụ Antigravity, Claude Code và kỹ sư thực địa ngoài hiện trường. Hệ thống dùng chung một lõi kiểm tra cú pháp, chống tự khóa, lọc bí mật và tra cứu sổ tay chính hãng mà không ưu tiên phát triển giao diện Web hay Desktop độc lập.

## Ba Chế độ Vận hành

1. **MCP Server và Portable Skills cho Antigravity và Claude Code**: Chế độ chính. AI Host đọc kỹ năng chuẩn hóa trong [plugin/nea-network/skills/](plugin/nea-network/skills/) và gọi các MCP tool tại [apps/mcp_server/server.py](apps/mcp_server/server.py) qua JSON-RPC 2.0 `stdio`.
2. **Offline Field CLI `nea`**: Chế độ dự phòng và cấp phê duyệt ngoài luồng khi làm việc trong phòng server mất mạng hoặc khi cần cấp `approval_token` một lần qua `nea approve`.
3. **Local Web GUI tùy chọn**: Giao diện kế thừa V1 trong `apps/desktop` giữ ở trạng thái tùy chọn khi cần xem Topology hoặc xuất báo cáo, không phải trọng tâm phát triển tiếp.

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

# 3. Cấp phê duyệt ngoài luồng cho tool ghi MCP và kiểm tra offline khác
.venv\Scripts\nea.exe approve --change <change_id> --hash <diff_hash>
.venv\Scripts\nea.exe deploy --plan examples/multi_floor_camera/manifest.yaml --dry-run
.venv\Scripts\nea.exe train --all --no-record
```

Tài liệu theo dõi tiến độ nằm tại [docs/PROGRESS_V2.md](docs/PROGRESS_V2.md), bản đồ 48 MCP tools tại [docs/MCP_TOOL_AUDIT_V3.md](docs/MCP_TOOL_AUDIT_V3.md) và checklist kiểm thử thủ công trên Antigravity và Claude Code tại [docs/HOST_COMPATIBILITY_CHECKLIST.md](docs/HOST_COMPATIBILITY_CHECKLIST.md). Lịch sử Phase 0-14 trước đây nằm tại [docs/PROGRESS.md](docs/PROGRESS.md).
