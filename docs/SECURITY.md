# Mô hình Bảo mật NEA - Security Policy & Architecture

Tài liệu này quy định các cơ chế bảo mật được thiết kế và kiểm chứng tại Phase 0 của **Network Engineer Agent - NEA**. Bảo mật đứng ở vị trí số một trong mọi quyết định kỹ thuật của dự án.

---

## 1. Bảo vệ Bí mật và Windows Credential Vault

- Toàn bộ thông tin xác thực nhạy cảm gồm mật khẩu SSH, enable secret, chuỗi cộng đồng SNMP, khóa bí mật IPsec/VPN và PPPoE credentials được quản lý qua [CredentialVaultService](../security/credentials/vault.py).
- Ở môi trường vận hành Windows thực tế, `WindowsKeyringBackend` lưu trực tiếp vào Windows Credential Manager thông qua thư viện `keyring`. Trong kiểm thử tự động, `InMemoryCredentialBackend` được truyền vào qua Dependency Injection để cách ly hoàn toàn khỏi kho khóa của máy thật.
- Tệp cấu hình `.env` và cơ sở dữ liệu `.runtime/nea.db` bị chặn khỏi Git thông qua `.gitignore`; chỉ giữ mẫu cấu hình rỗng tại [.env.example](../.env.example).

---

## 2. Lọc Bí mật Tự động - Secret Redaction

Lớp [SecretRedactor](../security/redaction/redactor.py) hoạt động trước mọi điểm ghi dữ liệu ra bên ngoài:

- **Lọc theo mẫu thiết bị mạng**: Tự động thay thế giá trị mật khẩu sau các cú pháp `enable secret`, `enable password`, `username ... password/secret`, `snmp-server community`, `ppp pap/chap`, tham số `password=`, `psksecret=`, lệnh `set password/psksecret` của FortiOS, token `Authorization: Bearer`, mật khẩu nhúng trong URL và khối khóa riêng `PRIVATE KEY`.
- **Lọc theo khóa từ điển đệ quy**: Quét toàn bộ dictionary và list lồng nhau cho các khóa nhạy cảm như `password`, `secret`, `api_key`, `token`, `private_key`, `pppoe_pass`, ngoại trừ các trường tham chiếu an toàn kết thúc bằng `_hint`, `_id`, `_vault_key`.
- **Lọc theo giá trị động**: Mọi bí mật khi lưu hoặc lấy từ `CredentialVaultService` đều có thể đăng ký trực tiếp vào `SecretRedactor` để thay thế chính xác kể cả khi xuất hiện trong chuỗi log tự do.

---

## 3. Structured Logging và Audit Log Bất biến

- **Structured Logging** tại [core/logging.py](../core/logging.py): Sử dụng `RotatingFileHandler` xuất từng dòng JSON kèm `timestamp`, `level`, `logger`, `correlation_id` và `context` đã qua `SecretRedactor`. Tuyệt đối không dùng `print()`.
- **Audit Log Bất biến** tại [security/audit/audit_logger.py](../security/audit/audit_logger.py): Ghi nhận mọi thao tác nhạy cảm vào bảng `audit_logs`. Lớp dịch vụ chỉ cung cấp thao tác ghi mới `record()` và truy vấn đọc, không cung cấp hàm sửa hay xóa bản ghi audit.

---

## 4. Phân cấp Quyền và Cổng Phê duyệt L0-L3

Quy tắc đánh giá rủi ro tại [security/access_control/permissions.py](../security/access_control/permissions.py) ép buộc:

| Cấp duyệt | Hành động áp dụng | Yêu cầu bắt buộc |
| :--- | :--- | :--- |
| `L0` | Khảo sát chỉ đọc và xuất báo cáo sạch bí mật | Phải nằm trong phạm vi Project được cấp quyền |
| `L1` | Phê duyệt Network Blueprint và kết quả đối soát Reconciliation | Người dùng xác nhận trước khi lập kế hoạch đẩy |
| `L2` | Thay đổi cấu hình cục bộ thông thường | Bắt buộc duyệt gắn với exact diff và pre-backup |
| `L3` | Thay đổi WAN, routing, firewall, quyền quản trị, firmware hoặc reset | Bắt buộc duyệt riêng từng hạng mục kèm pre-backup ngay cả trong Lab |

Mọi yêu cầu ngoài phạm vi Project được cấp quyền đều bị từ chối với `allowed = False` và `cannot_bypass = True`. GUI, Native AI Chat, MCP Server, REST API và SDK đều đi qua cùng lớp kiểm soát này.
