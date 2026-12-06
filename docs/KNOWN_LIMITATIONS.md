# Giới hạn Đã biết và Phạm vi Kiểm chứng - NEA

Tài liệu này ghi nhận trung thực các giới hạn kỹ thuật, phạm vi phần cứng và các hạng mục chưa được kiểm chứng thực địa từ V2.9 tới V3.0.1.

## 1. Bảng Đối chiếu Nhãn Kiểm chứng

| Nhãn chuẩn trong mã nguồn | Phạm vi chứng minh thực tế | Ghi chú quy đổi |
| :--- | :--- | :--- |
| `UNIT_VERIFIED` | Logic đơn vị và guard chạy với hàm/lớp mock cô lập | Chưa chứng minh liên thông hoặc thiết bị thật |
| `OFFLINE_INTEGRATION_VERIFIED` | Liên thông MCP `stdio`, SQLite, Vault, CLI và mock transport ngoại tuyến | Chạy sạch trên CI cục bộ Windows |
| `SIMULATOR_VERIFIED` | Đã chạy kiểm chứng trên máy ảo MikroTik CHR, GNS3 hoặc EVE-NG | Tương ứng nhãn `LAB_VALIDATED` cho lab ảo hóa |
| `PHYSICAL_DEVICE_VERIFIED` | Đã chạy qua SSH, Serial hoặc SSH Jump trên thiết bị vật lý được phép kèm `session_transcript` | Tương ứng `LAB_VALIDATED` trên lab phần cứng thật |

## 2. Phần cứng Mạng và Simulator

- **Chưa kiểm chứng thiết bị vật lý**: Toàn bộ kiểm thử tự động trong repository chạy qua mock transport ngoại tuyến mang nhãn `OFFLINE_INTEGRATION_VERIFIED`. Chỉ số `PHYSICAL_DEVICE_VERIFIED` đang bằng `0` vì chưa kết nối Serial hay SSH lên phần cứng thật.
- **Chưa kiểm chứng Simulator GNS3 hoặc EVE-NG**: Chỉ số `SIMULATOR_VERIFIED` đang bằng `0`. Khả năng tương thích thực tế với ảnh IOS, IOS-XE, RouterOS, FortiOS hay các dòng thiết bị cũ cần chạy qua [LAB_VERIFICATION_GUIDE.md](LAB_VERIFICATION_GUIDE.md).
- **Bảy hãng Wave 2 giữ trạng thái `NOT_IMPLEMENTED`**: Nhóm Wave 2 gồm `juniper`, `huawei`, `aruba`, `ruijie`, `tp-link`, `h3c` và `peplink` mới có sổ tay tra cứu, nhận diện banner, quy tắc chỉ đọc và bị preflight chặn đẩy cấu hình ghi. Riêng Peplink dùng SSH cổng `8822` cho chẩn đoán `get` và `support`, còn chỉnh sửa cấu hình đi qua Web Admin hoặc InControl 2.
- **Thăm dò dấu `?` trên CLI cũ**: `ReadOnlyCommandGuard` cho phép lệnh đọc kết thúc bằng `?` để dò cú pháp trực tiếp từ thiết bị; cả Serial Console, Netmiko SSH và SSH Jump đều gửi `?` dạng thô không kèm Enter và tự xóa bộ đệm bằng `Ctrl-U` sau khi đọc xong, nhưng hành vi thực tế trên firmware đời cũ cần được kiểm chứng thêm khi cắm máy thật.

## 3. Giới hạn SSH và Thư viện Kết nối

- **Thư viện thực địa đã cài trong `.venv`**: Môi trường ảo hiện có `netmiko 4.8.0`, `paramiko 5.1.0`, `ncclient 0.7.2`, `pyserial 3.5` và `rich 15.0.0`, dùng chung với Layer 2 MCP Server JSON-RPC 2.0 qua `stdio`.
- **Thuật toán SSH quá cũ trên `paramiko 5.1.0`**: Cài đặt `paramiko 5.1.0` trong `.venv` đã loại bỏ cả KEX SHA-1 lẫn thuật toán chữ ký/khóa `ssh-rsa` SHA-1 và `ssh-dss`, trong khi vẫn bật sẵn các cipher `aes*-cbc`, `3des-cbc` và MAC `hmac-sha1`, `hmac-md5`. Cờ `allow_legacy_ssh=True` không vô hiệu hóa `rsa-sha2-256` và `rsa-sha2-512` trên `paramiko 5.1.0`, chỉ bật ép về `ssh-rsa` nếu môi trường chạy bản Paramiko cũ còn `ssh-rsa`. Khi lỗi đàm phán KEX, host-key, cipher hoặc MAC xảy ra, transport báo rõ nhánh lỗi; thiết bị đời rất cũ như Catalyst 2950 hay IOS 12.x cần nối qua dây Serial Console hoặc OpenSSH jump host.
- **Độ phủ dòng thiết bị cũ và bộ kiểm tra cú pháp**: Bộ kiểm tra cú pháp tĩnh trong `drivers/cisco`, `drivers/mikrotik` và `drivers/fortinet` hiện mới chặn lệnh chéo hãng và cân bằng khối lệnh FortiGate cơ bản, chưa phân tích đủ từng phiên bản OS đời cũ như IOS 12.x, Comware V5 hay FortiOS 5.x/6.x.

## 4. Đánh giá AI, Bằng chứng và Phê duyệt MCP

- **Tách biệt đánh giá offline và suy luận thực địa**: Bộ giải `OfflineDiagnosticAgent` trong `ai/training/` dùng đối chiếu telemetry theo luật xác định sẵn để kiểm thử hồi quy ngoại tuyến mà không gọi LLM trả phí. Khi vận hành thực tế qua Antigravity hoặc Claude Code, năng lực suy luận nằm ở LLM kết hợp dữ liệu đọc trực tiếp từ thiết bị.
- **Chốt nâng trạng thái `FIELD_VALIDATED`**: Quy trình trong Workflow Memory chỉ được lên `FIELD_VALIDATED` khi store có `attestation_key` được cấu hình, tệp bằng chứng JSON thuộc thư mục runtime cho phép, `passed=true`, `evidence_source` khác `self_reported`, `transport_mode` khác `offline_mock`, khớp `log_sha256` lẫn `attestation_hmac`, khớp hãng, sạch bí mật và có cả reviewer lẫn `executor_identity` là con người. Riêng nhãn `PHYSICAL_DEVICE_VERIFIED` bắt buộc dùng `evidence_source="session_transcript"` kèm kiểm tra SHA-256 tệp transcript thật trên đĩa và `transport_mode` thuộc `ssh`, `serial` hoặc `ssh_jump`.
- **Biên xác nhận ghi qua MCP stdio và shell cục bộ V3.0.2**: Hai công cụ `nea_apply_staged_config` và `nea_execute_batch_plan` khi `dry_run=false` chỉ chấp nhận cặp `approval_id` và `approval_token` cấp từ quy trình tương tác `nea approve`. Các lệnh CLI ghi thật gồm `nea approve`, `nea deploy` và `nea bootstrap` đã chặn bỏ qua non-interactive, từ chối cờ `--yes`, từ chối pipe không có TTY thật, từ chối biến môi trường agent `CLAUDECODE`/`ANTIGRAVITY_AGENT`/`CI`, yêu cầu chuỗi thử thách ngẫu nhiên gắn hash và hỗ trợ PIN PBKDF2-HMAC-SHA256 lưu trong Credential Vault qua `nea approve --set-pin`. Tuy vậy trên mô hình một người dùng Windows, nếu không cài PIN phê duyệt mà vẫn cấp cho AI Host quyền mở PTY tùy ý không qua bước duyệt lệnh của Host, tiến trình AI Host cùng UID vẫn có thể đọc chuỗi thử thách từ PTY.
- **Khả năng tương thích AI Host và phạm vi Skill V3.0.2**: Kiểm tra trực tiếp trong phiên V3.0.2 ghi nhận Antigravity đang nạp bản plugin global cũ có 8 hãng thay vì 10 hãng và thiếu `network-troubleshooting`, còn `claude` CLI chưa cài trên máy dù đã có `node v24.18.0` và `npm 11.16.0`. Cả Antigravity và Claude Code giữ trạng thái `BLOCKED`, chưa đạt `HOST_VERIFIED` và chưa mở khóa 6 Skill V3.1.

## 5. Kiến trúc Runtime Local

- **Rate Limiter lưu trong bộ nhớ đơn tiến trình**: Bộ giới hạn tốc độ API của FastAPI hoạt động theo tiến trình `uvicorn` cục bộ, phù hợp mô hình dùng cá nhân trên Windows.
- **SQLite đơn điểm ghi cục bộ**: Cơ sở dữ liệu `.runtime/nea.db` bật WAL mode cho một máy Windows; tránh chạy song song hai tiến trình migration hoặc ghi đè cùng lúc lên một tệp `.db`.
- **Đóng gói Desktop**: Do máy phát triển chưa cài `rustc`, `cargo`, `pyinstaller`, `makensis` và `iscc`, gói phát hành Windows là Portable Python Bundle, chưa có bộ cài `.exe` hay `.msi` độc lập hoàn toàn.
