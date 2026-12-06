# Giới hạn Đã biết và Phạm vi Kiểm chứng - NEA

Tài liệu này ghi nhận trung thực các giới hạn kỹ thuật, phạm vi phần cứng và các hạng mục chưa được kiểm chứng thực địa của phiên bản V2.9.

## 1. Phần cứng Mạng và Simulator

- **Chưa kiểm chứng thiết bị vật lý**: Toàn bộ kiểm thử tự động trong repository chạy qua mock transport ngoại tuyến mang nhãn `OFFLINE_INTEGRATION_VERIFIED`. Chỉ số `PHYSICAL_DEVICE_VERIFIED` đang bằng `0` vì chưa kết nối Serial hay SSH lên phần cứng thật.
- **Chưa kiểm chứng Simulator GNS3 hoặc EVE-NG**: Chỉ số `SIMULATOR_VERIFIED` đang bằng `0`. Khả năng tương thích thực tế với ảnh IOS, IOS-XE, RouterOS, FortiOS hay các dòng thiết bị cũ cần chạy qua [LAB_VERIFICATION_GUIDE.md](LAB_VERIFICATION_GUIDE.md).
- **Bảy hãng Wave 2 giữ trạng thái `NOT_IMPLEMENTED`**: Nhóm Wave 2 gồm `juniper`, `huawei`, `aruba`, `ruijie`, `tp-link`, `h3c` và `peplink` mới có sổ tay tra cứu, nhận diện banner, quy tắc chỉ đọc và bị preflight chặn đẩy cấu hình ghi. Riêng Peplink dùng SSH cổng `8822` cho chẩn đoán `get` và `support`, còn chỉnh sửa cấu hình đi qua Web Admin hoặc InControl 2.
- **Thăm dò dấu `?` trên CLI cũ**: `ReadOnlyCommandGuard` cho phép lệnh đọc kết thúc bằng `?` để dò cú pháp trực tiếp từ thiết bị; cả Serial Console, Netmiko SSH và SSH Jump đều gửi `?` dạng thô không kèm Enter và tự xóa bộ đệm bằng `Ctrl-U` sau khi đọc xong, nhưng hành vi thực tế trên firmware đời cũ cần được kiểm chứng thêm khi cắm máy thật.

## 2. Giới hạn SSH và Thư viện Kết nối

- **Thư viện thực địa đã cài trong `.venv`**: Môi trường ảo hiện có `netmiko 4.8.0`, `paramiko 5.1.0`, `ncclient 0.7.2`, `pyserial 3.5` và `rich 15.0.0`, dùng chung với Layer 2 MCP Server JSON-RPC 2.0 qua `stdio`.
- **Thuật toán SSH quá cũ trên `paramiko 5.1.0`**: Cài đặt `paramiko 5.1.0` trong `.venv` đã loại bỏ cả KEX SHA-1 lẫn thuật toán chữ ký/khóa `ssh-rsa` SHA-1 và `ssh-dss`, trong khi vẫn bật sẵn các cipher `aes*-cbc`, `3des-cbc` và MAC `hmac-sha1`, `hmac-md5`. Cờ `allow_legacy_ssh=True` không vô hiệu hóa `rsa-sha2-256` và `rsa-sha2-512` trên `paramiko 5.1.0`, chỉ bật ép về `ssh-rsa` nếu môi trường chạy bản Paramiko cũ còn `ssh-rsa`. Khi lỗi đàm phán KEX, host-key, cipher hoặc MAC xảy ra, transport báo rõ nhánh lỗi; thiết bị đời rất cũ như Catalyst 2950 hay IOS 12.x cần nối qua dây Serial Console hoặc OpenSSH jump host.
- **Độ phủ dòng thiết bị cũ và bộ kiểm tra cú pháp**: Bộ kiểm tra cú pháp tĩnh trong `drivers/cisco`, `drivers/mikrotik` và `drivers/fortinet` hiện mới chặn lệnh chéo hãng và cân bằng khối lệnh FortiGate cơ bản, chưa phân tích đủ từng phiên bản OS đời cũ như IOS 12.x, Comware V5 hay FortiOS 5.x/6.x.

## 3. Đánh giá AI và Kiểm chứng Quy trình

- **Tách biệt đánh giá offline và suy luận thực địa**: Bộ giải `OfflineDiagnosticAgent` trong `ai/training/` dùng đối chiếu telemetry theo luật xác định sẵn để kiểm thử hồi quy ngoại tuyến mà không gọi LLM trả phí. Khi vận hành thực tế qua plugin Antigravity hoặc Claude Code, năng lực suy luận nằm ở LLM kết hợp dữ liệu đọc trực tiếp từ thiết bị.
- **Chốt nâng trạng thái `FIELD_VALIDATED`**: Quy trình trong Workflow Memory chỉ được lên `FIELD_VALIDATED` khi tệp bằng chứng JSON thuộc một trong các thư mục runtime cho phép, có `passed=true`, khớp `log_sha256`, khớp hãng, sạch bí mật, có `executor_identity` là con người và không mang `evidence_source="self_reported"`. Nguồn hợp lệ gồm `session_transcript` kèm đối chiếu SHA-256 tệp transcript thật trên đĩa hoặc `external_ci_lab`, có thể gắn thêm `attestation_hmac`. Lưu ý rằng chữ ký HMAC cục bộ hay `os_user` trên một máy trạm đơn lẻ không thay thế định danh mật mã từ hạ tầng bên ngoài; mức kiểm chứng lab trên MikroTik CHR, GNS3 hoặc EVE-NG tương ứng nhãn chuẩn `SIMULATOR_VERIFIED`.
- **Biên xác nhận ghi qua MCP stdio**: Hai công cụ ghi thực địa `nea_apply_staged_config` và `nea_execute_batch_plan` hiện nhận tham số `confirmed_by_human` dạng boolean từ MCP client; hạng mục nâng cấp ràng buộc token xác nhận ngoài phiên LLM đã được đánh dấu `Unsafe` trong [MCP_TOOL_AUDIT_V3.md](MCP_TOOL_AUDIT_V3.md) để xử lý ở V3.1.

## 4. Kiến trúc Runtime Local

- **Rate Limiter lưu trong bộ nhớ đơn tiến trình**: Bộ giới hạn tốc độ API của FastAPI hoạt động theo tiến trình `uvicorn` cục bộ, phù hợp mô hình dùng cá nhân trên Windows.
- **SQLite đơn điểm ghi cục bộ**: Cơ sở dữ liệu `.runtime/nea.db` bật WAL mode cho một máy Windows; tránh chạy song song hai tiến trình migration hoặc ghi đè cùng lúc lên một tệp `.db`.
- **Đóng gói Desktop**: Do máy phát triển chưa cài `rustc`, `cargo`, `pyinstaller`, `makensis` và `iscc`, gói phát hành Windows là Portable Python Bundle, chưa có bộ cài `.exe` hay `.msi` độc lập hoàn toàn.
