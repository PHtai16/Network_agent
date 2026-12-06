# Giới hạn Đã biết và Phạm vi Kiểm chứng - NEA

Tài liệu này ghi nhận trung thực các giới hạn kỹ thuật, phạm vi phần cứng và các hạng mục chưa được kiểm chứng thực địa của phiên bản V2.9.

## 1. Phần cứng Mạng và Simulator

- **Chưa kiểm chứng thiết bị vật lý**: Toàn bộ kiểm thử tự động trong repository chạy qua mock transport ngoại tuyến mang nhãn `OFFLINE_INTEGRATION_VERIFIED`. Chỉ số `PHYSICAL_DEVICE_VERIFIED` đang bằng `0` vì chưa kết nối Serial hay SSH lên phần cứng thật.
- **Chưa kiểm chứng Simulator GNS3 hoặc EVE-NG**: Chỉ số `SIMULATOR_VERIFIED` đang bằng `0`. Khả năng tương thích thực tế với ảnh IOS, IOS-XE, RouterOS, FortiOS hay các dòng thiết bị cũ cần chạy qua [LAB_VERIFICATION_GUIDE.md](LAB_VERIFICATION_GUIDE.md).
- **Bảy hãng Wave 2 giữ trạng thái `NOT_IMPLEMENTED`**: Nhóm Wave 2 gồm `juniper`, `huawei`, `aruba`, `ruijie`, `tp-link`, `h3c` và `peplink` mới có sổ tay tra cứu, nhận diện banner, quy tắc chỉ đọc và bị preflight chặn đẩy cấu hình ghi. Riêng Peplink dùng SSH cổng `8822` cho chẩn đoán `get` và `support`, còn chỉnh sửa cấu hình đi qua Web Admin hoặc InControl 2.
- **Thăm dò dấu `?` trên CLI cũ**: `ReadOnlyCommandGuard` cho phép lệnh đọc kết thúc bằng `?` để dò cú pháp trực tiếp từ thiết bị, nhưng hành vi buffer dòng khi nhận `?` trên firmware đời cũ cần được kiểm chứng thêm khi cắm máy thật.

## 2. Giới hạn SSH và Thư viện Kết nối

- **Thư viện thực địa đã cài trong `.venv`**: Môi trường ảo hiện có `netmiko 4.8.0`, `paramiko 5.1.0`, `ncclient 0.7.2`, `pyserial 3.5` và `rich 15.0.0`, dùng chung với Layer 2 MCP Server JSON-RPC 2.0 qua `stdio`.
- **Thuật toán SSH quá cũ trên `paramiko 5.1.0`**: Cờ `allow_legacy_ssh=True` hỗ trợ bỏ ép buộc `rsa-sha2` đối với một số thiết bị trung gian cũ, nhưng bản thân `paramiko 5.1.0` đã loại bỏ hoàn toàn KEX `diffie-hellman-group1-sha1` và `group14-sha1`. Thiết bị đời rất cũ như Catalyst 2950 hoặc IOS 12.x chỉ hỗ trợ SHA-1 KEX cần kết nối qua dây Serial Console hoặc đi vòng qua một Linux jump host có OpenSSH bật thuật toán cũ.
- **Độ phủ dòng thiết bị cũ và bộ kiểm tra cú pháp**: Bộ kiểm tra cú pháp tĩnh trong `drivers/cisco`, `drivers/mikrotik` và `drivers/fortinet` hiện mới chặn lệnh chéo hãng và cân bằng khối lệnh FortiGate cơ bản, chưa phân tích đủ từng phiên bản OS đời cũ như IOS 12.x, Comware V5 hay FortiOS 5.x/6.x.

## 3. Đánh giá AI và Kiểm chứng Quy trình

- **Tách biệt đánh giá offline và suy luận thực địa**: Bộ giải `OfflineDiagnosticAgent` trong `ai/training/` dùng đối chiếu telemetry theo luật xác định sẵn để kiểm thử hồi quy ngoại tuyến mà không gọi LLM trả phí. Khi vận hành thực tế qua plugin Antigravity hoặc Claude Code, năng lực suy luận nằm ở LLM kết hợp dữ liệu đọc trực tiếp từ thiết bị.
- **Chốt nâng trạng thái `FIELD_VALIDATED`**: Quy trình trong Workflow Memory chỉ được lên `FIELD_VALIDATED` khi đọc từ một tệp bằng chứng JSON hợp lệ nằm trong thư mục runtime cho phép, có `passed=true`, khớp mã `log_sha256`, khớp hãng và không chứa bí mật chưa lọc.

## 4. Kiến trúc Runtime Local

- **Rate Limiter lưu trong bộ nhớ đơn tiến trình**: Bộ giới hạn tốc độ API của FastAPI hoạt động theo tiến trình `uvicorn` cục bộ, phù hợp mô hình dùng cá nhân trên Windows.
- **SQLite đơn điểm ghi cục bộ**: Cơ sở dữ liệu `.runtime/nea.db` bật WAL mode cho một máy Windows; tránh chạy song song hai tiến trình migration hoặc ghi đè cùng lúc lên một tệp `.db`.
- **Đóng gói Desktop**: Do máy phát triển chưa cài `rustc`, `cargo`, `pyinstaller`, `makensis` và `iscc`, gói phát hành Windows là Portable Python Bundle, chưa có bộ cài `.exe` hay `.msi` độc lập hoàn toàn.
