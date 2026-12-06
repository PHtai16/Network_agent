# Giới hạn Đã biết & Phạm vi Kiểm chứng - NEA

Tài liệu này ghi nhận trung thực các giới hạn kỹ thuật, phạm vi phần cứng và các hạng mục chưa được kiểm chứng thực địa tính đến cuối Phase 14.

## 1. Phần cứng Mạng & Simulator (GNS3 / EVE-NG)

- **Chưa kiểm chứng thiết bị vật lý (`PHYSICAL_DEVICE_VERIFIED = PENDING`)**: Toàn bộ bộ kiểm thử tự động trong dự án chạy qua mock transport/driver ngoại tuyến. Chưa có kết nối SSH, Serial/COM, NETCONF hoặc RESTCONF lên phần cứng thật.
- **Chưa kiểm chứng Simulator (`SIMULATOR_VERIFIED = PENDING`)**: Chưa chạy phiên mô phỏng thực tế trên GNS3 hoặc EVE-NG nên độ tương thích thực địa với ảnh IOS-XE, RouterOS hay FortiOS cụ thể cần được xác minh trước khi triển khai production.
- **Driver Đợt 2 ở trạng thái `NOT_IMPLEMENTED`**: Nhóm hãng Đợt 2 gồm `tp-link`, `juniper`, `huawei`, `ruijie` và `aruba` mới có khung cấu trúc và bị preflight chặn chủ động; chỉ nhóm Đợt 1 (`cisco`, `mikrotik`, `fortinet`) được triển khai và kiểm chứng mức mock/offline integration.

## 2. Đóng gói Desktop Windows

- **Phụ thuộc môi trường Python `>= 3.11`**: Do máy phát triển chưa cài đặt `rustc`, `cargo`, `pyinstaller`, `makensis` và `iscc`, gói phát hành Windows là **Windows Portable Python Runtime Bundle** đi kèm FastAPI + giao diện React/Vite tĩnh, chưa có tệp cài đặt `.exe` / `.msi` độc lập hoàn toàn không cần Python.

## 3. Kiến trúc Runtime Local

- **Rate Limiter lưu trong bộ nhớ đơn tiến trình**: Bộ giới hạn tốc độ API (`/api/v1/*`) hoạt động theo tiến trình `uvicorn` cục bộ, phù hợp mô hình Local-First đơn người dùng.
- **SQLite đơn điểm ghi cục bộ**: Mặc dù đã bật WAL mode và `foreign_keys=ON`, cơ sở dữ liệu `.runtime/nea.db` thiết kế cho vận hành local trên một máy Windows; không dùng đồng thời nhiều tiến trình migration song song lên cùng một tệp `.db`.
- **Thư viện SSH thực tế (`paramiko`) và gói `mcp` chính thức**: Bộ cài `.venv` hiện tại chưa cài gói `paramiko` hay SDK `mcp` bên ngoài; transport SSH trong repo giữ hợp đồng sạch sẵn sàng cắm kết nối thật và Layer 2 `MCP Server` chạy qua JSON-RPC 2.0 `stdio` thuần thư viện chuẩn Python.
