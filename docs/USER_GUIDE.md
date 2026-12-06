# Hướng dẫn Sử dụng - Network Engineer Agent (NEA)

NEA hỗ trợ đồng thời giao diện Web cục bộ cho kỹ sư vận hành và giao diện tích hợp cho AI Agent thông qua Native AI Chat, `MCP Server`, `REST API`, `WebSocket` và `Python SDK`.

## 1. Khởi chạy Ứng dụng Cục bộ

Sau khi cài đặt (hoặc từ kho mã nguồn với `.venv`):

```powershell
.venv\Scripts\python.exe -m apps.api.cli --host 127.0.0.1 --port 8765
```

Hoặc sử dụng script khởi chạy sau khi cài đặt gói Windows:

```powershell
powershell -ExecutionPolicy Bypass -File .\nea-start.ps1 -PythonExe "C:\Path\To\.venv\Scripts\python.exe"
```

Truy cập trình duyệt tại `http://127.0.0.1:8765`. Kiểm tra sức khỏe runtime không mở cổng bằng cờ `--check`:

```powershell
.venv\Scripts\python.exe -m apps.api.cli --check
```

## 2. Mười hai Phân hệ trên Giao diện Điều hành

1. **Workflows**: Tạo, chuyển trạng thái qua máy trạng thái 8 bước (`PENDING` đến `COMPLETED`/`CANCELLED`), xem checkpoint và chuỗi sự kiện.
2. **Native AI Chat**: Hỏi đáp ngữ cảnh Project, tính subnet CIDR, kiểm tra IP, tính SHA-256 và tra cứu danh sách thiết bị/approval không tiêu tốn LLM (`DeterministicTaskRouter`), kích hoạt nhanh hai Core Skills.
3. **Devices & Sessions**: Phát hiện cổng COM trên Windows, đăng ký hoặc khảo sát đa tầng (`Discovered -> Reachable -> Authenticated`), theo dõi phiên console/SSH và giả thuyết điều tra.
4. **Requirements**: Nhập tệp DOCX, PDF, XLSX, CSV, TXT hoặc hình ảnh (tự động lọc mật khẩu/PPPoE), rà soát mâu thuẫn, thiếu dữ liệu và xác nhận thủ công (`CONFIRMED`).
5. **Topology & Reconcile**: Xem tách bạch 3 lớp `Expected`, `Discovered`, `Verified`, kéo thả lưu vị trí node và xử lý sai lệch cấu hình trước khi sinh config.
6. **Config Review**: Sinh cấu hình theo hãng (`cisco`, `mikrotik`, `fortinet`), xem unified diff, SHA-256 diff hash, kiểm tra preflight và backup an toàn.
7. **Approvals & Deploy**: Hàng đợi phê duyệt L1, L2, L3 kèm diff và mức độ rủi ro tường minh; nếu cấu hình đổi sau khi duyệt, token tự động mất hiệu lực và phải duyệt lại; theo dõi WebSocket thời gian thực.
8. **Validation & Recovery**: Chạy kiểm thử 6 nhóm (`DEVICE`, `VLAN`, `ROUTING`, `SERVICES`, `SECURITY`, `END_TO_END`) với 5 trạng thái (`PASS`, `FAIL`, `WARNING`, `NOT_TESTED`, `BLOCKED`), kiểm tra điều kiện rollback an toàn và xuất Manual Recovery Guide khi cần thao tác tay.
9. **Docs**: Xem trước hồ sơ mạng 14 hạng mục và xuất 7 định dạng (`DOCX`, `PDF`, `XLSX`, `CSV`, `SVG`, `PNG`, `JSON`) đã qua bộ lọc `ExportRedactionGuard`.
10. **Skills Registry**: Xem manifest chuẩn của `incident-investigation` (10 giai đoạn) và `network-deployment` (12 giai đoạn), phạm vi thiết bị Đợt 1/Đợt 2, quyền hạn và lịch sử chạy.
11. **Knowledge**: Gửi tri thức thử nghiệm (`EXPERIMENTAL`), gắn bằng chứng regression, thăng cấp theo quy trình `EXPERIMENTAL -> OBSERVED -> VERIFIED -> DEPRECATED` với người duyệt con người rõ ràng và quét tri thức lỗi thời khi đổi firmware.
12. **Audit Log**: Tra cứu nhật ký kiểm toán hành động, kết quả cho phép/từ chối và mã truy vết `correlation_id`.

## 3. Quy trình An toàn L0-L3 và Khôi phục

- Mọi thao tác đọc trạng thái chỉ ở mức `L0`. Thiết kế và đối soát ở mức `L1`. Thay đổi cấu hình cục bộ yêu cầu `L2`. Thay đổi WAN, PPPoE, định tuyến hoặc firewall yêu cầu duyệt riêng `L3`.
- Cả Native AI Chat, REST API, Python SDK và MCP Server đều không thể tự phê duyệt hay gửi lệnh cấu hình trực tiếp xuống thiết bị khi thiếu token phê duyệt khớp đúng `device_id`, `config_version_id` và `diff_hash`.
- Khi thiết bị không hỗ trợ rollback tự động hoặc thay đổi management plane mà không có truy cập ngoài băng (OOB), `RecoveryManager` sẽ chặn rollback tự động và sinh hướng dẫn khôi phục thủ công theo đúng hãng.
