# Tài liệu SDK Device Driver của NEA

Tài liệu này mô tả hợp đồng `BaseDeviceDriver`, cơ chế đăng ký tại `DriverRegistry`, bảng năng lực `CapabilityRegistry` và quy trình mở rộng driver từ Wave 1 sang Wave 2 trong dự án Network Engineer Agent.

---

## 1. Ranh giới kiến trúc 6 lớp thực thi

NEA tách biệt rạch ròi 6 vai trò trong luồng xử lý thiết bị:
`Transport` -> `Device Driver` -> `Configuration Engine` -> `Policy & Approval Engine` -> `Deployment Engine` -> `Validation Engine`.

Device Driver chỉ đảm nhiệm ba việc sau:
1. Mở và đóng phiên kết nối chuẩn hóa thông qua `ConnectionSessionManager`.
2. Nhận diện nền tảng, thu thập facts, interface, VLAN, neighbor, running config và bản sao lưu có SHA-256 ở dạng dữ liệu Pydantic chuẩn hóa.
3. Kiểm tra cú pháp đặc thù hãng qua `validate_vendor_syntax()` và thực thi dòng lệnh đã có `approval_token_id` hợp lệ.

Device Driver không chứa bất kỳ phương thức sinh cấu hình từ Network Blueprint nào của Configuration Engine, không tự kiểm tra chính sách nghiệp vụ và không thể tự ý ghi cấu hình xuống thiết bị khi thiếu `approval_token_id` đã được duyệt trong cơ sở dữ liệu.

---

## 2. Hợp đồng 13 phương thức chuẩn của BaseDeviceDriver

Mọi driver cài đặt tại `drivers/` kế thừa `drivers.base.sdk.BaseDeviceDriver` và tuân thủ đúng 13 phương thức sau:

| Phương thức | Loại | Vai trò chính |
| :--- | :--- | :--- |
| `identify_device(session_id)` | Read-only | Phân loại hãng, dòng máy, OS và điểm tin cậy |
| `connect(...)` | Session | Kiểm tra protocol được phép trong capability rồi mở session |
| `disconnect(session_id)` | Session | Đóng session và nhả khóa độc quyền |
| `collect_facts(session_id)` | Read-only | Trả về `NormalizedDeviceFacts` gồm hostname, model, OS, serial, management IP |
| `discover_interfaces(session_id)` | Read-only | Trả về danh sách `DiscoveredInterface` |
| `discover_vlans(session_id)` | Read-only | Trả về danh sách `DiscoveredVlan` |
| `discover_neighbors(session_id)` | Read-only | Trả về danh sách `DiscoveredNeighbor` kèm `evidence_source` |
| `get_running_config(session_id)` | Read-only | Đọc running configuration đã lọc bí mật bởi transcript writer |
| `validate_vendor_syntax(config_lines)` | Local check | Từ chối cú pháp nhầm hãng hoặc block cấu hình lệch cặp |
| `backup_config(session_id)` | Read-only | Tạo `ConfigBackupArtifact` kèm băm SHA-256 |
| `apply_config(session_id, config_lines, *, approval_token_id)` | Mutating | Kiểm tra capability, `approval_token_id` và syntax trước khi đẩy cấu hình |
| `verify_state(session_id, *, expectations=None)` | Read-only | Kiểm tra trạng thái sau thay đổi và trả về `StateVerificationReport` |
| `restore_config(session_id, backup_content, *, approval_token_id)` | Mutating | Khôi phục cấu hình từ bản sao lưu qua cổng phê duyệt bắt buộc |

---

## 3. Phân tách Wave 1 và Wave 2 trên CapabilityRegistry

Mỗi hãng phải khai báo `DeviceCapabilityProfile` rõ ràng trong `drivers.base.registry.build_default_registries()`:

- **Wave 1**: `cisco`, `mikrotik` và `fortinet` đã có lớp driver đầy đủ kèm parser CLI và bộ kiểm tra cú pháp chéo, đạt mức `OFFLINE_INTEGRATION_VERIFIED`. Các mức `SIMULATOR_VERIFIED` và `PHYSICAL_DEVICE_VERIFIED` giữ nguyên trạng thái chờ cho tới khi chạy kiểm chứng trực tiếp trên GNS3, EVE-NG hoặc phần cứng thật.
- **Wave 2**: `tp-link`, `juniper`, `huawei`, `ruijie` và `aruba` được khai báo hồ sơ khung với trạng thái `NOT_IMPLEMENTED`. Khi gọi `DriverRegistry.get_driver()` cho các hãng này trước khi hoàn tất triển khai ở Giai đoạn 3, hệ thống ném `NotFoundError` thay vì giả lập thành công.

---

## 4. Hướng dẫn thêm Driver mới cho Wave 2

Để bổ sung driver cho một hãng Wave 2:
1. Tạo gói `drivers/<vendor>/driver.py` kế thừa `BaseDeviceDriver` và cài đủ các phương thức trừu tượng cùng `validate_vendor_syntax()`.
2. Cập nhật `DeviceCapabilityProfile` tương ứng trong `drivers/base/registry.py`, chỉ liệt kê những `DriverOperation` đã viết parser và test thực sự, phần còn lại đặt vào `unsupported_operations`.
3. Đăng ký factory của driver trong `build_default_registries()`.
4. Viết unit test và offline mock integration test kiểm chứng parser, phát hiện sai cú pháp hãng khác, capability gating và approval enforcement trước khi nâng nhãn sang `UNIT_VERIFIED` hoặc `OFFLINE_INTEGRATION_VERIFIED`.
