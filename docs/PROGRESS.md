# Tiến độ dự án Network Engineer Agent - NEA

- **Kho lưu trữ**: [https://github.com/PHtai16/Network_agent](https://github.com/PHtai16/Network_agent)
- **Kiến trúc mục tiêu**: Modular Monolith trên Windows cho Lab và Production
- **Cập nhật gần nhất**: 2026-12-06

---

## 1. Bảng tổng quan tiến độ các Phase

| Phase | Tên giai đoạn | Hạng mục hoàn thành | Trạng thái | Cấp nghiệm thu cao nhất | Commit tham chiếu |
| :--- | :--- | :--- | :--- | :--- | :--- |
| INIT | Khởi tạo kho dự án và tài liệu nền | 1 / 1 | DONE | - | Chờ đồng bộ commit đầu |
| Phase 0 | Architecture & Foundation | 0 / 6 | PENDING | - | - |
| Phase 1 | Device Connection Engine | 0 / 6 | PENDING | - | - |
| Phase 2 | Multi-Vendor Driver System | 0 / 9 | PENDING | - | - |
| Phase 3 | Discovery & Inventory | 0 / 6 | PENDING | - | - |
| Phase 4 | Network Planning & Topology | 0 / 6 | PENDING | - | - |
| Phase 5 | Configuration Engine | 0 / 6 | PENDING | - | - |
| Phase 6 | Full Network Deployment | 0 / 7 | PENDING | - | - |
| Phase 7 | Validation & Recovery | 0 / 6 | PENDING | - | - |
| Phase 8 | Documentation & Visualization | 0 / 6 | PENDING | - | - |
| Phase 9 | Learning & Optimization | 0 / 6 | PENDING | - | - |

---

## 2. Quy ước trạng thái và 3 cấp nghiệm thu

### Trạng thái công việc
- `PENDING`: Chưa bắt đầu triển khai.
- `IN_PROGRESS`: Đang xây dựng hoặc đang chạy kiểm thử.
- `BLOCKED`: Gặp lỗi thiết kế, thiếu phần cứng hoặc không đạt tiêu chí kiểm thử bắt buộc.
- `DONE`: Đã hoàn tất mã nguồn, tài liệu và có bằng chứng kiểm thử kèm mã commit hợp lệ.

### Cấp nghiệm thu
- `UNIT_VERIFIED`: Vượt qua toàn bộ unit test và mock Serial/SSH cho module độc lập.
- `OFFLINE_INTEGRATION_VERIFIED`: Chạy tích hợp thành công nhiều module trong lab GNS3 hoặc EVE-NG.
- `PHYSICAL_DEVICE_VERIFIED`: Xác minh trực tiếp trên thiết bị phần cứng thật đúng model và firmware.

Nguyên tắc bắt buộc: Một mục việc chỉ được đánh dấu hỗ trợ thiết bị thật sau khi đạt cấp `PHYSICAL_DEVICE_VERIFIED`. Tuyệt đối không dùng kết quả `UNIT_VERIFIED` để kết luận khả năng chạy ổn định trên hạ tầng vật lý.

---

## 3. Danh mục công việc chi tiết theo Phase

### INIT - Khởi tạo kho dự án
- [x] `INIT.01` Tạo `.gitignore`, viết `README.md` mô tả kiến trúc và cấu trúc thư mục, tạo `docs/PROGRESS.md` và đồng bộ lên GitHub. | Trạng thái: `DONE` | Commit: `-`

### Phase 0 - Architecture & Foundation
- [ ] `P00.01` Chốt đặc tả kiến trúc chi tiết trong `docs/ARCHITECTURE.md` và chính sách trong `docs/SECURITY_POLICY.md`. | Trạng thái: `PENDING` | Bằng chứng: `-`
- [ ] `P00.02` Thiết kế và khởi tạo schema cơ sở dữ liệu bền vững cho inventory, job, workflow state và audit log. | Trạng thái: `PENDING` | Bằng chứng: `-`
- [ ] `P00.03` Xây dựng hợp đồng chuẩn 12 phương thức cho Device Driver, Device Profile và Generic Driver SDK. | Trạng thái: `PENDING` | Bằng chứng: `-`
- [ ] `P00.04` Thiết lập môi trường Python, FastAPI và bộ kiểm thử chuẩn trên Windows. | Trạng thái: `PENDING` | Bằng chứng: `-`
- [ ] `P00.05` Xây dựng lớp logging cấu trúc có lọc bí mật tự động và nhật ký audit bất biến. | Trạng thái: `PENDING` | Bằng chứng: `-`
- [ ] `P00.06` Xây dựng Credential Vault mã hóa cục bộ phục vụ lưu trữ tài khoản thiết bị và PPPoE. | Trạng thái: `PENDING` | Bằng chứng: `-`

### Phase 1 - Device Connection Engine
- [ ] `P01.01` Tự động phát hiện cổng COM trên Windows, kiểm tra xung đột tiến trình đang chiếm cổng. | Trạng thái: `PENDING` | Bằng chứng: `-`
- [ ] `P01.02` Xây dựng Serial Console transport qua `pySerial`, tự động nhận diện baud rate và cấu hình cổng nối tiếp. | Trạng thái: `PENDING` | Bằng chứng: `-`
- [ ] `P01.03` Xây dựng SSH transport qua `Scrapli` và `Netmiko` kèm cơ chế fallback sang Telnet khi cần thiết trong lab. | Trạng thái: `PENDING` | Bằng chứng: `-`
- [ ] `P01.04` Quản lý phiên kết nối bền vững, hỗ trợ reconnect và khôi phục trạng thái sau đứt kết nối. | Trạng thái: `PENDING` | Bằng chứng: `-`
- [ ] `P01.05` Xây dựng bộ nhận diện thiết bị đa tầng xác định vendor, model, OS và firmware kèm điểm tin cậy. | Trạng thái: `PENDING` | Bằng chứng: `-`
- [ ] `P01.06` Lưu trữ toàn bộ session transcript đã lọc sạch mật khẩu phục vụ tra cứu và gỡ lỗi. | Trạng thái: `PENDING` | Bằng chứng: `-`

### Phase 2 - Multi-Vendor Driver System
- [ ] `P02.01` **Đợt 1** - Xây dựng và nghiệm thu Cisco Driver cho Router, Switch và L3 Switch. | Trạng thái: `PENDING` | Bằng chứng: `-`
- [ ] `P02.02` **Đợt 1** - Xây dựng và nghiệm thu MikroTik Driver cho RouterOS, tập trung WAN và PPPoE Client. | Trạng thái: `PENDING` | Bằng chứng: `-`
- [ ] `P02.03` **Đợt 1** - Xây dựng và nghiệm thu Fortinet Driver cho FortiGate, Firewall policy và NAT. | Trạng thái: `PENDING` | Bằng chứng: `-`
- [ ] `P02.04` **Đợt 1** - Hoàn thiện Generic Driver SDK và cập nhật `docs/DEVICE_SUPPORT_MATRIX.md` sau kiểm chứng ba hãng đầu. | Trạng thái: `PENDING` | Bằng chứng: `-`
- [ ] `P02.05` **Đợt 2** - Xây dựng và nghiệm thu TP-Link Driver cho Switch và Router. | Trạng thái: `PENDING` | Bằng chứng: `-`
- [ ] `P02.06` **Đợt 2** - Xây dựng và nghiệm thu Juniper Driver cho Router và Switch. | Trạng thái: `PENDING` | Bằng chứng: `-`
- [ ] `P02.07` **Đợt 2** - Xây dựng và nghiệm thu Huawei Driver cho Router và Switch. | Trạng thái: `PENDING` | Bằng chứng: `-`
- [ ] `P02.08` **Đợt 2** - Xây dựng và nghiệm thu Ruijie Driver cho Switch và Router. | Trạng thái: `PENDING` | Bằng chứng: `-`
- [ ] `P02.09` **Đợt 2** - Xây dựng và nghiệm thu Aruba Driver cho Switch và Wireless. | Trạng thái: `PENDING` | Bằng chứng: `-`

### Phase 3 - Discovery & Inventory
- [ ] `P03.01` Thu thập cấu hình đang chạy và facts chuẩn hóa trên từng loại thiết bị đã nhận diện. | Trạng thái: `PENDING` | Bằng chứng: `-`
- [ ] `P03.02` Khám phá thông tin interface gồm tên cổng, trạng thái link, tốc độ và mô tả. | Trạng thái: `PENDING` | Bằng chứng: `-`
- [ ] `P03.03` Khám phá VLAN, trunk port và thông số spanning tree nếu thiết bị hỗ trợ. | Trạng thái: `PENDING` | Bằng chứng: `-`
- [ ] `P03.04` Thu thập bảng định tuyến, default gateway và giao thức định tuyến đang chạy. | Trạng thái: `PENDING` | Bằng chứng: `-`
- [ ] `P03.05` Khám phá láng giềng qua CDP/LLDP cùng bảng MAC và ARP để phục vụ dựng liên kết thực tế. | Trạng thái: `PENDING` | Bằng chứng: `-`
- [ ] `P03.06` Dựng và lưu trữ Device Inventory có trạng thái kết nối và mức độ tin cậy nhận diện. | Trạng thái: `PENDING` | Bằng chứng: `-`

### Phase 4 - Network Planning & Topology
- [ ] `P04.01` Xây dựng IP Planner và bộ tính toán Subnet cho Management, User, Server và WAN. | Trạng thái: `PENDING` | Bằng chứng: `-`
- [ ] `P04.02` Xây dựng VLAN Planner và phân bổ vai trò mạng Core, Distribution, Access. | Trạng thái: `PENDING` | Bằng chứng: `-`
- [ ] `P04.03` Dựng Physical Topology tách bạch ranh giới giữa liên kết suy luận và liên kết đã xác minh thực tế. | Trạng thái: `PENDING` | Bằng chứng: `-`
- [ ] `P04.04` Dựng Logical Topology gồm VLAN, Subnet, Gateway, DHCP, Routing, WAN, PPPoE và NAT. | Trạng thái: `PENDING` | Bằng chứng: `-`
- [ ] `P04.05` Xây dựng Dependency Graph quy định thứ tự triển khai và chặn lan truyền lỗi khi thiết bị tầng trên gặp sự cố. | Trạng thái: `PENDING` | Bằng chứng: `-`
- [ ] `P04.06` Tạo Network Blueprint chuẩn hóa để chuyển sang giai đoạn phê duyệt L1. | Trạng thái: `PENDING` | Bằng chứng: `-`

### Phase 5 - Configuration Engine
- [ ] `P05.01` Xây dựng hệ thống template cấu hình tách biệt theo hãng, model và phiên bản OS. | Trạng thái: `PENDING` | Bằng chứng: `-`
- [ ] `P05.02` Xây dựng trình sinh cấu hình vendor-specific rendering từ Network Blueprint. | Trạng thái: `PENDING` | Bằng chứng: `-`
- [ ] `P05.03` Xây dựng bộ tính Configuration Diff so sánh cấu hình hiện tại với cấu hình đích. | Trạng thái: `PENDING` | Bằng chứng: `-`
- [ ] `P05.04` Kiểm tra cú pháp và xung đột tham số trước khi đưa vào hàng đợi duyệt. | Trạng thái: `PENDING` | Bằng chứng: `-`
- [ ] `P05.05` Triển khai cơ chế Human-in-the-Loop L0-L3, ghi danh tính người duyệt và tự vô hiệu hóa nếu cấu hình đổi sau duyệt. | Trạng thái: `PENDING` | Bằng chứng: `-`
- [ ] `P05.06` Tích hợp quy trình sao lưu bắt buộc trước khi đẩy cấu hình và thực thi có kiểm soát. | Trạng thái: `PENDING` | Bằng chứng: `-`

### Phase 6 - Full Network Deployment
- [ ] `P06.01` Tích hợp workflow engine bền vững trạng thái qua các giai đoạn A đến F vào `docs/WORKFLOW_SPECIFICATION.md`. | Trạng thái: `PENDING` | Bằng chứng: `-`
- [ ] `P06.02` Triển khai workflow khởi tạo quản trị và cấu hình Core theo thứ tự phụ thuộc. | Trạng thái: `PENDING` | Bằng chứng: `-`
- [ ] `P06.03` Triển khai workflow Distribution và Access kèm kiểm tra SSH reachability từ máy điều khiển lẫn giữa các thiết bị. | Trạng thái: `PENDING` | Bằng chứng: `-`
- [ ] `P06.04` Triển khai workflow WAN và PPPoE Client gồm VLAN WAN, MTU/MRU, auth, default route, DNS và NAT. | Trạng thái: `PENDING` | Bằng chứng: `-`
- [ ] `P06.05` Triển khai workflow Firewall policy, Security Zones, DHCP Scope và Management hardening. | Trạng thái: `PENDING` | Bằng chứng: `-`
- [ ] `P06.06` Tích hợp điều khiển lab tự động qua GNS3 API và EVE-NG API cho kiểm thử trước production. | Trạng thái: `PENDING` | Bằng chứng: `-`
- [ ] `P06.07` Tích hợp Ansible runner và cầu nối MCP adapter với cơ chế dự phòng driver nội bộ. | Trạng thái: `PENDING` | Bằng chứng: `-`

### Phase 7 - Validation & Recovery
- [ ] `P07.01` Xây dựng bộ kiểm thử kết nối thực tế cho Console, SSH giữa các tầng mạng và khả năng thông mạng đích. | Trạng thái: `PENDING` | Bằng chứng: `-`
- [ ] `P07.02` Xây dựng bộ kiểm thử định tuyến, VLAN, Trunk và phát hiện trạng thái STP bất thường. | Trạng thái: `PENDING` | Bằng chứng: `-`
- [ ] `P07.03` Xây dựng bộ kiểm thử dịch vụ DHCP, phiên PPPoE, luồng NAT và truy cập Internet từ đúng phân mạng. | Trạng thái: `PENDING` | Bằng chứng: `-`
- [ ] `P07.04` Cài đặt cơ chế chuyển trạng thái `BLOCKED` khi tiêu chí nghiệm thu trọng yếu thất bại. | Trạng thái: `PENDING` | Bằng chứng: `-`
- [ ] `P07.05` Kiểm chứng tính toàn vẹn bản backup và xây dựng quy trình restore/rollback an toàn theo năng lực từng hãng. | Trạng thái: `PENDING` | Bằng chứng: `-`
- [ ] `P07.06` Xây dựng khả năng khôi phục workflow khi ứng dụng khởi động lại hoặc mất kết nối giữa chừng. | Trạng thái: `PENDING` | Bằng chứng: `-`

### Phase 8 - Documentation & Visualization
- [ ] `P08.01` Xây dựng giao diện React Flow hiển thị và hiệu chỉnh sơ đồ vật lý, sơ đồ logic. | Trạng thái: `PENDING` | Bằng chứng: `-`
- [ ] `P08.02` Xây dựng màn hình phê duyệt Deployment Approval L0-L3 kèm diff và pre-deployment checks. | Trạng thái: `PENDING` | Bằng chứng: `-`
- [ ] `P08.03` Xây dựng mô-đun quản lý IP Address Management, Device Inventory và lịch sử triển khai. | Trạng thái: `PENDING` | Bằng chứng: `-`
- [ ] `P08.04` Xây dựng trình xuất `Network_Port_Mapping.xlsx` đầy đủ thông tin hai đầu nối, VLAN, phương thức và độ tin cậy xác minh. | Trạng thái: `PENDING` | Bằng chứng: `-`
- [ ] `P08.05` Xây dựng trình xuất `Network_Deployment_Report.docx` tổng hợp thiết kế, nghiệm thu và bản backup kèm lọc bỏ bí mật. | Trạng thái: `PENDING` | Bằng chứng: `-`
- [ ] `P08.06` Hoàn thiện đóng gói ứng dụng desktop cho Windows và kiểm thử luồng sử dụng đầu cuối. | Trạng thái: `PENDING` | Bằng chứng: `-`

### Phase 9 - Learning & Optimization
- [ ] `P09.01` Xây dựng kho lưu trữ bốn nhóm tri thức Vendor, Troubleshooting, Deployment và Environment. | Trạng thái: `PENDING` | Bằng chứng: `-`
- [ ] `P09.02` Áp dụng cổng kiểm duyệt chỉ nâng cấp thành tri thức đã xác minh khi có bằng chứng model, firmware và test pass. | Trạng thái: `PENDING` | Bằng chứng: `-`
- [ ] `P09.03` Xây dựng Troubleshooting Memory gợi ý nguyên nhân từ lịch sử lỗi thực tế. | Trạng thái: `PENDING` | Bằng chứng: `-`
- [ ] `P09.04` Hoàn thiện Model Router hỗ trợ chuyển đổi linh hoạt giữa nhiều nhà cung cấp LLM. | Trạng thái: `PENDING` | Bằng chứng: `-`
- [ ] `P09.05` Xây dựng bộ đo chi phí, độ trễ và hiệu năng thực thi theo từng tác vụ. | Trạng thái: `PENDING` | Bằng chứng: `-`
- [ ] `P09.06` Thiết lập bộ kiểm thử hồi quy tự động liên tục trên kịch bản lab và dữ liệu thật. | Trạng thái: `PENDING` | Bằng chứng: `-`

---

## 4. Ma trận nghiệm thu thiết bị

| Hãng | Đợt | Model / OS đã kiểm chứng | UNIT_VERIFIED | OFFLINE_INTEGRATION_VERIFIED | PHYSICAL_DEVICE_VERIFIED | Ghi chú năng lực |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| Cisco | Đợt 1 | Chưa kiểm chứng | PENDING | PENDING | PENDING | Thiết bị chuẩn Core/Dist/Access |
| MikroTik | Đợt 1 | Chưa kiểm chứng | PENDING | PENDING | PENDING | Trọng tâm WAN và PPPoE Client |
| Fortinet | Đợt 1 | Chưa kiểm chứng | PENDING | PENDING | PENDING | Trọng tâm Firewall và NAT |
| TP-Link | Đợt 2 | Chưa kiểm chứng | PENDING | PENDING | PENDING | - |
| Juniper | Đợt 2 | Chưa kiểm chứng | PENDING | PENDING | PENDING | - |
| Huawei | Đợt 2 | Chưa kiểm chứng | PENDING | PENDING | PENDING | - |
| Ruijie | Đợt 2 | Chưa kiểm chứng | PENDING | PENDING | PENDING | - |
| Aruba | Đợt 2 | Chưa kiểm chứng | PENDING | PENDING | PENDING | - |
| Generic SDK | Mở rộng | Chưa kiểm chứng | PENDING | PENDING | PENDING | Chuẩn mở rộng hãng mới |

---

## 5. Checklist 14 nhóm kiểm thử bắt buộc toàn hệ thống

Mỗi lần nâng cấp phiên bản đều phải xác minh đầy đủ các nhóm bài kiểm thử dưới đây:

- [ ] `TEST.01` Unit test riêng cho từng driver hãng theo hợp đồng 12 phương thức.
- [ ] `TEST.02` Giả lập kết nối qua mock Serial và mock SSH.
- [ ] `TEST.03` Kịch bản đứt kết nối ngay giữa lúc đang thực thi cấu hình.
- [ ] `TEST.04` Kịch bản thiết bị treo hoặc không phản hồi lệnh.
- [ ] `TEST.05` Phát hiện và chặn cấu hình sai cú pháp hoặc sai tham số trước khi đẩy xuống thiết bị.
- [ ] `TEST.06` Kiểm thử quy trình sao lưu và khôi phục cấu hình.
- [ ] `TEST.07` Kiểm thử cơ chế rollback có kiểm soát trên nền tảng được hỗ trợ.
- [ ] `TEST.08` Triển khai tuần tự và song song có kiểm soát trên nhiều thiết bị cùng lúc.
- [ ] `TEST.09` Xử lý trường hợp người vận hành nhấn Reject tại cổng phê duyệt.
- [ ] `TEST.10` Vô hiệu hóa bản phê duyệt cũ và yêu cầu duyệt lại khi cấu hình thay đổi sau thời điểm duyệt.
- [ ] `TEST.11` Xử lý dữ liệu Port Mapping bị thiếu thông tin hoặc thiếu nguồn xác minh mà không tự suy diễn sai.
- [ ] `TEST.12` Kiểm tra rà soát log, session transcript và hồ sơ xuất ra để bảo đảm không lộ mật khẩu hay PPPoE credentials.
- [ ] `TEST.13` Khôi phục chính xác trạng thái workflow sau khi ứng dụng đóng đột ngột hoặc khởi động lại.
- [ ] `TEST.14` Xác nhận khi một thiết bị bị lỗi, các thiết bị phụ thuộc phía sau lập tức dừng và không tiếp tục nhận cấu hình.

---

## 6. Nhật ký nghiệm thu và cảnh báo kỹ thuật

### Nhật ký Commit và Bằng chứng

| Ngày | Mã hạng mục | Cấp nghiệm thu | Tóm tắt bằng chứng kiểm thử | Commit |
| :--- | :--- | :--- | :--- | :--- |
| 2026-12-06 | INIT.01 | - | Khởi tạo `.gitignore`, `README.md` và `docs/PROGRESS.md` theo đúng đề án NEA | Chờ push |

### Cảnh báo kỹ thuật và Blockers đang mở

- Chưa phát sinh blocker. Khi có phần cứng thật hoặc môi trường lab GNS3/EVE-NG được gắn vào kiểm thử, thông tin model và firmware cụ thể sẽ được cập nhật vào mục Ma trận nghiệm thu thiết bị.
