# Network Engineer Agent - Standalone

Kho lưu trữ chính thức tại [PHtai16/Network_agent](https://github.com/PHtai16/Network_agent).

Network Engineer Agent, viết tắt là NEA, là hệ thống tự động hóa kỹ thuật mạng đa hãng chạy độc lập trên Windows. Hệ thống kết nối trực tiếp với thiết bị thật và thiết bị lab thông qua Console, SSH và API để thực hiện trọn vẹn vòng đời kỹ thuật mạng: tiếp nhận yêu cầu, khảo sát hiện trạng, lập thiết kế và kế hoạch, chờ con người phê duyệt, triển khai cấu hình theo thứ tự phụ thuộc, kiểm thử nghiệm thu, xử lý sự cố và xuất bộ hồ sơ bàn giao hoàn chỉnh.

Sản phẩm phục vụ hai môi trường tách biệt về mức độ kiểm soát:
- **Lab**: Vận hành trên GNS3, EVE-NG, CML hoặc cụm thiết bị vật lý trong phòng thử nghiệm.
- **Production**: Vận hành trên hạ tầng mạng đang chạy thật, bắt buộc áp dụng kiểm soát thay đổi, sao lưu và phê duyệt qua nhiều cấp.

---

## 1. Phạm vi thiết bị và lộ trình triển khai theo đợt

NEA không tuyên bố hỗ trợ toàn bộ một hãng chỉ vì mở được phiên SSH. Mọi khả năng đều phải kiểm chứng theo từng model, firmware, hệ điều hành và tính năng cụ thể.

| Hãng | Phạm vi thiết bị mục tiêu | Đợt triển khai | Trọng tâm kiểm chứng |
| :--- | :--- | :--- | :--- |
| Cisco | Router, Switch, L3 Switch | Đợt 1 | Thiết bị chuẩn cho Core, Distribution và Access |
| MikroTik | RouterOS, Router | Đợt 1 | Giao thức WAN và quy trình PPPoE Client |
| Fortinet | FortiGate, Firewall | Đợt 1 | Chính sách bảo mật, vùng mạng và NAT |
| TP-Link | Switch, Router | Đợt 2 | Quản trị VLAN, port và cấu hình cơ bản |
| Juniper | Router, Switch | Đợt 2 | Cấu hình định tuyến và cơ chế commit |
| Huawei | Router, Switch | Đợt 2 | CLI VRP, VLAN và định tuyến |
| Ruijie | Switch, Router | Đợt 2 | Phân tầng Access, Distribution và LLDP |
| Aruba | Switch, Wireless | Đợt 2 | Cấu hình Switch và hạ tầng không dây |
| Hãng khác | Mở rộng qua plugin | Sau Đợt 2 | Tích hợp thông qua Generic Driver SDK |

Chiến lược phát triển đi theo hai đợt rõ ràng. Đợt 1 tập trung hoàn thiện phần lõi điều phối cùng ba hãng đầu tiên là Cisco, MikroTik và Fortinet để kiểm chứng ba nhóm năng lực kỹ thuật khác nhau: chuyển mạch phân tầng, kết nối WAN PPPoE và tường lửa NAT. Khi Driver SDK và workflow engine chạy ổn định, Đợt 2 mới mở rộng sang năm hãng còn lại.

---

## 2. Kiến trúc 8 lớp và công nghệ lựa chọn

Hệ thống được chia thành 8 lớp tách rời nhau để có thể thay đổi mô hình AI, thay đổi phương thức kết nối hoặc bổ sung driver hãng mới mà không làm gãy phần lõi điều phối.

```text
+-------------------------------------------------------------------+
| 1. AI Orchestrator                                                |
|    LLM Model Router · Planning · Reasoning · Task Delegation      |
+-------------------------------------------------------------------+
| 2. Domain Engines                                                 |
|    Discovery · Planning · Topology · Deployment                   |
|    Validation · Recovery · Documentation · Learning               |
+-------------------------------------------------------------------+
| 3. Policy & Human Approval Layer                                  |
|    Approval L0-L3 · RBAC · Audit Log · Backup Gate · Rollback     |
+-------------------------------------------------------------------+
| 4. Device Driver Registry & Vendor Drivers                        |
|    Device Profile · Vendor Drivers · Generic Driver SDK           |
+-------------------------------------------------------------------+
| 5. Execution & Integration Layer                                  |
|    Console Serial · SSH/Telnet · NETCONF/RESTCONF/API · Ansible   |
+-------------------------------------------------------------------+
| 6. Lab & Automation Bridges                                       |
|    GNS3 API · EVE-NG API · pyATS/Genie · MCP Adapters             |
+-------------------------------------------------------------------+
| 7. Persistence & Security Vault                                   |
|    SQLite/PostgreSQL · Encrypted Credential Vault · Knowledge DB  |
+-------------------------------------------------------------------+
| 8. Physical & Virtual Network                                     |
|    Cisco · MikroTik · Fortinet · TP-Link · Juniper · Huawei ...   |
+-------------------------------------------------------------------+
```

### Lựa chọn công nghệ nền tảng

| Thành phần | Công nghệ đề xuất | Vai trò trong hệ thống |
| :--- | :--- | :--- |
| Backend | Python + FastAPI | API nội bộ, workflow engine và điều phối tác vụ |
| Frontend | React + TypeScript | Giao diện quản lý, phê duyệt và giám sát trạng thái |
| Desktop | Tauri hoặc ứng dụng web cục bộ | Đóng gói và vận hành độc lập trên Windows |
| Database | SQLite trước, PostgreSQL khi mở rộng | Lưu inventory, job, lịch sử phiên và audit |
| AI | Model Adapter đa nhà cung cấp | Tách biệt logic hệ thống khỏi một mô hình LLM cố định |
| Console | pySerial | Dò cổng COM, baud rate và giao tiếp Serial/USB |
| SSH | Scrapli / Netmiko | Kết nối CLI ổn định, thu thập output và đẩy cấu hình |
| Automation | Ansible | Thực thi playbook đa hãng qua SSH và HTTPS |
| Network Abstraction | NAPALM | Chỉ dùng cho nền tảng được hỗ trợ chính thức |
| Cisco Testing | pyATS / Genie | Phân tích cấu trúc output và kiểm thử trạng thái Cisco |
| Lab Integration | GNS3 API / EVE-NG API | Tự động hóa lab, node và đường nối trước khi ra thiết bị thật |
| Visualization | React Flow | Hiển thị và chỉnh sửa sơ đồ vật lý, logic |
| Documentation | python-docx / openpyxl | Xuất báo cáo Word và bảng Port Mapping Excel |

NAPALM không được chọn làm lớp bắt buộc cho mọi thiết bị vì danh sách driver chính thức của NAPALM không bao phủ đủ cả tám hãng mục tiêu. Các dòng MikroTik, Fortinet, Huawei, Ruijie, Aruba và TP-Link dùng adapter riêng qua API hoặc CLI tương ứng với từng model và firmware.

### Hợp đồng 12 phương thức chuẩn của Device Driver

Mỗi driver hãng triển khai cùng một giao diện thống nhất và phải khai báo minh bạch tính năng nào được hỗ trợ, tính năng nào không hỗ trợ và tính năng nào chưa kiểm thử:

1. `identify_device`: nhận diện hãng, model, hệ điều hành và phiên bản firmware.
2. `connect`: thiết lập phiên giao tiếp qua Console, SSH hoặc API.
3. `collect_facts`: thu thập thông tin phần cứng, serial, uptime và tài nguyên.
4. `discover_interfaces`: đọc danh sách cổng, tốc độ, trạng thái và mô tả.
5. `discover_neighbors`: thu thập láng giềng qua CDP hoặc LLDP nếu thiết bị hỗ trợ.
6. `get_running_config`: trích xuất cấu hình đang chạy hiện tại.
7. `generate_config`: dựng cấu hình đích theo tham số thiết kế và profile thiết bị.
8. `validate_config`: kiểm tra cú pháp và ràng buộc trước khi đẩy xuống thiết bị.
9. `apply_config`: thực thi thay đổi cấu hình qua kênh được cấp phép.
10. `verify_state`: kiểm chứng trạng thái vận hành thực tế sau cấu hình.
11. `backup_config`: sao lưu cấu hình trước và sau triển khai.
12. `restore_config`: khôi phục cấu hình khi nền tảng có cơ chế hỗ trợ an toàn.

---

## 3. Cấu trúc thư mục dự án

NEA áp dụng kiến trúc Modular Monolith ngay từ đầu thay vì tách sớm thành microservices. Ở bước khởi tạo kho mã nguồn hiện tại, thư mục dự án chỉ chứa `README.md`, `docs/PROGRESS.md` và `.gitignore`. Các thư mục mã nguồn bên dưới sẽ được tạo dần khi bước vào đúng Phase triển khai tương ứng, tuyệt đối không tạo sẵn hàng loạt thư mục rỗng.

```text
Agent_Network/
├── .gitignore
├── README.md
├── apps/
│   ├── desktop/                 # Giao diện người dùng React + TypeScript và shell Tauri trên Windows
│   └── api/                     # FastAPI server, HTTP endpoints, WebSocket/SSE cập nhật trạng thái
├── core/
│   ├── orchestrator/            # Bộ điều phối vòng đời dự án mạng và phân công tác vụ
│   ├── workflow/                # Workflow engine bền vững trạng thái qua các giai đoạn A-F
│   ├── approval/                # Hàng đợi phê duyệt L0-L3, lưu vết duyệt và vô hiệu hóa bản cũ
│   ├── policy/                  # Chính sách kiểm soát quyền hạn, phạm vi lệnh và chế độ Lab/Prod
│   └── event_bus/               # Kênh truyền sự kiện nội bộ giữa engine, audit và giao diện
├── network/
│   ├── discovery/               # Khảo sát thiết bị, thu thập fact, interface, VLAN, MAC, ARP, route
│   ├── inventory/               # Quản lý Device Inventory, hồ sơ thiết bị và trạng thái kết nối
│   ├── topology/                # Dựng và đối soát sơ đồ vật lý và logic, tách dự kiến với thực tế
│   ├── planning/                # Tính toán IP, subnet, VLAN, dependency graph và Network Blueprint
│   ├── configuration/           # Render template cấu hình theo hãng, tạo diff và kiểm tra cú pháp
│   ├── deployment/              # Thực thi triển khai theo thứ tự phụ thuộc Core -> Dist -> Access
│   ├── validation/              # Kiểm thử kết quả thực tế: SSH, VLAN, STP, route, DHCP, PPPoE, NAT
│   └── recovery/                # Xử lý lỗi, kiểm tra kết nối out-of-band và rollback có kiểm soát
├── drivers/
│   ├── base/                    # Giao diện driver chuẩn 12 phương thức, Device Profile và Generic SDK
│   ├── cisco/                   # Driver Cisco Router, Switch và L3 Switch
│   ├── mikrotik/                # Driver MikroTik RouterOS và kiểm chứng PPPoE Client
│   ├── fortinet/                # Driver Fortinet FortiGate, policy và NAT
│   ├── tplink/                  # Driver TP-Link Switch và Router
│   ├── juniper/                 # Driver Juniper Router và Switch
│   ├── huawei/                  # Driver Huawei Router và Switch
│   ├── ruijie/                  # Driver Ruijie Switch và Router
│   └── aruba/                   # Driver Aruba Switch và Wireless
├── transports/
│   ├── serial/                  # Dò COM port Windows, nhận diện baud rate và giao tiếp pySerial
│   ├── ssh/                     # Kênh SSH dựa trên Scrapli và Netmiko, quản lý reconnect
│   ├── telnet/                  # Kênh Telnet dự phòng cho thiết bị lab hoặc thiết bị cũ
│   ├── netconf/                 # Giao tiếp NETCONF chuẩn XML/YANG
│   ├── restconf/                # Giao tiếp RESTCONF qua HTTPS
│   └── vendor_api/              # Kênh gọi HTTP API riêng của từng hãng như FortiOS hoặc RouterOS API
├── integrations/
│   ├── mcp/                     # Adapter kết nối MCP server, luôn có đường dự phòng về driver nội bộ
│   ├── ansible/                 # Cầu nối chạy Ansible playbook đa hãng
│   ├── gns3/                    # Tích hợp GNS3 API quản lý project, node và topology lab
│   ├── eve_ng/                  # Tích hợp EVE-NG API phục vụ giả lập đa hãng
│   └── monitoring/              # Thu thập log, trạng thái phiên và cảnh báo sức khỏe kết nối
├── ai/
│   ├── model_router/            # Lớp trừu tượng chọn và điều tuyến giữa nhiều LLM khác nhau
│   ├── planning_agent/          # Agent phân tích yêu cầu và đề xuất phương án thiết kế mạng
│   ├── troubleshooting_agent/   # Agent đọc transcript lỗi và gợi ý phương án chẩn đoán
│   └── knowledge/               # Learning Engine quản lý 4 kho kiến thức có kiểm chứng
├── documentation/
│   ├── topology/                # Kết xuất sơ đồ vật lý và sơ đồ logic
│   ├── port_mapping/            # Trích xuất và kiểm tra nguồn xác minh cho bảng nối cổng
│   ├── reports/                 # Sinh báo cáo Network_Deployment_Report.docx và phụ lục
│   └── exports/                 # Đóng gói Device Inventory, backup trước-sau và log bàn giao
├── security/
│   ├── credentials/             # Kho bí mật mã hóa cho SSH, enable secret và PPPoE credentials
│   ├── audit/                   # Nhật ký bất biến cho từng lệnh thực thi và quyết định phê duyệt
│   └── access_control/          # Kiểm soát phân quyền thao tác giữa môi trường Lab và Production
├── database/                    # Schema SQLite/PostgreSQL, migration và lớp truy xuất dữ liệu bền vững
├── tests/
│   ├── unit/                    # Kiểm thử đơn vị cho driver, parser, subnet calculator và policy
│   ├── integration/             # Kiểm thử tích hợp workflow, approval, vault và database
│   ├── simulation/              # Kiểm thử giả lập trên GNS3 và EVE-NG
│   └── physical_device/         # Kịch bản nghiệm thu trực tiếp trên phần cứng thật
└── docs/
    ├── ARCHITECTURE.md          # Tài liệu kiến trúc chi tiết và luồng dữ liệu giữa 8 lớp
    ├── DEVICE_SUPPORT_MATRIX.md # Ma trận hỗ trợ model, firmware và tính năng đã kiểm chứng
    ├── WORKFLOW_SPECIFICATION.md# Đặc tả máy trạng thái 6 giai đoạn A-F và xử lý sự cố
    ├── SECURITY_POLICY.md       # Quy định bảo mật credential, redaction và quy tắc phê duyệt
    └── PROGRESS.md              # Bảng theo dõi tiến độ, cấp nghiệm thu và nhật ký commit
```

### Bảng phân định trách nhiệm các thư mục gốc

| Thư mục gốc | Vai trò chính | Giới hạn ranh giới | Phase khởi tạo |
| :--- | :--- | :--- | :--- |
| `apps/` | Giao diện desktop/web và API server | Chỉ tiếp nhận lệnh người dùng và hiển thị dữ liệu, không tự chạy logic mạng | Phase 0, Phase 8 |
| `core/` | Điều phối vòng đời, workflow engine, approval và policy | Độc lập hoàn toàn với UI và driver từng hãng cụ thể | Phase 0, Phase 5 |
| `network/` | Toàn bộ nghiệp vụ khảo sát, quy hoạch, cấu hình và kiểm thử mạng | Thực thi qua hợp đồng driver và transport, không gọi thẳng thư viện UI | Phase 3 đến Phase 7 |
| `drivers/` | Đặc tả năng lực và chuyển đổi lệnh cho từng hãng thiết bị | Không tự giữ trạng thái workflow toàn cục hay quyền duyệt thay đổi | Phase 0, Phase 2 |
| `transports/` | Giao thức truyền tải thô như Serial COM, SSH, Telnet và API | Chỉ xử lý kết nối, đọc ghi luồng dữ liệu và transcript | Phase 1 |
| `integrations/` | Kết nối công cụ ngoài như GNS3, EVE-NG, Ansible và MCP | Hệ thống vẫn hoạt động được nếu một tích hợp ngoài ngưng chạy | Phase 1, Phase 6 |
| `ai/` | Kết nối đa mô hình LLM và kho tri thức đã kiểm chứng | Chỉ đề xuất và phân tích, không tự ý đẩy lệnh xuống thiết bị | Phase 0, Phase 9 |
| `documentation/` | Tạo hồ sơ Word, Excel, topology export và lưu trữ backup | Tuyệt đối lọc bỏ thông tin nhạy cảm trước khi xuất tập tin | Phase 8 |
| `security/` | Mã hóa credential vault, nhật ký audit và kiểm tra phân quyền | Mọi bí mật đều phải đi qua lớp này và không rò rỉ ra log | Phase 0 |
| `database/` | Quản lý schema, migration và lưu trữ bền vững | Cho phép khôi phục trạng thái workflow sau khi khởi động lại | Phase 0 |
| `tests/` | Tập hợp kiểm thử từ đơn vị đến lab giả lập và thiết bị thật | Tách rõ mock offline với bài test vật lý thật | Mọi Phase |
| `docs/` | Hệ thống tài liệu đặc tả chuẩn và báo cáo tiến độ | Luôn đồng bộ với trạng thái mã nguồn và kết quả kiểm thử thực tế | Khởi tạo từ đầu |

---

## 4. Quy trình triển khai 6 giai đoạn và Human-in-the-Loop

Workflow engine điều khiển quy trình qua 6 giai đoạn có trạng thái bền vững thay vì để LLM tự đoán bước kế tiếp từ hội thoại.

| Giai đoạn | Tên giai đoạn | Đầu ra và điều kiện chuyển bước |
| :--- | :--- | :--- |
| A | Khảo sát thiết bị | Dò cổng COM, nhận diện model/firmware, thu thập cấu hình và dựng Device Inventory; nếu độ tin cậy nhận diện thấp phải dừng chờ người dùng xác nhận |
| B | Lập kế hoạch và vẽ topology | Tách riêng Physical Topology, Logical Topology và Network Blueprint; phân biệt rõ liên kết đã xác minh với liên kết suy luận |
| C | Khởi tạo quản trị thiết bị | Cấu hình theo thứ tự phụ thuộc Core rồi mới tới Distribution và Access; xác minh khả năng SSH từ máy điều khiển lẫn giữa các tầng thiết bị |
| D | Cấu hình hệ thống mạng | Tách thành từng workflow độc lập cho Core, Distribution, Access, WAN PPPoE Client, Firewall/NAT, DHCP, Management và Network Services; mật khẩu PPPoE chỉ nằm trong vault bảo mật |
| E | Kiểm thử và nghiệm thu | Xác minh thực tế Console, SSH, VLAN, Trunk, STP, Routing, DHCP, PPPoE, NAT, Internet và Port Mapping; nếu tiêu chí trọng yếu lỗi phải chuyển ngay về trạng thái `BLOCKED` |
| F | Backup và xuất hồ sơ | Bàn giao `Network_Deployment_Report.docx`, `Network_Port_Mapping.xlsx`, sơ đồ vật lý/logic, Device Inventory, bản sao lưu trước-sau và audit log |

### Bốn mức phê duyệt bắt buộc L0 đến L3

| Mức | Phạm vi hoạt động | Yêu cầu phê duyệt |
| :--- | :--- | :--- |
| L0 | Đọc thông tin, khảo sát và thu thập trạng thái | Không cần phê duyệt |
| L1 | Lập kế hoạch thiết kế và tạo cấu hình nháp | Duyệt kế hoạch trước khi chuyển giai đoạn |
| L2 | Thay đổi cấu hình cục bộ trên thiết bị | Duyệt trước từng nhóm thay đổi |
| L3 | Thay đổi ảnh hưởng WAN, routing hoặc firewall | Xác nhận riêng từng thay đổi kèm kiểm tra trước triển khai |

Mọi lần phê duyệt đều ghi nhận danh tính người duyệt, nội dung cấu hình đã duyệt, mã phiên bản và thời điểm xác nhận. Nếu cấu hình bị sửa sau khi đã duyệt, bản duyệt cũ lập tức mất hiệu lực và hệ thống buộc phải sinh bản diff mới để duyệt lại.

---

## 5. Learning Engine và 7 nguyên tắc kiến trúc bất biến

Learning Engine lưu trữ bốn loại tri thức gồm Vendor Knowledge, Troubleshooting Knowledge, Deployment Knowledge và Environment Knowledge. Mọi kinh nghiệm chỉ được nâng thành tri thức chính thức khi kèm đầy đủ bằng chứng model, firmware, lỗi gốc, lệnh đã xác minh và kết quả kiểm thử đạt chuẩn. Một lần chạy thành công trên một model cụ thể không bao giờ được tự động suy rộng ra toàn bộ thiết bị cùng hãng.

Toàn bộ mã nguồn NEA phải tuân thủ bảy ràng buộc kiến trúc sau:
1. Không phụ thuộc vào một mô hình AI duy nhất; logic điều phối và kiểm chứng nằm trong mã nguồn phần mềm.
2. Không phụ thuộc vào một MCP duy nhất; khi MCP gặp sự cố, hệ thống chuyển sang dùng driver nội bộ.
3. Không cho phép LLM tự do thực thi lệnh; mọi thao tác ghi cấu hình đều đi qua Execution Engine, lớp chính sách và phê duyệt con người.
4. Khôi phục được trạng thái công việc khi mất điện, đóng ứng dụng hoặc đứt phiên SSH và xác định chính xác thiết bị nào đã cấu hình xong.
5. Không rollback mù quáng; hệ thống kiểm tra năng lực khôi phục của từng nền tảng, đường truy cập out-of-band và đánh giá phạm vi tác động trước khi hoàn tác.
6. Hoạt động được ở chế độ offline cho inventory, topology, dựng cấu hình nháp, kiểm tra cú pháp và tra cứu knowledge base cục bộ.
7. Bảo vệ tuyệt đối bí mật hệ thống; mã hóa credential vault và lọc sạch mật khẩu, secret, PPPoE credentials khỏi mọi log, transcript và hồ sơ xuất ra.

---

## 6. Tiêu chuẩn nghiệm thu 3 cấp và theo dõi tiến độ

Một phase hoặc tính năng không được coi là hoàn tất hoàn chỉnh chỉ nhờ unit test chạy xanh. NEA áp dụng ba cấp nghiệm thu tăng dần:

- `UNIT_VERIFIED`: Module chạy đúng qua kiểm thử đơn vị với dữ liệu giả lập và mock Serial/SSH.
- `OFFLINE_INTEGRATION_VERIFIED`: Các module phối hợp trơn tru trên môi trường lab GNS3 hoặc EVE-NG và vượt qua bộ kịch bản sự cố.
- `PHYSICAL_DEVICE_VERIFIED`: Đã triển khai và xác minh thành công trên thiết bị phần cứng thật đúng model và firmware khai báo.

Tiến độ chi tiết từng hạng mục từ Phase 0 đến Phase 9, ma trận thiết bị và nhật ký bằng chứng được cập nhật liên tục tại [docs/PROGRESS.md](docs/PROGRESS.md).
