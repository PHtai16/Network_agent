# Network Engineer Agent - Standalone

Kho lưu trữ chính thức tại [PHtai16/Network_agent](https://github.com/PHtai16/Network_agent).

Network Engineer Agent, viết tắt là NEA, là nền tảng tự động hóa kỹ thuật mạng đa hãng chạy độc lập theo mô hình Local-First trên Windows. Hệ thống kết nối trực tiếp tới thiết bị thật và thiết bị lab qua Console Serial, SSH, NETCONF, RESTCONF và Vendor API để thực hiện trọn vẹn vòng đời kỹ thuật mạng: tiếp nhận yêu cầu, khảo sát đa tầng, lập thiết kế, đối soát hiện trạng thực tế, xin phê duyệt con người, triển khai theo thứ tự phụ thuộc, kiểm thử nghiệm thu, xử lý sự cố dựa trên bằng chứng và xuất bộ hồ sơ bàn giao hoàn chỉnh.

NEA hỗ trợ giao diện AI kép chuẩn `BOTH`:
- **Native AI Chat**: Giao diện chat tích hợp sẵn trong ứng dụng Desktop/Web, gắn ngữ cảnh từng Network Project và gọi trực tiếp Application Services của Core Engine.
- **External Integration Gateway**: Cung cấp `MCP Server`, `REST API`, `WebSocket` và `Python SDK` để Antigravity, Claude Code, Codex, AI-Village và các hệ thống bên ngoài dùng chung một Core Engine duy nhất.

Hệ thống tách biệt mức độ kiểm soát cho hai môi trường:
- **Lab**: Vận hành trên GNS3, EVE-NG, CML hoặc cụm thiết bị thử nghiệm.
- **Production**: Vận hành trên hạ tầng mạng đang chạy thật với kiểm soát thay đổi, sao lưu bắt buộc và phê duyệt nhiều cấp L0-L3.

---

## 1. Phạm vi thiết bị và lộ trình theo đợt

NEA không tuyên bố hỗ trợ toàn bộ một hãng chỉ vì mở được phiên SSH. Mọi năng lực đều phải khai báo và kiểm chứng theo từng model, firmware, hệ điều hành và tính năng thực tế.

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

Đợt 1 tập trung hoàn thiện phần lõi cùng Cisco, MikroTik và Fortinet nhằm kiểm chứng ba nhóm nghiệp vụ hoàn toàn khác nhau: chuyển mạch phân tầng, kết nối WAN PPPoE và tường lửa NAT. Khi Driver SDK, Policy Engine và hai Skill khởi đầu chạy ổn định, Đợt 2 mới mở rộng sang năm hãng còn lại.

---

## 2. Kiến trúc 5 tầng chuẩn và Phân tách trách nhiệm

NEA sử dụng kiến trúc **Modular Monolith 5 tầng** làm chuẩn duy nhất trên toàn bộ tài liệu và mã nguồn. Mọi giao diện từ GUI, Native AI Chat, MCP Server, REST API, WebSocket đến Python SDK đều đi qua cùng một tầng Application Services của Core Engine.

```text
+-----------------------------------------------------------------------+
| Layer 1: User Interface                                               |
|   Desktop App (Windows) · Native AI Chat · Skill Management UI        |
|   Project Dashboard · Device Manager · Topology Designer              |
|   Configuration Review · Approval & Deployment Center · Validation    |
+-----------------------------------------------------------------------+
| Layer 2: External Integration Gateway                                 |
|   MCP Server · REST API (/api/v1/*) · WebSocket · Python SDK          |
|   Auth & Authorization · Request Validation · Rate Limit · Audit      |
+-----------------------------------------------------------------------+
| Layer 3: Application Core & Skill Layer                               |
|   Application Services · Skill Registry · Skill Runner                |
|   Core Skills: incident-investigation · network-deployment            |
|   Engines: Project · Requirement · Discovery · Adaptive Investigation |
|            Planner · Topology · Reconciliation · Configuration        |
|            Workflow · Policy L0-L3 · Deployment · Validation          |
|            Recovery · Documentation · Learning & Knowledge            |
+-----------------------------------------------------------------------+
| Layer 4: Network Infrastructure & External Bridges                    |
|   Transports (Serial/SSH/NETCONF/RESTCONF/Vendor API) · Session Mgr   |
|   Device Driver Registry · Device Capability Registry                 |
|   External Bridges: MCP Client Adapter · GNS3 · EVE-NG · Ansible      |
+-----------------------------------------------------------------------+
| Layer 5: Data & Security                                              |
|   SQLite (28+ tables) · Encrypted Credential Vault (Windows)          |
|   Config Backup Storage · Project Files · Knowledge DB · Audit Log    |
+-----------------------------------------------------------------------+
```

### Tách bạch 6 lớp trách nhiệm thực thi mạng

Để tránh Device Driver phình to và trộn lẫn logic thiết kế với thực thi phần cứng, hệ thống tách rõ sáu vai trò:

| Thành phần | Trách nhiệm duy nhất | Ranh giới nghiêm ngặt |
| :--- | :--- | :--- |
| Transport | Mở kênh, đọc ghi luồng dữ liệu qua Serial, SSH, NETCONF, RESTCONF, API | Không phân tích nghiệp vụ thiết bị hay sinh cấu hình |
| Device Driver | Nhận diện thiết bị, chuẩn hóa dữ liệu thu thập và cung cấp thao tác thiết bị hỗ trợ | Không tự sinh cấu hình thiết kế từ Blueprint và không tự ghi vượt Policy |
| Configuration Engine | Render template theo vendor/model/firmware, kiểm tra cú pháp, tính diff và kiểm tra Blueprint | Không trực tiếp kết nối thiết bị để đẩy lệnh |
| Policy & Approval Engine | Xác minh quyền L0-L3, kiểm tra điều kiện an toàn, gắn approval với exact diff và khóa token khi diff đổi | Không thể bị bypass bởi GUI, AI Chat hay MCP Client |
| Deployment Engine | Lập thứ tự triển khai theo dependency, sao lưu trước thay đổi, thực thi qua kênh được duyệt | Mọi lệnh ghi phải đi qua Configuration Engine và Policy Engine |
| Validation Engine | Kiểm chứng trạng thái thực tế sau triển khai theo từng yêu cầu và lưu bằng chứng | Không coi lệnh CLI không báo lỗi là đã triển khai thành công |

### Phân biệt MCP Server và MCP Client Adapter

- **MCP Server** nằm ở Layer 2, cung cấp bộ tool chuẩn hóa của NEA để Antigravity, Claude Code, Codex, AI-Village và các MCP Client tương thích gọi vào Application Services dưới sự kiểm soát của Policy Engine.
- **MCP Client Adapter** nằm ở Layer 4, chỉ dùng khi NEA đóng vai trò client cần kết nối tới một MCP Server bên ngoài và luôn có đường dự phòng về driver nội bộ.

### Công nghệ đề xuất

| Thành phần | Công nghệ định hướng | Lý do lựa chọn |
| :--- | :--- | :--- |
| Backend | Python + FastAPI + Pydantic | Chuẩn hóa schema, OpenAPI và chạy cùng Application Services |
| Frontend | React + TypeScript + Vite + React Flow | Giao diện tác vụ mạng, Topology Editor và theo dõi luồng duyệt trực quan |
| Desktop Runtime | Tauri hoặc Local Web App | Đóng gói nhẹ trên Windows, đánh giá dựa trên tích hợp COM/USB và bảo mật |
| Database | SQLite + Alembic | Lưu cục bộ bền vững trạng thái workflow và project, sẵn sàng mở rộng lên PostgreSQL |
| Console & SSH | pySerial + Scrapli / Netmiko | Quản lý độc quyền cổng COM Windows và giao tiếp CLI đa hãng ổn định |
| Lab & Automation | GNS3 API, EVE-NG API, Ansible, pyATS/Genie | Kiểm thử lab tự động và tái sử dụng playbook theo phạm vi hỗ trợ |
| Hồ sơ bàn giao | python-docx + openpyxl + bộ xuất PDF/SVG | Xuất báo cáo thiết kế, nghiệm thu và Port Mapping Excel sạch bí mật |

---

## 3. Hệ thống Skill, Điều tra thích ứng và Khám phá đa tầng

NEA tổ chức năng lực nghiệp vụ thông qua **Skill Registry** và **Skill Runner**. Skill không phải một agent độc lập bắt buộc mà là một quy trình nghiệp vụ có cấu trúc kèm manifest chuẩn gồm phiên bản, điều kiện kích hoạt, quyền hạn, cổng duyệt và tiêu chí nghiệm thu. Hai Skill khởi đầu được ưu tiên kiểm chứng end-to-end sớm gồm:

1. **`incident-investigation`**: Điều tra và chẩn đoán sự cố mạng theo chế độ mặc định chỉ đọc `read_only`, vận hành qua **Adaptive Investigation Engine** gồm 10 giai đoạn từ tiếp nhận triệu chứng, lập giả thuyết, chọn phép kiểm tra tiếp theo dựa trên bằng chứng cho đến xác định nguyên nhân gốc và đề xuất sửa chữa có duyệt.
2. **`network-deployment`**: Thiết kế, đối soát hiện trạng và triển khai mạng công trình qua 12 giai đoạn theo mô hình `Plan -> Reconcile -> Deploy`, tích hợp sẵn **Expected-vs-Discovered Reconciliation** để phát hiện sai lệch thực tế như lệch cổng uplink, khác model hoặc thiếu IP quản trị trước khi đẩy cấu hình, kèm **Network Service Profiles** chuyên biệt cho các bài toán như hệ thống Camera và NVR.

### Khám phá nhiều tầng và 3 trạng thái thiết bị

Khi cắm Console vào thiết bị lõi để dò toàn mạng, Multi-hop Discovery tách biệt rõ ba mức trạng thái thiết bị:
- `Discovered`: Đã nhận diện sự tồn tại qua CDP, LLDP, bảng MAC hoặc ARP nhưng chưa chắc truy cập được quản trị.
- `Reachable`: Đã xác minh đường kết nối tới cổng hoặc IP quản trị qua giao thức phù hợp.
- `Authenticated`: Đã đăng nhập xác thực thành công với quyền được cấp phép.

Quá trình khảo sát đa tầng được giới hạn bởi `Discovery Depth Limit`, `Device Deduplication`, `Network Scope`, `Connection Budget`, `Credential Profile` và `Discovery Evidence` để tránh tràn kết nối hay suy diễn sai.

---

## 4. Cấu trúc thư mục dự án

NEA áp dụng kiến trúc Modular Monolith. Ở giai đoạn khởi tạo tài liệu nền hiện tại, kho mã nguồn chỉ lưu tệp cấu hình Git và các tài liệu đặc tả; các thư mục mã nguồn bên dưới sẽ được tạo dần đúng theo Phase triển khai tương ứng, tuyệt đối không tạo sẵn hàng loạt thư mục rỗng.

```text
Agent_Network/
├── .gitignore
├── README.md
├── apps/
│   ├── desktop/                 # Giao diện người dùng React + TypeScript và Desktop Runtime trên Windows
│   ├── api/                     # FastAPI REST API (/api/v1/*), WebSocket và lớp xác thực gateway
│   └── mcp_server/              # MCP Server chính thức cung cấp tool NEA cho AI Client bên ngoài
├── sdk/
│   └── python/                  # Python SDK gọi thống nhất Application Services và API của NEA
├── core/
│   ├── application_services/    # Điểm vào duy nhất phục vụ GUI, Native AI, MCP, REST và SDK
│   ├── skills/                  # Skill Registry, Skill Manifest validator và Skill Runner
│   ├── orchestrator/            # Điều phối vòng đời dự án và chọn luồng thực thi phù hợp
│   ├── workflow/                # Máy trạng thái bền vững 8 trạng thái và khôi phục sau restart
│   ├── approval/                # Hàng đợi phê duyệt L0-L3, gắn exact diff và vô hiệu hóa token cũ
│   ├── policy/                  # Chính sách kiểm soát quyền hạn, phạm vi lệnh và chế độ Lab/Prod
│   └── event_bus/               # Kênh sự kiện thời gian thực cho WebSocket và audit log
├── network/
│   ├── requirements/            # Requirement Importer, phát hiện mâu thuẫn và thông tin thiếu
│   ├── discovery/               # Multi-hop Discovery tách biệt Discovered/Reachable/Authenticated
│   ├── investigation/           # Adaptive Investigation Engine lập và kiểm chứng giả thuyết sự cố
│   ├── inventory/               # Device Inventory, trạng thái kết nối và mức tin cậy nhận diện
│   ├── topology/                # Expected, Discovered và Verified Topology cùng bảng Port Mapping
│   ├── reconciliation/          # Đối soát Expected-vs-Discovered phát hiện sai lệch thực địa
│   ├── planning/                # IPAM, VLAN Planner, Firewall Policy, WAN/PPPoE và Service Profiles
│   ├── configuration/           # Template theo vendor/firmware, renderer, diff và kiểm tra Blueprint
│   ├── deployment/              # Thực thi triển khai theo Dependency Graph và kiểm soát lỗi tầng trên
│   ├── validation/              # Kiểm thử hậu triển khai 6 nhóm và lưu bằng chứng PASS/FAIL/BLOCKED
│   └── recovery/                # Đánh giá khả năng rollback, backup checkpoint và hướng dẫn khôi phục
├── drivers/
│   ├── base/                    # Hợp đồng Driver sạch, Capability Registry và Generic Driver SDK
│   ├── cisco/                   # Đợt 1: Cisco Router, Switch và L3 Switch
│   ├── mikrotik/                # Đợt 1: MikroTik RouterOS, WAN và PPPoE Client
│   ├── fortinet/                # Đợt 1: Fortinet FortiGate, Security Zone, Policy và NAT
│   └── ...                      # Đợt 2: TP-Link, Juniper, Huawei, Ruijie, Aruba khi có điều kiện test
├── transports/
│   ├── serial/                  # Dò cổng COM Windows, phát hiện xung đột PuTTY/Tera Term, pySerial
│   ├── ssh/                     # Kênh SSH Scrapli/Netmiko và quản lý phiên độc quyền
│   ├── netconf/                 # Giao tiếp NETCONF chuẩn XML/YANG
│   ├── restconf/                # Giao tiếp RESTCONF qua HTTPS
│   ├── vendor_api/              # Kênh HTTP API riêng của từng hãng như FortiOS hoặc RouterOS API
│   └── session_manager/         # Quản lý timeout, retry, session lock và transcript redaction
├── integrations/
│   ├── mcp_client/              # MCP Client Adapter khi NEA gọi MCP Server ngoài kèm fallback driver
│   ├── ansible/                 # Cầu nối chạy Ansible playbook đa hãng
│   ├── gns3/                    # Tích hợp GNS3 API cho kiểm thử lab
│   └── eve_ng/                  # Tích hợp EVE-NG API phục vụ giả lập đa hãng
├── ai/
│   ├── model_adapter/           # Trừu tượng đa nhà cung cấp LLM, đo token/chi phí và fallback offline
│   ├── native_chat/             # Trình điều phối Native AI Chat gắn ngữ cảnh từng Project
│   ├── tool_registry/           # Đăng ký tool có kiểm soát quyền gọi Application Services
│   └── knowledge/               # Learning Engine quản lý tri thức đã xác minh và phát hiện lỗi thời
├── documentation/
│   ├── topology/                # Kết xuất sơ đồ PNG/SVG và dữ liệu Project JSON
│   ├── port_mapping/            # Xuất bảng nối cổng Excel tách rõ dữ liệu xác minh với suy luận
│   └── reports/                 # Sinh báo cáo DOCX, PDF, CSV sạch hoàn toàn credentials
├── security/
│   ├── credentials/             # Windows Credential Vault và cơ chế thu hồi bí mật
│   ├── redaction/               # Lọc bỏ mật khẩu, secret, PPPoE khỏi log, transcript và export
│   └── audit/                   # Nhật ký bất biến cho từng hành động và quyết định duyệt
├── database/                    # SQLite schema 28+ bảng, Alembic migration và repository layer
├── tests/                       # Unit, Integration, Mock Vendor, Simulator, Security, Recovery, Physical
└── docs/                        # Bộ tài liệu đặc tả chuẩn và báo cáo tiến độ
```

---

## 5. Bảo mật L0-L3, Learning có bằng chứng và 7 Nguyên tắc bất biến

### Bốn mức phê duyệt bắt buộc L0 đến L3

| Mức | Phạm vi hoạt động | Yêu cầu phê duyệt |
| :--- | :--- | :--- |
| L0 | Đọc thông tin, khảo sát, thu thập facts và báo cáo | Không cần phê duyệt từng lệnh trong Project được cấp quyền |
| L1 | Lập kế hoạch thiết kế, topology, IP/VLAN Plan và cấu hình nháp | Người dùng xác nhận kế hoạch trước khi sang giai đoạn triển khai |
| L2 | Thay đổi cấu hình cục bộ trên thiết bị | Bắt buộc duyệt gắn chặt Device ID, Version và Exact Diff |
| L3 | Thay đổi ảnh hưởng WAN, routing, firewall hoặc quyền quản trị | Xác nhận riêng từng hạng mục kèm kiểm tra trước triển khai |

Mọi thay đổi cấu hình phát sinh sau thời điểm phê duyệt đều tự động vô hiệu hóa approval token cũ để buộc sinh diff mới và duyệt lại.

### Bảy nguyên tắc kiến trúc bất biến

1. **Một nguồn logic duy nhất**: GUI, Native AI Chat, MCP Server, REST API, WebSocket và SDK gọi chung một Application Services và Core Engine.
2. **Độc lập nhà cung cấp AI**: Toàn bộ thuật toán tính subnet, đối soát, sinh cấu hình và kiểm chứng nằm trong mã nguồn phần mềm; khi AI Provider ngưng chạy, các chức năng quản lý chính vẫn vận hành bình thường.
3. **Không thực thi lệnh tùy ý từ AI**: Mọi thay đổi xuống thiết bị đều phải đi qua Configuration Engine, Policy Engine và Approval Gate.
4. **Khôi phục bền vững trạng thái**: Đóng ứng dụng, mất điện hay rớt phiên SSH giữa chừng đều khôi phục được chính xác checkpoint và trạng thái từng thiết bị.
5. **Không rollback mù quáng**: Hệ thống kiểm tra năng lực hoàn tác thực tế theo model, firmware và đường truy cập out-of-band trước khi rollback, hoặc xuất hướng dẫn khôi phục thủ công khi có rủi ro mất kết nối.
6. **Chính xác dữ liệu và bằng chứng**: Luôn tách bạch dữ liệu đã xác minh với dữ liệu suy luận và không tự biến giả định thành yêu cầu chính thức.
7. **Bảo mật bí mật tuyệt đối**: Credentials chỉ nằm trong Windows Credential Vault và bị lọc khỏi toàn bộ log, session transcript, sự kiện WebSocket, Knowledge Base và hồ sơ bàn giao.

---

## 6. Tiêu chuẩn nghiệm thu 7 nhãn và Bộ tài liệu nền

NEA áp dụng bảy nhãn nghiệm thu rạch ròi theo từng cấp bằng chứng, tuyệt đối không đánh đồng mock hoặc unit test với khả năng chạy ổn định trên thiết bị thật:

- `NOT_IMPLEMENTED`: Chưa có mã nguồn triển khai.
- `IMPLEMENTED`: Đã tích hợp mã nguồn vào hệ thống nhưng chưa hoàn tất kiểm thử.
- `UNIT_VERIFIED`: Vượt qua toàn bộ kiểm thử đơn vị độc lập.
- `OFFLINE_INTEGRATION_VERIFIED`: Phối hợp thành công nhiều module cùng mock device.
- `SIMULATOR_VERIFIED`: Xác minh quy trình và cấu hình trên lab GNS3 hoặc EVE-NG.
- `PHYSICAL_DEVICE_VERIFIED`: Xác minh trực tiếp trên thiết bị vật lý đúng model và firmware khi được người dùng cho phép.
- `BLOCKED`: Dừng triển khai do thiếu quyền, thiếu phần cứng hoặc lỗi tiêu chí trọng yếu.

### Bộ tài liệu nền tảng đã thống nhất

- [Kiến trúc hệ thống chi tiết](docs/ARCHITECTURE.md)
- [Đặc tả hệ thống Skill và 2 Core Skills](docs/SKILL_SPECIFICATION.md)
- [Đặc tả máy trạng thái và Workflow](docs/WORKFLOW_SPECIFICATION.md)
- [Bảng tiến độ Phase 0 đến Phase 14 và Ma trận nghiệm thu](docs/PROGRESS.md)
