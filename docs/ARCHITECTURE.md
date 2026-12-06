# Kiến trúc Hệ thống Network Engineer Agent - NEA

Tài liệu này là bản đặc tả kiến trúc duy nhất của **Network Engineer Agent - NEA**, thống nhất toàn bộ cấu trúc từ giao diện người dùng, cổng tích hợp AI bên ngoài, Core Engine, Skill Runner, hạ tầng kết nối mạng đến lớp lưu trữ bảo mật trên Windows.

---

## 1. Bối cảnh, Quyết định nền tảng và Thứ tự ưu tiên

### Sáu quyết định kiến trúc giữ nguyên từ đề án gốc
1. **Modular Monolith**: Toàn bộ hệ thống nằm trong một ứng dụng hợp nhất giao tiếp qua ranh giới module và Application Services tường minh, không tách sớm thành microservices nhưng sẵn sàng tách khi thực tế đòi hỏi.
2. **Local-First trên Windows**: Vận hành độc lập trên máy Windows của kỹ sư mạng, trực tiếp quản lý cổng COM/USB Serial, SSH, dữ liệu Project và Credential Vault mà không phụ thuộc máy chủ đám mây.
3. **Device Driver Registry**: Quản lý năng lực thực tế theo từng vendor, model và phạm vi firmware thay vì giả định mọi thiết bị cùng hãng có tập lệnh giống nhau.
4. **Human Approval L0-L3**: Không cho phép tự động hóa vượt qua cổng phê duyệt đối với thay đổi cấu hình và thay đổi rủi ro cao.
5. **Phân biệt Mock / Simulator / Physical Test**: Tách bạch rõ kết quả kiểm thử giả lập, lab GNS3/EVE-NG và thiết bị phần cứng thật.
6. **Learning có bằng chứng**: Tri thức chỉ được nâng hạng chính thức khi có đầy đủ bằng chứng model, firmware, kiểm thử hồi quy và xác nhận của con người.

### Thứ tự ưu tiên khi ra quyết định kỹ thuật

Khi xảy ra xung đột giữa tốc độ triển khai, tính tự động hóa và an toàn hệ thống, NEA tuân thủ thứ tự ưu tiên từ cao xuống thấp:

`1. Security` -> `2. Data Integrity` -> `3. Correctness` -> `4. Reliability` -> `5. Recoverability` -> `6. Integration` -> `7. Usability` -> `8. Performance` -> `9. Extensibility`

---

## 2. Kiến trúc chuẩn 5 tầng

NEA sử dụng kiến trúc 5 tầng thống nhất. Quy tắc bất biến là mọi luồng nghiệp vụ từ GUI, Native AI Chat, MCP Server, REST API, WebSocket hay Python SDK đều phải đi qua cùng một tập hợp **Application Services** ở Layer 3.

```text
+------------------------------------------------------------------------+
| LAYER 1: USER INTERFACE                                                |
|   Desktop App · Native AI Chat · Skill Management UI                   |
|   Project Dashboard · Device Manager · Topology Designer               |
|   Configuration Review · Approval & Deployment Center · Validation     |
+-----------------------------------+------------------------------------+
                                    |
+-----------------------------------v------------------------------------+
| LAYER 2: EXTERNAL INTEGRATION GATEWAY                                  |
|   MCP Server · REST API (/api/v1/*) · WebSocket · Python SDK           |
|   Authentication · Authorization · Validation · Rate Limit · Audit     |
+-----------------------------------+------------------------------------+
                                    |
+-----------------------------------v------------------------------------+
| LAYER 3: APPLICATION CORE & SKILL LAYER                                |
|   +------------------------------------------------------------------+ |
|   | Application Services (Single Entry Point)                        | |
|   +------------------------------------------------------------------+ |
|   | Skill Registry & Skill Runner                                    | |
|   |   - incident-investigation (Read-first, Adaptive Investigation)  | |
|   |   - network-deployment (Plan -> Reconcile -> Deploy)             | |
|   +------------------------------------------------------------------+ |
|   | Shared Domain Engines                                            | |
|   |   Project · Requirement · Discovery · Adaptive Investigation     | |
|   |   Planner · Topology · Reconciliation · Configuration            | |
|   |   Workflow · Policy L0-L3 · Deployment · Validation              | |
|   |   Recovery · Documentation · Learning & Knowledge                | |
|   +------------------------------------------------------------------+ |
+-----------------------------------+------------------------------------+
                                    |
+-----------------------------------v------------------------------------+
| LAYER 4: NETWORK INFRASTRUCTURE & EXTERNAL BRIDGES                     |
|   Transports (Serial/USB, SSH, NETCONF, RESTCONF, Vendor API)          |
|   Connection Session Manager · Console Session Manager                 |
|   Device Driver Registry · Device Capability Registry                  |
|   External Bridges: MCP Client Adapter · GNS3 · EVE-NG · Ansible       |
+-----------------------------------+------------------------------------+
                                    |
+-----------------------------------v------------------------------------+
| LAYER 5: DATA & SECURITY                                               |
|   SQLite (28+ tables) · Config Backups · Project File Storage          |
|   Windows Credential Vault · Knowledge DB · Workflow State · Audit Log |
+------------------------------------------------------------------------+
```

### Chi tiết từng tầng

#### Layer 1 - User Interface
Bao gồm Desktop Application trên Windows, Native AI Chat tích hợp ngữ cảnh Project, màn hình Skill Management UI để xem và kích hoạt các Skill chính thức, cùng các màn hình nghiệp vụ: Project Dashboard, Device Manager có Console/SSH session viewer, Topology Designer bằng React Flow, Configuration Review hiển thị diff tường minh, Deployment Center, Approval Center, Validation Dashboard, Documentation Center và Learning & Knowledge Center.

#### Layer 2 - External Integration Gateway
Cung cấp cổng giao tiếp chuẩn cho các AI Agent và ứng dụng bên ngoài:
- **MCP Server**: Cung cấp bộ tool NEA chuẩn hóa theo từng nhóm nghiệp vụ cho Antigravity, Claude Code, Codex, AI-Village và các MCP Client khác.
- **REST API**: Bộ endpoint chuẩn `/api/v1/*` dùng Pydantic v2 schema, OpenAPI docs, authentication và rate limiting.
- **WebSocket**: Kênh truyền sự kiện trạng thái workflow và tiến trình triển khai theo thời gian thực.
- **Python SDK**: Thư viện Python cho phép các script hoặc hệ thống tự động hóa bên ngoài gọi vào Core Engine qua giao diện thống nhất.

Mọi yêu cầu đi qua Layer 2 đều phải qua xác thực, kiểm tra đầu vào, kiểm tra giới hạn tần suất và ghi audit log trước khi chạm tới Application Services.

#### Layer 3 - Application Core & Skill Layer
Layer 3 chứa toàn bộ tri thức nghiệp vụ và quy trình của NEA:
- **Application Services**: Lớp mặt tiền duy nhất đảm bảo GUI, Native AI Chat, MCP Server, REST API và SDK không bao giờ tự viết lại logic quy hoạch, cấu hình hay triển khai.
- **Skill Registry & Skill Runner**: Quản lý phiên bản, schema manifest, quyền hạn và điều phối chạy các quy trình nghiệp vụ đa bước như `incident-investigation` và `network-deployment`.
- **Shared Domain Engines**: Bao gồm Project Manager, Requirement Parser, Device Discovery, Adaptive Investigation Engine, Network Planner, Topology Engine, Reconciliation Engine, Configuration Engine, Workflow Engine, Policy & Approval Engine, Deployment Engine, Validation Engine, Recovery Manager, Documentation Engine và Learning & Knowledge Engine.

#### Layer 4 - Network Infrastructure & External Bridges
Layer 4 chịu trách nhiệm kết nối thực tế tới thiết bị và các công cụ mô phỏng/tự động hóa:
- **Transports**: Serial/USB qua `pySerial`, SSH qua `Scrapli` và `Netmiko`, cùng khung NETCONF, RESTCONF và Vendor API.
- **Session Manager**: Quản lý timeout, retry, khóa độc quyền phiên Serial/SSH, phát hiện xung đột cổng COM bị PuTTY hay Tera Term chiếm dụng và lọc sạch transcript trước khi lưu.
- **Driver & Capability Registry**: Lưu hồ sơ từng thiết bị, năng lực hỗ trợ, giới hạn đã biết và trạng thái kiểm chứng theo từng phiên bản firmware.
- **MCP Client Adapter & Lab Bridges**: Kết nối tới MCP Server bên ngoài khi NEA cần gọi dịch vụ ngoài với cơ chế luôn có đường dự phòng về driver nội bộ, kết nối GNS3 API, EVE-NG API và Ansible runner.

#### Layer 5 - Data & Security
Lưu trữ bền vững dữ liệu cục bộ bằng SQLite kèm migration qua Alembic, lưu trữ bản sao lưu cấu hình, tệp Project, kho tri thức và nhật ký kiểm toán bất biến. Toàn bộ thông tin đăng nhập thiết bị, enable secret và PPPoE credentials được quản lý qua Windows Credential Vault, tách biệt hoàn toàn khỏi các bảng cơ sở dữ liệu thông thường.

---

## 3. Phân tách 6 lớp trách nhiệm thực thi mạng

Để tránh Device Driver trở thành module cồng kềnh và trộn lẫn logic thiết kế với giao tiếp phần cứng, vòng đời xử lý thiết bị được tách thành sáu lớp có hợp đồng rõ ràng:

```text
Configuration Engine  -->  Policy & Approval Engine  -->  Deployment Engine
        |                                                         |
        v                                                         v
 (Sinh config & diff)                                      Device Driver
                                                                  |
                                                                  v
Validation Engine  <---  (Thu thập trạng thái thực tế)  <---  Transport
```

| Lớp | Trách nhiệm cốt yếu | Thành phần không được phép giữ |
| :--- | :--- | :--- |
| **Transport** | Mở và đóng kết nối, gửi nhận bytes/chuỗi lệnh, timeout, reconnect, lock cổng COM | Không phân tích cấu trúc VLAN, route hay cú pháp vendor |
| **Device Driver** | Nhận diện thiết bị, chuẩn hóa dữ liệu thu thập và đóng gói các thao tác thiết bị được hỗ trợ | Không tự sinh cấu hình từ Network Blueprint và không tự kiểm tra business policy |
| **Configuration Engine** | Quản lý template theo vendor/model/firmware, render cấu hình từ Blueprint, kiểm tra cú pháp, tính diff và phiên bản cấu hình | Không giữ phiên SSH/Serial và không đẩy lệnh xuống thiết bị |
| **Policy & Approval Engine** | Đánh giá mức rủi ro L0-L3, cấp và xác minh approval token gắn exact diff, vô hiệu hóa token khi config đổi | Không thực thi cấu hình mạng |
| **Deployment Engine** | Đọc Dependency Graph, yêu cầu pre-deployment backup, gọi Driver đẩy thay đổi theo đúng trình tự sau khi có token hợp lệ | Không tự ý chạy lệnh thô bỏ qua Configuration Engine và Policy Engine |
| **Validation Engine** | Thu thập bằng chứng sau thay đổi qua Driver, đối chiếu Acceptance Test theo từng yêu cầu, kết luận `PASS`/`FAIL`/`BLOCKED` | Không dựa vào exit code của lệnh đẩy cấu hình để kết luận thành công |

### Hợp đồng phương thức sạch của Device Driver

Driver chỉ tập trung vào nhận diện, đọc trạng thái và thực thi thao tác thiết bị ở mức nguyên tử do Capability Registry cho phép:
- Nhóm kết nối và nhận diện: `identify_device()`, `connect()`, `disconnect()`
- Nhóm khảo sát đọc trạng thái: `collect_facts()`, `discover_interfaces()`, `discover_vlans()`, `discover_neighbors()`, `get_running_config()`
- Nhóm kiểm tra và thay đổi có kiểm soát: `validate_vendor_syntax()`, `backup_config()`, `apply_config()`, `verify_state()`, `restore_config()`

Việc sinh cấu hình từ thiết kế tổng thể thuộc về **Configuration Engine**, và việc kiểm tra ràng buộc nghiệp vụ toàn mạng thuộc về **Network Planner** và **Configuration Engine**.

---

## 4. Thiết kế Adaptive Investigation Engine

Khảo sát đơn thuần qua Discovery chỉ thu thập dữ liệu tĩnh. **Adaptive Investigation Engine** thực hiện vòng lặp điều tra dựa trên bằng chứng để chẩn đoán sự cố mà không chạy một kịch bản lệnh cứng nhắc.

### Kiến trúc vòng lặp bằng chứng

```text
[Triệu chứng sự cố]
        |
        v
[1. Xác định phạm vi thiết bị & dịch vụ]
        |
        v
[2. Thu thập bằng chứng nền ban đầu]
        |
        v
[3. Sinh / Cập nhật tập giả thuyết] <--------------------+
        |                                                |
        v                                                |
[4. Đã đủ bằng chứng kết luận hoặc chạm giới hạn?]       |
   |-- Chưa --> [5. Chọn phép kiểm tra tối ưu kế tiếp] --+
   |
   |-- Rồi  --> [6. Xếp hạng nguyên nhân gốc & độ tin cậy]
                       |
                       v
                [7. Đề xuất phương án khắc phục + Diff]
```

### Quy tắc vận hành bắt buộc
- **Hướng dẫn bởi bằng chứng**: Kết quả bước trước quyết định phép kiểm tra tiếp theo. Khi kiểm tra đường uplink từ Access Switch tầng 3 lên Core thấy VLAN và trunk hợp lệ, engine tự động loại bỏ nhóm giả thuyết lỗi VLAN Access để chuyển sang kiểm tra DHCP, Gateway, Routing, NAT hoặc WAN thay vì lặp lại các lệnh VLAN thừa thãi.
- **Chặn vòng lặp vô hạn**: Áp dụng giới hạn số bước điều tra tối đa, Connection Budget và danh sách phép kiểm tra đã thực thi để tránh gọi lặp lại cùng một thao tác.
- **Tách biệt nguyên nhân xác minh và giả thuyết**: Mọi kết luận phải gắn tham chiếu tới bản ghi bằng chứng cụ thể từ lệnh hoặc API đã chạy; khi thiếu quyền truy cập hoặc thiết bị chưa mở giao thức quản trị, engine dừng nhánh đó và yêu cầu con người bổ sung thông tin.

---

## 5. Thiết kế Multi-hop Discovery và 3 Trạng thái thiết bị

Khi kỹ sư cắm cáp Console vào thiết bị lõi, hệ thống thực hiện khám phá lan tỏa qua các lớp mạng nhưng không bao giờ giả định thiết bị nhìn thấy là thiết bị có thể đăng nhập được.

### Ba trạng thái tách biệt của thiết bị

| Trạng thái | Ý nghĩa kỹ thuật | Hành động cho phép |
| :--- | :--- | :--- |
| `Discovered` | Phát hiện sự tồn tại qua CDP, LLDP, bảng MAC hoặc ARP từ thiết bị khác | Ghi nhận vào Topology/Inventory dự kiến; gắn cảnh báo nếu thiếu IP hoặc thiếu kênh quản trị |
| `Reachable` | Đã kiểm tra thấy IP quản trị hoặc cổng Console/SSH/API phản hồi ở tầng truyền tải | Cho phép thử bước xác thực nếu có Credential Profile hợp lệ |
| `Authenticated` | Đã đăng nhập thành công và xác minh đủ quyền đọc hoặc cấu hình theo chính sách | Cho phép chạy Driver để thu thập facts, cấu hình và tham gia các bước kế tiếp |

### Bảy cơ chế kiểm soát khám phá đa tầng

1. **Multi-hop Discovery**: Duyệt đồ thị láng giềng từng lớp theo chiều rộng từ thiết bị gốc.
2. **Discovery Depth Limit**: Giới hạn độ sâu hop tối đa trên mỗi lần chạy để kiểm soát phạm vi ảnh hưởng.
3. **Device Deduplication**: Khử trùng lặp thiết bị dựa trên tập hợp Serial Number, Chassis ID, System MAC và Management IP.
4. **Network Scope**: Chỉ mở rộng sang dải IP, VLAN quản trị hoặc danh sách thiết bị nằm trong phạm vi Project được cấp quyền.
5. **Connection Budget**: Giới hạn số phiên kết nối đồng thời và tổng số thiết bị khảo sát trong một phiên.
6. **Credential Profile**: Thử xác thực có kiểm soát theo profile gán cho từng vùng thiết bị, khóa ngay khi gặp giới hạn sai mật khẩu để tránh khóa tài khoản thiết bị thật.
7. **Discovery Evidence**: Mọi liên kết và thiết bị phát hiện đều lưu vết rõ phát hiện từ thiết bị nào, cổng nào, giao thức nào và thời điểm nào.

---

## 6. Thiết kế Expected-vs-Discovered Reconciliation

Trong công trình thực tế, thiết kế trên giấy thường có sai lệch so với hạ tầng đã lắp đặt tại hiện trường. **Reconciliation Engine** chạy trước bước lập Deployment Plan để đối chiếu **Expected State** từ Network Blueprint với **Discovered State** thu thập từ thực tế.

### Các loại sai lệch cần phát hiện

- Sai lệch đấu nối cổng vật lý, ví dụ thiết kế dự kiến uplink ở cổng 48 nhưng LLDP thực tế ghi nhận ở cổng 47.
- Sai khác model phần cứng hoặc phiên bản firmware so với bảng Device Inventory ban đầu.
- Sai khác cấu hình nền đang tồn tại như VLAN ID đã gán sẵn hoặc IP quản trị chưa đồng nhất.
- Thiết bị mới xuất hiện chưa có IP quản trị hoặc chưa mở SSH nên đang dừng ở trạng thái `Discovered`.

Khi phát hiện bất kỳ sai lệch nào có khả năng gây mất kết nối hoặc đẩy nhầm cổng, Reconciliation Engine chuyển bước sang trạng thái chờ xác nhận để kỹ sư điều chỉnh lại ánh xạ cổng/thiết bị trong Blueprint trước khi bước vào sinh cấu hình và xin phê duyệt.

---

## 7. Kiến trúc AI Orchestration và Tích hợp bên ngoài

### Một nguồn logic duy nhất và Độc lập nhà cung cấp
- Native AI Chat và External AI Client chỉ giao tiếp với Core Engine thông qua Tool Registry hoặc MCP Server trỏ thẳng vào **Application Services**.
- Model Adapter hỗ trợ nhiều nhà cung cấp AI qua cấu hình độc lập, ghi nhận token và chi phí nếu nhà cung cấp trả về dữ liệu, áp dụng timeout và retry có trần.
- Các tác vụ xác định thuần túy bằng thuật toán như tính subnet CIDR, kiểm tra trùng IP, validate schema Pydantic, sinh diff hay truy vấn CRUD cơ sở dữ liệu được định tuyến chạy thẳng bằng mã nguồn, tuyệt đối không tiêu tốn lượt gọi LLM.
- Khi AI Provider gặp sự cố hoặc không cấu hình API key, toàn bộ tính năng quản lý Project, xem inventory, chỉnh sửa topology, kiểm tra cú pháp cấu hình, phê duyệt và xuất báo cáo vẫn hoạt động đầy đủ.

### Ranh giới bảo mật MCP Server và MCP Client Adapter

- **MCP Server**: Xuất bản các tool phân quyền chặt chẽ cho Antigravity, Claude Code, Codex và AI-Village. Cấm tuyệt đối thiết kế các tool cho phép chạy lệnh CLI tự do hoặc bỏ qua cổng phê duyệt. Mọi thao tác thay đổi thiết bị gọi qua MCP đều chỉ tạo hoặc kích hoạt bước chờ phê duyệt L2/L3 hợp lệ.
- **MCP Client Adapter**: Đóng vai trò tùy chọn ở Layer 4 để NEA sử dụng thêm dịch vụ ngoài khi cần, luôn đi kèm đường dự phòng về driver nội bộ để không làm đứt quy trình chính.

---

## 8. Kiến trúc Dữ liệu, Bảo mật và Hiệu năng cục bộ

- **Cơ sở dữ liệu bền vững**: SQLite với 28+ bảng quản lý chặt chẽ quan hệ Project, thiết bị, capability, topology, cấu hình, phiên bản, workflow, phê duyệt, triển khai, kiểm thử và tri thức thông qua khóa ngoại và transaction. Thiết kế Repository Pattern cho phép chuyển đổi sang PostgreSQL khi nâng cấp quy mô nhiều người dùng.
- **Quản lý bí mật**: Toàn bộ mật khẩu SSH, enable secret và PPPoE credentials được lưu trong Windows Credential Vault; tầng cơ sở dữ liệu chỉ lưu metadata tham chiếu. Bộ lọc redaction quét mọi chuỗi nhạy cảm trước khi ghi file log, lưu session transcript, phát sự kiện WebSocket, ghi vào Knowledge Base hay xuất tài liệu bàn giao.
- **Kiểm soát tài nguyên máy local**: Sử dụng giới hạn concurrency cho các phiên khảo sát, connection pool dùng lại phiên SSH hợp lệ, cơ chế hủy tác vụ từ người dùng và khóa phiên độc quyền trên cổng COM Windows.

---

## 9. Bổ sung Định hướng V3.0.1: MCP + Portable Skills và Cổng Phê duyệt Ngoài luồng

1. **Vai trò chuyên gia mạng cho AI Host ngoài**: Antigravity và Claude Code đóng vai trò AI Host tiếp nhận yêu cầu và điều phối, đọc bộ kỹ năng dùng chung trong `plugin/nea-network/skills/<skill-name>/SKILL.md` và gọi tới 48 MCP tools tại `apps/mcp_server/server.py` qua JSON-RPC 2.0 `stdio`. Giao diện `apps/desktop` chuyển sang vai trò tùy chọn kế thừa V1 và không còn ưu tiên mở rộng.
2. **Cổng phê duyệt ngoài luồng trên đường ghi thực địa**: Hai công cụ ghi trực tiếp `nea_apply_staged_config` và `nea_execute_batch_plan` khi `dry_run=false` không chấp nhận cờ boolean do LLM truyền. Người vận hành phải tự cấp cặp `approval_id` và `approval_token` dùng một lần có thời hạn qua lệnh CLI `.venv\Scripts\nea.exe approve`.
3. **Ràng buộc toàn vẹn và chống sử dụng lại**: Hệ thống chỉ lưu `token_hash` SHA-256 trên `.runtime/field_approvals/`, khóa chặt `device_scope`, `diff_hash` hoặc `plan_hash`, `commands_sha256` của toàn bộ tập lệnh đã stage, kiểm tra xác nhận rủi ro `HIGH`/`CRITICAL` từ `AntiLockoutAnalyzer`, đánh dấu `consumed` trước khi mở kết nối thiết bị, ép sao lưu trước khi ghi qua MCP và ghi nhận chi tiết từng giai đoạn vào bảng `audit_logs` kể cả khi timeout.
