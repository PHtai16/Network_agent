# Đặc tả Hệ thống Skill - NEA Skill Specification

Tài liệu này định nghĩa cấu trúc kỹ thuật của hệ thống Skill trong **Network Engineer Agent - NEA** cùng đặc tả đầy đủ cho hai Skill khởi đầu: `incident-investigation` và `network-deployment`.

---

## 1. Triết lý và Mô hình Skill trong Core Engine

Trong NEA, **Skill không phải một AI Agent độc lập bắt buộc phải tách riêng tiến trình**. Skill là một quy trình nghiệp vụ mạng có cấu trúc, được đăng ký, kiểm soát quyền hạn và điều phối thực thi trực tiếp bởi Core Engine thông qua **Skill Registry** và **Skill Runner**.

```text
+-------------------------------------------------------------------+
| NEA Application Services (GUI · Native AI · MCP · REST · SDK)     |
+---------------------------------+---------------------------------+
                                  |
                                  v
+-------------------------------------------------------------------+
| Skill Registry                                                    |
|   Quản lý Manifest · Version · Schema · Permission · Precondition |
+---------------------------------+---------------------------------+
                                  |
                                  v
+-------------------------------------------------------------------+
| Skill Runner                                                      |
|   Thực thi Workflow · Kiểm tra Approval Gate · Lưu State & Audit  |
+----+-----------------------+-----------------------+--------------+
     |                       |                       |
     v                       v                       v
Shared Network Engines   Device Drivers & Transports  AI Model Adapter
```

Nguyên tắc phối hợp:
- Một Skill có thể gọi phối hợp nhiều engine, driver nhiều hãng và nhiều bước AI phân tích khi cần.
- Một AI Agent, dù là Native AI Chat hay External AI Client qua MCP, đều có thể gọi một hoặc nhiều Skill mà không cần tự lập trình lại quy trình.
- Mọi thao tác ghi hoặc thay đổi cấu hình phát sinh trong lúc chạy Skill đều phải đi qua Policy Engine và Approval Gate tương ứng.

---

## 2. Hợp đồng Skill Manifest chuẩn

Mỗi Skill chính thức phải có một tệp manifest chuẩn hóa được kiểm tra bằng schema Pydantic v2 trước khi nạp vào Skill Registry.

### Các trường bắt buộc trong Skill Manifest

| Trường | Kiểu / Vai trò | Mục đích kiểm soát |
| :--- | :--- | :--- |
| `id` và `version` | Chuỗi định danh duy nhất và SemVer | Theo dõi tương thích và liên kết kết quả học hỏi theo đúng phiên bản Skill |
| `name` và `display_name` | Tên kỹ thuật và tên hiển thị tiếng Việt | Hiển thị đồng bộ trên Skill Management UI và danh sách tool |
| `category` | Nhóm nghiệp vụ | Phân loại theo troubleshooting, deployment, audit hoặc migration |
| `trigger_conditions` | Intent, từ khóa và điều kiện kích hoạt | Giúp Orchestrator hoặc AI Chat chọn đúng Skill |
| `required_inputs` và `optional_inputs` | Tham số đầu vào bắt buộc và tùy chọn | Chặn thực thi sớm khi thiếu dữ liệu đầu vào tối thiểu |
| `preconditions` | Điều kiện tiên quyết của Project và thiết bị | Kiểm tra trạng thái Project, quyền truy cập hoặc phạm vi thiết bị trước khi chạy |
| `capabilities` | Danh sách năng lực nghiệp vụ sử dụng | Đối chiếu với engine và Device Capability Registry |
| `allowed_tools` | Tập Application Service và tool được phép gọi | Giới hạn tuyệt đối bề mặt tác động của Skill |
| `permission_level` | Chế độ mặc định và ngưỡng L0-L3 cao nhất | Khóa chế độ `read_only` cho điều tra hoặc ép duyệt L2/L3 cho thay đổi cấu hình |
| `workflow_definition` | Mã định danh workflow và các giai đoạn | Liên kết tới Workflow Engine trong [docs/WORKFLOW_SPECIFICATION.md](WORKFLOW_SPECIFICATION.md) |
| `approval_gates` | Danh sách điểm dừng bắt buộc duyệt | Bảo đảm không thể vượt qua bước duyệt thiết kế L1 hoặc duyệt diff L2/L3 |
| `expected_outputs` | Danh sách artifact và báo cáo đầu ra | Xác định rõ đầu ra cần kiểm chứng trước khi đóng trạng thái `COMPLETED` |
| `failure_handling` | Chính sách xử lý lỗi, retry và dừng lan truyền | Định nghĩa hành vi khi rớt kết nối, sai model hoặc thiếu quyền |
| `acceptance_tests` | Bộ tiêu chí nghiệm thu của Skill | Làm căn cứ chấm `PASS` hoặc `BLOCKED` cho từng lần chạy và bộ test |
| `supported_device_matrix` | Phạm vi vendor, model và capability hỗ trợ | Ngăn chạy Skill trên thiết bị chưa khai báo hoặc thiếu capability cần thiết |

---

## 3. Đặc tả Skill 01 - `incident-investigation`

### Thông tin tổng quát
- **ID**: `incident-investigation`
- **Tên hiển thị**: Điều tra và chẩn đoán sự cố mạng
- **Chế độ mặc định**: `read_only` - ưu tiên thu thập bằng chứng, tuyệt đối không tự sửa cấu hình
- **Mục tiêu**: Cho phép kỹ sư IT Helpdesk hoặc Network Engineer giao cho NEA một sự cố chưa rõ nguyên nhân. NEA tự khảo sát thiết bị liên quan, xây dựng topology thực tế, thu thập dữ liệu, tạo giả thuyết, chọn phép kiểm tra tiếp theo dựa trên bằng chứng bằng Adaptive Investigation Engine, kết luận nguyên nhân gốc kèm độ tin cậy và đề xuất bản vá có kiểm duyệt.

### Ví dụ yêu cầu đầu vào
"Mạng tầng 3 đang gặp sự cố. Một số máy tính không truy cập được Internet, nhưng các tầng khác vẫn hoạt động. Hãy tự khảo sát hệ thống, xác định nguyên nhân và đề xuất hướng khắc phục. Chưa được thay đổi cấu hình."

### Quy trình 10 giai đoạn

| Giai đoạn | Tên giai đoạn | Công việc cốt yếu |
| :--- | :--- | :--- |
| 1 | `Intake` | Tiếp nhận triệu chứng, phạm vi ảnh hưởng, thời điểm phát sinh và ràng buộc sẵn có |
| 2 | `Discovery` | Khám phá đa tầng các thiết bị liên quan qua Console/SSH và tách rõ `Discovered`/`Reachable`/`Authenticated` |
| 3 | `Evidence Collection` | Thu thập interface, VLAN, trunk, routing, ARP, MAC, logs và trạng thái dịch vụ |
| 4 | `Hypothesis Generation` | Xây dựng tập giả thuyết nguyên nhân ban đầu dựa trên triệu chứng và topology |
| 5 | `Adaptive Investigation` | Chọn phép kiểm tra tiếp theo dựa trên bằng chứng trước đó để loại trừ hoặc củng cố giả thuyết |
| 6 | `Root Cause Analysis` | Xếp hạng nguyên nhân gốc kèm mức độ tin cậy và tham chiếu bằng chứng cụ thể |
| 7 | `Remediation Proposal` | Đề xuất phương án khắc phục và sinh `Configuration Diff` qua Configuration Engine nếu cần sửa cấu hình |
| 8 | `Human Approval` | Dừng chờ người dùng duyệt L2/L3 trên exact diff nếu muốn chuyển sang bước sửa lỗi |
| 9 | `Remediation` | Sao lưu trước thay đổi và triển khai bản sửa lỗi đã được phê duyệt qua Deployment Engine |
| 10 | `Verification` | Chạy lại phép kiểm tra liên quan để xác nhận sự cố đã được khắc phục thực tế |

### Năng lực bắt buộc và Đầu ra chuẩn
- **Năng lực bắt buộc**: Console Discovery, SSH Discovery, CDP/LLDP, Multi-hop Topology Discovery, Interface Analysis, VLAN/Trunk Analysis, MAC/ARP Analysis, Routing Analysis, DHCP/DNS/WAN Analysis, Evidence Correlation, Hypothesis Management, Root Cause Analysis, Remediation Planning và Post-Remediation Verification.
- **Đầu ra bắt buộc**: Báo cáo hiện trạng, sơ đồ topology phát hiện được, danh sách thiết bị liên quan, danh sách bất thường đã xác minh, danh sách giả thuyết chưa đủ bằng chứng, nguyên nhân có khả năng cao nhất, bằng chứng cho từng kết luận, phương án khắc phục, Configuration Diff nếu có đề xuất sửa và báo cáo kiểm tra sau khắc phục.

### Nguyên tắc an toàn và Tiêu chí nghiệm thu
- **An toàn**: Mặc định chỉ đọc và khảo sát; không tự ý thay đổi cấu hình; không kết luận chắc chắn khi thiếu bằng chứng; không mở rộng khám phá vượt `Network Scope`; dừng và báo người dùng khi thiếu quyền hoặc thiết bị chỉ ở mức `Discovered`; mọi thay đổi khắc phục bắt buộc qua Approval Engine.
- **Nghiệm thu**: Phát hiện được thiết bị qua CDP/LLDP khi hỗ trợ; dựng topology từ dữ liệu thực tế; điều tra nhiều bước theo hướng dẫn của kết quả trước; phân biệt rạch ròi nguyên nhân đã xác minh với giả thuyết; không sửa cấu hình khi chưa duyệt và kiểm tra lại được sau khắc phục.

### Bản Manifest mẫu của `incident-investigation`

```yaml
skill:
  id: incident-investigation
  version: 1.0.0
  name: Incident Investigation
  display_name: Điều tra và chẩn đoán sự cố mạng
  category: network-troubleshooting
  trigger_conditions:
    intents:
      - diagnose_unknown_network_incident
      - identify_root_cause
      - propose_remediation
  required_inputs:
    - project_id
    - incident_description
  optional_inputs:
    - affected_devices
    - affected_network_segments
    - incident_time
    - severity
    - known_constraints
  preconditions:
    - project_exists
    - scope_defined_or_seed_device_provided
  capabilities:
    - console_discovery
    - ssh_discovery
    - multi_hop_topology_discovery
    - evidence_collection
    - adaptive_hypothesis_analysis
    - root_cause_analysis
    - remediation_planning
    - post_remediation_validation
  allowed_tools:
    - discovery_service
    - investigation_service
    - topology_service
    - configuration_service.generate_diff
    - approval_service.request
    - deployment_service.execute_approved
    - validation_service
  permission_level:
    default_mode: read_only
    allow_configuration_changes: false
    require_approval_for_changes: true
    max_approval_tier: L3
  workflow_definition: wf_incident_investigation_v1
  approval_gates:
    - gate_id: remediation_approval
      required_when: remediation_has_config_changes
      level: L2_OR_L3
  expected_outputs:
    - status_report
    - discovered_topology
    - related_device_list
    - verified_anomalies
    - unverified_hypotheses
    - root_cause_analysis
    - evidence_bundle
    - remediation_plan
    - configuration_diff
    - post_remediation_validation_report
  failure_handling:
    on_missing_credentials: pause_and_request_user_input
    on_scope_exceeded: stop_branch_and_log
    max_investigation_steps: 25
  acceptance_tests:
    - test_cdp_lldp_discovery
    - test_adaptive_branching_by_evidence
    - test_hypothesis_vs_verified_separation
    - test_no_unapproved_config_write
    - test_post_remediation_verification
  supported_device_matrix:
    wave_1: [cisco, mikrotik, fortinet]
    wave_2: [tplink, juniper, huawei, ruijie, aruba]
```

---

## 4. Đặc tả Skill 02 - `network-deployment`

### Thông tin tổng quát
- **ID**: `network-deployment`
- **Tên hiển thị**: Thiết kế, đối soát và triển khai hệ thống mạng
- **Mô hình vận hành**: `Plan -> Reconcile -> Deploy`
- **Mục tiêu**: Cho phép kỹ sư mạng hoặc kỹ thuật viên công trình cung cấp tài liệu, danh sách thiết bị và yêu cầu dự án. NEA lập thiết kế mạng, sinh cấu hình chuẩn bị theo vendor/model/firmware, khảo sát hiện trường, đối soát sai lệch giữa thiết kế với thực tế trước khi triển khai, sau đó đẩy cấu hình theo thứ tự phụ thuộc sau khi được phê duyệt và xuất bộ hồ sơ bàn giao hoàn chỉnh.

### Ví dụ yêu cầu đầu vào
"Đây là Project triển khai mạng cho một tòa nhà. Tôi đã cung cấp danh sách thiết bị, sơ đồ tầng, yêu cầu VLAN, IP và Firewall. Hãy kiểm tra các thiết bị thực tế, đối chiếu với thiết kế đã chuẩn bị và triển khai cấu hình theo từng nhóm thiết bị. Nếu có sai lệch hoặc lỗi, hãy dừng lại và báo cáo."

### Quy trình 12 giai đoạn

| Giai đoạn | Tên giai đoạn | Công việc cốt yếu |
| :--- | :--- | :--- |
| 1 | `Project Import` | Đọc inventory, sơ đồ, yêu cầu VLAN/IP/Firewall, phát hiện mâu thuẫn và thông tin thiếu |
| 2 | `Network Design` | Lập thiết kế IP, VLAN, routing, WAN/PPPoE, firewall, Service Profiles và topology |
| 3 | `Configuration Preparation` | Sinh cấu hình nháp theo vendor/model/firmware từ Network Blueprint |
| 4 | `Site Discovery` | Khảo sát thiết bị thực tế tại công trình qua Console/SSH/API |
| 5 | `Reconciliation` | Đối soát `Expected State` với `Discovered State` để phát hiện sai lệch cổng, model, VLAN hay thiếu IP |
| 6 | `Deployment Planning` | Lập kế hoạch và thứ tự triển khai động dựa trên Dependency Graph đã đối soát |
| 7 | `Preflight & Backup` | Chạy kiểm tra trước triển khai và sao lưu toàn bộ cấu hình hiện trạng |
| 8 | `Human Approval` | Trình người dùng duyệt thiết kế L1 và exact diff L2/L3 cho từng nhóm thiết bị |
| 9 | `Staged Deployment` | Triển khai theo từng nhóm thiết bị và dừng các nhánh phụ thuộc khi có lỗi |
| 10 | `Validation` | Chạy kiểm thử nghiệm thu từng nhóm và toàn hệ thống theo đủ 6 nhóm kiểm thử |
| 11 | `Documentation` | Xuất topology, Port Mapping Excel, IP/VLAN Plan và Deployment Report |
| 12 | `Handover` | Chốt trạng thái hoàn tất Project và bàn giao gói hồ sơ kèm bằng chứng |

### Hỗ trợ Network Service Profile chuyên biệt cho công trình Camera/NVR

Trong Skill `network-deployment`, phân hệ quy hoạch tích hợp **Network Service Profiles** có thể bật theo yêu cầu công trình thực tế, tiêu biểu là hồ sơ **Camera/NVR** gồm các hạng mục:
- `Camera VLAN` và `NVR VLAN` hoặc vùng dịch vụ tương ứng theo kiến trúc công trình.
- `IP Allocation` tách biệt dải DHCP hoặc cấp IP tĩnh cho camera và đầu ghi NVR.
- `PoE Capability Inventory` kiểm tra ngân sách công suất PoE trên từng switch trước khi gán cổng camera.
- `Camera-to-NVR Connectivity` và `Management Access Policy` hạn chế truy cập camera chỉ về NVR và vùng quản trị được phép.
- `Network Reachability Tests` kiểm tra luồng kết nối thực tế giữa Camera, NVR và phân vùng quản trị.

Hệ thống luôn kiểm tra yêu cầu thực tế của từng công trình, không ép mọi công trình camera dùng chung một mẫu cấu hình cứng nhắc.

### Năng lực bắt buộc và Đầu ra chuẩn
- **Năng lực bắt buộc**: Requirement Import, Device Inventory, Network Blueprint, IP/VLAN Planning, Physical/Logical Topology, Multi-vendor Configuration Generation, Configuration Diff, Device Reconciliation, Dependency-based Deployment, Pre-deployment Backup, Approval Management, Staged Deployment, Post-deployment Validation và Documentation Export.
- **Đầu ra bắt buộc**: Network Blueprint, Physical Topology, Logical Topology, Device Inventory, IP Address Plan, VLAN Plan, cấu hình cho từng thiết bị, Deployment Plan, Configuration Diff, Deployment History, Validation Report, Port Mapping Excel và Network Deployment Report.

### Nguyên tắc an toàn và Tiêu chí nghiệm thu
- **An toàn**: Kiểm tra model và firmware trước khi áp dụng cấu hình; không đẩy cấu hình không tương thích capability; sao lưu trước thay đổi; chỉ triển khai sau phê duyệt hợp lệ; dừng tác vụ phụ thuộc khi có lỗi và không tuyên bố nghiệm thu khi thiếu bằng chứng.
- **Nghiệm thu**: Import được tài liệu dự án; sinh được thiết kế có cấu trúc; đối chiếu được thiết bị thực tế; phát hiện được sai lệch; sinh cấu hình đúng driver hỗ trợ; triển khai theo dependency; khôi phục được workflow khi rớt kết nối hoặc restart; kiểm thử được các yêu cầu mạng và xuất trọn bộ hồ sơ bàn giao.

### Bản Manifest mẫu của `network-deployment`

```yaml
skill:
  id: network-deployment
  version: 1.0.0
  name: Network Deployment
  display_name: Thiết kế, triển khai và nghiệm thu hệ thống mạng
  category: network-deployment
  trigger_conditions:
    intents:
      - deploy_new_network
      - reconfigure_building_network
      - deploy_camera_nvr_network
  required_inputs:
    - project_id
    - requirements_bundle
  optional_inputs:
    - device_inventory_file
    - existing_topology_file
    - service_profiles
    - maintenance_window
  preconditions:
    - project_exists
    - critical_requirements_confirmed
  capabilities:
    - requirement_import
    - network_planning
    - multivendor_config_generation
    - site_discovery
    - expected_vs_discovered_reconciliation
    - dependency_deployment
    - post_deployment_validation
    - documentation_export
  allowed_tools:
    - requirement_service
    - planning_service
    - topology_service
    - discovery_service
    - reconciliation_service
    - configuration_service
    - approval_service
    - deployment_service
    - validation_service
    - recovery_service
    - documentation_service
  permission_level:
    default_mode: plan_and_prepare
    allow_configuration_changes: true
    require_approval_for_changes: true
    max_approval_tier: L3
  workflow_definition: wf_network_deployment_v1
  approval_gates:
    - gate_id: design_blueprint_approval
      stage: Network Design
      level: L1
    - gate_id: reconciliation_signoff
      stage: Reconciliation
      level: L1
    - gate_id: device_deployment_approval
      stage: Human Approval
      level: L2_OR_L3
  expected_outputs:
    - network_blueprint
    - physical_topology
    - logical_topology
    - device_inventory
    - ip_plan
    - vlan_plan
    - device_configurations
    - deployment_plan
    - configuration_diffs
    - deployment_history
    - validation_report
    - port_mapping_xlsx
    - deployment_report_docx
  failure_handling:
    on_reconciliation_drift: pause_and_require_blueprint_update
    on_device_failure: block_downstream_dependencies_and_evaluate_recovery
    preserve_checkpoint_on_restart: true
  acceptance_tests:
    - test_project_import_and_missing_detection
    - test_expected_vs_discovered_reconciliation
    - test_dependency_ordered_deployment
    - test_approval_invalidation_on_diff_change
    - test_workflow_resume_after_restart
    - test_handover_documentation_redaction
  supported_device_matrix:
    wave_1: [cisco, mikrotik, fortinet]
    wave_2: [tplink, juniper, huawei, ruijie, aruba]
```

---

## 5. Lộ trình mở rộng Skill về sau

Nhờ tách Skill thành manifest khai báo chạy trên Skill Registry và Skill Runner dùng chung Shared Network Engines, NEA có thể bổ sung các Skill mới mà không thay đổi kiến trúc lõi:
- `vlan-management`: Quy hoạch, kiểm tra xung đột và triển khai thay đổi VLAN theo nhánh switch.
- `firewall-configuration`: Kiểm toán và triển khai rule bảo mật, NAT, VPN và kiểm thử chính sách truy cập.
- `network-migration`: Chuyển đổi hạ tầng sang thiết bị mới có đối soát song song và lộ trình cắt chuyển từng bước.
- `network-audit`: Đánh giá hiện trạng bảo mật, cấu hình chuẩn, sai lệch thiết kế và rủi ro vận hành định kỳ.
- `wifi-deployment`: Quy hoạch VLAN không dây, SSID, xác thực và cấu hình controller/AP.
- `camera-network-deployment`: Quy trình chuyên sâu cho mạng giám sát PoE, VLAN camera và băng thông lưu trữ NVR.
- `network-performance-analysis`: Phân tích nghẽn cổ chai, lỗi gói tin, suy hao đường truyền và xu hướng tải liên kết.

---

## 6. Hợp đồng Portable Agent Skills V3.0 cho Antigravity và Claude Code

Khác với hai workflow Python V1 nằm trong `SkillRegistry`, bộ 7 Skills từ giai đoạn V3.0 là các tài liệu hướng dẫn thực thi khả chuyển đặt tại `plugin/nea-network/skills/<skill-name>/SKILL.md`, để cả Antigravity và Claude Code đọc trực tiếp khi làm việc qua MCP Server của NEA.

Mỗi file `SKILL.md` thuộc bộ V3.0 bắt buộc thỏa mãn đủ 9 quy ước sau:

1. **YAML Frontmatter chuẩn**: Gồm `name` viết thường dạng `kebab-case` trùng tên thư mục chứa nó, cùng `description` viết theo ngôi thứ ba nêu rõ năng lực chuyên môn lẫn từ khóa triệu chứng để Agent kích hoạt chính xác.
2. **Chế độ mặc định chỉ đọc**: Mọi Skill chẩn đoán chạy mặc định ở trạng thái `read_only`, ưu tiên thu thập đầu ra thật từ thiết bị trước khi đề xuất thay đổi cấu hình.
3. **Khớp 100% tên MCP tool đã đăng ký**: Chỉ trích dẫn các tool `nea_*` thực sự có mặt trong [apps/mcp_server/server.py](../apps/mcp_server/server.py) và phù hợp bảng ánh xạ trong [docs/MCP_TOOL_AUDIT_V3.md](MCP_TOOL_AUDIT_V3.md), tuyệt đối không tự bịa tool mới.
4. **Quy trình điều tra 7 bước dựa trên bằng chứng**: Tiếp nhận triệu chứng bằng ngôn ngữ thường, khoanh vùng phạm vi lỗi, lập giả thuyết theo mô hình L1 đến L4, thu thập bằng chứng đa lớp, đánh giá xếp hạng giả thuyết, đề xuất phương án xử lý theo đúng hãng/OS/firmware, và xác minh lại sau xử lý.
5. **Luật chống đoán mò khi thiếu dữ liệu**: Khi bằng chứng thu được chưa đủ chứng minh nguyên nhân gốc, Agent bắt buộc dừng kết luận và xuất nguyên mẫu câu `Chưa đủ bằng chứng để kết luận. Cần kiểm tra thêm: ...` kèm danh sách lệnh hoặc đầu vào cần bổ sung.
6. **Ranh giới Wave 1 và Wave 2**: Giữ nguyên trạng thái `NOT_IMPLEMENTED` cho bảy hãng Wave 2 gồm Juniper, Huawei, Aruba, Ruijie, TP-Link, H3C và Peplink trên đường ghi tự động; chỉ cung cấp lệnh tham khảo sau khi tra sổ tay qua `nea_search_vendor_docs`.
7. **Bảo mật và lọc bí mật**: Không nhúng mật khẩu mẫu thật, không yêu cầu ghi bí mật vào log hay `SKILL.md`, mọi thao tác ghi trên hãng Wave 1 đều phải qua `nea_stage_config`, kiểm tra `AntiLockoutAnalyzer`, backup và chờ con người xác nhận tường minh.
8. **Mẫu báo cáo đầu ra chuẩn 5 phần**: Tách rạch ròi phạm vi và bằng chứng đã đọc, nguyên nhân đã chứng minh, giả thuyết còn thiếu bằng chứng, phương án xử lý kèm rủi ro/rollback, và bước kiểm tra lại gắn nhãn nghiệm thu trung thực.
9. **Kiểm định tự động**: Mọi file `SKILL.md` mới đều phải được kiểm tra frontmatter, kiểm tra rà soát bí mật và đối chiếu toàn bộ tên tool `nea_*` với MCP Server trong bộ test đơn vị.
10. **Đóng gói một nguồn duy nhất và ranh giới đa Host**: Giữ duy nhất thư mục `plugin/nea-network/skills/<skill-name>/SKILL.md` dùng chung cho Antigravity qua `scripts/install_antigravity_plugin.ps1` lẫn Claude Code qua `.mcp.json` và thư mục skill trỏ cùng nguồn này, tuyệt đối không tách hai bộ skill song song và không nhắc tới tool nội bộ riêng của từng Host; mọi lệnh ghi qua MCP chỉ chấp nhận cặp `approval_id` và `approval_token` cấp ngoài luồng từ `nea approve`.
