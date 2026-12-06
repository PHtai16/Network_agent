# Bản đồ Kiểm toán 48 MCP Tools và Ánh xạ 7 Skills V3.0

Tài liệu này rà soát toàn bộ 48 MCP tools hiện đăng ký trong [server.py](../apps/mcp_server/server.py) phục vụ kết nối JSON-RPC 2.0 qua `stdio` cho Antigravity và Claude Code. Trong giai đoạn V3.0, chưa xóa bất kỳ tool nào; toàn bộ danh mục được phân loại thành 5 nhóm để chuẩn bị tinh gọn và gia cố bảo mật ở V3.1.

## 1. Tóm tắt Phân loại 48 MCP Tools

| Nhóm phân loại | Số lượng | Tiêu chí nhận định | Định hướng V3.1 |
| :--- | :---: | :--- | :--- |
| `Essential` | 16 | Thiết yếu cho đọc thiết bị, triaging, sao lưu, diff, stage, rollback và tra cứu sổ tay hãng | Giữ nguyên và tối ưu schema mô tả |
| `Unsafe` | 2 | Đã chuyển sang cổng `FieldApprovalRecord` dùng một lần có hạn 15 phút gắn `device_scope`, `content_hash` và `commands_sha256` từ `nea approve`; giữ nhãn theo dõi do AI Host chạy cùng tài khoản OS cục bộ nên vẫn cần giới hạn quyền shell trên Host | Tiếp tục tách quyền người duyệt trên Host và dọn schema `confirmed_by_human` cũ |
| `Useful` | 11 | Hữu ích cho triển khai nhiều tầng DAG, đối soát topology, duyệt L0-L3, kiểm thử sau thay đổi, xuất báo cáo và Workflow Memory | Giữ nguyên ở profile nâng cao |
| `Duplicate` | 5 | Trùng năng lực thực địa với nhóm `Essential` hoặc `Useful` | Gộp hoặc đánh dấu deprecated |
| `Legacy` | 14 | Phục vụ mô hình quản lý Project/Workflow V1 trên SQLite, ít dùng trong tác vụ thực địa V3 | Tách nhóm tùy chọn hoặc ẩn khỏi chế độ mặc định |

## 2. Bảng Phân loại Chi tiết 48 MCP Tools

| STT | Tên MCP Tool | Quyền | Phân loại | Skill V3.0 sử dụng | Ghi chú và Hướng xử lý V3.1 |
| :---: | :--- | :---: | :--- | :--- | :--- |
| 1 | `nea_list_devices` | Read | `Essential` | Tất cả 7 Skills | Liệt kê thiết bị trong `.runtime/devices.yaml` hoặc Project SQLite |
| 2 | `nea_upsert_device` | Write | `Essential` | `network-device-discovery`, `device-configuration` | Lưu metadata không chứa mật khẩu plaintext |
| 3 | `nea_list_com_ports` | Read | `Essential` | `network-device-discovery`, `network-troubleshooting` | Dò cổng COM Windows và tiến trình khóa cổng |
| 4 | `nea_run_show` | Read | `Essential` | Tất cả 7 Skills | Chạy lệnh chỉ đọc hoặc dò `?` qua `ReadOnlyCommandGuard` |
| 5 | `nea_ssh_jump_show` | Read | `Essential` | `network-troubleshooting`, `switching-diagnostics`, `routing-diagnostics`, `network-device-discovery` | Nhảy SSH nhiều tầng chỉ đọc từ thiết bị cửa ngõ |
| 6 | `nea_get_running_config` | Read | `Essential` | Tất cả 7 Skills | Đọc running-config đã lọc bí mật qua `SecretRedactor` |
| 7 | `nea_triage_device` | Read | `Essential` | `network-troubleshooting`, `network-device-discovery`, `switching-diagnostics`, `routing-diagnostics` | Thu thập nhanh L1-L4 và phát hiện neighbor |
| 8 | `nea_backup_config` | Write | `Essential` | `device-configuration`, `network-troubleshooting` | Sao lưu running-config cục bộ kèm SHA-256 trước khi sửa |
| 9 | `nea_list_backups` | Read | `Essential` | `device-configuration`, `network-troubleshooting` | Xem các bản sao lưu gần nhất để so sánh hoặc rollback |
| 10 | `nea_diff_configs` | Read | `Essential` | `device-configuration`, `switching-diagnostics`, `routing-diagnostics`, `firewall-diagnostics` | Đối chiếu unified diff và tính SHA-256 giữa hai cấu hình |
| 11 | `nea_stage_config` | Write | `Essential` | `device-configuration`, `network-troubleshooting` | Kiểm tra cú pháp Wave 1, chặn Wave 2 và chạy `AntiLockoutAnalyzer` |
| 12 | `nea_rollback_or_guide` | Read | `Essential` | `device-configuration`, `network-troubleshooting` | Cung cấp hướng dẫn hoàn tác theo hãng và bản backup gần nhất |
| 13 | `nea_list_vendor_docs` | Read | `Essential` | `network-device-discovery`, `device-configuration` | Liệt kê 10 bộ quy chuẩn CLI hãng theo Wave 1 và Wave 2 |
| 14 | `nea_get_vendor_config_reference` | Read | `Essential` | `device-configuration`, `firewall-diagnostics`, `switching-diagnostics`, `routing-diagnostics` | Lấy quy tắc commit, save, rollback và lệnh xác minh theo hãng |
| 15 | `nea_search_vendor_docs` | Read | `Essential` | Tất cả 7 Skills | Tìm đoạn tài liệu liên quan trong 11 sổ tay Markdown và ghi chú thực địa |
| 16 | `nea_save_field_note` | Write | `Essential` | `network-troubleshooting`, `device-configuration` | Lưu kinh nghiệm xử lý sự cố đã lọc bí mật vào `references/my-notes` |
| 17 | `nea_apply_staged_config` | Write | `Unsafe` | `device-configuration` | Bắt buộc `approval_id`, `approval_token` dùng một lần từ `nea approve` và `run_backup=true`; còn giới hạn tin cậy theo OS user cục bộ |
| 18 | `nea_execute_batch_plan` | Write | `Unsafe` | `device-configuration` | Chế độ `dry_run=true` chỉ đọc; ghi thật bắt buộc `approval_id` và `approval_token` từ `nea approve` ràng buộc `plan_hash` và `commands_sha256` |
| 19 | `nea_stage_batch_plan` | Write | `Useful` | `device-configuration` | Stage manifest nhiều tầng theo thứ tự DAG |
| 20 | `nea_list_hypotheses` | Read | `Useful` | `network-troubleshooting`, `switching-diagnostics`, `routing-diagnostics` | Đọc giả thuyết điều tra thích ứng đã lưu trong Project |
| 21 | `nea_generate_blueprint` | Write | `Useful` | `device-configuration` | Sinh NetworkBlueprint kiểm tra IPAM, VLAN và PPPoE |
| 22 | `nea_get_topology` | Read | `Useful` | `network-device-discovery`, `switching-diagnostics`, `routing-diagnostics` | Trả về đồ thị topology Expected, Discovered và Verified |
| 23 | `nea_run_reconciliation` | Read | `Useful` | `network-device-discovery`, `device-configuration` | Đối soát sai lệch giữa thiết kế dự kiến và thiết bị thực tế |
| 24 | `nea_list_approvals` | Read | `Useful` | `device-configuration` | Liệt kê phiếu duyệt L0-L3 của Project |
| 25 | `nea_request_approval` | Write | `Useful` | `device-configuration` | Tạo phiếu duyệt chờ người dùng xác nhận ngoài MCP |
| 26 | `nea_run_validation` | Read | `Useful` | `network-troubleshooting`, `device-configuration` | Chạy bộ kiểm thử 6 nhóm sau thay đổi trong Project |
| 27 | `nea_export_documentation` | Write | `Useful` | `device-configuration`, `network-device-discovery` | Xuất hồ sơ bàn giao đa định dạng đã che bí mật |
| 28 | `nea_search_knowledge` | Read | `Useful` | Tất cả 7 Skills | Tìm quy trình và bài học trong Workflow Memory / Knowledge Base |
| 29 | `nea_submit_learning_candidate` | Write | `Useful` | `network-troubleshooting` | Gửi ứng viên tri thức ở mức `EXPERIMENTAL`, chờ người duyệt |
| 30 | `nea_render_configuration` | Write | `Duplicate` | Chưa gán | Trùng mục đích chuẩn bị cấu hình với `nea_stage_config` ở luồng thực địa |
| 31 | `nea_get_configuration_diff` | Read | `Duplicate` | Chưa gán | Trùng chức năng đọc diff với `nea_diff_configs` |
| 32 | `nea_execute_deployment` | Write | `Duplicate` | Chưa gán | Đường triển khai V1 song song với `nea_apply_staged_config`, nhưng kiểm token duyệt chặt hơn |
| 33 | `nea_check_rollback_eligibility` | Read | `Duplicate` | Chưa gán | Trùng chức năng đánh giá khôi phục với `nea_rollback_or_guide` |
| 34 | `nea_export_report` | Write | `Duplicate` | Chưa gán | Alias gọi thẳng `documentation_service.export_document` giống `nea_export_documentation` |
| 35 | `nea_list_projects` | Read | `Legacy` | Không gán cho Skill V3 | Quản lý Project SQLite V1 |
| 36 | `nea_get_project` | Read | `Legacy` | Không gán cho Skill V3 | Đọc ngữ cảnh Project SQLite V1 |
| 37 | `nea_create_project` | Write | `Legacy` | Không gán cho Skill V3 | Tạo Project SQLite V1 |
| 38 | `nea_get_device_facts` | Read | `Legacy` | `network-device-discovery` | Đọc `DeviceFactModel` cũ trong Project SQLite; thực địa dùng `nea_triage_device` |
| 39 | `nea_list_requirements` | Read | `Legacy` | Không gán cho Skill V3 | Liệt kê yêu cầu dự án V1 |
| 40 | `nea_import_requirement_text` | Write | `Legacy` | Không gán cho Skill V3 | Nhập văn bản yêu cầu vào Project V1 |
| 41 | `nea_list_configurations` | Read | `Legacy` | Không gán cho Skill V3 | Liệt kê phiên bản cấu hình lưu trong SQLite V1 |
| 42 | `nea_list_skills` | Read | `Legacy` | Không gán cho Skill V3 | Đọc `SkillRegistry` nội bộ V1 thay vì Portable `SKILL.md` |
| 43 | `nea_get_skill_manifest` | Read | `Legacy` | Không gán cho Skill V3 | Đọc manifest V1 trên `SkillRegistry` |
| 44 | `nea_run_skill` | Write | `Legacy` | Không gán cho Skill V3 | Khởi chạy `SkillRunner` V1 trên Project |
| 45 | `nea_list_workflows` | Read | `Legacy` | Không gán cho Skill V3 | Liệt kê workflow bền vững V1 trong Project |
| 46 | `nea_get_workflow_status` | Read | `Legacy` | Không gán cho Skill V3 | Xem trạng thái workflow V1 theo `workflow_id` |
| 47 | `nea_get_deployment_status` | Read | `Legacy` | Không gán cho Skill V3 | Xem tiến độ deployment V1 trong Project |
| 48 | `nea_generate_documentation_preview` | Read | `Legacy` | Không gán cho Skill V3 | Xem trước báo cáo bàn giao 14 mục của Project V1 |

## 4. Ranh giới Xác thực và Ủy quyền trên 48 MCP Tools

- **Biên vận chuyển `stdio` cục bộ**: MCP Server chạy cục bộ trên máy Windows của kỹ sư qua JSON-RPC 2.0 `stdio`, kế thừa ngữ cảnh tài khoản hệ điều hành đang đăng nhập và không mở cổng lắng nghe mạng ngoài.
- **Chặn tool và đường dẫn tệp**: `MCPSecurityGuard` từ chối ngay mã `-32003` mọi tên tool chứa lệnh shell tự do, trích xuất vault hay tự phê duyệt `self_approve`, `issue_approval`, `grant_approval`; `_assert_mcp_file_path` giới hạn đường dẫn tệp trong workspace hoặc `runtime_dir`.
- **Biên chỉ đọc và ghi thiết bị**: Mọi lệnh đọc đều qua `ReadOnlyCommandGuard` và lọc bí mật `SecretRedactor`. Các lệnh ghi trực tiếp qua `nea_apply_staged_config` hoặc `nea_execute_batch_plan` khi `dry_run=false` không còn tin cờ boolean từ LLM, mà bắt buộc dùng `approval_id` và `approval_token` cấp ngoài luồng từ `nea approve`, kiểm tra `run_backup=true`, `AntiLockoutAnalyzer` và lưu vết thất bại theo từng giai đoạn.

## 3. Ánh xạ từ 7 Skills V3.0 sang MCP Tools Hiện có

| Skill V3.0 | Trạng thái | Tập MCP Tools được phép gọi |
| :--- | :--- | :--- |
| `network-troubleshooting` | Pilot hoàn thiện | `nea_list_com_ports`, `nea_list_devices`, `nea_triage_device`, `nea_run_show`, `nea_ssh_jump_show`, `nea_get_running_config`, `nea_search_vendor_docs`, `nea_get_vendor_config_reference`, `nea_search_knowledge`, `nea_stage_config`, `nea_rollback_or_guide`, `nea_save_field_note` |
| `switching-diagnostics` | Dự kiến V3.0 | `nea_list_devices`, `nea_run_show`, `nea_ssh_jump_show`, `nea_triage_device`, `nea_get_running_config`, `nea_diff_configs`, `nea_search_vendor_docs`, `nea_get_vendor_config_reference`, `nea_search_knowledge` |
| `routing-diagnostics` | Dự kiến V3.0 | `nea_list_devices`, `nea_run_show`, `nea_ssh_jump_show`, `nea_triage_device`, `nea_get_running_config`, `nea_diff_configs`, `nea_search_vendor_docs`, `nea_get_vendor_config_reference`, `nea_search_knowledge` |
| `firewall-diagnostics` | Dự kiến V3.0 | `nea_list_devices`, `nea_run_show`, `nea_get_running_config`, `nea_diff_configs`, `nea_search_vendor_docs`, `nea_get_vendor_config_reference`, `nea_search_knowledge` |
| `wireless-diagnostics` | Dự kiến V3.0 | `nea_list_devices`, `nea_run_show`, `nea_get_running_config`, `nea_search_vendor_docs`, `nea_search_knowledge` |
| `device-configuration` | Dự kiến V3.0 | `nea_list_devices`, `nea_upsert_device`, `nea_get_running_config`, `nea_backup_config`, `nea_list_backups`, `nea_diff_configs`, `nea_list_vendor_docs`, `nea_get_vendor_config_reference`, `nea_search_vendor_docs`, `nea_stage_config`, `nea_apply_staged_config`, `nea_stage_batch_plan`, `nea_execute_batch_plan`, `nea_rollback_or_guide` |
| `network-device-discovery` | Dự kiến V3.0 | `nea_list_com_ports`, `nea_list_devices`, `nea_upsert_device`, `nea_triage_device`, `nea_run_show`, `nea_ssh_jump_show`, `nea_get_topology`, `nea_run_reconciliation`, `nea_list_vendor_docs`, `nea_search_vendor_docs` |

## 5. Kiểm toán 6 Vector Vượt rào Phê duyệt khi AI Host có Quyền Shell V3.0.2

| STT | Vector tấn công giả định | Cơ chế khóa thực tế | Trạng thái |
| :---: | :--- | :--- | :--- |
| 1 | AI Host tự chạy `nea approve` trong shell nền hoặc môi trường có biến `CLAUDECODE`, `ANTIGRAVITY_AGENT`, `CI` | `issue_approval` bắt buộc `OperatorConfirmationProof` tương tác; CLI từ chối ngay khi không có TTY thật hoặc tồn tại biến môi trường agent | `PASS` offline |
| 2 | AI Host pipe sẵn `echo YES` hoặc dùng tham số boolean để lừa bước xác nhận | `nea approve`, `nea deploy` và `nea bootstrap` sinh mã thử thách một lần `APPROVE <12_ky_tu_hash> <6_hex>` gắn hash kế hoạch và hỗ trợ PIN PBKDF2-HMAC-SHA256 lưu trong Credential Vault qua `--set-pin` | `PASS` offline |
| 3 | AI Host gọi `nea deploy --yes` hoặc `nea bootstrap --yes` để lách denylist MCP | Cờ `--yes` cho lệnh ghi thật bị chặn ngay với mã thoát `1` và ghi sự kiện `field.approval.denied` | `PASS` offline |
| 4 | Tái sử dụng token đã tiêu thụ hoặc dùng lại `batch_plan` đã áp dụng | Đánh dấu `consumed` trước khi mở kết nối, kiểm tra TTL, và chặn duyệt lại nếu bước trong plan đã ở trạng thái `applied` | `PASS` offline |
| 5 | Sửa đổi `manifest.yaml`, danh sách lệnh `verify_commands` hoặc sửa trực tiếp `.runtime/field_approvals/*.json` sau khi duyệt | `commands_sha256` khóa cả `manifest_sha256`, `execution_order` và `verify_commands`; tùy chọn `approval_signing_key` xác minh toàn vẹn `record_hmac` trên tệp phê duyệt | `PASS` offline |
| 6 | Cấp phê duyệt rỗng không có lệnh hoặc không gắn thiết bị cụ thể | Từ chối danh sách `commands` rỗng, `device_scope` rỗng và mọi `target_id` không tồn tại hoặc lệch hash | `PASS` offline |

Giới hạn còn lại: khi người vận hành không cài PIN qua `nea approve --set-pin` và cấp quyền cho AI Host mở pseudo-terminal PTY tùy ý dưới cùng tài khoản OS mà không bật hộp thoại hỏi duyệt lệnh của Host, Host vẫn đọc được prompt thử thách ngay trên PTY đó. Khuyến nghị bắt buộc cài PIN phê duyệt và giữ chế độ hỏi duyệt trước khi chạy lệnh shell cục bộ.
