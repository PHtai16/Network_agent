# Thiết kế Cơ sở dữ liệu NEA - Database Schema

Tài liệu này đặc tả cấu trúc **33 bảng SQLite** được quản lý qua SQLAlchemy 2.0 và Alembic (31 bảng nền tảng Phase 0 + 2 bảng mở rộng ở Phase 9/11), sẵn sàng chuyển đổi sang PostgreSQL khi mở rộng đa người dùng.

---

## 1. Quy ước lưu trữ và Toàn vẹn dữ liệu

- **Bật ràng buộc khóa ngoại bắt buộc**: Mọi kết nối SQLite qua [database/session.py](../database/session.py) đều bật `PRAGMA foreign_keys=ON` và chế độ ghi `PRAGMA journal_mode=WAL`.
- **Quản lý phiên bản schema**: Sử dụng Alembic với cấu hình tại [alembic.ini](../alembic.ini) và thư mục migration `database/migrations/versions/`.
- **Cấm lưu plaintext secrets**: Cơ sở dữ liệu tuyệt đối không lưu mật khẩu SSH, enable secret, token hay PPPoE credentials. Bảng `credentials_metadata` chỉ lưu khóa tham chiếu `vault_key` trỏ sang Windows Credential Vault.

---

## 2. Danh sách 33 bảng chuẩn hóa

| STT | Tên bảng | Nhóm nghiệp vụ | Ràng buộc và khóa chính yếu |
| :--- | :--- | :--- | :--- |
| 1 | `projects` | Project | PK `id`, unique `name`, CHECK `environment` và `status` |
| 2 | `project_files` | Project | FK `project_id -> projects.id` |
| 3 | `requirements` | Requirements | FK `project_id`, `source_file_id`, CHECK `confirmation_status` |
| 4 | `devices` | Inventory | FK `project_id`, CHECK `discovery_state` chỉ nhận `Discovered`, `Reachable`, `Authenticated` |
| 5 | `device_capabilities` | Driver & Capability | FK `device_id`, CHECK `verification_status` 7 nhãn chuẩn |
| 6 | `device_sessions` | Connection | FK `device_id`, lưu vết phiên và đường dẫn transcript |
| 7 | `device_facts` | Discovery | FK `device_id`, serial, uptime và facts JSON |
| 8 | `interfaces` | Discovery | FK `device_id`, tên cổng, MAC, trạng thái link |
| 9 | `vlans` | Network Plan | FK `project_id`, CHECK `vlan_id` trong dải `1..4094` |
| 10 | `ip_allocations` | IPAM | FK `project_id`, `vlan_ref_id`, CIDR và gateway |
| 11 | `topology_nodes` | Topology | FK `project_id`, `device_id`, CHECK `topology_layer` và `state_kind` |
| 12 | `topology_edges` | Topology | FK `project_id`, `source_node_id`, `target_node_id`, `evidence_json` |
| 13 | `reconciliation_drifts` | Reconciliation | FK `project_id`, `device_id`, đối chiếu Expected với Discovered |
| 14 | `investigation_hypotheses` | Adaptive Investigation | FK `project_id`, `skill_run_id`, CHECK trạng thái giả thuyết |
| 15 | `configurations` | Configuration | FK `project_id`, `device_id`, trỏ phiên bản đang hoạt động |
| 16 | `configuration_versions` | Configuration | FK `configuration_id`, lưu `rendered_config`, `diff_text`, `diff_hash` |
| 17 | `configuration_backups` | Backup | FK `project_id`, `device_id`, checksum SHA256 tệp backup |
| 18 | `skill_runs` | Skills | FK `project_id`, lưu `skill_id`, `skill_version`, input/output JSON |
| 19 | `workflows` | Workflow Engine | FK `project_id`, `skill_run_id`, CHECK 8 trạng thái workflow chuẩn |
| 20 | `workflow_tasks` | Workflow Engine | FK `workflow_id`, `device_id`, `idempotency_key` duy nhất |
| 21 | `workflow_events` | Observability | FK `project_id`, `workflow_id`, `task_id`, `device_id` |
| 22 | `approvals` | Governance | FK `project_id`, `workflow_id`, `device_id`, `config_version_id`, gắn chặt `diff_hash` và `approval_level` |
| 23 | `deployments` | Deployment | FK `project_id`, `workflow_id`, FK bắt buộc `approval_id` `ON DELETE RESTRICT` |
| 24 | `deployment_steps` | Deployment | FK `deployment_id`, `device_id`, thứ tự thực thi |
| 25 | `validation_runs` | Validation | FK `project_id`, `deployment_id` |
| 26 | `validation_results` | Validation | FK `validation_run_id`, `requirement_id`, CHECK `PASS`/`FAIL`/`WARNING`/`NOT_TESTED`/`BLOCKED` |
| 27 | `documentation_exports` | Documentation | FK `project_id`, cờ `redaction_verified` |
| 28 | `knowledge_items` | Learning Engine | Chỉ mục theo `vendor` và `skill_id`, CHECK 4 trạng thái tri thức |
| 29 | `knowledge_evidence` | Learning Engine | FK `knowledge_item_id`, bằng chứng kiểm chứng |
| 30 | `credentials_metadata` | Security Vault | FK `project_id`, `device_id`, `vault_key` duy nhất, không chứa secret |
| 31 | `audit_logs` | Security Audit | Nhật ký append-only bất biến lưu `correlation_id`, `actor`, `action`, `details_json` |
| 32 | `recovery_records` | Recovery Manager | FK `project_id`, `device_id`, `deployment_id`, `workflow_id`, `backup_id`, trạng thái `eligible` và `manual_guide_markdown` |
| 33 | `chat_messages` | Native AI Chat | FK `project_id` (`ON DELETE CASCADE`), CHECK `role IN ('user','assistant','system','tool')`, `metadata_json` |

---

## 3. Quy trình Migration an toàn

- Tạo migration mới khi đổi ORM model: `.venv\Scripts\python.exe -m alembic revision --autogenerate -m "mo_ta"`
- Áp dụng nâng cấp schema: `.venv\Scripts\python.exe -m alembic upgrade head`
- Kiểm thử khôi phục ngược khi phát triển: `.venv\Scripts\python.exe -m alembic downgrade base` trên cơ sở dữ liệu tạm của test, tuyệt đối không chạy `downgrade` phá hủy trên dữ liệu thật của người dùng khi chưa sao lưu và chưa có phê duyệt.
