# Ranh giới Module và Hợp đồng Application Services - NEA

Tài liệu này mô tả chi tiết ranh giới từng module trong kiến trúc **Modular Monolith 5 tầng** của **Network Engineer Agent - NEA** tại giai đoạn Phase 0.

---

## 1. Nguyên tắc phân tách ranh giới

- Toàn bộ luồng nghiệp vụ từ Layer 1 Giao diện người dùng và Layer 2 External Integration Gateway phải đi qua một điểm vào duy nhất là `core/application_services/`.
- Không đặt logic quy hoạch, sinh cấu hình hay thực thi mạng vào mã nguồn GUI, MCP Server, REST route hay Device Driver.
- Các lớp thực thi mạng tách bạch sáu vai trò độc lập: `Transport`, `Device Driver`, `Configuration Engine`, `Policy & Approval Engine`, `Deployment Engine` và `Validation Engine`.

---

## 2. Hợp đồng Application Services tại Phase 0

Các giao thức chuẩn hóa nằm tại [core/application_services/contracts.py](../core/application_services/contracts.py):

| Giao thức | Trách nhiệm chính | DTO chính |
| :--- | :--- | :--- |
| `ProjectServiceProtocol` | Tạo, đọc và liệt kê Network Project độc lập | `CreateProjectRequest`, `ProjectSummaryDTO` |
| `SkillServiceProtocol` | Liệt kê và khởi chạy Skill thông qua Skill Runner | `RunSkillRequest`, `SkillRunSummaryDTO` |
| `WorkflowServiceProtocol` | Đọc trạng thái và khôi phục workflow sau restart | `WorkflowSummaryDTO` |
| `ApprovalServiceProtocol` | Tiếp nhận quyết định L0-L3 gắn với `diff_hash` | `ApprovalDecisionRequest` |
| `DiscoveryServiceProtocol` | Liệt kê thiết bị theo 3 trạng thái `Discovered`, `Reachable`, `Authenticated` | Danh sách thiết bị theo Project |
| `AuditServiceProtocol` | Truy vấn nhật ký bất biến đã qua redaction | Danh sách bản ghi audit |

---

## 3. Trạng thái triển khai Module theo Phase 0

| Module / Gói | Vị trí | Trạng thái tại Phase 0 | Ghi chú tích hợp |
| :--- | :--- | :--- | :--- |
| Cấu hình cục bộ | `configs/settings.py` | Đã triển khai | Đọc biến môi trường `NEA_*`, bảo vệ `SecretStr` |
| Hệ thống ngoại lệ | `core/exceptions.py` | Đã triển khai | Chuẩn hóa 13 lớp lỗi nghiệp vụ và hạ tầng |
| Structured Logging | `core/logging.py` | Đã triển khai | JSON log xoay vòng, `correlation_id`, tự động redact |
| Skill Schema & Registry | `core/skills/` | Đã triển khai | Nạp và kiểm tra 2 manifest mẫu tại `configs/skills/` |
| Policy Foundation | `core/policy/`, `security/access_control/` | Đã triển khai | Đánh giá rủi ro L0-L3, chặn thao tác ngoài phạm vi |
| Database & Migrations | `database/` | Đã triển khai | 31 bảng SQLite với Alembic `0001` |
| Security Vault & Audit | `security/` | Đã triển khai | `SecretRedactor`, `CredentialVaultService`, `AuditLogService` |
| Runtime, Drivers, Network, AI, Gateway | `apps/`, `drivers/`, `network/`, `ai/`, `sdk/` | Chưa triển khai | Mở dần từ Phase 1 đến Phase 14 theo lộ trình |

---

## 4. Ranh giới MCP Server và MCP Client Adapter

- `apps/mcp_server/` thuộc Layer 2, đóng vai trò máy chủ cung cấp tool NEA cho Antigravity, Claude Code, Codex và AI-Village gọi vào `core/application_services/` dưới sự kiểm soát của `core/policy/`.
- `integrations/mcp_client/` thuộc Layer 4, chỉ dùng khi NEA cần kết nối MCP Server bên ngoài và luôn giữ cơ chế quay về driver nội bộ khi dịch vụ ngoài gián đoạn.
