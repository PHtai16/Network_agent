# Tiến độ dự án Network Engineer Agent - NEA (Lịch sử V1: Phase 0-14)

> **Chuyển đổi V2**: Chủ dự án đã phê duyệt kiến trúc NEA V2 (Antigravity Plugin + Field MCP Server + Offline CLI `nea`). Lộ trình và trạng thái hiện hành nằm tại [docs/PROGRESS_V2.md](PROGRESS_V2.md); tài liệu này giữ nguyên làm hồ sơ nghiệm thu v1.

- **Kho lưu trữ**: [https://github.com/PHtai16/Network_agent](https://github.com/PHtai16/Network_agent)
- **Kiến trúc chuẩn**: Modular Monolith 5 tầng, Local-First trên Windows, một nguồn logic duy nhất qua Application Services của Core Engine
- **Giao diện AI**: `BOTH` - Native AI Chat tích hợp và External Integration Gateway với `MCP Server`, `REST API`, `WebSocket` và `Python SDK` cho Antigravity, Claude Code, Codex và AI-Village
- **Core Skills khởi đầu**: `incident-investigation` và `network-deployment`
- **Cập nhật gần nhất**: 2026-12-06

---

## 1. Kiến trúc chuẩn 5 tầng, Tách 6 lớp trách nhiệm và Thứ tự ưu tiên

| Tầng | Tên tầng | Thành phần phụ trách chính |
| :--- | :--- | :--- |
| Layer 1 | User Interface | Desktop App trên Windows, Native AI Chat, Skill Management UI, Project Dashboard, Device Manager, Topology Designer, Configuration Review, Deployment & Approval Center, Validation Dashboard, Documentation Center, Learning & Knowledge Center |
| Layer 2 | External Integration Gateway | `MCP Server`, `REST API` `/api/v1/*`, `WebSocket`, `Python SDK`, Authentication & Authorization, Request Validation, Rate Limiting, Audit Logging |
| Layer 3 | Application Core & Skill Layer | Application Services, Skill Registry, Skill Runner, Core Skills `incident-investigation` và `network-deployment`, Project Manager, Requirement Parser, Discovery, Adaptive Investigation Engine, Network Planner, Topology Engine, Reconciliation Engine, Configuration Engine, Workflow Engine, Policy & Approval L0-L3, Deployment Engine, Validation Engine, Recovery Manager, Documentation Engine, Learning Engine |
| Layer 4 | Network Infrastructure & External Bridges | Transports Serial/USB, SSH, NETCONF, RESTCONF, Vendor API, Connection & Console Session Manager, Device Driver Registry, Capability Registry, `MCP Client Adapter` kèm fallback driver nội bộ, GNS3, EVE-NG, Ansible |
| Layer 5 | Data & Security | SQLite Database 28+ bảng, Config Backup Storage, Project Files, Windows Credential Vault, Knowledge DB, Workflow State Storage, Audit Log, Event History |

Tách bạch 6 lớp trách nhiệm thực thi mạng: `Transport` -> `Device Driver` -> `Configuration Engine` -> `Policy & Approval Engine` -> `Deployment Engine` -> `Validation Engine`. Device Driver chỉ giữ phần nhận diện, thu thập dữ liệu chuẩn hóa và thao tác nguyên tử theo capability, không gánh trách nhiệm sinh cấu hình Blueprint hay kiểm tra business policy.

Thứ tự ưu tiên khi ra quyết định kỹ thuật: `1. Security` -> `2. Data Integrity` -> `3. Correctness` -> `4. Reliability` -> `5. Recoverability` -> `6. Integration` -> `7. Usability` -> `8. Performance` -> `9. Extensibility`.

---

## 2. Quy ước trạng thái, 7 Nhãn nghiệm thu và Definition of Done

### Trạng thái công việc
- `PENDING`: Chưa bắt đầu triển khai.
- `IN_PROGRESS`: Đang xây dựng hoặc đang chạy kiểm thử.
- `BLOCKED`: Gặp lỗi thiết kế, thiếu quyền/phần cứng hoặc không đạt tiêu chí nghiệm thu bắt buộc.
- `DONE`: Đã hoàn tất mã nguồn, tài liệu và có bằng chứng kiểm thử thực tế kèm mã commit hợp lệ.

### 7 Nhãn nghiệm thu bắt buộc
- `NOT_IMPLEMENTED`: Chưa có mã nguồn triển khai.
- `IMPLEMENTED`: Đã tích hợp mã nguồn vào hệ thống nhưng chưa hoàn tất kiểm thử.
- `UNIT_VERIFIED`: Vượt qua toàn bộ unit test độc lập cho module.
- `OFFLINE_INTEGRATION_VERIFIED`: Phối hợp thành công nhiều module hoặc với mock device.
- `SIMULATOR_VERIFIED`: Kiểm chứng thành công trên môi trường mô phỏng GNS3 hoặc EVE-NG.
- `PHYSICAL_DEVICE_VERIFIED`: Xác minh trực tiếp trên thiết bị vật lý đúng vendor, model và firmware khi có sự cho phép của người dùng.
- `BLOCKED`: Không thể nghiệm thu do lỗi chặn hoặc thiếu điều kiện kiểm chứng.

### Quy tắc Definition of Done
- Một module chỉ đạt `DONE` khi có implementation thực tế, interface rõ ràng, error handling, structured logging, unit tests, integration tests phù hợp, tài liệu, tích hợp vào Application Services, không làm hỏng chức năng hiện có và có bằng chứng kiểm thử.
- Phần trăm hoàn thành từng Phase được tính theo tiêu chí nghiệm thu thực tế, tuyệt đối không ước lượng cảm tính và không dùng kết quả mock/unit để khẳng định hỗ trợ thiết bị vật lý.

---

## 3. Bảng tổng quan tiến độ các Phase

| Phase | Tên giai đoạn | Hạng mục hoàn thành | % Hoàn thành | Trạng thái | Nhãn nghiệm thu cao nhất | Commit tham chiếu |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| INIT | Khởi tạo kho dự án và bộ 5 tài liệu nền | 2 / 2 | 100% | DONE | - | `4c3c66f` |
| Phase 0 | Architecture & Foundation | 11 / 11 | 100% | DONE | `OFFLINE_INTEGRATION_VERIFIED` | `857b6f9` |
| Phase 1 | Desktop & Core Runtime | 7 / 7 | 100% | DONE | `OFFLINE_INTEGRATION_VERIFIED` | `c309e70` |
| Phase 2 | Device Connection Engine | 8 / 8 | 100% | DONE | `OFFLINE_INTEGRATION_VERIFIED` | `fd49c40` |
| Phase 3 | Device Driver Framework | 6 / 6 | 100% | DONE | `OFFLINE_INTEGRATION_VERIFIED` | `eb45bf0` |
| Phase 4 | Discovery & Adaptive Investigation | 9 / 9 | 100% | DONE | `OFFLINE_INTEGRATION_VERIFIED` | `618f9d1` |
| Phase 5 | Requirement Importer | 6 / 6 | 100% | DONE | `OFFLINE_INTEGRATION_VERIFIED` | `9f097ef` |
| Phase 6 | Network Planning, Reconciliation & Topology | 9 / 9 | 100% | DONE | `OFFLINE_INTEGRATION_VERIFIED` | `0c0877c` |
| Phase 7 | Configuration Engine | 7 / 7 | 100% | DONE | `OFFLINE_INTEGRATION_VERIFIED` | `2cfeba3` |
| Phase 8 | Skill Runner, Workflow & Deployment | 9 / 9 | 100% | DONE | `OFFLINE_INTEGRATION_VERIFIED` | `6b53f2d`, `d947ca2` |
| Phase 9 | Validation, Recovery & Skills E2E | 7 / 7 | 100% | DONE | `OFFLINE_INTEGRATION_VERIFIED` | `3a91a43` |
| Phase 10 | Documentation Engine | 6 / 6 | 100% | DONE | `OFFLINE_INTEGRATION_VERIFIED` | `070e18c` |
| Phase 11 | Native AI Chat & Skill UI | 7 / 7 | 100% | DONE | `OFFLINE_INTEGRATION_VERIFIED` | `37186d0` |
| Phase 12 | MCP Server & External Integration | 8 / 8 | 100% | DONE | `OFFLINE_INTEGRATION_VERIFIED` | `dd017e7` |
| Phase 13 | Learning & Knowledge Engine | 7 / 7 | 100% | DONE | `OFFLINE_INTEGRATION_VERIFIED` | `ae50d12` |
| Phase 14 | End-to-End Hardening & Packaging | 7 / 7 | 100% | DONE | `OFFLINE_INTEGRATION_VERIFIED` | `493c0a1` |

---

## 4. Danh mục công việc chi tiết theo Phase

### INIT - Khởi tạo kho dự án và 5 Tài liệu nền
- [x] `INIT.01` Tạo `.gitignore`, `README.md` và `docs/PROGRESS.md`, khởi tạo Git và đồng bộ commit đầu tiên lên `PHtai16/Network_agent`. | Trạng thái: `DONE` | Nhãn: `-` | Bằng chứng: commit `4c3c66f` trên nhánh `main`
- [x] `INIT.02` Chốt bộ 5 tài liệu nền thống nhất gồm `README.md`, `docs/PROGRESS.md`, `docs/ARCHITECTURE.md`, `docs/SKILL_SPECIFICATION.md` và `docs/WORKFLOW_SPECIFICATION.md` và đồng bộ Git. | Trạng thái: `DONE` | Nhãn: `-` | Bằng chứng: Đã chốt đủ 5 tài liệu nền và đồng bộ lên nhánh main

### Phase 0 - Architecture & Foundation
- [x] `P00.01` Audit toàn bộ workspace, Git status, dependencies, khả năng tái sử dụng và các rủi ro kỹ thuật hiện hữu. | Trạng thái: `DONE` | Nhãn: `UNIT_VERIFIED` | Bằng chứng: Xác minh Python 3.13.13, Node v24.18, SQLite 3.50.4 và `rustc`/`cargo` chưa cài đặt
- [x] `P00.02` Chốt chi tiết ranh giới Application Services, tách bạch 6 lớp trách nhiệm thực thi mạng và ranh giới `MCP Server` với `MCP Client Adapter` trong `docs/MODULES.md`. | Trạng thái: `DONE` | Nhãn: `UNIT_VERIFIED` | Bằng chứng: `docs/MODULES.md` và `core/application_services/contracts.py`, commit `857b6f9`
- [x] `P00.03` Chốt schema Pydantic v2 cho Skill Manifest và hợp đồng chuẩn hóa của `Skill Registry` dựa trên `docs/SKILL_SPECIFICATION.md`. | Trạng thái: `DONE` | Nhãn: `UNIT_VERIFIED` | Bằng chứng: `core/skills/manifest.py`, `core/skills/registry.py`, `configs/skills/*.yaml`, 3 unit tests PASS, commit `857b6f9`
- [x] `P00.04` Xây dựng cấu trúc thư mục mã nguồn giai đoạn nền tảng, không tạo sẵn hàng loạt thư mục rỗng. | Trạng thái: `DONE` | Nhãn: `UNIT_VERIFIED` | Bằng chứng: 56 thư mục `.gitkeep` kèm các gói triển khai Phase 0 tại `configs/`, `core/`, `database/`, `security/`, `tests/`, commit `5ccc072`
- [x] `P00.05` Thiết kế và khởi tạo SQLite schema 31 bảng cho Project, Skill Run, Investigation Hypothesis, Reconciliation Drift, Workflow và Audit Log kèm Alembic migration trong `docs/DATABASE_SCHEMA.md`. | Trạng thái: `DONE` | Nhãn: `OFFLINE_INTEGRATION_VERIFIED` | Bằng chứng: `database/models/entities.py`, `77bca982e483_initial_nea_schema.py`, test round-trip `upgrade`/`downgrade` và FK/CHECK PASS, commit `857b6f9`
- [x] `P00.06` Xây dựng hệ thống structured logging có correlation ID, rotation và bộ lọc redaction tự động chặn credentials. | Trạng thái: `DONE` | Nhãn: `UNIT_VERIFIED` | Bằng chứng: `core/logging.py`, `security/redaction/redactor.py`, 2 unit/security tests PASS, commit `0354e61`
- [x] `P00.07` Xây dựng lớp quản lý cấu hình cục bộ và môi trường chạy tách biệt dữ liệu nhạy cảm. | Trạng thái: `DONE` | Nhãn: `UNIT_VERIFIED` | Bằng chứng: `configs/settings.py`, `.env.example`, `.env.test.example`, 4 unit tests PASS, commit `5ccc072`
- [x] `P00.08` Thiết lập nền tảng bảo mật và Windows Credential Vault kèm audit trail trong `docs/SECURITY.md`. | Trạng thái: `DONE` | Nhãn: `OFFLINE_INTEGRATION_VERIFIED` | Bằng chứng: `security/credentials/vault.py`, `security/audit/audit_logger.py`, `security/access_control/permissions.py`, security tests PASS, commits `0354e61` và `857b6f9`
- [x] `P00.09` Thiết lập hạ tầng kiểm thử chuẩn với `pytest`, shared fixtures, type checking và lint trong `docs/TESTING.md`. | Trạng thái: `DONE` | Nhãn: `UNIT_VERIFIED` | Bằng chứng: `pyproject.toml`, `tests/conftest.py`, `pytest` 17/17 PASS, `ruff` 0 lỗi, `mypy` 0 lỗi trên 36 file, commit `5ccc072`
- [x] `P00.10` Hoàn thiện `docs/ROADMAP.md` đồng bộ khung Phase 0 đến Phase 14 và mốc nghiệm thu sớm 2 Core Skills. | Trạng thái: `DONE` | Nhãn: `UNIT_VERIFIED` | Bằng chứng: `docs/ROADMAP.md` đồng bộ đầy đủ 3 Giai đoạn và ưu tiên Local Web App
- [x] `P00.11` Hoàn thiện bản build nền tảng đầu tiên chạy sạch với kiểm tra migration và unit test cơ bản. | Trạng thái: `DONE` | Nhãn: `OFFLINE_INTEGRATION_VERIFIED` | Bằng chứng: `uv pip install -e .[dev]` và full Phase 0 Gate đạt 17/17 PASS, `ruff` 0 lỗi, `mypy` 0 lỗi, commit `857b6f9`

**Tiêu chí nghiệm thu Phase 0**: Hoàn tất đặc tả module, Skill Manifest schema, migration SQLite chạy sạch, bộ khung logging, vault và test foundation đạt kiểm chứng ban đầu. -> **ĐÃ ĐẠT**

### Phase 1 - Desktop & Core Runtime
- [x] `P01.01` Xây dựng Backend Runtime bằng Python + FastAPI phục vụ local API và Application Services. | Trạng thái: `DONE` | Nhãn: `OFFLINE_INTEGRATION_VERIFIED` | Bằng chứng: `apps/api/main.py`, `apps/api/schemas.py`, `f5a2c11`
- [x] `P01.02` Hoàn thiện vòng đời khởi động, đóng ứng dụng, SQLite database migration và backup/restore tự động. | Trạng thái: `DONE` | Nhãn: `OFFLINE_INTEGRATION_VERIFIED` | Bằng chứng: `core/application_services/container.py`, `database/repositories/`, `3a33cb7`
- [x] `P01.03` Xây dựng Network Project Manager hỗ trợ Create, Open, Import, Export, Archive, Backup và Restore với cơ chế cách ly dữ liệu giữa các Project. | Trạng thái: `DONE` | Nhãn: `UNIT_VERIFIED` | Bằng chứng: `core/application_services/project_service.py`, 2 tests PASS, `3a33cb7`
- [x] `P01.04` Xây dựng Frontend React + TypeScript + Vite và màn hình Project Dashboard cùng Project Workspace khung. | Trạng thái: `DONE` | Nhãn: `OFFLINE_INTEGRATION_VERIFIED` | Bằng chứng: `apps/desktop/src/App.tsx`, `apps/desktop/src/api/client.ts`, `tsc --noEmit` và `vite build` 0 lỗi, `c309e70`
- [x] `P01.05` Đánh giá thực tế chi phí vận hành, kích thước, bảo mật và tích hợp Windows để chọn và cấu hình Tauri hoặc Local Web App làm Desktop Runtime. | Trạng thái: `DONE` | Nhãn: `OFFLINE_INTEGRATION_VERIFIED` | Bằng chứng: Chọn Local Web App qua FastAPI phục vụ `apps/desktop/dist` do máy chưa có Rust/Cargo; đánh giá Tauri ở Phase 14 theo `docs/ROADMAP.md`
- [x] `P01.06` Hoàn thành Vertical Slice đầu cuối: tạo Project, lưu vào database, mở trên GUI, gọi API, tạo và theo dõi Workflow mẫu, khởi động lại ứng dụng và khôi phục nguyên trạng thái. | Trạng thái: `DONE` | Nhãn: `OFFLINE_INTEGRATION_VERIFIED` | Bằng chứng: `core/workflow/engine.py`, `tests/integration/test_phase1_vertical_slice.py` PASS qua 2 chu kỳ khởi động app, `f5a2c11`, `c309e70`
- [x] `P01.07` Chạy kiểm thử tích hợp API - DB và xác minh giao diện thực tế khi khởi chạy ứng dụng. | Trạng thái: `DONE` | Nhãn: `OFFLINE_INTEGRATION_VERIFIED` | Bằng chứng: FastAPI phục vụ `GET /` và `/api/v1/*`, full suite 20/20 PASS, `ruff` 0 lỗi, `mypy` 0 lỗi trên 48 file, `c309e70`

**Tiêu chí nghiệm thu Phase 1**: Ứng dụng khởi chạy ổn định trên Windows, tạo và mở lại Project không mất dữ liệu sau restart, GUI gọi đúng Application Services thực tế. -> **ĐÃ ĐẠT**

### Phase 2 - Device Connection Engine
- [x] `P02.01` Xây dựng bộ phát hiện cổng COM và USB Serial trên Windows, nhận diện tình trạng cổng đang bị PuTTY, Tera Term hoặc tiến trình khác chiếm giữ. | Trạng thái: `DONE` | Nhãn: `UNIT_VERIFIED` | Bằng chứng: `transports/serial/connector.py` hàm `detect_windows_com_ports` và `detect_running_terminal_processes`, unit test PASS
- [x] `P02.02` Xây dựng Serial/USB Console Connector qua `pySerial` kèm quản lý độc quyền serial session. | Trạng thái: `DONE` | Nhãn: `OFFLINE_INTEGRATION_VERIFIED` | Bằng chứng: `PySerialBackend` và `SerialTransport` cùng exclusive COM lock trên `ConnectionSessionManager`, tests PASS
- [x] `P02.03` Xây dựng SSH Connector qua `Scrapli` và `Netmiko` có kiểm soát timeout thực thi lệnh. | Trạng thái: `DONE` | Nhãn: `UNIT_VERIFIED` | Bằng chứng: `transports/ssh/connector.py` với `NetmikoSshBackend`, transient retry không retry lỗi xác thực, tests PASS
- [x] `P02.04` Xây dựng khung kết nối nền tảng cho NETCONF, RESTCONF và Vendor API Connector. | Trạng thái: `DONE` | Nhãn: `UNIT_VERIFIED` | Bằng chứng: `transports/netconf/connector.py`, `transports/restconf/connector.py`, `transports/vendor_api/connector.py` kèm `httpx.MockTransport` và mock NETCONF backend PASS
- [x] `P02.05` Xây dựng Connection Session Manager và Console Session Manager nội bộ để không phụ thuộc PuTTY hay Tera Term. | Trạng thái: `DONE` | Nhãn: `OFFLINE_INTEGRATION_VERIFIED` | Bằng chứng: `transports/session_manager/manager.py` tích hợp vào `AppContainer.session_manager` và persistence `device_sessions`
- [x] `P02.06` Cài đặt đầy đủ Connection State, Connection Timeout, Retry Policy, Session Timeout, Reconnect Strategy và Session Lock. | Trạng thái: `DONE` | Nhãn: `OFFLINE_INTEGRATION_VERIFIED` | Bằng chứng: `transports/base.py`, `run_with_retry`, exclusive target lock sinh `ConflictError`, `reconnect`, `execute_config` kiểm duyệt `ApprovalModel`
- [x] `P02.07` Xây dựng Secure Transcript Handling lọc sạch mật khẩu và dữ liệu nhạy cảm trước khi lưu hoặc hiển thị. | Trạng thái: `DONE` | Nhãn: `OFFLINE_INTEGRATION_VERIFIED` | Bằng chứng: `SecureTranscriptWriter` tích hợp `SecretRedactor`, xác minh 0 byte secret lọt vào tệp transcript
- [x] `P02.08` Kiểm thử với mock serial device, mock SSH device, các tình huống lỗi kết nối và xác minh log redaction. | Trạng thái: `DONE` | Nhãn: `OFFLINE_INTEGRATION_VERIFIED` | Bằng chứng: `tests/unit/test_phase2_transports_and_sessions.py`, full suite 27/27 PASS, `ruff` 0 lỗi, `mypy` 0 lỗi trên 63 file

**Tiêu chí nghiệm thu Phase 2**: Phát hiện chính xác cổng COM, kết nối thành công với mock Serial và mock SSH, xử lý lỗi và timeout đúng chuẩn, quản lý độc quyền session và không rò rỉ credentials vào log. -> **ĐÃ ĐẠT**

### Phase 3 - Device Driver Framework
- [x] `P03.01` Xây dựng Generic Driver SDK với hợp đồng sạch tách biệt khỏi Configuration Engine: `identify_device()`, `connect()`, `disconnect()`, `collect_facts()`, `discover_interfaces()`, `discover_vlans()`, `discover_neighbors()`, `get_running_config()`, `validate_vendor_syntax()`, `backup_config()`, `apply_config()`, `verify_state()`, `restore_config()`. | Trạng thái: `DONE` | Nhãn: `OFFLINE_INTEGRATION_VERIFIED` | Bằng chứng: `drivers/base/sdk.py`, kiểm chứng đủ 13 phương thức và không có `generate_config()`
- [x] `P03.02` Xây dựng Device Driver Registry và Device Capability Registry lưu Vendor, Model, Firmware Range, Supported Protocol, Supported/Unsupported Operations, Known Limitations và Verification Status. | Trạng thái: `DONE` | Nhãn: `OFFLINE_INTEGRATION_VERIFIED` | Bằng chứng: `drivers/base/registry.py`, tích hợp vào `AppContainer.driver_registry` và `capability_registry`
- [x] `P03.03` Xây dựng bộ Device Identification xác định vendor, model, OS và firmware theo từng mức độ tin cậy. | Trạng thái: `DONE` | Nhãn: `UNIT_VERIFIED` | Bằng chứng: `identify_vendor_from_output` phân loại Wave 1 và nhận diện banner Wave 2 cùng mức tin cậy
- [x] `P03.04` Triển khai nhóm driver ưu tiên cho Cisco, MikroTik và Fortinet theo đúng model và capability thực tế. | Trạng thái: `DONE` | Nhãn: `OFFLINE_INTEGRATION_VERIFIED` | Bằng chứng: `drivers/cisco/driver.py`, `drivers/mikrotik/driver.py`, `drivers/fortinet/driver.py` kèm parser và kiểm tra cú pháp chéo
- [x] `P03.05` Thiết lập khung khai báo và mở rộng có kiểm chứng cho TP-Link, Juniper, Huawei, Ruijie và Aruba mà không tuyên bố hỗ trợ vượt quá phạm vi đã test. | Trạng thái: `DONE` | Nhãn: `UNIT_VERIFIED` | Bằng chứng: `CapabilityRegistry` giữ trạng thái `NOT_IMPLEMENTED` cho 5 hãng Wave 2 và ném `NotFoundError` khi chưa cài driver
- [x] `P03.06` Chạy mock integration test cho hợp đồng driver, kiểm tra phân biệt unsupported capability và hoàn thiện `docs/DRIVER_SDK.md`. | Trạng thái: `DONE` | Nhãn: `OFFLINE_INTEGRATION_VERIFIED` | Bằng chứng: `docs/DRIVER_SDK.md`, `tests/unit/test_phase3_drivers_and_registry.py`, full suite 30/30 PASS, `ruff` 0 lỗi, `mypy` 0 lỗi trên 75 file

**Tiêu chí nghiệm thu Phase 3**: Đăng ký và truy xuất được driver theo capability, giữ đúng ranh giới sạch không chứa logic Blueprint của Configuration Engine, pass mock integration tests và có tài liệu SDK. -> **ĐÃ ĐẠT**

### Phase 4 - Discovery & Adaptive Investigation
- [x] `P04.01` Thu thập và chuẩn hóa Device Facts gồm vendor, model, firmware/OS version, hostname, serial number khi đọc an toàn và management IP. | Trạng thái: `DONE` | Nhãn: `OFFLINE_INTEGRATION_VERIFIED` | Bằng chứng: `network/discovery/engine.py` kết hợp Wave 1 Drivers và `InventoryService` lưu `device_facts`
- [x] `P04.02` Khám phá Interface, Interface Status, MAC Address, VLAN, Trunk/Access Mode, Routing Table, ARP Table, MAC Table và Running Configuration kèm phân biệt dữ liệu thiếu với tính năng không hỗ trợ. | Trạng thái: `DONE` | Nhãn: `OFFLINE_INTEGRATION_VERIFIED` | Bằng chứng: `network/inventory/service.py` lưu `interfaces`, `vlans`, `device_facts` qua `CapabilityRegistry`
- [x] `P04.03` Khám phá láng giềng qua CDP/LLDP và xây dựng Multi-hop Discovery phân tách ba trạng thái thiết bị: `Discovered`, `Reachable` và `Authenticated`. | Trạng thái: `DONE` | Nhãn: `OFFLINE_INTEGRATION_VERIFIED` | Bằng chứng: `network/discovery/engine.py` và `DiscoveryState` 3 trạng thái kiểm chứng trên topo 3 tầng
- [x] `P04.04` Cài đặt đầy đủ bảy cơ chế kiểm soát khám phá đa tầng: `Multi-hop Discovery`, `Discovery Depth Limit`, `Device Deduplication`, `Network Scope`, `Connection Budget`, `Credential Profile` và `Discovery Evidence`. | Trạng thái: `DONE` | Nhãn: `OFFLINE_INTEGRATION_VERIFIED` | Bằng chứng: `DiscoveryRequest` kiểm chứng `max_depth`, dedup chu trình, lọc CIDR `Network Scope`, `connection_budget`, anti-lockout `CredentialProfileRef` và `DiscoveryEvidence`
- [x] `P04.05` Xử lý an toàn các thiết bị chỉ ở trạng thái `Discovered` thiếu IP quản trị hoặc chưa mở SSH bằng cách ghi nhận vào inventory và dừng chờ người dùng cung cấp phương thức truy cập thay vì đoán tự đăng nhập. | Trạng thái: `DONE` | Nhãn: `OFFLINE_INTEGRATION_VERIFIED` | Bằng chứng: Láng giềng thiếu IP hoặc chặn scope giữ `Discovered` kèm `user_action_required`
- [x] `P04.06` Xây dựng **Adaptive Investigation Engine** tiếp nhận triệu chứng, xác định phạm vi thiết bị/dịch vụ, thu thập bằng chứng ban đầu và quản lý vòng đời giả thuyết nguyên nhân. | Trạng thái: `DONE` | Nhãn: `OFFLINE_INTEGRATION_VERIFIED` | Bằng chứng: `network/investigation/engine.py` lưu `investigation_hypotheses`
- [x] `P04.07` Cài đặt bộ chọn phép kiểm tra động dựa trên bằng chứng bước trước, loại bỏ nhánh kiểm tra thừa khi đã xác minh đúng, chống lặp vô hạn và tách biệt nguyên nhân có bằng chứng với giả thuyết chưa đủ dữ liệu. | Trạng thái: `DONE` | Nhãn: `OFFLINE_INTEGRATION_VERIFIED` | Bằng chứng: Cắt nhánh thừa `vlan_trunk_verification`, chốt root cause khi có chứng cứ và chặn vòng lặp theo `max_steps`
- [x] `P04.08` Lưu trữ Device Inventory bền vững và xây dựng màn hình Device Manager trên GUI kèm giao diện Console/SSH session. | Trạng thái: `DONE` | Nhãn: `OFFLINE_INTEGRATION_VERIFIED` | Bằng chứng: `apps/api/main.py` `/api/v1/discovery/serial-ports`, `/api/v1/projects/{id}/devices`, `/api/v1/projects/{id}/sessions`, `/api/v1/projects/{id}/hypotheses` và tab Devices & Sessions trên `apps/desktop/src/App.tsx`
- [x] `P04.09` Kiểm thử tích hợp Multi-hop Discovery trên topo nhiều tầng giả lập và kịch bản điều tra thích ứng như mất Internet tầng 3. | Trạng thái: `DONE` | Nhãn: `OFFLINE_INTEGRATION_VERIFIED` | Bằng chứng: `tests/integration/test_phase4_discovery_and_investigation.py`, full suite 32/32 PASS, `ruff` 0 lỗi, `mypy` 0 lỗi trên 83 file, `vite build` sạch

**Tiêu chí nghiệm thu Phase 4**: Khám phá đa tầng từ thiết bị gốc tách bạch 3 trạng thái `Discovered`/`Reachable`/`Authenticated`, điều tra sự cố nhiều bước theo bằng chứng thay vì danh sách lệnh cứng và hiển thị đầy đủ trên GUI. -> **ĐÃ ĐẠT**

### Phase 5 - Requirement Importer
- [x] `P05.01` Xây dựng Importer đọc được DOCX, PDF, XLSX, CSV, TXT, PNG/JPG, sơ đồ mạng và file cấu hình sẵn có mà không yêu cầu lưu plaintext credentials trong thư mục Project. | Trạng thái: `DONE` | Nhãn: `OFFLINE_INTEGRATION_VERIFIED` | Bằng chứng: `network/requirements/importer.py` đọc DOCX/PDF/XLSX/CSV/TXT/CFG/ảnh, lọc sạch plaintext credentials trước khi lưu
- [x] `P05.02` Xây dựng Requirement Parser nhận diện thiết bị và trích xuất VLAN, subnet, gateway, routing và firewall policy thành dữ liệu có cấu trúc kiểm thử được. | Trạng thái: `DONE` | Nhãn: `UNIT_VERIFIED` | Bằng chứng: `network/requirements/parser.py` trích xuất `device`, `vlan`, `subnet`, `routing`, `firewall_policy`, `wan_pppoe`, `service_profile`
- [x] `P05.03` Xây dựng bộ Contradiction Detection phát hiện các xung đột trong yêu cầu đầu vào. | Trạng thái: `DONE` | Nhãn: `UNIT_VERIFIED` | Bằng chứng: Phát hiện xung đột VLAN, subnet IPv4 chồng lấn, trùng IP quản trị và policy đối nghịch
- [x] `P05.04` Xây dựng bộ Missing Information Detection chỉ rõ các thông tin bắt buộc còn thiếu trước khi lập kế hoạch. | Trạng thái: `DONE` | Nhãn: `UNIT_VERIFIED` | Bằng chứng: Phát hiện VLAN thiếu subnet, PPPoE thiếu ISP VLAN hoặc Vault key, thiết bị thiếu vendor
- [x] `P05.05` Tách bạch dữ liệu đã xác nhận với dữ liệu suy luận, ngăn chặn tuyệt đối việc tự biến giả định thành yêu cầu chính thức. | Trạng thái: `DONE` | Nhãn: `OFFLINE_INTEGRATION_VERIFIED` | Bằng chứng: Mọi dữ liệu tự trích xuất gắn mặc định `inferred` trong SQLite và chỉ sang `confirmed` sau thao tác duyệt
- [x] `P05.06` Xây dựng luồng Human Confirmation cho phép người dùng rà soát và chỉnh sửa dữ liệu trích xuất trên GUI. | Trạng thái: `DONE` | Nhãn: `OFFLINE_INTEGRATION_VERIFIED` | Bằng chứng: `network/requirements/service.py`, REST `/api/v1/projects/{id}/requirements*`, tab Requirements trên GUI, 34/34 PASS, `ruff` 0 lỗi, `mypy` 0 lỗi trên 89 file

**Tiêu chí nghiệm thu Phase 5**: Đọc được bộ file mẫu đa định dạng, trích xuất đúng thiết bị và yêu cầu, bắt được mâu thuẫn/thiếu sót và cho phép người dùng chỉnh sửa xác nhận trên GUI. -> **ĐÃ ĐẠT**

### Phase 6 - Network Planning, Reconciliation & Topology
- [x] `P06.01` Xây dựng IP Address Management hỗ trợ IPv4, CIDR, subnet calculation, gateway allocation, DHCP pool, static allocation, phát hiện trùng IP và xung đột địa chỉ. | Trạng thái: `DONE` | Nhãn: `OFFLINE_INTEGRATION_VERIFIED` | Bằng chứng: `network/planning/ipam.py` tính subnet/gateway/DHCP/static và phát hiện overlap hoặc trùng IP
- [x] `P06.02` Xây dựng bộ lập kế hoạch Physical Design và Logical Design cho VLAN, vai trò Core/Distribution/Access, Router, Firewall, Server và End Devices. | Trạng thái: `DONE` | Nhãn: `OFFLINE_INTEGRATION_VERIFIED` | Bằng chứng: `network/planning/models.py` và `NetworkPlanningService` lưu `vlans`, `ip_allocations`, `topology_nodes`
- [x] `P06.03` Xây dựng **Network Service Profiles** có thể bật theo yêu cầu từng công trình, bao gồm hồ sơ chuyên biệt **Camera/NVR** với Camera VLAN, NVR VLAN, IP Allocation, PoE Capability Inventory, Camera-to-NVR Connectivity, DHCP/Static IP, Management Access Policy và Network Reachability Tests. | Trạng thái: `DONE` | Nhãn: `OFFLINE_INTEGRATION_VERIFIED` | Bằng chứng: `CameraNvrProfileSpec` tự dựng VLAN 20/21, NVR static IP, policy `ALLOW_CAMERA_TO_NVR` và test kịch bản
- [x] `P06.04` Thiết kế Routing, DHCP, DNS, NAT, Management Network và chuẩn hóa Network Policy kèm Source, Destination, Service, Action, Direction, Priority và Verification Test. | Trạng thái: `DONE` | Nhãn: `UNIT_VERIFIED` | Bằng chứng: `RoutingPlanEntry`, `NatRuleSpec`, `NormalizedPolicyRule`, `DhcpPoolSpec`
- [x] `P06.05` Xây dựng bộ thiết kế WAN/PPPoE Client lấy thông tin xác thực từ Credential Vault và không tự suy đoán tham số ISP như VLAN hay username. | Trạng thái: `DONE` | Nhãn: `OFFLINE_INTEGRATION_VERIFIED` | Bằng chứng: `WanPppoePlan` từ chối thiếu `isp_vlan_id` hoặc Vault key và kiểm tra tồn tại trong `CredentialVaultService`
- [x] `P06.06` Xây dựng Topology Engine dạng dữ liệu có cấu trúc, chuyển đổi giữa Physical và Logical View và phân tách rõ Expected Topology, Discovered Topology và Verified Topology. | Trạng thái: `DONE` | Nhãn: `OFFLINE_INTEGRATION_VERIFIED` | Bằng chứng: `network/topology/service.py` chặn gán `verified` cho cạnh thiết kế suy đoán
- [x] `P06.07` Xây dựng **Reconciliation Engine** đối chiếu `Expected State` với `Discovered State` để phát hiện lệch cổng uplink, khác model/firmware, lệch VLAN hiện có hoặc thiết bị chưa có IP quản trị và điều chỉnh kế hoạch có kiểm soát. | Trạng thái: `DONE` | Nhãn: `OFFLINE_INTEGRATION_VERIFIED` | Bằng chứng: `network/reconciliation/engine.py` phát hiện đủ các loại sai lệch và lưu `reconciliation_drifts`
- [x] `P06.08` Xây dựng bảng Port Mapping đầy đủ Device A/B, Interface A/B, VLAN, Link Status, Neighbor Evidence, Verification Method, Timestamp và Confidence. | Trạng thái: `DONE` | Nhãn: `OFFLINE_INTEGRATION_VERIFIED` | Bằng chứng: `PortMappingEntry` phân tách trạng thái `planned_unverified`, `discovered`, `verified`
- [x] `P06.09` Xây dựng Topology Designer và màn hình đối soát Reconciliation trên GUI bằng React Flow hỗ trợ xem, sửa và xuất dữ liệu sơ đồ. | Trạng thái: `DONE` | Nhãn: `OFFLINE_INTEGRATION_VERIFIED` | Bằng chứng: `apps/desktop/src/components/TopologyView.tsx` dùng `@xyflow/react`, 36/36 PASS, `ruff` 0 lỗi, `mypy` 0 lỗi trên 98 file, `vite build` sạch

**Tiêu chí nghiệm thu Phase 6**: Sinh được thiết kế có cấu trúc kèm Service Profiles, đối soát được sai lệch giữa thiết kế và hiện trạng thực tế, chỉnh sửa và xuất được topology trên GUI mà không gán nhãn xác minh cho kết nối suy đoán. -> **ĐÃ ĐẠT**

### Phase 7 - Configuration Engine
- [x] `P07.01` Xây dựng kho Vendor-specific Configuration Templates tách biệt theo từng hãng, model và phiên bản firmware. | Trạng thái: `DONE` | Nhãn: `OFFLINE_INTEGRATION_VERIFIED` | Bằng chứng: `network/configuration/templates.py` sinh cấu hình cho Cisco, MikroTik và Fortinet tách khỏi Device Driver
- [x] `P07.02` Xây dựng Configuration Renderer độc lập với Device Driver để sinh cấu hình từ Device Facts, Model, Firmware, Existing Config, Network Blueprint đã đối soát và Driver Capability. | Trạng thái: `DONE` | Nhãn: `OFFLINE_INTEGRATION_VERIFIED` | Bằng chứng: `ConfigurationEngineService.render_and_version` tích hợp trong `AppContainer.config_engine`
- [x] `P07.03` Xây dựng bộ kiểm tra Variable Validation, Business Blueprint Validation và gọi `validate_vendor_syntax()` của Driver theo từng vendor. | Trạng thái: `DONE` | Nhãn: `OFFLINE_INTEGRATION_VERIFIED` | Bằng chứng: Xác minh cú pháp chéo giữa 3 hãng Cisco, MikroTik, Fortinet đều chặn nhầm lệnh hãng khác
- [x] `P07.04` Xây dựng bộ sinh Configuration Diff dễ đọc giữa cấu hình hiện tại với cấu hình đề xuất kèm Configuration Versioning. | Trạng thái: `DONE` | Nhãn: `OFFLINE_INTEGRATION_VERIFIED` | Bằng chứng: Unified diff SHA-256 lưu vào `configuration_versions`, tự vô hiệu hóa token duyệt cũ nếu diff thay đổi
- [x] `P07.05` Xây dựng Preflight Checks và Dependency Checks chặn cấu hình chưa xác định được thiết bị, chưa đối soát hoặc thiếu capability. | Trạng thái: `DONE` | Nhãn: `OFFLINE_INTEGRATION_VERIFIED` | Bằng chứng: `preflight_check()` chặn thiết bị Wave 2 chưa cài driver hoặc khi còn sai lệch đối soát mở
- [x] `P07.06` Tích hợp Configuration Backup trước thay đổi và xây dựng màn hình Configuration Review trên GUI hiển thị Current, Proposed, Diff, Validation Result, Risk và Approval Status. | Trạng thái: `DONE` | Nhãn: `OFFLINE_INTEGRATION_VERIFIED` | Bằng chứng: `store_backup()` lọc sạch bí mật trước khi ghi, tab Config Review trên GUI và REST `/configurations*`
- [x] `P07.07` Chạy unit test và mock test chứng minh không nhầm lẫn cú pháp giữa các vendor và không chạm thiết bị thật trong kiểm thử mặc định. | Trạng thái: `DONE` | Nhãn: `OFFLINE_INTEGRATION_VERIFIED` | Bằng chứng: `tests/integration/test_phase7_configuration_engine.py`, full suite 37/37 PASS, `ruff` 0 lỗi, `mypy` 0 lỗi trên 103 file, `vite build` sạch

**Tiêu chí nghiệm thu Phase 7**: Sinh đúng cấu hình theo capability và Blueprint đã đối soát, có diff rõ ràng, preflight hoạt động chính xác và pass kiểm thử mà không thực thi lên thiết bị thật. -> **ĐÃ ĐẠT**

### Phase 8 - Skill Runner, Workflow & Deployment
- [x] `P08.01` Xây dựng **Skill Registry** và **Skill Runner** quản lý manifest chuẩn, phiên bản, kiểm tra schema Pydantic, điều kiện kích hoạt, quyền hạn và gọi điều phối các Shared Network Engines. | Trạng thái: `DONE` | Nhãn: `OFFLINE_INTEGRATION_VERIFIED` | Bằng chứng: `core/skills/runner.py` kiểm duyệt `required_inputs` theo manifest và gắn với `WorkflowModel`
- [x] `P08.02` Xây dựng Persistent Workflow Engine lưu bền vững 8 trạng thái `PENDING`, `RUNNING`, `PAUSED`, `BLOCKED`, `WAITING_APPROVAL`, `FAILED`, `COMPLETED`, `CANCELLED` và khôi phục chính xác sau restart. | Trạng thái: `DONE` | Nhãn: `OFFLINE_INTEGRATION_VERIFIED` | Bằng chứng: `core/workflow/engine.py` tích hợp `SkillRunner` đồng bộ checkpoint trên SQLite
- [x] `P08.03` Triển khai workflow chuẩn cho hai Core Skills dựa trên `docs/WORKFLOW_SPECIFICATION.md`: **Incident Investigation Workflow** 10 giai đoạn và **Network Deployment Workflow** 12 giai đoạn. | Trạng thái: `DONE` | Nhãn: `OFFLINE_INTEGRATION_VERIFIED` | Bằng chứng: `INCIDENT_INVESTIGATION_STAGES` 10 giai đoạn và `NETWORK_DEPLOYMENT_STAGES` 12 giai đoạn
- [x] `P08.04` Xây dựng Dependency Graph quy định thứ tự triển khai động theo từng Project, tự động dừng hoặc chuyển `BLOCKED` các tác vụ phụ thuộc khi có thiết bị lỗi. | Trạng thái: `DONE` | Nhãn: `OFFLINE_INTEGRATION_VERIFIED` | Bằng chứng: `core/workflow/dependency_graph.py` kiểm chu trình DAG và lan truyền `BLOCKED` cho nút phụ thuộc
- [x] `P08.05` Triển khai Human Approval & Security Policy L0-L3 gắn chặt Device ID, Configuration Version, Exact Diff, Deployment Plan, Approval Timestamp và tự động vô hiệu hóa approval token nếu cấu hình đổi sau khi duyệt. | Trạng thái: `DONE` | Nhãn: `OFFLINE_INTEGRATION_VERIFIED` | Bằng chứng: `core/approval/service.py` kiểm khớp `device_id`, `config_version_id`, `diff_hash` trước thực thi
- [x] `P08.06` Xây dựng Deployment Engine hỗ trợ Serial, SSH, NETCONF, RESTCONF và Vendor API thông qua Policy Engine với pre-deployment backup, timeout, retry, idempotency và chặn tuyệt đối lệnh ghi tự sinh. | Trạng thái: `DONE` | Nhãn: `OFFLINE_INTEGRATION_VERIFIED` | Bằng chứng: `network/deployment/engine.py` lưu pre-change backup, chống trùng `idempotency_key` và chặn lệnh chưa duyệt
- [x] `P08.07` Xây dựng WebSocket live status phát sự kiện theo dõi tiến trình kèm Event ID, Project/Workflow/Task/Device ID, Timestamp, Severity và lọc sạch thông tin nhạy cảm. | Trạng thái: `DONE` | Nhãn: `OFFLINE_INTEGRATION_VERIFIED` | Bằng chứng: `core/event_bus/bus.py` và `/api/v1/ws/events` lọc sạch bí mật qua `SecretRedactor`
- [x] `P08.08` Xây dựng màn hình Deployment Center và Approval Center trên GUI hỗ trợ Approve, Reject, Request Revision kèm nội dung diff và rủi ro tường minh. | Trạng thái: `DONE` | Nhãn: `OFFLINE_INTEGRATION_VERIFIED` | Bằng chứng: Tab Approvals & Deploy trên GUI cùng API `/approvals*` và `/deployments`
- [x] `P08.09` Kiểm thử Recovery và Security cho các kịch bản crash giữa chừng, từ chối duyệt, token hết hiệu lực do sửa config và dừng lan truyền lỗi. | Trạng thái: `DONE` | Nhãn: `OFFLINE_INTEGRATION_VERIFIED` | Bằng chứng: `tests/integration/test_phase8_skills_approval_deployment.py`, full suite 41/41 PASS, `ruff` 0 lỗi, `mypy` 0 lỗi trên 112 file, `vite build` sạch

**Tiêu chí nghiệm thu Phase 8**: Skill Runner điều phối chạy được cả hai Core Workflow, khôi phục sau restart, không thể triển khai khi thiếu hoặc sai lệch approval, chặn tác vụ phụ thuộc khi gặp lỗi và theo dõi trực tiếp trên GUI. -> **ĐÃ ĐẠT**

### Phase 9 - Validation, Recovery & Skills E2E
- [x] `P09.01` Xây dựng Validation Engine kiểm thử trạng thái thực tế sau triển khai cho đủ 6 nhóm: Device, VLAN, Routing, Services, Security và End-to-End. | Trạng thái: `DONE` | Nhãn: `OFFLINE_INTEGRATION_VERIFIED` | Bằng chứng: `network/validation/engine.py` `ValidationEngineService` tách khỏi Driver, không tự đánh `PASS` khi thiếu evidence
- [x] `P09.02` Gắn Acceptance Test tương ứng cho từng yêu cầu với 5 trạng thái kết quả `PASS`, `FAIL`, `WARNING`, `NOT_TESTED`, `BLOCKED` và lưu bằng chứng kiểm thử. | Trạng thái: `DONE` | Nhãn: `OFFLINE_INTEGRATION_VERIFIED` | Bằng chứng: `ValidationResultModel` lưu `evidence_json` đã redact kèm liên kết `requirement_id` và `source`
- [x] `P09.03` Xây dựng màn hình Validation Dashboard trên GUI hiển thị chi tiết kết quả và bằng chứng theo từng yêu cầu. | Trạng thái: `DONE` | Nhãn: `OFFLINE_INTEGRATION_VERIFIED` | Bằng chứng: `apps/desktop/src/components/ValidationRecoveryView.tsx` và REST `/validations*`, `/recovery*`
- [x] `P09.04` Xây dựng Recovery Manager quản lý Pre-change Backup, Configuration Snapshot, Deployment Checkpoint và Failure Recovery. | Trạng thái: `DONE` | Nhãn: `OFFLINE_INTEGRATION_VERIFIED` | Bằng chứng: `network/recovery/manager.py`, bảng `recovery_records` (Alembic `b4e2a9c10f31`), kiểm tra SHA-256 trước khôi phục
- [x] `P09.05` Xây dựng Rollback Eligibility Checker đánh giá model, firmware, cơ chế lưu, truy cập ngoài băng và nguy cơ mất kết nối, tự động dừng và xuất Manual Recovery Guide khi không thể rollback an toàn. | Trạng thái: `DONE` | Nhãn: `OFFLINE_INTEGRATION_VERIFIED` | Bằng chứng: `check_rollback_eligibility()` chặn Wave 2, thiếu backup, sai SHA-256 và đổi management plane không có OOB kèm sinh Markdown guide
- [x] `P09.06` Chạy bộ kiểm thử tích hợp Validation - Discovery và Recovery tests cho backup restore, checkpoint lỗi và ngắt kết nối giữa chừng. | Trạng thái: `DONE` | Nhãn: `OFFLINE_INTEGRATION_VERIFIED` | Bằng chứng: `tests/integration/test_phase9_validation_recovery_and_skills_e2e.py`
- [x] `P09.07` **MILESTONE-SKILLS-E2E**: Chạy nghiệm thu sớm đầu cuối cho cả 2 Core Skills `incident-investigation` và `network-deployment` trên bộ Đợt 1 Cisco, MikroTik, Fortinet qua mock/simulator từ tiếp nhận yêu cầu, khảo sát, đối soát, lập kế hoạch, phê duyệt, triển khai đến xác minh sau thay đổi. | Trạng thái: `DONE` | Nhãn: `OFFLINE_INTEGRATION_VERIFIED` | Bằng chứng: `test_milestone_skills_e2e_incident_and_deployment_wave1` PASS qua 2 vòng đời `AppContainer`, full suite 45/45 PASS, `ruff` 0 lỗi, `mypy` 0 lỗi trên 120 file, `vite build` sạch

**Tiêu chí nghiệm thu Phase 9**: Có bằng chứng kiểm thử cho từng yêu cầu, rollback hoặc hướng dẫn khôi phục có kiểm soát và hoàn tất mốc nghiệm thu sớm E2E cho cả 2 Core Skills trên nhóm thiết bị Đợt 1. -> **ĐÃ ĐẠT**

### Phase 10 - Documentation Engine
- [x] `P10.01` Xây dựng Report Generator tổng hợp đầy đủ 14 hạng mục hồ sơ mạng từ dữ liệu thật của Project, bao gồm cả kết quả từ `incident-investigation` và `network-deployment`. | Trạng thái: `DONE` | Nhãn: `OFFLINE_INTEGRATION_VERIFIED` | Bằng chứng: `documentation/reports/generator.py` (`ReportGenerator` 14 hạng mục lấy trực tiếp từ Project, Requirements, Inventory, IPAM/VLAN, Topology, Reconciliation, Configurations, Approvals, Deployments, Validation, Recovery, Skill Runs, Audit)
- [x] `P10.02` Xây dựng trình xuất báo cáo định dạng DOCX và PDF bằng `python-docx` cùng bộ kết xuất PDF phù hợp. | Trạng thái: `DONE` | Nhãn: `OFFLINE_INTEGRATION_VERIFIED` | Bằng chứng: `documentation/reports/exporters.py` (`export_docx` qua `python-docx`, `export_pdf` PDF 1.4 đọc kiểm chứng lại được bằng `pypdf`)
- [x] `P10.03` Xây dựng trình xuất XLSX và CSV bằng `openpyxl`, bảo đảm bảng Port Mapping phân biệt rõ dữ liệu đã xác minh với dữ liệu suy luận. | Trạng thái: `DONE` | Nhãn: `OFFLINE_INTEGRATION_VERIFIED` | Bằng chứng: `documentation/port_mapping/exporter.py` (`export_xlsx` 5 sheet qua `openpyxl`, `export_csv` phân biệt `confirmed`/`discovered`/`inferred`)
- [x] `P10.04` Xây dựng trình xuất sơ đồ mạng sang PNG/SVG và xuất toàn bộ dữ liệu Project sang JSON. | Trạng thái: `DONE` | Nhãn: `OFFLINE_INTEGRATION_VERIFIED` | Bằng chứng: `documentation/topology/exporter.py` (`export_svg`, `export_png` giải mã kiểm chứng zlib/IHDR, `export_project_json` phân tách 3 lớp topology)
- [x] `P10.05` Cài đặt bộ lọc kiểm tra bảo mật ngăn tuyệt đối mật khẩu và PPPoE credentials xuất hiện trong bất kỳ tài liệu đầu ra nào. | Trạng thái: `DONE` | Nhãn: `OFFLINE_INTEGRATION_VERIFIED` | Bằng chứng: `ExportRedactionGuard` + `SecretRedactor.contains_registered_secret()` / `contains_registered_secret_bytes()` quét nội dung lẫn file sau ghi đĩa
- [x] `P10.06` Xây dựng Documentation Center trên GUI và chạy kiểm thử xuất tệp thực tế kiểm tra toàn vẹn cấu trúc cùng nguồn gốc dữ liệu. | Trạng thái: `DONE` | Nhãn: `OFFLINE_INTEGRATION_VERIFIED` | Bằng chứng: `apps/desktop/src/components/DocumentationView.tsx`, `/api/v1/projects/{id}/documentation/*`, `tests/integration/test_phase10_documentation_engine.py`, full suite 46/46 PASS, `ruff` 0 lỗi, `mypy` 0 lỗi trên 130 file, `vite build` sạch

**Tiêu chí nghiệm thu Phase 10**: Xuất thành công đầy đủ các định dạng DOCX, XLSX, PDF, CSV, PNG/SVG và JSON từ dữ liệu Project thật, ghi rõ nguồn gốc dữ liệu và sạch hoàn toàn credentials. -> **ĐÃ ĐẠT**

### Phase 11 - Native AI Chat & Skill UI
- [x] `P11.01` Xây dựng Model Adapter độc lập với nhà cung cấp AI, hỗ trợ cấu hình nhiều provider, metadata năng lực, timeout, retry và thống kê token/chi phí khi provider cung cấp. | Trạng thái: `DONE` | Nhãn: `OFFLINE_INTEGRATION_VERIFIED` | Bằng chứng: `ai/model_adapter/registry.py` (`ModelAdapterRegistry` đa provider, Vault + `SecretRedactor`, timeout + retry, trả `None` trung thực khi provider không gửi usage/cost)
- [x] `P11.02` Xây dựng Project Context Manager và Tool Registry kết nối AI trực tiếp tới Application Services và Skill Runner với structured output. | Trạng thái: `DONE` | Nhãn: `OFFLINE_INTEGRATION_VERIFIED` | Bằng chứng: `ai/tool_registry/context.py` (`ProjectContextManager`) và `ai/tool_registry/registry.py` (`AiToolRegistry` schema Pydantic nối `SkillRunner` và Application Services)
- [x] `P11.03` Xây dựng bộ định tuyến tác vụ tiết kiệm tài nguyên, không gọi LLM cho các tác vụ thuật toán thuần như tính subnet, kiểm tra IP, schema validation hay CRUD cơ bản. | Trạng thái: `DONE` | Nhãn: `OFFLINE_INTEGRATION_VERIFIED` | Bằng chứng: `ai/native_chat/router.py` (`DeterministicTaskRouter`: tính subnet qua `IpamPlanner`, validate IP, SHA-256, CRUD, `/skill` với `llm_called=False`)
- [x] `P11.04` Xây dựng **Native AI Chat** trên GUI lưu lịch sử hội thoại gắn với Project, hiểu ngữ cảnh thiết bị, topology, tài liệu, trạng thái workflow và gọi trực tiếp được các Skill. | Trạng thái: `DONE` | Nhãn: `OFFLINE_INTEGRATION_VERIFIED` | Bằng chứng: `ai/native_chat/service.py` (`NativeChatService` lưu bảng `chat_messages`), `apps/desktop/src/components/NativeChatView.tsx`, `/api/v1/projects/{id}/chat/messages`
- [x] `P11.05` Xây dựng **Skill Management UI** cho phép xem manifest, phạm vi thiết bị, quyền hạn, tiến trình và kết quả từng lần chạy Skill. | Trạng thái: `DONE` | Nhãn: `OFFLINE_INTEGRATION_VERIFIED` | Bằng chứng: `apps/desktop/src/components/SkillsManagementView.tsx`, `GET /api/v1/skills/{skill_id}`, `/api/v1/projects/{id}/skills/{skill_id}/runs`
- [x] `P11.06` Áp dụng giới hạn quyền AI, bảo đảm AI không thể vượt qua Policy Engine hoặc tự thực thi lệnh thay đổi thiết bị khi chưa có phê duyệt. | Trạng thái: `DONE` | Nhãn: `OFFLINE_INTEGRATION_VERIFIED` | Bằng chứng: `FORBIDDEN_AI_TOOLS` và kiểm tra cross-project trên `AiToolRegistry` chặn shell/transport write/self-approval bằng `AuthorizationError` kèm `audit_service` (`outcome=denied`)
- [x] `P11.07` Kiểm thử chế độ hoạt động khi AI Provider mất kết nối, xác nhận các tính năng quản lý Project, topology, inventory, cấu hình và lịch sử vẫn chạy bình thường. | Trạng thái: `DONE` | Nhãn: `OFFLINE_INTEGRATION_VERIFIED` | Bằng chứng: `tests/integration/test_phase11_native_ai_chat_and_skills_ui.py` kiểm thử `offline`/`429`/`500`/schema lỗi và khôi phục lịch sử qua 2 vòng đời `AppContainer`; full suite 48/48 PASS, `ruff` 0 lỗi, `mypy` 0 lỗi trên 141 file, `vite build` sạch

**Tiêu chí nghiệm thu Phase 11**: Native AI Chat và Skill Management UI gọi đúng Application Services và Skill Runner theo workflow có duyệt, ứng dụng vẫn vận hành bình thường khi AI Provider ngừng hoạt động. -> **ĐÃ ĐẠT**

### Phase 12 - MCP Server & External Integration
- [x] `P12.01` Xây dựng `MCP Server` chính thức ở Layer 2 bằng local transport, cung cấp đầy đủ 9 nhóm tool từ `nea_list_projects` đến `nea_submit_learning_candidate` cùng khả năng kích hoạt Skill qua schema chặt chẽ. | Trạng thái: `DONE` | Nhãn: `OFFLINE_INTEGRATION_VERIFIED` | Bằng chứng: `apps/mcp_server/server.py` (`NEAMCPServer` JSON-RPC 2.0 `stdio` độc lập GUI, 9 nhóm tool, `stdout` tách biệt `stderr`)
- [x] `P12.02` Cài đặt cơ chế bảo mật MCP từ chối tạo hoặc gọi các tool thực thi lệnh tùy ý, shell tự do hay vượt cổng phê duyệt. | Trạng thái: `DONE` | Nhãn: `OFFLINE_INTEGRATION_VERIFIED` | Bằng chứng: `apps/mcp_server/security.py` (`MCPSecurityGuard` chặn shell/exec/self_approve/dump_vault với mã `-32003` + `AuditLogService`, lọc secrets mọi output)
- [x] `P12.03` Xây dựng `MCP Client Adapter` tách riêng ở Layer 4 cho trường hợp NEA kết nối MCP Server ngoài với cơ chế fallback về driver nội bộ. | Trạng thái: `DONE` | Nhãn: `OFFLINE_INTEGRATION_VERIFIED` | Bằng chứng: `integrations/mcp_client/adapter.py` (`MCPClientAdapter` tự động fallback về Wave 1 driver qua `DriverRegistry` khi MCP ngoài lỗi/timeout)
- [x] `P12.04` Chuẩn hóa toàn bộ `REST API` `/api/v1/*` cho 11 nhóm tài nguyên kèm Pydantic schema, authentication, authorization, rate limiting, audit logging và OpenAPI docs trong `docs/API.md`. | Trạng thái: `DONE` | Nhãn: `OFFLINE_INTEGRATION_VERIFIED` | Bằng chứng: `apps/api/main.py` (`X-Correlation-Id`, Bearer token `hmac.compare_digest`, sliding-window rate limiter HTTP 429, pagination `limit/offset`) và `docs/API.md`
- [x] `P12.05` Hoàn thiện `WebSocket API` chuẩn hóa cho hệ thống bên ngoài theo dõi sự kiện workflow thời gian thực. | Trạng thái: `DONE` | Nhãn: `OFFLINE_INTEGRATION_VERIFIED` | Bằng chứng: `/api/v1/ws/events` kiểm token đóng mã `1008`, lọc `project_id`/`workflow_id`/`severity` và redact payload
- [x] `P12.06` Xây dựng `Python SDK` gọi thống nhất Application Services/API của Core Engine kèm ví dụ sử dụng. | Trạng thái: `DONE` | Nhãn: `OFFLINE_INTEGRATION_VERIFIED` | Bằng chứng: `sdk/python/client.py` (`NEAClient`) và `sdk/python/examples/quickstart.py`
- [x] `P12.07` Soạn `docs/MCP_INTEGRATION.md` hướng dẫn cấu hình riêng cho từng client gồm Antigravity, Claude Code, Codex và AI-Village cùng hướng dẫn xử lý sự cố. | Trạng thái: `DONE` | Nhãn: `OFFLINE_INTEGRATION_VERIFIED` | Bằng chứng: `docs/MCP_INTEGRATION.md` (cấu hình placeholder an toàn không chứa secrets cho cả 4 client)
- [x] `P12.08` Chạy kiểm thử gọi thực tế từ một MCP Client độc lập với GUI để xác minh tool discovery, gọi Skill qua MCP, read-only calls, planning calls và từ chối bypass approval. | Trạng thái: `DONE` | Nhãn: `OFFLINE_INTEGRATION_VERIFIED` | Bằng chứng: `tests/integration/test_phase12_mcp_sdk_and_api_gateway.py` chạy subprocess `python -m apps.mcp_server.server`, full suite 50/50 PASS, `ruff` 0 lỗi, `mypy` 0 lỗi trên 152 file, `vite build` sạch

**Tiêu chí nghiệm thu Phase 12**: MCP Server hoạt động độc lập với GUI, phân biệt rạch ròi với MCP Client Adapter, REST API và MCP dùng chung Application Services và giữ nguyên Approval Engine khi gọi từ AI ngoài. -> **ĐÃ ĐẠT**

### Phase 13 - Learning & Knowledge Engine
- [x] `P13.01` Xây dựng Knowledge Store và Knowledge Evidence lưu trữ recipes, kiến thức theo hãng, giới hạn model/firmware, lỗi thường gặp, ca xử lý sự cố và human corrections. | Trạng thái: `DONE` | Nhãn: `OFFLINE_INTEGRATION_VERIFIED` | Bằng chứng: `ai/knowledge/service.py` (`KnowledgeService`) lưu bảng `knowledge_items` & `knowledge_evidence` kèm audit trail
- [x] `P13.02` Gắn chỉ mục tri thức theo từng Skill gồm `incident-investigation`, `network-deployment`, vendor, model, firmware và loại tác vụ. | Trạng thái: `DONE` | Nhãn: `OFFLINE_INTEGRATION_VERIFIED` | Bằng chứng: `KnowledgeService.list_items()` lọc theo `skill_id`, `vendor`, `model`, `firmware`, `status`, `is_stale`, từ khóa ngữ cảnh
- [x] `P13.03` Xây dựng bộ truy xuất tri thức có kiểm chứng phục vụ Adaptive Investigation và Configuration Preparation. | Trạng thái: `DONE` | Nhãn: `OFFLINE_INTEGRATION_VERIFIED` | Bằng chứng: `retrieve_verified()` chỉ trả `VERIFIED` không stale, gắn vào `AdaptiveInvestigationEngine` và `ConfigurationEngineService`
- [x] `P13.04` Cài đặt quy trình thăng cấp tri thức có kiểm chứng qua 4 trạng thái `EXPERIMENTAL`, `OBSERVED`, `VERIFIED`, `DEPRECATED`, ngăn tự động biến lần triển khai lỗi thành tri thức chính thức. | Trạng thái: `DONE` | Nhãn: `OFFLINE_INTEGRATION_VERIFIED` | Bằng chứng: `promote()` chặn triển khai lỗi, chặn nhảy thẳng `EXPERIMENTAL -> VERIFIED`, chặn chỉ 1 lần chạy và chặn AI tự duyệt
- [x] `P13.05` Cài đặt cơ chế phát hiện và đánh dấu stale khi tri thức không còn phù hợp với phiên bản firmware hoặc phiên bản Skill mới. | Trạng thái: `DONE` | Nhãn: `OFFLINE_INTEGRATION_VERIFIED` | Bằng chứng: `detect_stale()` đánh dấu `is_stale=True` khi lệch firmware/skill mà vẫn bảo toàn toàn bộ lịch sử & evidence
- [x] `P13.06` Cài đặt bộ lọc ngăn dữ liệu nhạy cảm của Project riêng biệt đi vào Knowledge Base dùng chung. | Trạng thái: `DONE` | Nhãn: `OFFLINE_INTEGRATION_VERIFIED` | Bằng chứng: `KnowledgeSanitizer` lọc secrets qua `SecretRedactor`, cắt credential/IP nội bộ và chặn rò rỉ trước khi lưu
- [x] `P13.07` Xây dựng Learning & Knowledge Center trên GUI và chạy regression test cho luồng thăng cấp tri thức theo từng Skill. | Trạng thái: `DONE` | Nhãn: `OFFLINE_INTEGRATION_VERIFIED` | Bằng chứng: `apps/desktop/src/components/KnowledgeView.tsx`, `/api/v1/knowledge*`, `tests/integration/test_phase13_learning_and_knowledge.py`, full suite 51/51 PASS, `ruff` 0 lỗi, `mypy` 0 lỗi trên 156 file, `vite build` sạch

**Tiêu chí nghiệm thu Phase 13**: Lưu và truy xuất chính xác tri thức theo Skill, thiết bị và firmware, chỉ nâng cấp lên `VERIFIED` sau kiểm chứng hồi quy và phát hiện được tri thức lỗi thời. -> **ĐÃ ĐẠT**

### Phase 14 - End-to-End Hardening & Packaging
- [x] `P14.01` Chạy toàn bộ bộ kiểm thử hồi quy, lint, type checking và kiểm tra database migration trên toàn dự án. | Trạng thái: `DONE` | Nhãn: `OFFLINE_INTEGRATION_VERIFIED` | Bằng chứng: `pytest` 55/55 PASS (23.56s), `ruff` 0 lỗi, `mypy` 0 lỗi trên 158 file, `tsc` & `vite build` sạch, Alembic fresh SQLite `upgrade head -> downgrade base -> upgrade head` đạt
- [x] `P14.02` Chạy Security Audit kiểm tra đủ 11 nguy cơ: rò rỉ credentials, triển khai trái phép, bypass approval, token lỗi/hết hạn, cách ly project, path traversal, auth API, quyền MCP, lọc log và rò rỉ khi xuất file. | Trạng thái: `DONE` | Nhãn: `OFFLINE_INTEGRATION_VERIFIED` | Bằng chứng: `test_phase14_security_audit_11_threats` PASS bao phủ toàn bộ 11 nguy cơ
- [x] `P14.03` Chạy Recovery Audit kiểm tra đủ 8 tình huống khôi phục sau khởi động lại, lỗi DB, gián đoạn triển khai và mất kết nối. | Trạng thái: `DONE` | Nhãn: `OFFLINE_INTEGRATION_VERIFIED` | Bằng chứng: `core/workflow/engine.py` (`_parse_checkpoint`) và `test_phase14_recovery_audit_8_scenarios` PASS đủ 8 tình huống
- [x] `P14.04` Kiểm tra tối ưu hiệu năng và tài nguyên trên máy local: giới hạn concurrency, connection pool, caching, background task, cancellation, retry có trần và chống lặp vô hạn. | Trạng thái: `DONE` | Nhãn: `OFFLINE_INTEGRATION_VERIFIED` | Bằng chứng: `test_phase14_performance_and_resource_bounds` kiểm chứng 25 thiết bị, giới hạn retry/depth/budget và cancellation PASS
- [x] `P14.05` Đóng gói ứng dụng Desktop độc lập và bộ cài đặt cho Windows. | Trạng thái: `DONE` | Nhãn: `OFFLINE_INTEGRATION_VERIFIED` | Bằng chứng: `apps/api/cli.py`, script `nea`/`nea-mcp` (`pyproject.toml`), bộ `scripts/{package,install,upgrade,uninstall}_windows.ps1` xuất **Windows Portable Python Runtime Bundle** (`MANIFEST.json` SHA-256 + `.zip`), kiểm chứng build -> install -> upgrade giữ DB -> uninstall giữ dữ liệu (yêu cầu Python 3.11+ do thiếu Rust/PyInstaller/NSIS)
- [x] `P14.06` Hoàn thiện `docs/WINDOWS_INSTALLATION.md`, `docs/USER_GUIDE.md` và `docs/KNOWN_LIMITATIONS.md`. | Trạng thái: `DONE` | Nhãn: `OFFLINE_INTEGRATION_VERIFIED` | Bằng chứng: Đủ 16/16 tài liệu dự án đồng bộ trung thực và nhất quán
- [x] `P14.07` Thực thi hoàn chỉnh End-to-End Acceptance Scenario từ Stage A đến Stage J trên mock hoặc simulator và lập báo cáo nghiệm thu cuối cùng. | Trạng thái: `DONE` | Nhãn: `OFFLINE_INTEGRATION_VERIFIED` | Bằng chứng: `test_phase14_final_e2e_stage_a_to_j_acceptance` PASS trên bộ Đợt 1 Cisco/MikroTik/Fortinet mock SSH (cả 2 Core Skills, REST, SDK, Native Chat, MCP subprocess, restart giữa chừng, 7 định dạng docs và Knowledge)

**Tiêu chí nghiệm thu Phase 14**: Toàn bộ phần mềm, gói Windows Portable, GUI, Native Chat, Skill, MCP, REST API, Python SDK, Security tests, Recovery tests và kịch bản Stage A đến Stage J đạt ở mức `OFFLINE_INTEGRATION_VERIFIED` kèm 16/16 tài liệu đầy đủ; phần kiểm chứng Simulator (GNS3/EVE-NG) và Thiết bị vật lý giữ nguyên `PENDING` theo hiện trạng phần cứng. -> **ĐÃ ĐẠT (PHẠM VI OFFLINE/MOCK)**

---

## 5. Nhóm Nghiệm thu Tích hợp Xuyên suốt - 6 Tiêu chí bắt buộc

Ngoài tiêu chí từng Phase, hệ thống chỉ đạt nghiệm thu tích hợp xuyên suốt khi chứng minh đồng thời cả sáu tiêu chí sau:
- [x] `INT-GATE-01` `MCP Server` khởi chạy và phục vụ tool độc lập với GUI. (Xác minh qua subprocess `python -m apps.mcp_server.server` trong `test_phase12_mcp_sdk_and_api_gateway.py`)
- [x] `INT-GATE-02` `REST API`, `WebSocket`, `Python SDK`, `MCP Server` và GUI dùng chung duy nhất một tầng `Application Services`. (Xác minh qua `AppContainer` dùng chung từ REST/WS/SDK/MCP/GUI)
- [x] `INT-GATE-03` `Native AI Chat` trên GUI gọi và theo dõi được cả hai Skill `incident-investigation` và `network-deployment`. (Xác minh qua `NativeChatView` + `test_phase11_native_ai_chat_and_skills_ui.py`)
- [x] `INT-GATE-04` External AI Client như Antigravity, Claude Code, Codex hoặc AI-Village gọi được Skill của NEA thông qua `MCP Server`. (Xác minh qua `nea_run_skill` cho cả 2 Core Skills qua JSON-RPC `stdio` và hướng dẫn tại `docs/MCP_INTEGRATION.md`)
- [x] `INT-GATE-05` `Approval Engine` vẫn bắt buộc kiểm duyệt nguyên vẹn khi lệnh thay đổi phát sinh từ `MCP Server` hoặc `Native AI Chat`. (Xác minh từ chối `-32003` khi thiếu approval token hợp lệ và `AuthorizationError` với `self_approve`/`bypass_approval`)
- [x] `INT-GATE-06` `Workflow Engine` khôi phục chính xác trạng thái và checkpoint sau khi đóng đột ngột hoặc khởi động lại ứng dụng. (Xác minh qua 2 vòng đời `AppContainer` trong `test_phase1`, `test_phase8`, `test_phase9`, `test_phase11`)

---

## 6. Theo dõi 14 Module chính và Bộ Tài liệu bắt buộc

### Bảng theo dõi 14 Module chính

| Mã Module | Tên Module | Tầng kiến trúc | Phase chính | Nhãn nghiệm thu | Ghi chú |
| :--- | :--- | :--- | :--- | :--- | :--- |
| MODULE 01 | Network Project Manager | Layer 3 | Phase 1 | `OFFLINE_INTEGRATION_VERIFIED` | Hoàn thiện CRUD, Archive, Export/Import, Backup/Restore và cách ly Project |
| MODULE 02 | Requirement Parser | Layer 3 | Phase 5 | `OFFLINE_INTEGRATION_VERIFIED` | Đọc file đa định dạng, lọc secrets, bắt mâu thuẫn, thiếu thông tin và Human Confirmation |
| MODULE 03 | Device Discovery & Adaptive Investigation | Layer 3 & 4 | Phase 2, 4 | `OFFLINE_INTEGRATION_VERIFIED` | Multi-hop 3 trạng thái, 7 cơ chế kiểm soát và vòng lặp giả thuyết theo bằng chứng |
| MODULE 04 | Device Driver Registry | Layer 4 | Phase 3 | `OFFLINE_INTEGRATION_VERIFIED` | Hợp đồng 13 phương thức sạch và Capability Registry cho Wave 1 và khung Wave 2 |
| MODULE 05 | Network Planner & Service Profiles | Layer 3 | Phase 6 | `OFFLINE_INTEGRATION_VERIFIED` | IPAM, VLAN, Routing, Policy, WAN/PPPoE, Camera/NVR |
| MODULE 06 | Topology & Reconciliation Engine | Layer 3 | Phase 6 | `OFFLINE_INTEGRATION_VERIFIED` | Expected/Discovered/Verified Topology, Reconciliation, Port Mapping |
| MODULE 07 | Workflow Engine & Skill Runner | Layer 3 | Phase 1, 8 | `OFFLINE_INTEGRATION_VERIFIED` | Hoàn thiện Workflow 8 trạng thái, `SkillRunner` 10/12 giai đoạn và `DependencyGraph` DAG |
| MODULE 08 | Configuration Engine | Layer 3 | Phase 7 | `OFFLINE_INTEGRATION_VERIFIED` | Template theo hãng Cisco/MikroTik/Fortinet, diff SHA-256, versioning, preflight và backup sạch |
| MODULE 09 | Deployment Engine | Layer 3 & 4 | Phase 8 | `OFFLINE_INTEGRATION_VERIFIED` | Thực thi theo dependency qua Policy Engine, pre-change backup và idempotency |
| MODULE 10 | Human Approval & Security Policy | Layer 3 & 5 | Phase 0, 8 | `OFFLINE_INTEGRATION_VERIFIED` | Phân cấp duyệt L0-L3, `ApprovalService`, Credential Vault, Authorization |
| MODULE 11 | Validation Engine | Layer 3 | Phase 9 | `OFFLINE_INTEGRATION_VERIFIED` | Kiểm thử 6 nhóm, 5 trạng thái và liên kết bằng chứng requirement |
| MODULE 12 | Recovery & Rollback Manager | Layer 3 | Phase 9 | `OFFLINE_INTEGRATION_VERIFIED` | Snapshot, Rollback Eligibility Checker, Manual Recovery Guide và rollback có duyệt L2/L3 |
| MODULE 13 | Documentation Engine | Layer 3 | Phase 10 | `OFFLINE_INTEGRATION_VERIFIED` | Xuất DOCX, XLSX, PDF, CSV, PNG/SVG, JSON kèm kiểm tra `ExportRedactionGuard` |
| MODULE 14 | Learning & Knowledge Engine | Layer 3 & 5 | Phase 13 | `OFFLINE_INTEGRATION_VERIFIED` | Kho tri thức 4 trạng thái có regression gate, `KnowledgeSanitizer` và phát hiện stale |

### Bảng theo dõi 16 Tài liệu bắt buộc

| STT | Tệp tài liệu | Trạng thái | Ghi chú |
| :--- | :--- | :--- | :--- |
| 1 | `README.md` | Đã đồng bộ | Thống nhất kiến trúc 5 tầng, tách 6 vai trò và 2 Core Skills |
| 2 | `docs/PROGRESS.md` | Đã đồng bộ | Đồng bộ lộ trình Phase 0 đến Phase 14, Skill và mốc E2E |
| 3 | `docs/ARCHITECTURE.md` | Đã đồng bộ | Đặc tả chuẩn 5 tầng, Adaptive Investigation, Discovery 3 trạng thái, Reconciliation |
| 4 | `docs/SKILL_SPECIFICATION.md` | Đã đồng bộ | Đặc tả Manifest Skill và 2 Core Skills khởi đầu |
| 5 | `docs/WORKFLOW_SPECIFICATION.md` | Đã đồng bộ | Máy trạng thái 8 trạng thái và luồng 10/12 giai đoạn |
| 6 | `docs/MODULES.md` | Đã đồng bộ | Hoàn thiện trong Phase 0 |
| 7 | `docs/DATABASE_SCHEMA.md` | Đã đồng bộ | Hoàn thiện 33 bảng SQLite (thêm `recovery_records`, `chat_messages` tại `b4e2a9c10f31`) |
| 8 | `docs/SECURITY.md` | Đã đồng bộ | Hoàn thiện mô hình vault, redaction, audit, L0-L3 trong Phase 0 |
| 9 | `docs/DRIVER_SDK.md` | Đã đồng bộ | Hoàn thiện trong Phase 3 |
| 10 | `docs/API.md` | Đã đồng bộ | Hoàn thiện tham chiếu 11 nhóm `/api/v1/*`, auth, rate limit, WebSocket và SDK trong Phase 12 |
| 11 | `docs/MCP_INTEGRATION.md` | Đã đồng bộ | Hướng dẫn cấu hình `MCP Server` cho Antigravity, Claude Code, Codex, AI-Village trong Phase 12 |
| 12 | `docs/WINDOWS_INSTALLATION.md` | Đã đồng bộ | Hướng dẫn đóng gói, cài đặt, nâng cấp và gỡ bỏ gói Portable Windows (Python 3.11+) trong Phase 14 |
| 13 | `docs/USER_GUIDE.md` | Đã đồng bộ | Hướng dẫn vận hành 12 màn hình GUI, 2 Core Skills, duyệt L0-L3, Native Chat và MCP trong Phase 14 |
| 14 | `docs/TESTING.md` | Đã đồng bộ | Hoàn thiện hạ tầng pytest/ruff/mypy trong Phase 0 |
| 15 | `docs/ROADMAP.md` | Đã đồng bộ | Hoàn thiện lộ trình 3 Giai đoạn trong Phase 0 |
| 16 | `docs/KNOWN_LIMITATIONS.md` | Đã đồng bộ | Ghi nhận trung thực giới hạn simulator, thiết bị vật lý, Đợt 2 và môi trường đóng gói trong Phase 14 |

---

## 7. Ma trận nghiệm thu thiết bị

| Hãng | Ưu tiên | Model / Firmware | IMPLEMENTED | UNIT_VERIFIED | OFFLINE_INTEGRATION_VERIFIED | SIMULATOR_VERIFIED | PHYSICAL_DEVICE_VERIFIED | Ghi chú năng lực |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| Cisco | Đợt 1 | IOS / IOS-XE / NX-OS | `DONE` | `DONE` | `DONE` | `PENDING` | `PENDING` | Kiểm chứng mock parser, syntax chéo và approval gate qua SSH |
| MikroTik | Đợt 1 | RouterOS 6.x / 7.x | `DONE` | `DONE` | `DONE` | `PENDING` | `PENDING` | Kiểm chứng mock parser `/system`, `/interface`, `/ip/neighbor` |
| Fortinet | Đợt 1 | FortiOS 7.0 - 7.4 | `DONE` | `DONE` | `DONE` | `PENDING` | `PENDING` | Kiểm chứng mock `get system status/interface/lldp`, cân bằng block `config/edit` |
| TP-Link | Đợt 2 | Chưa kiểm chứng | `PENDING` | `PENDING` | `PENDING` | `PENDING` | `PENDING` | Triển khai theo từng model và capability được kiểm chứng |
| Juniper | Đợt 2 | Chưa kiểm chứng | `PENDING` | `PENDING` | `PENDING` | `PENDING` | `PENDING` | Triển khai theo cơ chế commit và routing thực tế |
| Huawei | Đợt 2 | Chưa kiểm chứng | `PENDING` | `PENDING` | `PENDING` | `PENDING` | `PENDING` | Triển khai theo CLI VRP từng dòng thiết bị |
| Ruijie | Đợt 2 | Chưa kiểm chứng | `PENDING` | `PENDING` | `PENDING` | `PENDING` | `PENDING` | Triển khai theo phân tầng và LLDP thực tế |
| Aruba | Đợt 2 | Chưa kiểm chứng | `PENDING` | `PENDING` | `PENDING` | `PENDING` | `PENDING` | Triển khai cho Switch và Wireless theo model hỗ trợ |
| Generic Driver SDK | Nền tảng | Hợp đồng sạch tách Config Engine | `DONE` | `DONE` | `DONE` | `PENDING` | - | Chuẩn 13 phương thức mở rộng cho các hãng khác |

---

## 8. Kịch bản nghiệm thu End-to-End và 8 Nhóm kiểm thử bắt buộc

### Kịch bản chấp nhận cuối cùng từ Stage A đến Stage J
- [x] `STAGE-A` **Import**: Đọc inventory, requirements, VLAN/firewall specs, phát hiện thông tin thiếu và tạo Project Blueprint (`OFFLINE_INTEGRATION_VERIFIED`, `test_phase14_final_e2e_stage_a_to_j_acceptance`).
- [x] `STAGE-B` **Discovery**: Kết nối thiết bị được cấp quyền, thu thập facts, interface, VLAN, neighbor đa tầng với 3 trạng thái và lưu kết quả (`OFFLINE_INTEGRATION_VERIFIED`).
- [x] `STAGE-C` **Planning**: Xây dựng IP Plan, VLAN Plan, Physical Topology, Logical Topology, Firewall Policy, Service Profiles và WAN/PPPoE Plan (`OFFLINE_INTEGRATION_VERIFIED`).
- [x] `STAGE-D` **Review & Reconcile**: Hiển thị kế hoạch, đối soát `Expected State` với `Discovered State`, bắt mâu thuẫn, cho người dùng chỉnh sửa và xác nhận thông số bắt buộc (`OFFLINE_INTEGRATION_VERIFIED`).
- [x] `STAGE-E` **Configuration**: Sinh cấu hình theo vendor qua Configuration Engine, kiểm tra capability, tạo diff, chạy preflight validation và lập deployment plan (`OFFLINE_INTEGRATION_VERIFIED`).
- [x] `STAGE-F` **Approval**: Hiển thị chính xác thay đổi, thiết bị ảnh hưởng, rủi ro và chờ con người phê duyệt L1/L2/L3 (`OFFLINE_INTEGRATION_VERIFIED`).
- [x] `STAGE-G` **Deployment**: Sao lưu trước thay đổi, thực thi theo dependency graph, theo dõi tiến trình và dừng an toàn khi có lỗi (`OFFLINE_INTEGRATION_VERIFIED`).
- [x] `STAGE-H` **Validation**: Kiểm tra VLAN, routing, DHCP, PPPoE, NAT, Internet và policy kèm lưu bằng chứng (`OFFLINE_INTEGRATION_VERIFIED`).
- [x] `STAGE-I` **Documentation**: Xuất topology, port mapping, IP plan, VLAN table, deployment report và validation report (`OFFLINE_INTEGRATION_VERIFIED`).
- [x] `STAGE-J` **Learning**: Thu thập kết quả theo Skill và thiết bị, tạo learning candidate, kiểm chứng evidence và chỉ promote khi đạt điều kiện (`OFFLINE_INTEGRATION_VERIFIED`).

### 8 Nhóm kiểm thử bắt buộc toàn hệ thống
- [x] `TEST-UNIT`: Kiểm thử đơn vị cho Requirement Parser, IP Calculator, VLAN Planner, Policy Engine, Driver Registry, Config Renderer, Reconciliation Engine, Adaptive Investigation, Workflow State Machine, Approval Validation, Credential Redaction, Database Repository và API Schema.
- [x] `TEST-INTEGRATION`: Kiểm thử liên kết API - Application Services, GUI - API, MCP Server - Application Services, Skill Runner - Workflow - Database, Configuration - Driver, Deployment - Approval và Validation - Discovery.
- [x] `TEST-MOCK`: Giả lập theo từng vendor cho kết nối thành công, sai xác thực, timeout, lệnh không hỗ trợ, cấu hình lỗi, triển khai dở dang, rớt kết nối, reconnect và validation fail.
- [ ] `TEST-SIMULATOR`: Kiểm thử quy trình, routing, VLAN, connectivity, 2 Core Skills và policy trên GNS3 hoặc EVE-NG trước thiết bị thật. (Chưa có simulator GNS3/EVE-NG trên máy hiện tại -> giữ `PENDING`)
- [ ] `TEST-PHYSICAL`: Kiểm thử thiết bị thật chỉ khi có phần cứng và được người dùng cho phép, ghi đủ vendor, model, firmware, connection type, tested capabilities, test cases và bằng chứng. (Chưa có thiết bị mạng vật lý -> giữ `PENDING`)
- [x] `TEST-SECURITY`: Kiểm thử rò rỉ credentials, triển khai trái phép, bypass approval, token lỗi hoặc hết hiệu lực do đổi config, cách ly project, path traversal, API auth, giới hạn quyền MCP, log redaction và xuất tài liệu nhạy cảm.
- [x] `TEST-RECOVERY`: Kiểm thử app restart, database recovery, workflow resume, interrupted deployment, mất kết nối, partial deployment, backup restore và checkpoint lỗi.
- [x] `TEST-REGRESSION`: Chạy đầy đủ test module bị ảnh hưởng, integration tests liên quan, build, type checking, lint và kiểm tra database migration sau mọi thay đổi.

---

## 9. Nhật ký nghiệm thu và Cảnh báo kỹ thuật

### Nhật ký Commit và Bằng chứng

| Ngày | Mã hạng mục | Nhãn nghiệm thu | Tóm tắt bằng chứng kiểm thử | Commit |
| :--- | :--- | :--- | :--- | :--- |
| 2026-12-06 | `INIT.01` | `-` | Khởi tạo `.gitignore`, `README.md` và `docs/PROGRESS.md`, push lên `PHtai16/Network_agent` | `4c3c66f` |
| 2026-12-06 | `INIT.02` | `-` | Chốt và đồng bộ 5 tài liệu nền: `README.md`, `docs/PROGRESS.md`, `docs/ARCHITECTURE.md`, `docs/SKILL_SPECIFICATION.md`, `docs/WORKFLOW_SPECIFICATION.md` tích hợp 7 nâng cấp kiến trúc và mốc `MILESTONE-SKILLS-E2E` | `65ad821` |
| 2026-12-06 | `P00.01-P00.11` | `OFFLINE_INTEGRATION_VERIFIED` | Hoàn tất Phase 0: `pyproject.toml`, `.venv`, settings, exceptions, `SecretRedactor`, structured JSON logging, `CredentialVaultService`, policy L0-L3, 31 bảng SQLite + Alembic `77bca982e483`, `AuditLogService`, Skill Manifest schema + 2 YAML manifests, Application Service contracts, 5 tài liệu Phase 0; `pytest` 17/17 PASS, `ruff` 0 lỗi, `mypy` 0 lỗi trên 36 file | `5ccc072`, `0354e61`, `857b6f9`, `6bb8604` |
| 2026-12-06 | `P01.01-P01.07` | `OFFLINE_INTEGRATION_VERIFIED` | Hoàn tất Giai đoạn 1 và Phase 1 Vertical Slice: `ProjectService`, `WorkflowService` 8 trạng thái bền vững, `AppContainer`, FastAPI `/api/v1/*`, React + TypeScript + Vite Local Web App, khôi phục workflow sau restart; tích hợp lũy tiến `Phase 0 + Phase 1` đạt 20/20 PASS, `ruff` 0 lỗi, `mypy` 0 lỗi trên 48 file, `vite build` sạch | `3a33cb7`, `f5a2c11`, `c309e70` |
| 2026-12-06 | `P02.01-P02.08` | `OFFLINE_INTEGRATION_VERIFIED` | Hoàn tất Phase 2 Device Connection Engine: Windows COM detection, Serial `pySerial`, SSH, NETCONF, RESTCONF, Vendor API, `ConnectionSessionManager` khóa độc quyền COM, `SecureTranscriptWriter` redaction và approval check DB; tích hợp lũy tiến `Phase 0 + 1 + 2` đạt 27/27 PASS, `ruff` 0 lỗi, `mypy` 0 lỗi trên 63 file | `fd49c40` |
| 2026-12-06 | `P03.01-P03.06` | `OFFLINE_INTEGRATION_VERIFIED` | Hoàn tất Phase 3 Device Driver Framework: `BaseDeviceDriver` 13 phương thức tách Config Engine, `DriverRegistry`, `CapabilityRegistry`, Wave 1 Cisco/MikroTik/Fortinet, khung Wave 2 `NOT_IMPLEMENTED`, tài liệu `docs/DRIVER_SDK.md`; tích hợp lũy tiến `Phase 0-3` đạt 30/30 PASS, `ruff` 0 lỗi, `mypy` 0 lỗi trên 75 file | `eb45bf0` |
| 2026-12-06 | `P04.01-P04.09` | `OFFLINE_INTEGRATION_VERIFIED` | Hoàn tất Phase 4 Discovery & Adaptive Investigation: `InventoryService` 3 trạng thái, `MultiHopDiscoveryEngine` đủ 7 cơ chế kiểm soát, `AdaptiveInvestigationEngine` nhánh động cắt tỉa thừa, API `/api/v1/discovery/serial-ports`, `/devices`, `/sessions`, `/hypotheses` và tab Devices & Sessions trên GUI; tích hợp lũy tiến `Phase 0-4` đạt 32/32 PASS, `ruff` 0 lỗi, `mypy` 0 lỗi trên 83 file, `vite build` sạch | `618f9d1` |
| 2026-12-06 | `P05.01-P05.06` | `OFFLINE_INTEGRATION_VERIFIED` | Hoàn tất Phase 5 Requirement Importer: `DocumentImporter` DOCX/PDF/XLSX/CSV/TXT/ảnh không lưu plaintext secrets, `RequirementParser` tách `inferred`/`confirmed`, `Contradiction` & `MissingInfo` detection, API `/requirements*` và tab Requirements trên GUI; tích hợp lũy tiến `Phase 0-5` đạt 34/34 PASS, `ruff` 0 lỗi, `mypy` 0 lỗi trên 89 file, `vite build` sạch | `9f097ef` |
| 2026-12-06 | `P06.01-P06.09` | `OFFLINE_INTEGRATION_VERIFIED` | Hoàn tất Phase 6 Network Planning, Reconciliation & Topology: `IpamPlanner`, `NetworkPlanningService`, hồ sơ Camera/NVR, WAN/PPPoE từ Vault, `TopologyService` tách 3 lớp, `ReconciliationEngine`, API `/planning/blueprint`, `/topology*`, `/reconciliation*` và React Flow UI; tích hợp lũy tiến `Phase 0-6` đạt 36/36 PASS, `ruff` 0 lỗi, `mypy` 0 lỗi trên 98 file, `vite build` sạch | `0c0877c` |
| 2026-12-06 | `P07.01-P07.07` | `OFFLINE_INTEGRATION_VERIFIED` | Hoàn tất Phase 7 Configuration Engine: templates tách khỏi Driver cho Cisco/MikroTik/Fortinet, preflight chặn Wave 2 và drift chưa xử lý, unified diff SHA-256, versioning tự vô hiệu token cũ, backup lọc bí mật, tab Config Review; tích hợp lũy tiến `Phase 0-7` đạt 37/37 PASS, `ruff` 0 lỗi, `mypy` 0 lỗi trên 103 file, `vite build` sạch | `2cfeba3` |
| 2026-12-06 | `P08.01-P08.09` | `OFFLINE_INTEGRATION_VERIFIED` | Hoàn tất Phase 8 Skill Runner, Workflow, Approval & Deployment: `SkillRunner` chuẩn 10/12 giai đoạn, `DependencyGraph` DAG lưu từng bước và phục hồi deployment gián đoạn sau restart, `ApprovalService` L0-L3 bền vững vô hiệu hóa token và kiểm tra chéo project/preflight, `DeploymentEngine` đa transport có idempotency và redaction, `EventBus` WebSocket lọc bí mật, GUI Approvals & Deploy kèm diff/rủi ro tường minh và live event stream; tích hợp lũy tiến `Phase 0-8` đạt 41/41 PASS, `ruff` 0 lỗi, `mypy` 0 lỗi trên 112 file, `vite build` sạch | `6b53f2d`, `d947ca2` |
| 2026-12-06 | `STAGE-A-P0-P8` | `OFFLINE_INTEGRATION_VERIFIED` | Nghiệm thu tích hợp lũy tiến xuyên suốt `Phase 0-8` qua `tests/integration/test_stage_a_phase0_to_8_chain.py` trên một `AppContainer` thực tế: `Project -> Vault -> Requirement Import & Confirm -> Multi-hop Discovery -> Adaptive Investigation -> Planning/Topology -> Reconciliation -> Config Render/Diff -> SkillRunner -> Approval L3 + Invalidation -> Dependency Deployment -> Audit/EventBus`; full suite 42/42 PASS, `ruff` 0 lỗi, `mypy` 0 lỗi trên 113 file, `tsc` & `vite build` sạch | `629aa35` |
| 2026-12-06 | `P09.01-P09.07` | `OFFLINE_INTEGRATION_VERIFIED` | Hoàn tất Phase 9 & `MILESTONE-SKILLS-E2E`: `ValidationEngineService` 6 nhóm/5 trạng thái, `RecoveryManager` & `RollbackEligibilityChecker` kèm Manual Recovery Guide, Alembic `b4e2a9c10f31` (33 bảng), GUI Validation Dashboard, và nghiệm thu E2E cả 2 Core Skills trên Cisco/MikroTik/Fortinet mock; tích hợp lũy tiến `Phase 0-9` đạt 45/45 PASS, `ruff` 0 lỗi, `mypy` 0 lỗi trên 120 file, `vite build` sạch | `3a91a43` |
| 2026-12-06 | `P10.01-P10.06` | `OFFLINE_INTEGRATION_VERIFIED` | Hoàn tất Phase 10 Documentation Engine: `ReportGenerator` 14 hạng mục, `DocumentationService` và `ExportRedactionGuard` (cùng `SecretRedactor.contains_registered_secret`), xuất DOCX/PDF/XLSX/CSV/SVG/PNG/JSON sạch bí mật, API `/documentation/*` kèm khóa chống path traversal và GUI `DocumentationView`; full suite 46/46 PASS, `ruff` 0 lỗi, `mypy` 0 lỗi trên 130 file, `vite build` sạch | `070e18c` |
| 2026-12-06 | `P11.01-P11.07` | `OFFLINE_INTEGRATION_VERIFIED` | Hoàn tất Phase 11 Native AI Chat & Skill UI: `ModelAdapterRegistry` đa provider, `ProjectContextManager` & `AiToolRegistry` khóa quyền, `DeterministicTaskRouter` (`llm_called=False`), `NativeChatService` bền vững trên SQLite khi provider offline, `NativeChatView` & `SkillsManagementView`; full suite 48/48 PASS, `ruff` 0 lỗi, `mypy` 0 lỗi trên 141 file, `vite build` sạch | `37186d0` |
| 2026-12-06 | `P12.01-P12.08` | `OFFLINE_INTEGRATION_VERIFIED` | Hoàn tất Phase 12 MCP Server & External Integration: Layer 2 `NEAMCPServer` stdio 9 nhóm tool + `MCPSecurityGuard` (`-32003`), Layer 4 `MCPClientAdapter` fallback về Wave 1 driver, REST/WS Bearer auth + rate limit + `X-Correlation-Id` + pagination, Python SDK `NEAClient`, `docs/API.md` & `docs/MCP_INTEGRATION.md`; full suite 50/50 PASS, `ruff` 0 lỗi, `mypy` 0 lỗi trên 152 file, `vite build` sạch | `dd017e7` |
| 2026-12-06 | `P13.01-P13.07` | `OFFLINE_INTEGRATION_VERIFIED` | Hoàn tất Phase 13 Learning & Knowledge Engine: `KnowledgeService` 4 trạng thái (`EXPERIMENTAL -> OBSERVED -> VERIFIED -> DEPRECATED`), `KnowledgeSanitizer`, phát hiện stale bảo toàn lịch sử, tích hợp `AdaptiveInvestigationEngine` + `ConfigurationEngineService` + `NEAMCPServer` + `/api/v1/knowledge*` + `KnowledgeView`; full suite 51/51 PASS, `ruff` 0 lỗi, `mypy` 0 lỗi trên 156 file, `vite build` sạch | `ae50d12` |
| 2026-12-06 | `P14.01-P14.07` | `OFFLINE_INTEGRATION_VERIFIED` | Hoàn tất Phase 14 Hardening & Windows Portable Bundle: `_parse_checkpoint`, `apps/api/cli.py`, `scripts/*_windows.ps1`, 3 tài liệu vận hành (`16/16`), 11 kiểm tra Security Audit, 8 tình huống Recovery, hiệu năng 25 thiết bị và nghiệm thu đầu cuối `STAGE-A` đến `STAGE-J`; full suite 55/55 PASS (23.56s), `ruff` 0 lỗi, `mypy` 0 lỗi trên 158 file, `vite build` sạch, Alembic round-trip sạch | `493c0a1` |

### Mở rộng Tài liệu Cấu hình CLI 8 Hãng (Post-Phase 14)

- **Phạm vi**: Nạp bộ tham chiếu CLI chính thức cho toàn bộ 8 hãng tại `configs/vendor_docs/*.yaml` (68 chuyên đề) và `docs/vendors/*.md` (Wave 1: Cisco, MikroTik, Fortinet; Wave 2 chỉ tham chiếu giữ `NOT_IMPLEMENTED`: Juniper, Huawei, Aruba, TP-Link, Ruijie).
- **Nạp tuần tự & Truy xuất trực tiếp**: `VendorDocLoader` nạp idempotent từng hãng vào `knowledge_items` ở trạng thái `OBSERVED` qua `--seed-vendor-docs` hoặc `POST /api/v1/vendor-docs/ingest` (không tự nâng lên `VERIFIED`, không vượt rào phê duyệt L0-L3), đồng thời nối trực tiếp vào `ConfigurationEngineService`, `AdaptiveInvestigationEngine`, `NativeChatService`, `AiToolRegistry`, `NEAMCPServer`, REST `/api/v1/vendor-docs*`, SDK và `KnowledgeView`.

### Cảnh báo kỹ thuật và Blockers đang mở

- **Chưa kiểm chứng Simulator và Thiết bị vật lý**: Chưa có môi trường GNS3/EVE-NG và thiết bị thật nên `TEST-SIMULATOR`, `TEST-PHYSICAL` cùng cột `SIMULATOR_VERIFIED` và `PHYSICAL_DEVICE_VERIFIED` giữ nguyên trạng thái `PENDING`. Các hãng Đợt 2 (`TP-Link`, `Juniper`, `Huawei`, `Ruijie`, `Aruba`) giữ trạng thái `NOT_IMPLEMENTED`.
- **Toolchain đóng gói Windows**: Chưa có `rustc`, `cargo`, `pyinstaller`, `makensis` hoặc `iscc`, do đó bản phát hành là **Windows Portable Python Runtime Bundle** yêu cầu Python `>= 3.11` thay vì tệp `.exe` đơn lẻ không phụ thuộc Python.
