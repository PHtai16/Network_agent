# PROGRESS_V2.md - Lộ trình và Tiến độ NEA V2

Tài liệu này theo dõi quá trình chuyển đổi Network Engineer Agent sang kiến trúc V2 dùng cho cá nhân kỹ sư mạng và IT helpdesk trên Windows. Hồ sơ lịch sử v1 Phase 0-14 vẫn lưu tại [docs/PROGRESS.md](PROGRESS.md).

## 1. Bảy Nhãn Nghiệm thu Bắt buộc

| Nhãn | Ý nghĩa chính xác |
| :--- | :--- |
| `NOT_IMPLEMENTED` | Chưa cài đặt driver hoặc logic thực thi cho phần cứng tương ứng |
| `IMPLEMENTED` | Đã có mã nguồn nhưng chưa có kiểm thử tự động |
| `UNIT_VERIFIED` | Đã kiểm chứng logic độc lập bằng unit test hoặc mock cục bộ |
| `OFFLINE_INTEGRATION_VERIFIED` | Đã kiểm chứng liên thông nhiều tầng qua SQLite, MCP stdio, CLI hoặc mock transport |
| `SIMULATOR_VERIFIED` | Đã kiểm chứng thực tế trên MikroTik CHR, GNS3 hoặc EVE-NG |
| `PHYSICAL_DEVICE_VERIFIED` | Đã kiểm chứng trên thiết bị mạng vật lý được phép |
| `BLOCKED` | Đang bị chặn bởi thiếu phần cứng, quyền hoặc phụ thuộc ngoài |

## 2. Lộ trình Triển khai V2.0 đến V2.6

| Giai đoạn | Hạng mục | Trạng thái | Nhãn nghiệm thu | Commit |
| :--- | :--- | :--- | :--- | :--- |
| `V2.0` | Đồng bộ `PROGRESS_V2.md`, `README.md`, `AGENTS.md`, `GEMINI.md` và Playbook | `DONE` | `OFFLINE_INTEGRATION_VERIFIED` | `1c18fde` |
| `V2.1` | Cài đặt `netmiko` 4.8.0, `paramiko` 5.1.0, `ncclient` 0.7.2, `rich` 15.0.0 trong `.venv` và cập nhật `pyproject.toml` | `DONE` | `OFFLINE_INTEGRATION_VERIFIED` | `08003df` |
| `V2.2` | Read-Only Command Guard, nâng cấp Serial/SSH, SSH Jump và `FieldDeviceInventory` | `DONE` | `OFFLINE_INTEGRATION_VERIFIED` | `cdd014b` |
| `V2.3` | Bộ 9 sổ tay hãng tại `references/vendors/`, `INDEX.yaml`, ghi chú thực địa và `FieldDocStore` | `DONE` | `OFFLINE_INTEGRATION_VERIFIED` | `8e585d2` |
| `V2.4` | `AntiLockoutAnalyzer`, `ConfigurationEngine` động, `FieldOperationsService` DAG và Field MCP Server | `DONE` | `OFFLINE_INTEGRATION_VERIFIED` | `339c3f5` |
| `V2.5` | Offline Field CLI `nea` gồm `ports`, `devices`, `triage`, `backup`, `bootstrap`, `deploy`, `docs`, `ui` | `DONE` | `OFFLINE_INTEGRATION_VERIFIED` | `4c2b51a` |
| `V2.6` | Antigravity Plugin `plugin/nea-network/`, script cài đặt, bộ mẫu Camera nhiều tầng và Lab Guide | `DONE` | `OFFLINE_INTEGRATION_VERIFIED` | `1922e6a` |
| `V2.7` | Security hardening biên file/URL/CLI, nạp tài liệu H3C & Peplink, và vòng lặp huấn luyện offline `ai/training/` | `DONE` | `OFFLINE_INTEGRATION_VERIFIED` | `479c623` |
| `V2.8` | Mở rộng thư viện 47 kịch bản 7 nhóm, chấm điểm ground truth 7 trục và Workflow Memory 4 trạng thái | `DONE` | `OFFLINE_INTEGRATION_VERIFIED` | `a08df10` |
| `V2.9` | Dò CLI `?` chỉ đọc, map baud/port mặc định theo hãng, mở rộng Netmiko + cờ legacy SSH, siết bằng chứng `FIELD_VALIDATED` và cập nhật `KNOWN_LIMITATIONS.md` | `DONE` | `OFFLINE_INTEGRATION_VERIFIED` | `9feafb6` |
| `V3.0-pilot` | Kiểm định sâu V2.9, bảng kiểm toán 48 MCP tools `MCP_TOOL_AUDIT_V3.md`, hợp đồng Portable Skill V3.0 và Skill pilot `network-troubleshooting` | `DONE` | `OFFLINE_INTEGRATION_VERIFIED` | `b54649a` |
| `V3.0.1` | Cổng phê duyệt `FieldApprovalRecord` ngoài luồng `nea approve` cho MCP ghi, siết `attestation_key` và `transport_mode` cho `FIELD_VALIDATED`, test harness đa Host và checklist kiểm thử thủ công | `DONE` | `OFFLINE_INTEGRATION_VERIFIED` | `9cccd58` |
| `V3.0.2` | Khóa ranh giới shell/PTY bằng thử thách TTY một lần + PBKDF2 PIN, khóa `--yes`, bộ Host Benchmark 12 ca công khai/ẩn và kiểm tra thực địa Antigravity/Claude Code | `IN_PROGRESS` | `OFFLINE_INTEGRATION_VERIFIED` | `main` (Host `BLOCKED`; V3.1 chưa mở khóa) |

## 3. Ma trận Hỗ trợ Hãng và Hệ điều hành

| Hãng / Hệ điều hành | Sổ tay V2 | Driver NEA | Mock & Unit | Simulator Lab | Thiết bị vật lý |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Cisco IOS / IOS-XE | `cisco-ios-xe.md` Đã nạp | Wave 1 `OFFLINE_INTEGRATION_VERIFIED` | `OFFLINE_INTEGRATION_VERIFIED` | `PENDING` | `PENDING` |
| Cisco NX-OS | `cisco-nxos.md` Đã nạp | Dùng chung kiểm tra Cisco | `UNIT_VERIFIED` | `PENDING` | `PENDING` |
| MikroTik RouterOS v6 / v7 | `mikrotik-ros6-ros7.md` Đã nạp | Wave 1 `OFFLINE_INTEGRATION_VERIFIED` | `OFFLINE_INTEGRATION_VERIFIED` | `PENDING` | `PENDING` |
| Fortinet FortiOS 7.0-7.4 | `fortinet-fortios7.md` Đã nạp | Wave 1 `OFFLINE_INTEGRATION_VERIFIED` | `OFFLINE_INTEGRATION_VERIFIED` | `PENDING` | `PENDING` |
| Juniper Junos OS | `juniper-junos.md` Đã nạp | `NOT_IMPLEMENTED` | `NOT_IMPLEMENTED` | `PENDING` | `PENDING` |
| Huawei VRP 5 / VRP 8 | `huawei-vrp.md` Đã nạp | `NOT_IMPLEMENTED` | `NOT_IMPLEMENTED` | `PENDING` | `PENDING` |
| HPE Aruba AOS-CX / AOS-S | `aruba-cx-s.md` Đã nạp | `NOT_IMPLEMENTED` | `NOT_IMPLEMENTED` | `PENDING` | `PENDING` |
| Ruijie RGOS / EG | `ruijie-rgos.md` Đã nạp | `NOT_IMPLEMENTED` | `NOT_IMPLEMENTED` | `PENDING` | `PENDING` |
| TP-Link Omada / JetStream | `tplink-omada-jetstream.md` Đã nạp | `NOT_IMPLEMENTED` | `NOT_IMPLEMENTED` | `PENDING` | `PENDING` |
| H3C Comware V7 / V9 | `h3c-comware.md` Đã nạp | `NOT_IMPLEMENTED` | `NOT_IMPLEMENTED` | `PENDING` | `PENDING` |
| Peplink Balance / MAX / IC2 | `peplink-firmware8.md` Đã nạp | `NOT_IMPLEMENTED` | `NOT_IMPLEMENTED` | `PENDING` | `PENDING` |

## 4. Trạng thái Tái sử dụng các Module V1

- **Giữ làm lõi trực tiếp**: `security/redaction/`, `security/credentials/`, `security/audit/`, `transports/`, `drivers/`, `core/workflow/dependency_graph.py`, `network/planning/ipam.py`, `network/configuration/`, `documentation/`, `ai/knowledge/`.
- **Giữ làm đường dẫn tùy chọn**: `apps/desktop` Local Web GUI dùng khi cần xem Topology, diff dài hoặc tải báo cáo bàn giao; luồng 10/12 giai đoạn của `SkillRunner` và ticket `ApprovalService` trên Web GUI vẫn hoạt động cho dự án dạng structured mà không bắt buộc phải đi qua khi chạy thao tác thực địa 1 bước từ Plugin hoặc CLI.

## 5. Giới hạn Hiện tại

- Chưa có kết nối thiết bị vật lý hay VM/simulator đang chạy sẵn trên máy khi kiểm thử offline; mọi bài test kết nối thật cần chạy lại theo [docs/LAB_VERIFICATION_GUIDE.md](LAB_VERIFICATION_GUIDE.md) sau khi hoàn tất.
- Bảy hãng Wave 2 giữ trạng thái `NOT_IMPLEMENTED` cho tới khi viết đủ Device Driver và kiểm chứng cú pháp thực tế.
