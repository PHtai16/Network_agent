# Bộ Tài liệu Cấu hình CLI Đa hãng NEA

Thư mục này lưu tài liệu tra cứu cấu hình CLI đã đối chiếu từ cổng tài liệu chính thức của cả 8 hãng trong ma trận thiết bị NEA. Dữ liệu máy đọc nằm tại [configs/vendor_docs/](../../configs/vendor_docs/) và được nạp tuần tự theo từng hãng vào bảng `knowledge_items` ở trạng thái `OBSERVED` qua lệnh `.venv\Scripts\python.exe -m apps.api.cli --seed-vendor-docs`.

> Lưu ý vận hành: Tài liệu chính thức chỉ đóng vai trò tham chiếu cú pháp và chẩn đoán cho Agent. Các hãng Wave 2 giữ nguyên trạng thái driver `NOT_IMPLEMENTED`, và mọi thay đổi cấu hình thật vẫn phải đi qua luồng `ConfigurationEngine`, phê duyệt `L0-L3` và `DeploymentEngine`.

## So sánh Cơ chế Commit, Lưu và Rollback của 8 Hãng

| Hãng | Wave | Trạng thái Driver | Hệ điều hành | Cơ chế Commit | Lệnh Lưu | Cơ chế Rollback An toàn | Tài liệu |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `cisco` | 1 | `OFFLINE_INTEGRATION_VERIFIED` | IOS / IOS-XE 17.x / NX-OS | Áp dụng tức thì vào running-config | `copy running-config startup-config` | `configure terminal revert timer` trên IOS-XE hoặc `checkpoint` / `rollback` trên NX-OS | [cisco.md](cisco.md) |
| `mikrotik` | 1 | `OFFLINE_INTEGRATION_VERIFIED` | RouterOS 6.x / 7.x | Ghi trực tiếp từng lệnh vào hệ thống | `/system/backup/save` và `/export` | Safe Mode `Ctrl+X` tối đa 100 bước và `/system/backup/load` | [mikrotik.md](mikrotik.md) |
| `fortinet` | 1 | `OFFLINE_INTEGRATION_VERIFIED` | FortiOS 7.0–7.4 | `cfg-save automatic`, `manual` hoặc `revert` | `execute cfg save` | `execute config-transaction start/commit/abort` hoặc `cfg-revert-timeout` | [fortinet.md](fortinet.md) |
| `juniper` | 2 | `NOT_IMPLEMENTED` | Junos OS Legacy & ELS | Candidate config hai pha | `commit`, `commit and-quit` | `commit check`, `commit confirmed <phút>`, `rollback <n>`, `rollback rescue` | [juniper.md](juniper.md) |
| `huawei` | 2 | `NOT_IMPLEMENTED` | VRP 5 / VRP 8 CloudEngine | VRP 5 tức thì; VRP 8 hai pha trong `system-view` | `save` | VRP 8 hỗ trợ `commit trial <giây>` và `rollback configuration to commit-id` | [huawei.md](huawei.md) |
| `aruba` | 2 | `NOT_IMPLEMENTED` | AOS-CX 10.x / AOS-S | Áp dụng tức thì vào running-config | `write memory` | `copy running-config checkpoint` và `checkpoint auto <phút>` | [aruba.md](aruba.md) |
| `tp-link` | 2 | `NOT_IMPLEMENTED` | Omada / JetStream CLI | Đứng độc lập áp dụng tức thì; Controller ghi đè khi đồng bộ | `copy running-config startup-config` | Sao lưu startup-config trước khi sửa và giữ truy cập console OOB | [tp-link.md](tp-link.md) |
| `ruijie` | 2 | `NOT_IMPLEMENTED` | RGOS 10.x–12.x / EG Gateway | Áp dụng tức thì; có thể đồng bộ CWMP từ Ruijie Cloud | `write` | Sao lưu file cấu hình và kiểm tra `show cwmp configuration` trước khi sửa | [ruijie.md](ruijie.md) |

## Cách nạp tuần tự vào Knowledge Base và gọi trực tiếp từ Agent

1. Nạp tuần tự từng hãng qua CLI local:
   `.venv\Scripts\python.exe -m apps.api.cli --seed-vendor-docs`
2. Tra cứu trực tiếp qua Native AI Chat mà không tốn token LLM:
   `list vendor docs`, `vendor docs cisco vlan`, `cli ref mikrotik dhcp`, `cli ref fortinet pppoe`
3. Tra cứu qua REST API:
   `GET /api/v1/vendor-docs`, `GET /api/v1/vendor-docs/search?vendor=cisco&query=pppoe`, `POST /api/v1/vendor-docs/ingest`
4. Tra cứu qua MCP Server:
   `nea_list_vendor_docs` và `nea_get_vendor_config_reference`
