# Lộ trình Triển khai NEA - Roadmap 3 Giai đoạn

Tài liệu này tổng hợp lộ trình thực thi 15 Phase từ Phase 0 đến Phase 14 theo đúng ba giai đoạn quản trị thống nhất trong [docs/PROGRESS.md](PROGRESS.md).

---

## 1. Tổng quan Ba Giai đoạn Thực thi

| Giai đoạn | Phạm vi Phase | Mục tiêu trọng tâm | Cổng chuyển tiếp |
| :--- | :--- | :--- | :--- |
| Giai đoạn 1 | Phase 0 đến Phase 1 | Nền tảng toolchain, DB 31 bảng, vault, logging, Skill schema và Vertical Slice chạy thông qua FastAPI + React/Vite | Phase 0 + 1 tích hợp sạch, khôi phục trạng thái sau restart |
| Giai đoạn 2 | Phase 2 đến Phase 9 | Transports, Driver SDK, bộ 3 hãng Đợt 1, Multi-hop Discovery, Adaptive Investigation, Importer, Planning, Reconciliation, Configuration, Deployment, Validation và Recovery | Đạt `MILESTONE-SKILLS-E2E` cho 2 Core Skills và tích hợp lũy tiến Phase 0 đến Phase 9 |
| Giai đoạn 3 | Phase 10 đến Phase 14 | Documentation Export, Native AI Chat, Skill UI, MCP Server độc lập GUI, REST API, Python SDK, Learning có bằng chứng, 5 hãng Đợt 2 và Đóng gói Windows | Hoàn tất Final Acceptance, Security Review và Full Regression Phase 0 đến Phase 14 |

---

## 2. Chiến lược Công nghệ và Phân đợt Nhà cung cấp

- **Nền tảng giao diện Phase 1 đến Phase 13**: Ưu tiên Local Web App bằng Python FastAPI kết hợp React, TypeScript và Vite để phát triển nhanh và ổn định trên Windows mà không bị chặn bởi việc chưa cài Rust toolchain.
- **Đóng gói Desktop ở Phase 14**: Đánh giá Tauri hoặc trình đóng gói Windows dựa trên nhu cầu thực tế và điều kiện môi trường Rust/Cargo tại thời điểm triển khai.
- **Đợt 1 - Ba hãng ưu tiên**: Cisco, MikroTik và Fortinet được xây dựng trước để kiểm chứng ba bài toán lõi gồm chuyển mạch phân tầng, kết nối WAN PPPoE và chính sách Firewall/NAT trước khi mở rộng sang TP-Link, Juniper, Huawei, Ruijie và Aruba ở Đợt 2.

---

## 3. Quy tắc Kiểm soát Tích hợp Lũy tiến

Sau mỗi Phase hoàn tất, toàn bộ bộ test tích hợp của các Phase trước đó phải được chạy lại cùng Phase mới theo quy tắc cộng dồn. Mọi sai lệch hoặc hồi quy phát sinh ở tầng nền phải được sửa tận gốc và bổ sung test hồi quy trước khi mở Phase tiếp theo.
