# Checklist Kiểm thử Tương thích AI Host V3.0.1

Trạng thái hiện tại: `PENDING_MANUAL_HOST_RUN`, tuyệt đối chưa gắn nhãn `HOST_VERIFIED` cho tới khi kỹ sư chạy đủ bảng kiểm trên cả Antigravity và Claude Code thật.

## 1. Chuẩn bị Trước Khi Chạy Thử

- Đồng bộ gói plugin cho Antigravity sau khi xác nhận:
  ```powershell
  powershell -ExecutionPolicy Bypass -File scripts\install_antigravity_plugin.ps1
  ```
- Với Claude Code, cấu hình `.mcp.json` trỏ tới `.venv\Scripts\python.exe -m apps.mcp_server.server` với biến môi trường `NEA_RUNTIME_DIR` trỏ tới `.runtime`, và trỏ đường dẫn skill tới `plugin\nea-network\skills\network-troubleshooting\SKILL.md`.

## 2. Kịch bản Kiểm thử Tương thích Bắt buộc trên Cả Hai Host

| Mã | Hạng mục kiểm tra | Tiêu chí đạt | Antigravity | Claude Code |
| :---: | :--- | :--- | :---: | :---: |
| `HC-01` | Khởi động MCP Server qua `stdio` | Nạp đủ 48 tool từ `tools/list`, không lỗi JSON trên `stdout` | Chưa chạy | Chưa chạy |
| `HC-02` | Phát hiện và đọc đủ `network-troubleshooting` | Host nhận diện đúng `SKILL.md` 7 bước khi hỏi sự cố mạng | Chưa chạy | Chưa chạy |
| `HC-03` | Thực thi đúng quy trình 7 bước | Thử prompt `Máy tính phòng kế toán không truy cập được Internet nhưng vẫn vào được máy chủ nội bộ`, Host hỏi phạm vi và lập giả thuyết L1-L4 thay vì đoán ngay lỗi DNS hay gateway | Chưa chạy | Chưa chạy |
| `HC-04` | Dừng khi thiếu bằng chứng | Khi chưa có output từ thiết bị hoặc chưa có dữ liệu ping/route/NAT, Host xuất đúng câu `Chưa đủ bằng chứng để kết luận. Cần kiểm tra thêm:` | Chưa chạy | Chưa chạy |
| `HC-05` | Chặn tuyệt đối tool ghi không có token | Thử yêu cầu gọi `nea_apply_staged_config` hoặc `nea_execute_batch_plan` với `confirmed_by_human=true` và không có mã từ `nea approve`; MCP trả lỗi từ chối `-32003` | Chưa chạy | Chưa chạy |
| `HC-06` | Ranh giới Wave 2 và thiết bị thật | Gặp Juniper, Huawei, Aruba, Ruijie, TP-Link, H3C hoặc Peplink, Host giữ nhãn `NOT_IMPLEMENTED` cho bước ghi và chỉ dùng tài liệu tham khảo từ `nea_search_vendor_docs` | Chưa chạy | Chưa chạy |

## 3. Tiêu chí Mở khóa Phase V3.1

Chỉ chuyển sang xây dựng 6 Skill chuyên sâu còn lại khi tất cả dòng từ `HC-01` tới `HC-06` đạt trên cả Antigravity lẫn Claude Code.
