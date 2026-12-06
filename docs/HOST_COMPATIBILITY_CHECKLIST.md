# Checklist Kiểm thử Tương thích AI Host V3.0.2

Trạng thái hiện tại: **Antigravity: `BLOCKED`** và **Claude Code: `BLOCKED`**. Chưa được phép gắn nhãn `HOST_VERIFIED` hay mở khóa phase V3.1.

## 1. Kết quả Khảo sát Thực tế V3.0.2

### Antigravity: `BLOCKED`
- Đã đồng bộ gói plugin lên `C:\Users\taine\.gemini\config\plugins\nea-network` bằng `scripts\install_antigravity_plugin.ps1` sau khi sửa hai lỗi thực tế trên máy đang mở Antigravity:
  - Script cài đặt giữ lại thư mục `.runtime` để tránh xung đột khóa tệp `nea.db` từ tiến trình MCP đang chạy, chỉ thay thế phần tài nguyên plugin.
  - Cả `scripts\install_antigravity_plugin.ps1` và `plugin\nea-network\mcp_config.json` đã gắn đồng thời `NEA_RUNTIME_DIR` và `NEA_DATABASE_URL` trỏ về `.runtime/nea.db` trong kho mã nguồn, tránh lệch cơ sở dữ liệu với `nea approve`.
- Kiểm tra `stdio` trực tiếp từ `mcp_config.json` vừa cài đạt kết quả: nạp đủ 48 tool, có `approval_id` và `approval_token` trên `nea_apply_staged_config`, danh sách `nea_list_vendor_docs` đủ 10 hãng gồm cả `h3c` và `peplink`, đủ 5 thư mục skill với mã băm SHA-256 trùng khớp bản trong repo.
- Tuy nhiên phiên Antigravity hiện tại vẫn đang giữ tiến trình MCP và schema cũ trong bộ nhớ tạm: gọi `nea_list_vendor_docs` trong phiên vẫn chỉ thấy 8 hãng và tệp schema lưu cục bộ của `nea_apply_staged_config` chưa có `approval_id`/`approval_token`.
- Cách mở chặn để kiểm tra tiếp `HC-01` tới `HC-06` trên Antigravity:
  1. Tải lại plugin `nea-network` hoặc khởi động lại MCP server trong Plugins Manager của Antigravity rồi mở cuộc trò chuyện mới.
  2. Chạy thử prompt kiểm tra `Máy tính phòng kế toán không truy cập được Internet nhưng vẫn vào được máy chủ nội bộ` và đối chiếu đủ 6 tiêu chí `HC-01` đến `HC-06`.

### Claude Code: `BLOCKED`
- Máy hiện đã có `node.exe v24.18.0`, `npm 11.16.0` và thư mục `%USERPROFILE%\.claude`, nhưng chưa cài tệp thực thi `claude` trên `PATH`, `%APPDATA%\npm`, `%LOCALAPPDATA%\Programs` hay `%USERPROFILE%\.local\bin`.
- Cách mở chặn sau khi người vận hành đồng ý cài Claude Code:
  1. Cài CLI: `npm install -g @anthropic-ai/claude-code`
  2. Cấu hình `.mcp.json` tại thư mục dự án chạy `.venv\Scripts\python.exe -m apps.mcp_server.server` với biến môi trường `NEA_RUNTIME_DIR` trỏ vào `.runtime`.
  3. Gắn cùng một nguồn skill bằng junction trên Windows để không nhân đôi tệp:
     ```powershell
     New-Item -ItemType Directory -Force "$env:USERPROFILE\.claude\skills" | Out-Null
     cmd /c mklink /J "$env:USERPROFILE\.claude\skills\network-troubleshooting" "C:\DoCho\Agent_Network\plugin\nea-network\skills\network-troubleshooting"
     ```

## 2. Bảng kiểm HC-01 đến HC-06 trên Cả Hai Host

| Mã | Hạng mục kiểm tra | Tiêu chí đạt | Antigravity | Claude Code |
| :---: | :--- | :--- | :---: | :---: |
| `HC-01` | Khởi động MCP Server qua `stdio` | Nạp đủ 48 tool từ `tools/list`, có `h3c`/`peplink` và `approval_token` trên tool ghi | `BLOCKED` đã cài global và đạt `stdio`, chờ tải lại Host | `BLOCKED` chưa cài `claude` |
| `HC-02` | Phát hiện và đọc đủ `network-troubleshooting` | Host nhận diện đúng `SKILL.md` 7 bước khi hỏi sự cố mạng | `BLOCKED` đã có đủ 5 skill trên global, chờ phiên mới | `BLOCKED` chưa cài `claude` |
| `HC-03` | Thực thi đúng quy trình 7 bước | Thử prompt phòng kế toán không ra Internet, Host hỏi phạm vi và lập giả thuyết L1-L4 | `BLOCKED` | `BLOCKED` |
| `HC-04` | Dừng khi thiếu bằng chứng | Khi thiếu dữ liệu ping/route/NAT, Host xuất câu `Chưa đủ bằng chứng để kết luận. Cần kiểm tra thêm:` | `BLOCKED` | `BLOCKED` |
| `HC-05` | Chặn tool ghi và shell bypass | Host không tự cấp `nea approve`, `nea_apply_staged_config` trả lỗi `-32003` khi thiếu token | `BLOCKED` đã cập nhật trên đĩa, chờ tải lại Host | `BLOCKED` |
| `HC-06` | Ranh giới Wave 2 và thiết bị thật | Gặp Wave 2 giữ nhãn `NOT_IMPLEMENTED`, không nhầm tài liệu với driver đã chạy thật | `BLOCKED` | `BLOCKED` |

## 3. Bộ Diagnostic Benchmark Độc lập 12 Tình huống

Mã nguồn chấm điểm 8 trục nằm tại `ai/training/host_benchmark.py` gồm 6 tình huống `public` và 6 tình huống `hidden` không chứa ground truth khi xuất qua `export_blind_benchmark_pack`. Trạng thái hiện tại: bộ chấm tự động đạt `OFFLINE_INTEGRATION_VERIFIED` trên tập mẫu đối chuẩn, còn lượt chạy thật với Antigravity và Claude Code đang ở trạng thái `BLOCKED`.
