# NEA Network Engineer Assistant Plugin cho Antigravity

Gói plugin chuẩn Antigravity giúp biến Agent thành trợ lý kỹ sư mạng cá nhân dùng trực tiếp trên Windows.

## Thành phần Bên trong Gói

- `plugin.json`: Khai báo nhận diện plugin và 3 gợi ý tác vụ tiếng Việt.
- `mcp_config.json`: Kết nối `stdio` tới `apps.mcp_server.server` trong `.venv` mà không lưu bí mật.
- `rules/AGENTS.md`: Quy tắc an toàn bắt buộc khi đọc, cảnh báo chống khóa SSH và xác nhận trước khi đẩy lệnh.
- `skills/network-troubleshooting`, `nea-troubleshoot`, `nea-configure`, `nea-multi-floor-deploy`, `nea-backup-audit`: Quy trình chuẩn 7 bước dựa trên bằng chứng `network-troubleshooting` cho V3.0 cùng 4 skill nền cho sự cố Console/SSH/Jump, cấu hình động, triển khai nhiều tầng Camera/NVR và sao lưu kiểm tra.

## Dùng chung với Claude Code qua MCP

Claude Code kết nối tới cùng máy chủ `stdio` qua tệp `.mcp.json` ở thư mục dự án chạy `.venv\Scripts\python.exe -m apps.mcp_server.server` với biến môi trường `NEA_RUNTIME_DIR` trỏ vào `.runtime`, và đọc trực tiếp các kỹ năng khả chuyển trong `plugin/nea-network/skills/network-troubleshooting/SKILL.md`.

## Cài đặt vào Thư mục Plugin Toàn cục của Antigravity

Chạy script sau khi đã xác nhận với người dùng:

```powershell
powershell -ExecutionPolicy Bypass -File scripts\install_antigravity_plugin.ps1
```

## Dự phòng Offline khi Phòng Server Mất Mạng

Chạy trực tiếp bộ công cụ dòng lệnh cục bộ:

```powershell
.venv\Scripts\nea.exe ports
.venv\Scripts\nea.exe triage --com COM3
.venv\Scripts\nea.exe deploy --plan examples\multi_floor_camera\manifest.yaml --dry-run
```
