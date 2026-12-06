# NEA Network Engineer Assistant Plugin cho Antigravity

Gói plugin chuẩn Antigravity giúp biến Agent thành trợ lý kỹ sư mạng cá nhân dùng trực tiếp trên Windows.

## Thành phần Bên trong Gói

- `plugin.json`: Khai báo nhận diện plugin và 3 gợi ý tác vụ tiếng Việt.
- `mcp_config.json`: Kết nối `stdio` tới `apps.mcp_server.server` trong `.venv` mà không lưu bí mật.
- `rules/AGENTS.md`: Quy tắc an toàn bắt buộc khi đọc, cảnh báo chống khóa SSH và xác nhận trước khi đẩy lệnh.
- `skills/nea-troubleshoot`, `nea-configure`, `nea-multi-floor-deploy`, `nea-backup-audit`: Bốn quy trình chuẩn cho sự cố Console/SSH/Jump, cấu hình động, triển khai nhiều tầng Camera/NVR và sao lưu kiểm tra.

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
