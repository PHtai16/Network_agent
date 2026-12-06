# Hướng dẫn Cài đặt & Đóng gói Windows - Network Engineer Agent (NEA)

Tài liệu này mô tả yêu cầu môi trường, quy trình đóng gói, cài đặt, nâng cấp bảo toàn dữ liệu và gỡ bỏ NEA trên Windows local.

## 1. Hình thức Đóng gói & Yêu cầu Hệ thống

Trên máy phát triển hiện chưa cài đặt `rustc`, `cargo`, `pyinstaller`, `makensis` hoặc `iscc`. NEA sử dụng kiến trúc Local Web App phục vụ qua FastAPI và React/Vite, đóng gói dưới dạng **Windows Portable Python Runtime Bundle** tại thư mục `scripts/`.

- Hệ điều hành: Windows 10 hoặc Windows 11 (64-bit).
- Python: phiên bản `>= 3.11` đã cài các phụ thuộc trong `pyproject.toml` (khuyến nghị chạy thông qua `.venv\Scripts\python.exe` hoặc Python hệ thống đã cài gói phụ thuộc).
- Quyền hạn: chạy hoàn toàn ở quyền người dùng chuẩn (`%LOCALAPPDATA%\NEA`), không yêu cầu dịch vụ đám mây hay Docker để vận hành cốt lõi.

## 2. Đóng gói Gói Portable Windows (`package_windows.ps1`)

Chạy từ thư mục gốc kho mã nguồn:

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\package_windows.ps1 -Version "0.1.0"
```

Script thực hiện 4 bước:

1. Build giao diện web React + TypeScript + Vite sang `apps/desktop/dist` (có thể bỏ qua bằng `-SkipFrontendBuild` nếu đã build trước đó).
2. Sao chép các gói Python cốt lõi (`ai`, `apps`, `configs`, `core`, `database`, `documentation`, `drivers`, `integrations`, `network`, `sdk`, `security`, `transports`, `scripts`) cùng `alembic.ini`, `pyproject.toml`, `README.md`, `.env.example`, loại trừ `.runtime/`, `.venv/`, `*.db` và `.env`.
3. Tạo bộ khởi chạy `nea-start.ps1`, `nea-mcp.ps1` và danh sách kiểm tra toàn vẹn `MANIFEST.json` kèm mã băm SHA-256 của từng tệp.
4. Nén gói thành tệp `.zip` để sao chép sang máy trạm Windows.

## 3. Cài đặt, Nâng cấp và Gỡ bỏ

### Cài đặt mới

```powershell
powershell -ExecutionPolicy Bypass -File .\install_windows.ps1 -PythonExe "C:\Path\To\.venv\Scripts\python.exe"
```

Lệnh sẽ chép phần mềm vào `%LOCALAPPDATA%\NEA`, khởi tạo thư mục runtime (`nea.db`, `logs`, `backups`, `exports`, `transcripts`), chạy Alembic migration lên `head` và kiểm tra tự chẩn đoán qua `python -m apps.api.cli --check`.

### Nâng cấp phiên bản (Bảo toàn SQLite Database)

```powershell
powershell -ExecutionPolicy Bypass -File .\upgrade_windows.ps1 -BundleDir "C:\Path\To\nea-portable-0.1.0" -PythonExe "C:\Path\To\.venv\Scripts\python.exe"
```

Trước khi thay thế mã nguồn, script tự động sao lưu `nea.db` sang `runtime\backups\upgrade\nea_<timestamp>.db.bak`, sau đó nâng cấp schema SQLite bằng Alembic mà giữ nguyên toàn bộ Project, thiết bị, cấu hình, lịch sử workflow và Knowledge Base.

### Gỡ bỏ

```powershell
powershell -ExecutionPolicy Bypass -File .\uninstall_windows.ps1
```

Theo mặc định, gỡ bỏ chỉ xóa tệp chương trình và giữ lại toàn bộ dữ liệu người dùng tại `%LOCALAPPDATA%\NEA\runtime`. Nếu muốn xóa cả dữ liệu runtime cục bộ, bổ sung tham số `-PurgeData`.

## 4. Cấu hình Bảo mật & Cổng Serial trên Windows

- **Windows Credential Vault**: NEA dùng `keyring` lưu thông tin đăng nhập thiết bị, PPPoE secret và khóa API trong Windows Credential Manager; không lưu mật khẩu rõ vào cấu hình hay Git.
- **Cổng Serial / COM**: Khi dùng USB-to-Serial (Cisco/MikroTik/Fortinet console), đóng trước các phiên PuTTY/TeraTerm giữ cổng COM; `ConnectionSessionManager` khóa độc quyền từng cổng theo `device_id`.
- **Token bảo vệ Local API**: Nếu chia sẻ cổng cục bộ cho SDK hoặc công cụ ngoài, đặt biến môi trường `NEA_INTERNAL_API_TOKEN` để bật xác thực Bearer cho REST API và WebSocket.
