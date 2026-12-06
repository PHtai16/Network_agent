# AGENTS.md - Quy tắc Kỹ thuật Chính thức của Network Engineer Agent - NEA V2

Nguồn quy tắc chính thức duy nhất cho mọi AI Agent phát triển dự án **Network Engineer Agent - NEA** tại [https://github.com/PHtai16/Network_agent](https://github.com/PHtai16/Network_agent). Chi tiết checklist và mẫu báo cáo nằm tại [docs/AGENT_PLAYBOOK.md](docs/AGENT_PLAYBOOK.md).

---

## 1. Mục tiêu V2, Tài liệu nền & Lệnh kiểm tra chuẩn

Chủ dự án đã phê duyệt định hướng V2: NEA là trợ lý AI chuyên mạng dùng cho cá nhân kỹ sư mạng trên Windows với 3 chế độ dùng chung 1 lõi Python: Antigravity Plugin + Field MCP Server là chế độ chính, Offline Field CLI `nea` khi mất mạng, và Local Web GUI tùy chọn.

- Tài liệu nền: [README.md](README.md), [docs/PROGRESS_V2.md](docs/PROGRESS_V2.md), [docs/PROGRESS.md](docs/PROGRESS.md), [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md), [docs/MCP_INTEGRATION.md](docs/MCP_INTEGRATION.md), [docs/AGENT_PLAYBOOK.md](docs/AGENT_PLAYBOOK.md).
- Lệnh kiểm tra chuẩn trên `.venv` và `apps/desktop`:
  - Test: `.venv\Scripts\python.exe -m pytest -v`
  - Lint: `.venv\Scripts\python.exe -m ruff check .`
  - Type check backend: `.venv\Scripts\python.exe -m mypy ai apps configs core database documentation drivers integrations network sdk security tests transports`
  - Frontend: `npm --prefix apps/desktop run typecheck` và `npm --prefix apps/desktop run build`

## 2. Phân tích và Lập kế hoạch

Trước khi sửa mã nguồn, phải đọc các module liên quan, kiểm tra dependency, interface, API contract, edge cases về mất kết nối, timeout, khóa cổng COM và rollback. Không tạo abstraction hay file hình thức khi chưa có lý do kỹ thuật, tái sử dụng tối đa module v1 hiện có và không làm gãy test nền tảng.

## 3. Chất lượng Code và Kiểm soát Thay đổi

- Stack: Python 3.10+ với explicit type hints, Google-style docstrings, Pydantic v2, context manager `with`, structured `logging`, không bare `except:`; React + TypeScript cho frontend tùy chọn.
- Không hardcode credentials/tokens; lọc sạch secrets qua `SecretRedactor` trước khi ghi log, transcript, WebSocket event, Knowledge Base, ghi chú hiện trường hay tệp xuất ra.
- Không nuốt exception thầm lặng, không đưa mock thành công giả vào production path, không để MCP server ghi log ra `stdout`.
- **Cấm tuyệt đối**: xóa code khi chưa hiểu chức năng; tắt test hoặc hạ assertion để làm pipeline xanh; bỏ qua bước backup hoặc xác nhận trước khi ghi cấu hình; báo cáo đã test thiết bị thật khi mới chạy mock/unit.

## 4. Nguyên tắc Kiến trúc V2

- **Three-Mode Shared Core**: Antigravity Plugin + Field MCP Server, Offline CLI `nea` và Optional Web GUI gọi chung Application/Field Services và `transports/`, `drivers/`, `security/`. Tác vụ thực địa không ép chạy quy trình ticket/workflow 10-12 bước thủ công cho lệnh nhanh, đồng thời giữ nguyên Web GUI/Workflow cho dự án có cấu trúc.
- **Tách rạch ròi Read và Write**:
  - `ReadOnly`: các lệnh `show`/`display`/`get`/`diagnose`/`ping`/`/print` chạy tự do sau khi qua `ReadOnlyCommandGuard` chặn lệnh cấu hình, reboot, erase và shell hệ điều hành.
  - `Write`: bắt buộc tự động backup `running-config` trước khi sửa, phân tích rủi ro tự khóa quản trị `AntiLockoutAnalyzer`, kiểm cú pháp driver theo hãng và yêu cầu xác nhận 1 bước khớp `change_id` + `diff_hash` (hoặc `plan_hash`). Riêng đường enterprise/Web GUI vẫn giữ kiểm duyệt L0-L3 đầy đủ.
- **Tách Driver vs Reference Handbooks**: `references/vendors/` và `configs/vendor_docs/` là tài liệu tra cứu; hãng Wave 2 chưa có driver viết đủ và kiểm chứng giữ nguyên trạng thái `NOT_IMPLEMENTED`.

## 5. Testing và 7 Nhãn Nghiệm thu

- Mọi tính năng mới hoặc thay đổi logic đều bắt buộc có test đi kèm và tuân thủ quy trình 9 bước tại [docs/AGENT_PLAYBOOK.md](docs/AGENT_PLAYBOOK.md).
- Khi test MCP server dạng subprocess `stdio`, chỉ đọc `proc.stderr.read()` bên trong nhánh `if not line:` để tránh deadlock chờ EOF.
- Chỉ sử dụng đúng 7 nhãn nghiệm thu chuẩn: `NOT_IMPLEMENTED`, `IMPLEMENTED`, `UNIT_VERIFIED`, `OFFLINE_INTEGRATION_VERIFIED`, `SIMULATOR_VERIFIED`, `PHYSICAL_DEVICE_VERIFIED`, `BLOCKED`.

## 6. Debug và Self-Correction

Tìm đúng root cause theo 9 bước trong [docs/AGENT_PLAYBOOK.md](docs/AGENT_PLAYBOOK.md), thêm test tái hiện lỗi khi sửa và chạy lại regression.

## 7. Database và Dependencies

Thay đổi schema SQLite đi qua Alembic migration có thứ tự; dữ liệu metadata thiết bị cá nhân gọn nhẹ có thể lưu dưới `.runtime/` mà không lưu plaintext credentials. Kiểm tra tương thích Python 3.13 trên Windows khi thêm thư viện vào `pyproject.toml`.

## 8. Bảo mật

Không lưu plaintext credentials trong `devices.yaml`, code, test fixture hay Git. Mật khẩu và enable secret lưu 100% trong Windows Credential Vault qua `keyring` và đăng ký qua `SecretRedactor`.

## 9. Git - Autonomous Main-Branch Workflow

Luồng mặc định: `Task -> Implement -> Test -> Review Diff -> Security Check -> Commit -> Push -> Verify Remote -> Report`.

- Thực hiện và commit trực tiếp trên nhánh `main` theo Conventional Commits; tự động `git push origin main` sau khi kiểm thử đạt.
- Sau khi push bắt buộc chạy `git fetch origin` và đối chiếu SHA `HEAD` với `origin/main` trước khi báo cáo.
- Dừng commit/push nếu test fail, lộ secrets, có thay đổi lạ chưa rõ nguồn gốc hoặc conflict. Cấm `git push --force`, `git reset --hard`, xóa nhánh/tag/repo.

## 10. Cập nhật Tài liệu

Cập nhật đồng bộ `docs/PROGRESS_V2.md`, `README.md`, tài liệu MCP/CLI/Lab khi hoàn tất mỗi giai đoạn V2.

## 11. Human Governance (Phải dừng xin duyệt trước)

1. Thay đổi kiến trúc 3 chế độ dùng chung lõi hoặc xóa/vô hiệu hóa cơ chế bảo vệ Write.
2. Ghi cấu hình global trên máy người dùng nếu chưa có xác nhận rõ ràng.
3. Xóa dữ liệu hoặc chạy database migration có nguy cơ mất dữ liệu.
4. Đẩy thay đổi cấu hình lên thiết bị mạng vật lý đang chạy.
5. Bỏ xác nhận trước khi ghi, bỏ `ReadOnlyCommandGuard` hoặc lưu plaintext credentials.
6. Xóa nhánh local/remote, xóa tag, xóa repository hoặc đổi bảo vệ nhánh GitHub.
7. Thay đổi lịch sử Git hoặc chạy thao tác destructive.
8. Phát sinh chi phí dịch vụ ngoài hoặc dùng credentials ngoài phạm vi cấp phép.

## 12. Hoàn thành Task và Báo cáo

Chỉ xem là hoàn thành khi mã nguồn, test, lint, mypy, rà `git diff` sạch secrets và `docs/PROGRESS_V2.md` đã đồng bộ. Tách rõ `Đã hoàn thành`, `Chưa hoàn thành`, `Đang bị chặn`, `Chưa thể xác minh`.

## 13. Tự chủ Kỹ thuật

Chủ động tra cứu tài liệu chính thức của hãng trước khi chốt cú pháp CLI, bổ sung ghi chú sai khác phiên bản phần mềm và luôn báo cáo nhãn nghiệm thu trung thực.
