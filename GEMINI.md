# GEMINI.md - Điểm vào Antigravity cho Dự án Network Engineer Agent - NEA

Đây là kho mã nguồn chính thức của dự án **Network Engineer Agent - NEA** tại [https://github.com/PHtai16/Network_agent](https://github.com/PHtai16/Network_agent).

## Quy tắc bắt buộc đối với Antigravity Agent

1. Đọc toàn bộ tệp [AGENTS.md](AGENTS.md) ngay tại gốc repository trước khi thực hiện bất kỳ phân tích, chỉnh sửa mã nguồn, kiểm thử hay thao tác Git nào.
2. Tuân thủ nghiêm ngặt mọi quy tắc kỹ thuật, giới hạn quyền hạn, quy tắc kiểm thử, bảo mật, Human Approval L0-L3 và quy trình Git được quy định trong [AGENTS.md](AGENTS.md).
3. Khi công việc liên quan đến kiến trúc, Skill, Workflow hoặc tiến độ dự án, đọc thêm bộ năm tài liệu nền:
   - [README.md](README.md)
   - [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)
   - [docs/SKILL_SPECIFICATION.md](docs/SKILL_SPECIFICATION.md)
   - [docs/WORKFLOW_SPECIFICATION.md](docs/WORKFLOW_SPECIFICATION.md)
   - [docs/PROGRESS.md](docs/PROGRESS.md)
4. Tệp này là điểm vào điều hướng dành cho Antigravity và không tạo một bộ quy tắc độc lập trùng lặp với [AGENTS.md](AGENTS.md). Nếu phát hiện bất kỳ mâu thuẫn nào giữa hướng dẫn bổ sung với quy tắc gốc trong [AGENTS.md](AGENTS.md), luôn ưu tiên quy tắc gốc và báo cáo rõ cho người dùng trước khi thực thi.
5. Không tự ý thay đổi cấu hình global trên máy người dùng.
6. Chủ động nghiên cứu tài liệu chính thức, phát hiện thiếu sót thiết kế và đề xuất bổ sung hạng mục cần thiết vào tài liệu lẫn [docs/PROGRESS.md](docs/PROGRESS.md) trong ranh giới tự chủ quy định tại Mục 13 của [AGENTS.md](AGENTS.md), tuyệt đối không làm máy móc theo checklist.

## Chính sách Git mặc định - Autonomous Main-Branch Git Workflow

Luồng làm việc chuẩn áp dụng chung cho mọi Coding Agent trong repository này:

`Task -> Implement -> Test -> Review Diff -> Security Check -> Commit -> Push -> Verify Remote -> Report`

- Nhánh `main` là nhánh làm việc chính thức; mọi task và tiểu phase thông thường thực hiện trực tiếp trên `main`, không tự tạo nhánh mới và không yêu cầu Pull Request hay merge thủ công.
- Sau khi hoàn thành task hoặc tiểu phase và kiểm thử đạt yêu cầu, Agent tự động kiểm tra diff, kiểm tra secrets, stage đúng phạm vi, commit theo Conventional Commits và chạy `git push origin main` mà không cần hỏi lại người dùng.
- Sau khi push, phải đối chiếu SHA local với `origin/main` để xác nhận commit đã lên GitHub trước khi báo cáo.
- Tuyệt đối không force push, không rewrite lịch sử, không tự xóa nhánh local hoặc remote và dừng đẩy ngay khi test thất bại, có conflict hoặc phát hiện dữ liệu nhạy cảm theo chi tiết tại Mục 9 của [AGENTS.md](AGENTS.md).
