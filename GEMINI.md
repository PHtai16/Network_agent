# GEMINI.md - Điểm vào Antigravity cho Dự án Network Engineer Agent - NEA

Kho mã nguồn chính thức: [https://github.com/PHtai16/Network_agent](https://github.com/PHtai16/Network_agent).

1. **Nguồn quy tắc duy nhất**: Đọc và tuân thủ đầy đủ [AGENTS.md](AGENTS.md) ngay từ đầu phiên (chi tiết checklist và mẫu báo cáo nằm tại [docs/AGENT_PLAYBOOK.md](docs/AGENT_PLAYBOOK.md)). Khi có xung đột với hướng dẫn khác, luôn ưu tiên `AGENTS.md` và báo cáo rõ trước khi thực thi.
2. **Tài liệu nền**: Khi tác vụ chạm kiến trúc, Skill, Workflow hoặc tiến độ, tham chiếu [README.md](README.md), [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md), [docs/SKILL_SPECIFICATION.md](docs/SKILL_SPECIFICATION.md), [docs/WORKFLOW_SPECIFICATION.md](docs/WORKFLOW_SPECIFICATION.md) và [docs/PROGRESS.md](docs/PROGRESS.md).
3. **Git mặc định**: Tuân thủ luồng Autonomous Main-Branch Git Workflow tại Mục 9 của [AGENTS.md](AGENTS.md) (`main`, Conventional Commits, auto `git push origin main`, `git fetch origin` đối chiếu SHA `HEAD` với `origin/main`).
4. **Ràng buộc riêng cho Antigravity**:
   - Không tự ý thay đổi cấu hình global trên máy người dùng khi chưa được yêu cầu.
   - Sau mỗi Phase hoàn tất và ngay sau mỗi lần nén ngữ cảnh (compact), phải gọi `update_steps` để đồng bộ UI checklist với [docs/PROGRESS.md](docs/PROGRESS.md).
