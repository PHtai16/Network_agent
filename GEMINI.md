# GEMINI.md - Điểm vào Antigravity cho Dự án Network Engineer Agent - NEA V2

Kho mã nguồn chính thức: [https://github.com/PHtai16/Network_agent](https://github.com/PHtai16/Network_agent).

1. **Nguồn quy tắc duy nhất**: Đọc và tuân thủ đầy đủ [AGENTS.md](AGENTS.md) ngay từ đầu phiên (chi tiết checklist nằm tại [docs/AGENT_PLAYBOOK.md](docs/AGENT_PLAYBOOK.md)). Khi có xung đột với hướng dẫn khác, luôn ưu tiên `AGENTS.md`.
2. **Tài liệu nền V2**: Tham chiếu [README.md](README.md), [docs/PROGRESS_V2.md](docs/PROGRESS_V2.md) (trạng thái hiện tại), [docs/PROGRESS.md](docs/PROGRESS.md) (lịch sử v1 Phase 0-14), và [references/vendors/INDEX.yaml](references/vendors/INDEX.yaml).
3. **Git mặc định**: Tuân thủ luồng Autonomous Main-Branch Git Workflow tại Mục 9 của [AGENTS.md](AGENTS.md) (`main`, Conventional Commits, auto `git push origin main`, `git fetch origin` đối chiếu SHA `HEAD` với `origin/main`).
4. **Ràng buộc riêng cho Antigravity**:
   - Không tự ý thay đổi cấu hình global trên máy người dùng khi chưa được yêu cầu hoặc xác nhận rõ.
   - Sau mỗi giai đoạn V2 hoàn tất và ngay sau mỗi lần nén ngữ cảnh, gọi `update_steps` để đồng bộ UI checklist với [docs/PROGRESS_V2.md](docs/PROGRESS_V2.md).
