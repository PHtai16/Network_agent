# AGENTS.md - Quy tắc Kỹ thuật Chính thức của Network Engineer Agent - NEA

Nguồn quy tắc chính thức duy nhất cho mọi AI Agent phát triển dự án **Network Engineer Agent - NEA** tại [https://github.com/PHtai16/Network_agent](https://github.com/PHtai16/Network_agent). Tài liệu này giữ phần cốt lõi để nạp trọn vẹn vào ngữ cảnh; checklist chi tiết và mẫu báo cáo nằm tại [docs/AGENT_PLAYBOOK.md](docs/AGENT_PLAYBOOK.md).

---

## 1. Mục tiêu, Tài liệu nền & Lệnh kiểm tra chuẩn

NEA áp dụng Autonomous Engineering: chủ động phân tích, lập kế hoạch, triển khai, kiểm thử và tự sửa lỗi trong phạm vi được giao, giữ nghiêm phê duyệt con người, bảo mật và toàn vẹn dữ liệu.

- Tài liệu nền: [README.md](README.md), [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md), [docs/SKILL_SPECIFICATION.md](docs/SKILL_SPECIFICATION.md), [docs/WORKFLOW_SPECIFICATION.md](docs/WORKFLOW_SPECIFICATION.md), [docs/PROGRESS.md](docs/PROGRESS.md) (trạng thái hiện tại của các Phase), [docs/AGENT_PLAYBOOK.md](docs/AGENT_PLAYBOOK.md).
- Lệnh kiểm tra chuẩn trên `.venv` và `apps/desktop`:
  - Test: `.venv\Scripts\python.exe -m pytest -v`
  - Lint: `.venv\Scripts\python.exe -m ruff check .`
  - Type check backend: `.venv\Scripts\python.exe -m mypy ai apps configs core database documentation drivers integrations network sdk security tests transports`
  - Migration: `.venv\Scripts\python.exe -m alembic upgrade head`
  - Frontend: `npm --prefix apps/desktop run typecheck` và `npm --prefix apps/desktop run build`

## 2. Phân tích và Lập kế hoạch

Trước khi sửa mã nguồn, phải đọc các module liên quan, kiểm tra dependency, interface, API contract, DB schema, event flow và edge cases (mất kết nối, timeout, concurrency, retry, recovery). Không tạo abstraction hay file/folder hình thức khi chưa có lý do kỹ thuật, không tự mở rộng phạm vi ngoài yêu cầu. Chỉ dừng xin duyệt khi chạm Mục 11. Chi tiết 10 bước xem [docs/AGENT_PLAYBOOK.md](docs/AGENT_PLAYBOOK.md).

## 3. Chất lượng Code và Kiểm soát Thay đổi

- Stack: Python 3.10+ (explicit type hints, Google-style docstrings, Pydantic v2, FastAPI, context manager `with`, structured `logging`, không bare `except:`) và React + TypeScript cho frontend.
- Tách bạch nghiêm 5 tầng (UI / Gateway / Application Core / Infrastructure & Bridges / Data & Security).
- Business logic không phụ thuộc một nhà cung cấp LLM cụ thể; LLM không bao giờ tự gửi lệnh thay đổi cấu hình xuống thiết bị.
- Không hardcode credentials/tokens; lọc sạch secrets trước khi ghi log, exception, transcript, WebSocket event, Knowledge Base hay tệp xuất ra.
- Không nuốt exception thầm lặng, không đưa mock/dữ liệu giả thành công vào production path, không lặp lại logic đã có helper, không tự ý tách microservices khỏi Modular Monolith.
- **Cấm tuyệt đối**: xóa code khi chưa hiểu chức năng; tắt test/bỏ assertion/hạ tiêu chuẩn để làm pipeline xanh; nới lỏng bảo mật hoặc approval gate; đổi API contract/schema âm thầm; báo cáo đã test thiết bị thật khi mới chạy mock/unit. (Xem 5 điều kiện thay đổi ở Playbook.)

## 4. Năm Trụ cột Kiến trúc NEA

- **Local-First Windows**: NEA chạy độc lập trên Windows local, không phụ thuộc Antigravity, Codex, Claude Code hay AI-Village mới vận hành được.
- **AI `BOTH` & Routing**: Hỗ trợ Native AI Chat trên GUI và External Gateway (`MCP Server`, `REST API` `/api/v1/*`, `WebSocket`, `Python SDK`) qua lớp Model Adapter mở rộng được. Tác vụ thuật toán thuần (tính subnet, kiểm tra IP, validate schema, CRUD cơ bản) chạy thẳng trong mã nguồn không gọi LLM. AI ngoài chỉ gọi `Application Services` và `Policy Engine`. Tách rạch ròi `MCP Server` (Layer 2) với `MCP Client Adapter` (Layer 4 có fallback về driver nội bộ), cấm tool shell tự do.
- **Skill Architecture**: Skill là quy trình do Core Engine chạy qua `Skill Registry` và `Skill Runner`, không đồng nhất với một AI Agent tự trị. Hai Core Skills là `incident-investigation` và `network-deployment`, bắt buộc có YAML manifest chuẩn.
- **Device Drivers & Discovery**: Tách rõ `Transport`, `Device Driver`, `Discovery`, `Adaptive Investigation`, `Reconciliation`, `Configuration Engine`, `Policy & Approval`, `Deployment Engine`, `Validation Engine`, `Recovery Manager`. `Device Driver` không sinh cấu hình từ Blueprint và không bỏ qua Policy Engine; phải xác minh capability qua `Capability Registry`; phân biệt 3 trạng thái `Discovered`, `Reachable`, `Authenticated`; tuân thủ `Discovery Depth Limit`, `Network Scope`, `Connection Budget`, `Credential Profile`; chạy `Expected-vs-Discovered Reconciliation` trước deploy.
- **Human Approval L0-L3 & Thiết bị thật**:
  - `L0`: Read-only discovery, facts, đọc cấu hình, xuất báo cáo trong Project được cấp quyền.
  - `L1`: Duyệt thiết kế, kết quả Reconciliation, cấu hình dự thảo.
  - `L2`: Duyệt batch thay đổi cấu hình cục bộ thông thường.
  - `L3`: Duyệt riêng thay đổi ảnh hưởng lớn tới WAN, routing, firewall hoặc quyền quản trị.
  - Token duyệt gắn chặt `Device ID`, `Configuration Version`, `Exact Diff`, `Deployment Plan`, `Timestamp`; đổi bất kỳ chi tiết nào là token cũ vô hiệu ngay. Cấm tự ý đổi config thiết bị đang chạy khi thiếu duyệt hợp lệ, gây mất quản trị không kiểm soát, ghi đè khi chưa backup/duyệt, rollback mù khi thiếu OOB/kiểm tra readiness, hoặc đổi WAN/routing/firewall thiếu `L3`.

## 5. Testing và 7 Nhãn Nghiệm thu

- Mọi tính năng mới hoặc thay đổi logic đều bắt buộc có test đi kèm theo 5 cấp độ (Static -> Unit -> Integration -> E2E -> Physical) và quy trình 9 bước sau khi sửa code ([docs/AGENT_PLAYBOOK.md](docs/AGENT_PLAYBOOK.md)). Nghiêm cấm xóa/skip test hỏng hoặc báo `PASS` khi chưa chạy.
- Chỉ sử dụng đúng 7 nhãn nghiệm thu chuẩn, không tự nâng nhãn khi thiếu bằng chứng: `NOT_IMPLEMENTED`, `IMPLEMENTED`, `UNIT_VERIFIED`, `OFFLINE_INTEGRATION_VERIFIED`, `SIMULATOR_VERIFIED`, `PHYSICAL_DEVICE_VERIFIED`, `BLOCKED`.

## 6. Debug và Self-Correction

Tìm đúng root cause theo 9 bước trong [docs/AGENT_PLAYBOOK.md](docs/AGENT_PLAYBOOK.md), thêm test tái hiện lỗi trước/cùng lúc sửa, chạy lại regression. Không vá tạm triệu chứng hoặc sửa tràn lan module ngoài phạm vi khi chưa đánh giá tác động.

## 7. Database và Dependencies

Mọi đổi schema phải đi qua Alembic migration có thứ tự; cấm destructive migration trên dữ liệu thật khi chưa được duyệt; kiểm tra tương thích Windows trước khi thêm thư viện, ưu tiên dùng lại dependency sẵn có và không nâng cấp hàng loạt không liên quan.

## 8. Bảo mật

Không lưu plaintext credentials trong code, test fixture hoặc Git (`.env`, API key, enable secret, PPPoE secret). Dùng Windows Credential Vault và `SecretRedactor` cho mọi log, transcript, WebSocket, Knowledge Base và file xuất. Không gửi dữ liệu hạ tầng nhạy cảm hay credentials ra external AI provider khi chưa được phép. Nếu phát hiện khả năng secrets đã lọt vào Git, phải báo cáo ngay để xoay vòng bí mật và xử lý lịch sử.

## 9. Git - Autonomous Main-Branch Workflow

Luồng mặc định: `Task -> Implement -> Test -> Review Diff -> Security Check -> Commit -> Push -> Verify Remote -> Report`.

- Thực hiện và commit trực tiếp trên nhánh `main` theo Conventional Commits (không tự tạo nhánh `feature/*`/`fix/*`/`docs/*` hay PR cho việc thường); tự động `git push origin main` sau khi kiểm thử đạt, không cần hỏi lại từng lần.
- Sau khi push bắt buộc chạy `git fetch origin` và đối chiếu SHA `HEAD` với `origin/main` trước khi báo cáo.
- Phải **dừng commit/push** ngay nếu: test bắt buộc fail, có lỗi bảo mật hoặc secrets trong diff, có thay đổi lạ chưa rõ nguồn gốc, có conflict, hoặc có nguy cơ mất dữ liệu.
- **Cấm tuyệt đối**: `git push --force`, rewrite lịch sử, `git reset --hard`, `git clean -fd` tùy tiện, xóa nhánh/tag/repo, đổi cấu hình branch protection trên GitHub. (Chi tiết 7 bước xem Playbook Mục 9.)

## 10. Cập nhật Tài liệu

Đổi kiến trúc, API, schema, Skill, Workflow, permissions, device support, testing hay roadmap phải cập nhật đồng bộ tài liệu liên quan và `docs/PROGRESS.md` (chỉ ghi `DONE` khi đủ bằng chứng).

## 11. Human Governance (Phải dừng xin duyệt trước)

1. Thay đổi kiến trúc nền 5 tầng hoặc nguyên tắc thiết kế đã chốt.
2. Thay đổi phạm vi sản phẩm hoặc yêu cầu nghiệp vụ trọng yếu.
3. Xóa dữ liệu hoặc chạy database migration có nguy cơ mất dữ liệu.
4. Thao tác lên thiết bị mạng vật lý có thể ảnh hưởng vận hành mạng.
5. Thay đổi chính sách bảo mật, phân quyền hoặc Human Approval L0-L3.
6. Xóa nhánh local/remote, xóa tag, xóa repository hoặc đổi bảo vệ nhánh GitHub.
7. Thay đổi lịch sử Git hoặc chạy thao tác destructive.
8. Phát sinh chi phí dịch vụ ngoài hoặc dùng credentials ngoài phạm vi cấp phép.

## 12. Hoàn thành Task và Báo cáo

Chỉ xem là hoàn thành khi đạt đủ mã nguồn, test đạt, không regression, cập nhật tài liệu, rà `git diff`, sạch secrets/file thừa và có bằng chứng. Nếu còn vướng, tách rõ `Đã hoàn thành`, `Chưa hoàn thành`, `Đang bị chặn`, `Chưa thể xác minh`. Dùng đúng mẫu báo cáo `A–F` tại [docs/AGENT_PLAYBOOK.md](docs/AGENT_PLAYBOOK.md).

## 13. Tự chủ Kỹ thuật

Không triển khai máy móc theo checklist; chủ động tra cứu tài liệu chuẩn, phát hiện thiếu sót thiết kế và bổ sung vào kế hoạch/`docs/PROGRESS.md` trong phạm vi 4 giới hạn bất biến tại Playbook Mục 13, luôn ghi nhãn trung thực theo kiểm chứng thực tế.
