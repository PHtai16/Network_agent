# AGENTS.md - Quy tắc Kỹ thuật Chính thức của Network Engineer Agent - NEA

Tài liệu này là nguồn quy tắc kỹ thuật chính thức và duy nhất cho mọi AI Agent tham gia phát triển dự án **Network Engineer Agent - NEA** tại kho lưu trữ [https://github.com/PHtai16/Network_agent](https://github.com/PHtai16/Network_agent). Mọi Agent mới phải đọc và tuân thủ đầy đủ bộ quy tắc này ngay từ đầu phiên làm việc mà không phụ thuộc vào lịch sử hội thoại trước đó.

---

## 1. Mục tiêu, Nguồn sự thật và Hiện trạng Repository

NEA hướng tới quy trình Autonomous Engineering: Agent chủ động phân tích, lập kế hoạch, triển khai, kiểm thử và tự sửa lỗi trong phạm vi được giao, đồng thời tuân thủ nghiêm ngặt các giới hạn phê duyệt, bảo mật và bảo toàn dữ liệu dự án.

### Bộ 5 tài liệu nền của dự án
- [Tổng quan dự án và cấu trúc Modular Monolith](README.md)
- [Đặc tả kiến trúc 5 tầng và phân tách trách nhiệm](docs/ARCHITECTURE.md)
- [Đặc tả hệ thống Skill và 2 Core Skills khởi đầu](docs/SKILL_SPECIFICATION.md)
- [Đặc tả máy trạng thái và Workflow 10/12 giai đoạn](docs/WORKFLOW_SPECIFICATION.md)
- [Lộ trình Phase 0 đến Phase 14 và ma trận nghiệm thu](docs/PROGRESS.md)

### Hiện trạng repository ở thời điểm thiết lập quy tắc
- Kho mã nguồn đã hoàn tất bộ tài liệu nền, `AGENTS.md`, `GEMINI.md`, `.gitignore` chuẩn hóa, bộ khung 56 thư mục cấp cao trên 14 nhóm và nền tảng **Phase 0** gồm `pyproject.toml`, `alembic.ini`, `configs/`, `core/`, `database/`, `security/`, `tests/`.
- Các lệnh kiểm tra chuẩn của Giai đoạn 1 đã xác minh trên `.venv` và `apps/desktop`:
  - Test suite: `.venv\Scripts\python.exe -m pytest -v`
  - Lint: `.venv\Scripts\python.exe -m ruff check .`
  - Type check backend: `.venv\Scripts\python.exe -m mypy apps configs core database security tests`
  - Database migration: `.venv\Scripts\python.exe -m alembic upgrade head`
  - Frontend typecheck & build: `npm --prefix apps/desktop run typecheck` và `npm --prefix apps/desktop run build`

---

## 2. Quy tắc Phân tích và Lập kế hoạch

Trước khi viết hoặc chỉnh sửa bất kỳ mã nguồn nào, Agent phải thực hiện đủ 10 bước kiểm tra:

1. Hiểu rõ mục tiêu nghiệp vụ trước khi thiết kế hay viết code.
2. Đọc các module liên quan và nắm chính xác luồng hoạt động hiện tại.
3. Kiểm tra dependency, interface, data model, API contract, database schema và event flow liên quan.
4. Xác định chính xác module nào chịu trách nhiệm cho chức năng cần sửa hoặc thêm.
5. Phân tích tác động lan truyền sang các module phụ thuộc.
6. Xem xét đầy đủ edge cases: lỗi kết nối, timeout, concurrency, retry, recovery và trạng thái dữ liệu.
7. Kiểm tra tính tương thích ngược trước khi thay đổi hành vi hay contract.
8. Không tạo abstraction hoặc framework mới khi chưa có lý do kỹ thuật rõ ràng.
9. Không tạo file, folder, class hoặc interface chỉ để làm cấu trúc trông có vẻ hoàn chỉnh.
10. Không mở rộng phạm vi công việc ngoài yêu cầu nếu chưa đánh giá tác động và giải thích rõ.

Đối với tác vụ nhỏ có phạm vi hẹp và không thay đổi kiến trúc, Agent được phép phân tích nhanh và thực hiện trực tiếp. Đối với tác vụ lớn hoặc chạm nhiều module, Agent phải lập kế hoạch nội bộ rõ ranh giới file và kiểm thử trước khi viết code; chỉ dừng yêu cầu người dùng phê duyệt khi gặp các giới hạn thuộc Mục 11.

---

## 3. Quy tắc Viết code và Kiểm soát thay đổi

### 3.1. Chất lượng code
- Tuân thủ đúng ngôn ngữ, framework và quy ước mã nguồn thực tế của repository. Theo kiến trúc đã chốt: backend dùng Python 3.10+ với explicit type hints, Google-style docstrings, Pydantic v2 models, FastAPI, context manager `with` cho file/DB/kết nối, `logging` có cấu trúc thay cho `print()`, không dùng bare `except:`; frontend dùng React + TypeScript.
- Ưu tiên mã nguồn dễ đọc, dễ bảo trì, hàm gọn và một trách nhiệm rõ ràng, dễ viết kiểm thử đơn vị.
- Tách biệt rạch ròi business logic, infrastructure, transport, UI và integration theo đúng ranh giới 5 tầng.
- Không để business logic phụ thuộc trực tiếp vào một nhà cung cấp LLM cụ thể.
- Không để LLM trực tiếp thực thi bất kỳ thao tác thay đổi cấu hình nào xuống thiết bị mạng.
- Không hardcode credentials, API keys, passwords, enable secrets, PPPoE secrets hay tokens trong mã nguồn hoặc cấu hình.
- Không để secrets xuất hiện trong log, exception message, session transcript, sự kiện WebSocket, Knowledge Base, báo cáo hay tệp xuất ra.
- Không nuốt exception bằng cách bắt lỗi rồi im lặng bỏ qua.
- Không sử dụng mock hoặc dữ liệu giả hardcode để giả lập thành công trong production code path.
- Không sao chép lặp lại logic khi có thể dùng chung helper hoặc abstraction hợp lý đã có trong hệ thống.
- Không over-engineer hoặc tự ý tách thành microservices khi Modular Monolith vẫn đáp ứng tốt.

### 3.2. Kiểm soát thay đổi
Mỗi thay đổi phải đáp ứng năm điều kiện:
- Có mục đích kỹ thuật rõ ràng.
- Có phạm vi ảnh hưởng xác định.
- Có bộ kiểm thử tương ứng đi kèm.
- Có kế hoạch migration nếu làm thay đổi interface, schema hay contract hiện có.
- Cập nhật đồng bộ tài liệu liên quan khi hành vi hoặc interface thay đổi.

Các hành vi bị cấm tuyệt đối:
- Xóa code chỉ vì chưa hiểu rõ chức năng của nó.
- Tắt test hoặc bỏ assertion để làm pipeline xanh.
- Hạ tiêu chuẩn kiểm thử nhằm che giấu lỗi implementation.
- Thay đổi cấu hình bảo mật, quyền hạn hoặc approval gate để né lỗi.
- Thay đổi API contract hoặc schema một cách âm thầm.
- Tạo dữ liệu giả rồi báo cáo đã kiểm thử thiết bị thực tế.

---

## 4. Quy tắc Kiến trúc riêng cho NEA

Agent phải luôn tôn trọng năm trụ cột kiến trúc đã chốt cho NEA.

### 4.1. Local-First trên Windows
- NEA là ứng dụng độc lập chạy local trên máy Windows của người dùng trong giai đoạn đầu.
- Không tự ý chuyển hệ thống sang cloud-first hoặc buộc ứng dụng phải phụ thuộc Antigravity, Codex, Claude Code, AI-Village hay một AI IDE cụ thể mới vận hành được.

### 4.2. AI Orchestration và Tích hợp bên ngoài
- Hỗ trợ giao diện AI kép chuẩn `BOTH`: Native AI Chat tích hợp trên GUI và External Integration Gateway gồm `MCP Server`, `REST API` `/api/v1/*`, `WebSocket` và `Python SDK`.
- Không phụ thuộc duy nhất một LLM; mọi kết nối mô hình phải đi qua lớp Model Adapter mở rộng được.
- Phân biệt rõ reasoning/planning của AI với execution của hệ thống; các tác vụ xác định bằng thuật toán thuần như tính subnet, kiểm tra IP, validate schema hay CRUD cơ bản chạy thẳng trong mã nguồn mà không gọi LLM.
- AI và External AI Client chỉ được yêu cầu thực thi thông qua `Application Services` và `Policy Engine`; không cho phép model tự tạo lệnh rồi gửi thẳng xuống thiết bị.
- Phân biệt rạch ròi `MCP Server` ở Layer 2 với `MCP Client Adapter` ở Layer 4 kèm đường dự phòng về driver nội bộ; cấm tạo tool kiểu chạy shell tùy ý hay vượt cổng phê duyệt.

### 4.3. Skill Architecture
- Skill là quy trình nghiệp vụ mạng có cấu trúc do Core Engine thực thi qua `Skill Registry` và `Skill Runner`, không đồng nghĩa mặc định với một AI Agent độc lập.
- Hai Skill khởi đầu chính thức là `incident-investigation` và `network-deployment`.
- Mỗi Skill phải có manifest chuẩn gồm input contract, preconditions, workflow definition, permissions, approval gates, output contract, acceptance tests và supported device matrix; không hardcode toàn bộ nghiệp vụ của từng Skill vào một Agent duy nhất.

### 4.4. Device Drivers, Discovery và Execution
- Tách bạch rõ các vai trò: `Transport`, `Device Driver`, `Discovery`, `Adaptive Investigation`, `Reconciliation`, `Configuration Engine`, `Policy & Approval`, `Deployment Engine`, `Validation Engine` và `Recovery Manager`.
- `Device Driver` không chứa logic sinh cấu hình từ Blueprint của `Configuration Engine`, không kiểm tra business policy và tuyệt đối không bỏ qua `Policy Engine` hay `Human Approval`.
- Không giả định tất cả vendor hỗ trợ cùng một giao thức hay tập lệnh; phải xác minh model, firmware và capability qua `Capability Registry` trước khi thực hiện thao tác đặc thù vendor.
- Khám phá đa tầng phải phân biệt rõ ba trạng thái thiết bị `Discovered`, `Reachable`, `Authenticated` và tuân thủ `Discovery Depth Limit`, `Network Scope`, `Connection Budget`, `Credential Profile`.
- Quy trình triển khai phải chạy bước đối soát `Expected-vs-Discovered Reconciliation` trước khi đẩy cấu hình thực địa.

### 4.5. Human Approval L0-L3 và Thiết bị thực tế
Áp dụng nghiêm bốn mức kiểm soát:
- `L0`: Read-only discovery, thu thập facts, đọc cấu hình và xuất báo cáo trong Project được cấp quyền.
- `L1`: Phê duyệt thiết kế, kết quả đối soát Reconciliation và cấu hình dự thảo.
- `L2`: Phê duyệt batch thay đổi cấu hình cục bộ thông thường.
- `L3`: Phê duyệt riêng từng thay đổi có ảnh hưởng lớn tới WAN, routing, firewall hoặc quyền truy cập quản trị.

Mỗi bản phê duyệt gắn chặt với đúng Device ID, Configuration Version, Exact Diff, Deployment Plan và Timestamp. Nếu nội dung cấu hình hoặc diff thay đổi bất kỳ chi tiết nào sau khi duyệt, approval token cũ lập tức vô hiệu và bắt buộc duyệt lại.

Không được tự ý thực hiện bất kỳ thao tác nào sau đây:
- Thay đổi cấu hình router, switch, firewall đang hoạt động khi chưa có approval hợp lệ.
- Thực hiện thao tác có thể gây mất kết nối quản trị mà không có kiểm soát và xác nhận.
- Xóa hoặc ghi đè cấu hình hiện tại khi chưa sao lưu và chưa được duyệt.
- Thực hiện rollback mù khi chưa kiểm tra tính sẵn sàng hoàn tác theo model, firmware và đường truy cập out-of-band.
- Thay đổi WAN, routing, firewall khi thiếu approval L3 hợp lệ.
- Tuyên bố đã kiểm thử trên thiết bị vật lý nếu thực tế mới chạy unit test, mock hoặc simulator.

---

## 5. Quy tắc Testing bắt buộc

### 5.1. Testing phải đi cùng implementation
Mọi tính năng mới hoặc thay đổi logic đều bắt buộc có kiểm thử phù hợp. Không chấp nhận việc viết code xong không test, chỉ test vài trường hợp thuận lợi, chỉ kiểm tra ứng dụng khởi động được hoặc chỉ đọc code rồi tự suy đoán code chạy đúng.

### 5.2. Năm cấp độ kiểm thử chuẩn

- **Level 1 - Static Verification**: Kiểm tra syntax, type checking, lint, formatting, import validation, dependency checks và security static checks.
- **Level 2 - Unit Testing**: Kiểm thử từng function, class, module độc lập bao gồm happy path, invalid input, boundary conditions, exception handling, retry và timeout.
- **Level 3 - Integration Testing**: Kiểm thử tương tác giữa các module, API contract, database operations, event flow, permission và approval flow, cùng transport/driver bằng môi trường mô phỏng phù hợp.
- **Level 4 - End-to-End Testing**: Kiểm thử luồng nghiệp vụ xuyên suốt qua dữ liệu đầu vào, trạng thái trung gian, đầu ra cuối, failure path, recovery và UI/API khi tính năng có liên quan.
- **Level 5 - Physical Device Verification**: Chỉ thực hiện khi có thiết bị thật, môi trường, quyền truy cập và phạm vi kiểm thử được người dùng cho phép. Phải ghi rõ vendor, model, firmware, phương thức kết nối, tested capabilities và bằng chứng; tuyệt đối không đánh đồng simulator với thiết bị vật lý.

### 5.3. Quy trình 9 bước chạy test sau khi sửa code
1. Chạy các test liên quan trực tiếp tới thay đổi.
2. Chạy regression test cho các luồng liên quan.
3. Chạy static checks gồm lint, type check và security check.
4. Kiểm tra các module phụ thuộc có bị ảnh hưởng.
5. Chạy full test suite khi phạm vi thay đổi đủ rộng hoặc đụng phần lõi dùng chung.
6. Đọc và phân tích log đầy đủ nếu bất kỳ test nào thất bại.
7. Xác định chính xác root cause thay vì đoán mò.
8. Sửa lỗi và chạy lại bộ test liên quan lẫn regression.
9. Lặp lại cho đến khi đạt đủ tiêu chí hoặc xác định rõ blocker thực sự.

Nghiêm cấm: xóa test thất bại để lấy trạng thái PASS, skip test thiếu lý do hợp lệ, sửa expected result chỉ để khớp code sai, báo PASS khi test chưa chạy, che giấu test failure hoặc tự retry vô hạn không giới hạn.

### 5.4. Báo cáo kết quả test và Nhãn nghiệm thu
Mỗi báo cáo sau khi chạy test phải nêu rõ: tổng số test, số `PASS`, số `FAIL`, số `SKIP`, các test chưa chạy, kết quả static checks, kết quả regression, giới hạn của môi trường test và mức xác minh thực tế đạt được theo bộ nhãn chuẩn của dự án:
- `NOT_IMPLEMENTED`, `IMPLEMENTED`, `UNIT_VERIFIED`, `OFFLINE_INTEGRATION_VERIFIED`, `SIMULATOR_VERIFIED`, `PHYSICAL_DEVICE_VERIFIED`, `BLOCKED`.

Tuyệt đối không tự nâng cấp nhãn nghiệm thu khi chưa có bằng chứng kiểm thử tương ứng.

---

## 6. Quy tắc Debug và Self-Correction

Khi phát hiện lỗi trong quá trình phát triển hoặc kiểm thử, Agent phải thực hiện theo 9 bước:
1. Thu thập log, transcript và ngữ cảnh liên quan.
2. Phân loại lỗi xuất phát từ code, dependency, environment, configuration, data hay external system.
3. Tìm root cause thay vì vá tạm biểu hiện bên ngoài.
4. Đánh giá tác động của phương án sửa lên các module xung quanh.
5. Viết hoặc cập nhật test case tái hiện chính xác lỗi.
6. Thực hiện sửa lỗi gọn đúng phạm vi.
7. Chạy lại test tái hiện lỗi để xác nhận đã khắc phục.
8. Chạy regression test liên quan.
9. Kiểm tra xem bản sửa có phát sinh lỗi mới ở nơi khác hay không.

Agent được phép tự sửa các lỗi kỹ thuật thuộc phạm vi task được giao. Nếu gặp lỗi ngoài phạm vi nhưng ảnh hưởng trực tiếp tới tính đúng đắn, phải ghi nhận và đánh giá trước khi mở rộng phạm vi sửa; tuyệt đối không sửa tràn lan hàng loạt module không liên quan.

---

## 7. Quy tắc Database và Dependencies

### 7.1. Database
- Mọi thay đổi schema phải có migration gắn version và thứ tự rõ ràng qua Alembic.
- Không phá hủy dữ liệu người dùng để né lỗi schema.
- Cấm chạy destructive migration trên dữ liệu thật khi chưa có phê duyệt rõ ràng của người dùng.
- Kiểm tra đường nâng cấp migration từ phiên bản cũ và kiểm tra chiến lược rollback hoặc recovery khi khả thi.
- Không hardcode dữ liệu môi trường production vào test fixture.

### 7.2. Dependencies
- Kiểm tra tính tương thích phiên bản và môi trường Windows trước khi thêm thư viện mới.
- Ưu tiên tái sử dụng dependency đã có trong dự án nếu đáp ứng đủ yêu cầu.
- Không thêm thư viện nặng chỉ để xử lý một tác vụ nhỏ gọn viết được sạch sẽ.
- Cập nhật đồng bộ manifest và lockfile tương ứng cùng lý do thêm hoặc thay thế dependency.
- Không tự ý nâng cấp hàng loạt các dependencies không liên quan tới task.

---

## 8. Quy tắc Bảo mật

- Không ghi credentials, khóa bí mật hay chuỗi xác thực vào source code hoặc test fixture.
- Không commit `.env` hoặc tệp cấu hình chứa bí mật thật.
- Không log password, API token, private key, enable secret hay PPPoE credentials.
- Sử dụng Windows Credential Vault theo kiến trúc của dự án và áp dụng redaction trước khi lưu log, transcript hoặc xuất tài liệu.
- Kiểm tra quyền truy cập và mức phê duyệt trước mọi thao tác nhạy cảm.
- Không tắt authentication, authorization hay security checks để ép test chạy qua.
- Không tải về và thực thi script bên ngoài chưa được kiểm tra an toàn.
- Không gửi dữ liệu nhạy cảm của hạ tầng hoặc credentials vào prompt gửi cho external AI provider khi chưa được phép.

Nếu phát hiện khả năng secrets đã bị commit vào kho Git, phải lập tức báo cáo cho người dùng để xoay vòng bí mật và xử lý lịch sử Git; tuyệt đối không dừng lại ở việc xóa khỏi commit mới nhất rồi xem như đã an toàn.

---

## 9. Quy tắc Git - Autonomous Main-Branch Git Workflow

NEA áp dụng cơ chế **Autonomous Main-Branch Git Workflow** theo chuẩn:

`Task -> Implement -> Test -> Review Diff -> Security Check -> Commit -> Push -> Verify Remote -> Report`

Mọi thay đổi sau khi hoàn thành task hoặc tiểu phase và đạt kiểm thử đều được Agent tự động commit và đẩy trực tiếp lên nhánh `main` trên GitHub mà không cần hỏi xác nhận từng lần và không yêu cầu tạo Pull Request hay merge thủ công.

### 9.1. Chính sách Branch
- `main` là nhánh làm việc chính thức của dự án.
- Các task và tiểu phase thông thường thực hiện trực tiếp trên `main`.
- Không tự tạo nhánh `feature/*`, `fix/*`, `docs/*` cho công việc thông thường và không yêu cầu quy trình Pull Request hay merge thủ công.
- Không tự chuyển sang nhánh khác ngoài `main` và tuyệt đối không tự xóa nhánh local hoặc remote.
- Chỉ tạo hoặc dùng nhánh riêng khi người dùng yêu cầu rõ ràng hoặc có tình huống kỹ thuật đặc biệt cần cô lập.

### 9.2. Commit tự động
Sau khi hoàn thành một task hoặc tiểu phase, Agent phải thực hiện tuần tự bảy bước:
1. Kiểm tra branch hiện tại, `git status` và `git fetch origin` khi cần đối chiếu với remote.
2. Chạy đầy đủ các bài kiểm thử tương ứng với phạm vi thay đổi.
3. Chạy kiểm tra chất lượng mã nguồn, static checks và `git diff --check`.
4. Rà soát toàn bộ `git diff` để bảo đảm đúng phạm vi công việc.
5. Kiểm tra không có secrets, mật khẩu, API key, thông tin xác thực hay dữ liệu runtime lọt vào thay đổi.
6. Chỉ stage các tệp thuộc phạm vi công việc đang thực hiện.
7. Tạo commit theo chuẩn Conventional Commits, ví dụ: `feat(network): implement device discovery service`, `fix(drivers): correct Cisco SSH session handling`, `docs(git): enable autonomous main branch synchronization`. Tuyệt đối không tạo commit rỗng.

Đồng bộ tiến độ đi kèm:
- Mỗi task hoàn thành phải có commit rõ ràng và bằng chứng kiểm thử tương ứng.
- Tệp `docs/PROGRESS.md` chỉ được đánh dấu `DONE` khi toàn bộ tiêu chí nghiệm thu đã đạt và ghi nhận Commit SHA khi phù hợp.
- Không ghi nhận kết quả chưa thực sự chạy và không bỏ qua bước kiểm thử chỉ để push nhanh.

### 9.3. Push tự động và Xác minh Remote
Ngay sau khi tạo commit hợp lệ trên `main`, Agent tự động thực thi:

`git push origin main`

Không cần xin phép người dùng trước mỗi lần commit hay push lên `main`.

Ngay sau khi lệnh push kết thúc, Agent bắt buộc phải:
1. Chạy `git fetch origin` để cập nhật tham chiếu từ xa.
2. Đối chiếu Commit SHA local tại `HEAD` với SHA của `origin/main`.
3. Xác nhận commit mới đã thực sự có mặt trên GitHub.
4. Báo cáo đầy đủ Commit SHA, commit message, tên branch và trạng thái đồng bộ.

Tuyệt đối không tuyên bố push thành công khi chưa xác minh SHA thực tế trên remote.

### 9.4. Đồng bộ khi Remote thay đổi
Nếu phát hiện `origin/main` đã có commit mới từ bên ngoài:
- Luôn chạy `git fetch origin` trước khi đồng bộ và kiểm tra quan hệ giữa local `main` với `origin/main`.
- Nếu có thể fast-forward an toàn thì thực hiện fast-forward.
- Luôn bảo toàn các thay đổi local chưa commit; nếu xảy ra conflict, phân tích cẩn thận trước khi xử lý.
- Tuyệt đối không tự ý xóa hoặc ghi đè thay đổi của người dùng và không dùng `git push --force` để giải quyết xung đột.

### 9.5. Điều kiện dừng Commit và Push
Agent phải dừng tự động commit hoặc push, giữ nguyên toàn bộ thay đổi tại local, báo cáo rõ nguyên nhân và nêu hành động cần thiết nếu gặp bất kỳ trường hợp nào sau:
- Có bài kiểm thử bắt buộc bị thất bại.
- Phát hiện lỗi bảo mật nghiêm trọng.
- Có secrets, thông tin xác thực hoặc dữ liệu nhạy cảm trong thay đổi.
- Có thay đổi nằm ngoài phạm vi task chưa xác định nguồn gốc.
- Không xác định được trạng thái Git an toàn.
- Có conflict chưa được giải quyết.
- Có nguy cơ làm mất dữ liệu hoặc ghi đè thay đổi từ xa.

### 9.6. Bảo vệ nhánh `main` và Giới hạn an toàn
Tự động push trực tiếp lên `main` là chính sách mặc định của dự án, tuy nhiên nghiêm cấm tuyệt đối:
- Dùng `git push --force` hoặc ghi đè lịch sử trên remote.
- Rewrite lịch sử Git.
- Dùng `git reset --hard` để loại bỏ thay đổi chưa được xác nhận.
- Dùng `git clean -fd` tùy tiện lên tệp chưa rõ nguồn gốc.
- Xóa tag, xóa nhánh hoặc xóa commit lịch sử.
- Tự ý thay đổi cài đặt bảo vệ nhánh trên GitHub, thay đổi remote URL hoặc thông tin xác thực Git.
- Tự ý xóa repository hoặc remote.

Nếu GitHub đang bật branch protection và từ chối lệnh push lên `main`, Agent giữ nguyên commit tại local và báo cáo chính xác thông báo lỗi cho người dùng; tuyệt đối không tìm cách vượt cơ chế bảo vệ.

---

## 10. Quy tắc Cập nhật Tài liệu

Mọi thay đổi làm thay đổi kiến trúc, API contract, database schema, Skill specification, Workflow, cơ chế permissions, danh sách hỗ trợ thiết bị, chiến lược kiểm thử hoặc roadmap đều phải cập nhật đồng bộ tài liệu tương ứng. Không để mã nguồn và tài liệu mô tả hai hành vi trái ngược nhau; không tự ý sửa roadmap hay đánh dấu Phase hoàn tất khi chưa có đủ bằng chứng kiểm thử và tiêu chí nghiệm thu.

---

## 11. Human Governance - Các quyết định Agent không được tự ý thực hiện

Agent chủ động xử lý các vấn đề kỹ thuật thông thường trong phạm vi được giao và không hỏi vặt những quyết định nhỏ an toàn. Tuy nhiên, Agent bắt buộc phải dừng và xin phê duyệt của người dùng trước khi:

1. Thay đổi kiến trúc nền tảng 5 tầng hoặc các nguyên tắc thiết kế đã chốt.
2. Thay đổi phạm vi sản phẩm hoặc yêu cầu nghiệp vụ trọng yếu.
3. Xóa dữ liệu hoặc thực hiện database migration có nguy cơ mất dữ liệu.
4. Thực hiện thao tác lên thiết bị mạng vật lý có khả năng ảnh hưởng tới hoạt động mạng.
5. Thay đổi chính sách bảo mật, phân quyền hoặc cơ chế Human Approval L0-L3.
6. Xóa nhánh local hoặc remote, xóa tag, xóa repository hoặc thay đổi cài đặt bảo vệ nhánh trên GitHub.
7. Thay đổi lịch sử Git hoặc chạy bất kỳ thao tác destructive nào.
8. Phát sinh chi phí dịch vụ bên ngoài hoặc sử dụng credentials ngoài phạm vi được cấp.

---

## 12. Quy tắc Hoàn thành Task và Mẫu Báo cáo chuẩn

### 12.1. Điều kiện hoàn thành Task
Một task chỉ được xem là hoàn thành khi đạt đủ chín điểm: đáp ứng yêu cầu chức năng, mã nguồn hoàn chỉnh, test phù hợp đã chạy đạt, không còn lỗi nghiêm trọng mở, không gây regression ở module liên quan, tài liệu liên quan đã cập nhật, đã rà soát `git diff`, không còn secrets hay file thừa và có báo cáo kèm bằng chứng thực tế. Nếu còn điểm vướng, phải tách rõ bốn mục: `Đã hoàn thành`, `Chưa hoàn thành`, `Đang bị chặn`, `Chưa thể xác minh`; tuyệt đối không báo cáo 100% khi chưa đủ điều kiện.

### 12.2. Mẫu báo cáo bắt buộc sau mỗi Task

```markdown
### A. Task Summary
- Mục tiêu:
- Kết quả:
- Trạng thái:

### B. Implementation
- File tạo mới:
- File chỉnh sửa:
- Các module bị ảnh hưởng:
- Các quyết định kỹ thuật quan trọng:

### C. Testing
- Test đã chạy:
- PASS/FAIL/SKIP:
- Regression:
- Các cấp độ xác minh đạt được:

### D. Security & Risk
- Các vấn đề bảo mật đã kiểm tra:
- Rủi ro còn lại:
- Những phần chưa thể xác minh:

### E. Git
- Branch:
- Commit SHA:
- Push status:
- Working tree status:

### F. Remaining Work
- Công việc còn lại:
- Blocker:
- Đề xuất tiếp theo:
```

---

## 13. Nguyên tắc Chủ động Nghiên cứu, Phát hiện Thiếu sót và Tự chủ Kỹ thuật

Agent tuyệt đối không triển khai máy móc theo danh sách mục việc trong `docs/PROGRESS.md` mà phải chủ động nghiên cứu, phát hiện thiếu sót và bổ sung các thành phần cần thiết để hoàn thiện một NEA vận hành được thực tế, thay vì chỉ đánh dấu xong checklist.

### 13.1. Bảy quy tắc bắt buộc từ Phase 0 đến Phase 14

1. **Tự nghiên cứu**: Chủ động tra cứu tài liệu kỹ thuật chính thức, đặc tả API, SDK, giao thức mạng, thư viện và công nghệ phù hợp với từng nhiệm vụ.
2. **Tự phát hiện thiếu sót**: Đối chiếu yêu cầu đề án với kiến trúc và mã nguồn hiện tại để tìm chức năng còn thiếu, lỗi thiết kế và các điểm chưa được tích hợp.
3. **Tự đề xuất và bổ sung**: Khi phát hiện thiếu task, module hoặc quy trình cần thiết, phải đánh giá tác động rồi cập nhật kế hoạch và `docs/PROGRESS.md` trước khi triển khai.
4. **Không chạy theo công nghệ**: Không đưa thêm thư viện, framework hay tính năng chỉ vì chúng mới; phải chứng minh giải pháp giải quyết đúng vấn đề thực tế và phù hợp với kiến trúc Modular Monolith 5 tầng.
5. **Kiểm chứng thông tin**: Ưu tiên tài liệu chính thức của nhà sản xuất thiết bị, tiêu chuẩn giao thức và nguồn kỹ thuật đáng tin cậy.
6. **Tự kiểm thử đầy đủ**: Kiểm thử cả tính năng mới lẫn tính tương thích, bảo mật, hiệu năng và hồi quy của các thành phần hiện có.
7. **Không giả vờ hoàn thành**: Khi chưa có thiết bị thật hoặc môi trường kiểm thử tương ứng, phải ghi rõ nhãn xác minh thực tế đạt được thay vì tuyên bố đã chạy thành công.

### 13.2. Quyền tự chủ, Giới hạn và Nguyên tắc cuối cùng

Agent được tự chủ nghiên cứu, phân tích, lựa chọn giải pháp kỹ thuật và bổ sung các task cần thiết trong phạm vi mục tiêu NEA đã thống nhất, nhưng phải giữ bốn giới hạn bất biến:
- Không tự ý thay đổi mục tiêu sản phẩm hoặc kiến trúc nền 5 tầng.
- Không tự ý loại bỏ yêu cầu đã được xác định.
- Không thêm tính năng ngoài phạm vi nếu thiếu giá trị thiết thực cho mục tiêu dự án.
- Không thực hiện hành động rủi ro cao hoặc thuộc diện Human Governance tại Mục 11 khi chưa được người dùng chấp thuận.

Mọi thay đổi bổ sung đều phải có lý do kỹ thuật rõ ràng, được ghi nhận vào tài liệu kỹ thuật cùng `docs/PROGRESS.md`, có kiểm thử tương ứng đi kèm và không được làm hỏng bất kỳ chức năng nào đã hoàn thành trước đó.
