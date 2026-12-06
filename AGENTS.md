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
- Kho mã nguồn đã hoàn tất bộ 5 tài liệu nền, `AGENTS.md`, `GEMINI.md`, `.gitignore` chuẩn hóa và bộ khung 56 thư mục cấp cao trên 14 nhóm trước khi bước vào Phase 0.
- Chưa có mã nguồn sản phẩm, dependency manifest như `pyproject.toml` hay `package.json`, database migration hay bộ lệnh build/lint/test thực thi thực tế.
- Các quy định về Python, FastAPI, Pydantic v2, SQLite, React/TypeScript, Vite, Tauri/Local Web App trong tài liệu này bám theo định hướng kiến trúc đã chốt ở `README.md` và `docs/ARCHITECTURE.md`. Khi Phase 0 khởi tạo toolchain thực tế, Agent phải bổ sung đúng các lệnh chạy lint, type check, test, build và migration vào mục này; tuyệt đối không tự bịa lệnh chưa tồn tại.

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

## 9. Quy tắc Git và Autonomous Git Workflow

NEA áp dụng cơ chế **Autonomous Git Workflow**: sau khi hoàn thành công việc và vượt qua các kiểm thử bắt buộc, Agent chủ động kiểm tra Git, tạo nhánh làm việc, stage, commit và push nhánh công việc lên GitHub mà không cần hỏi lại người dùng mỗi lần, nhưng phải tuân thủ nghiêm các điều kiện bảo vệ nhánh `main` và bảo mật dữ liệu.

### 9.1. Bảng phân quyền Autonomous Git Workflow

| Hành động | Quyền của Agent |
| :--- | :--- |
| Kiểm tra Git, `git diff`, `git log` | Tự động |
| Tạo hoặc chuyển nhánh `feature/*`, `fix/*`, `docs/*` | Tự động theo quy tắc |
| Stage thay đổi | Tự động, đúng phạm vi task |
| Commit | Tự động khi kiểm thử đạt |
| Push nhánh công việc | Tự động |
| Push `main` | Chỉ khi đủ điều kiện bảo vệ và được phép |
| Merge vào `main` | Theo chính sách bảo vệ nhánh |
| Force push | Cấm mặc định |
| Xóa branch remote | Phải xin phép |
| Đẩy secrets hoặc dữ liệu nhạy cảm | Cấm tuyệt đối |

### 9.2. Quy trình Git tự động 9 bước

1. Kiểm tra branch hiện tại và trạng thái working tree.
2. Tạo branch `feature/*`, `fix/*` hoặc `docs/*` phù hợp với nội dung công việc.
3. Thực hiện công việc trong đúng phạm vi được giao.
4. Chạy test phù hợp và tự sửa lỗi nếu có.
5. Kiểm tra secrets, file ngoài phạm vi và rà soát toàn bộ `git diff`.
6. Commit với thông điệp theo quy ước Conventional Commits.
7. Push branch làm việc lên GitHub.
8. Kiểm tra remote đã nhận đúng commit vừa đẩy.
9. Báo cáo kết quả kèm Commit SHA, Branch và trạng thái push.

### 9.3. Kiểm tra an toàn trước khi sửa và Chiến lược Branch

Trước khi sửa đổi, Agent luôn chạy `git status`, kiểm tra branch hiện tại, commit gần nhất, fetch remote khi cần đối chiếu, kiểm tra sai khác local với remote và xác định rõ những thay đổi đang có thuộc về người dùng. Tuyệt đối không tự ý xóa thay đổi chưa commit của người dùng, không chạy `git reset --hard`, không `git clean` các tệp chưa rõ nguồn gốc, không rebase hay rewrite lịch sử trái phép và không ghi đè tệp người dùng đang chỉnh sửa. Khi working tree có thay đổi ngoài phạm vi task, phải giữ nguyên và tránh đụng vào.

Quy ước đặt tên nhánh:
- `main`: nhánh ổn định được bảo vệ.
- `feature/*`: phát triển tính năng hoặc thiết lập mới.
- `fix/*`: sửa lỗi.
- `docs/*`: cập nhật tài liệu.

Không triển khai trực tiếp lên `main` đối với các task có phạm vi đáng kể. Tên nhánh đặt ngắn gọn, phản ánh đúng nội dung công việc.

### 9.4. Điều kiện Commit, Push và Xác minh sau Push

Agent chỉ tự động commit khi đáp ứng đủ sáu điều kiện: phạm vi thay đổi rõ ràng, kiểm thử và static checks phù hợp đã chạy đạt, không còn lỗi chưa giải thích, không chứa secrets hoặc dữ liệu nhạy cảm, đã kiểm tra `git diff --check` cùng `git diff` đầy đủ và không lọt tệp ngoài phạm vi. Dùng thông điệp Conventional Commits như `feat: ...`, `fix: ...`, `test: ...`, `docs: ...`, `chore: ...`, `refactor: ...` và không gộp nhiều thay đổi rời rạc vào một commit.

Agent tự động push nhánh làm việc lên remote khi thỏa mãn đồng thời: task nằm trong phạm vi đã giao, kiểm thử và kiểm tra Git đã đạt, không chứa secrets hoặc dữ liệu nhạy cảm, đã xác định rõ remote và branch đích và không ghi đè công việc người khác. Mặc định Agent push lên `feature/*`, `fix/*` hoặc `docs/*` và báo cáo để theo dõi hoặc duyệt merge vào `main` theo chính sách bảo vệ nhánh.

Nghiêm cấm: force push, force push vào `main`, xóa remote branch khi chưa xin phép, ghi đè commit của người khác, push thay đổi chưa xác minh lên `main`, tự ý sửa remote URL hay thay đổi thông tin xác thực Git.

Sau mỗi lần commit hoặc push, bắt buộc xác minh thực tế bằng lệnh đọc: Commit SHA, tên Branch, Remote tracking status, trạng thái Working tree và kết quả push từ remote. Nếu push thất bại phải báo cáo đúng nguyên nhân, tuyệt đối không tự ý force push để xử lý.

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
6. Push trực tiếp hoặc merge thay đổi vào nhánh `main` khi chưa đáp ứng đủ điều kiện bảo vệ nhánh và chưa được người dùng cho phép, hoặc xóa nhánh remote.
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
