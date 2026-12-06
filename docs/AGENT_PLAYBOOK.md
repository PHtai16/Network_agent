# AGENT_PLAYBOOK.md - Chi tiết Quy trình Vận hành cho Agent NEA

Tài liệu này lưu các checklist chi tiết, quy trình nhiều bước và mẫu báo cáo chuẩn được tách từ [AGENTS.md](../AGENTS.md) để tệp quy tắc gốc luôn gọn và không bị cắt khi nạp vào context. Mọi quy định ràng buộc vẫn lấy [AGENTS.md](../AGENTS.md) làm nguồn chuẩn gốc.

---

## Mục 2. Quy trình 10 bước Phân tích và Lập kế hoạch

Trước khi viết hoặc chỉnh sửa bất kỳ mã nguồn nào, Agent kiểm tra đủ 10 điểm:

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

Tác vụ nhỏ, phạm vi hẹp và không đổi kiến trúc được phép phân tích nhanh rồi làm trực tiếp. Tác vụ lớn hoặc chạm nhiều module cần lập kế hoạch nội bộ rõ ranh giới file và kiểm thử trước khi viết code; chỉ dừng xin duyệt khi chạm Mục 11 của `AGENTS.md`.

---

## Mục 3. Chi tiết Kiểm soát Thay đổi và Hành vi Bị cấm

### Năm điều kiện của mỗi thay đổi
1. Có mục đích kỹ thuật rõ ràng.
2. Có phạm vi ảnh hưởng xác định.
3. Có bộ kiểm thử tương ứng đi kèm.
4. Có kế hoạch migration nếu làm thay đổi interface, schema hay contract hiện có.
5. Cập nhật đồng bộ tài liệu liên quan khi hành vi hoặc interface thay đổi.

### Hành vi bị cấm tuyệt đối
- Xóa code chỉ vì chưa hiểu rõ chức năng của nó.
- Tắt test hoặc bỏ assertion để làm pipeline xanh.
- Hạ tiêu chuẩn kiểm thử nhằm che giấu lỗi implementation.
- Thay đổi cấu hình bảo mật, quyền hạn hoặc approval gate để né lỗi.
- Thay đổi API contract hoặc schema một cách âm thầm.
- Tạo dữ liệu giả rồi báo cáo đã kiểm thử thiết bị thực tế.

---

## Mục 5. Chi tiết 5 Cấp độ Kiểm thử và 9 Bước Chạy Test

### Năm cấp độ kiểm thử chuẩn
- **Level 1 - Static Verification**: Kiểm tra syntax, type checking, lint, formatting, import validation, dependency checks và security static checks.
- **Level 2 - Unit Testing**: Kiểm thử từng function, class, module độc lập gồm happy path, invalid input, boundary conditions, exception handling, retry và timeout.
- **Level 3 - Integration Testing**: Kiểm thử tương tác giữa các module, API contract, database operations, event flow, permission và approval flow, cùng transport/driver trên môi trường mô phỏng phù hợp.
- **Level 4 - End-to-End Testing**: Kiểm thử luồng nghiệp vụ xuyên suốt qua đầu vào, trạng thái trung gian, đầu ra cuối, failure path, recovery và UI/API.
- **Level 5 - Physical Device Verification**: Chỉ thực hiện khi có thiết bị thật, môi trường, quyền truy cập và phạm vi kiểm thử được người dùng cho phép. Phải ghi rõ vendor, model, firmware, phương thức kết nối, tested capabilities và bằng chứng; tuyệt đối không đánh đồng simulator với thiết bị vật lý.

### Quy trình 9 bước chạy test sau khi sửa code
1. Chạy các test liên quan trực tiếp tới thay đổi.
2. Chạy regression test cho các luồng liên quan.
3. Chạy static checks gồm lint, type check và security check.
4. Kiểm tra các module phụ thuộc có bị ảnh hưởng.
5. Chạy full test suite khi phạm vi thay đổi đủ rộng hoặc đụng phần lõi dùng chung.
6. Đọc và phân tích log đầy đủ nếu bất kỳ test nào thất bại.
7. Xác định chính xác root cause thay vì đoán mò.
8. Sửa lỗi và chạy lại bộ test liên quan lẫn regression.
9. Lặp lại cho đến khi đạt đủ tiêu chí hoặc xác định rõ blocker thực sự.

### Quy tắc báo cáo kết quả test
Mỗi báo cáo sau khi chạy test phải nêu rõ: tổng số test, số `PASS`, số `FAIL`, số `SKIP`, các test chưa chạy, kết quả static checks, kết quả regression, giới hạn môi trường test và nhãn xác minh thực tế đạt được.

---

## Mục 6. Quy trình 9 bước Debug và Self-Correction

1. Thu thập log, transcript và ngữ cảnh liên quan.
2. Phân loại lỗi từ code, dependency, environment, configuration, data hay external system.
3. Tìm root cause thay vì vá tạm biểu hiện bên ngoài.
4. Đánh giá tác động của phương án sửa lên các module xung quanh.
5. Viết hoặc cập nhật test case tái hiện chính xác lỗi.
6. Thực hiện sửa lỗi gọn đúng phạm vi.
7. Chạy lại test tái hiện lỗi để xác nhận đã khắc phục.
8. Chạy regression test liên quan.
9. Kiểm tra xem bản sửa có phát sinh lỗi mới ở nơi khác hay không.

Nếu gặp lỗi ngoài phạm vi nhưng ảnh hưởng trực tiếp tới tính đúng đắn, ghi nhận và đánh giá trước khi mở rộng phạm vi sửa; không sửa tràn lan module không liên quan.

---

## Mục 7. Chi tiết Database và Dependencies

### Database
- Mọi thay đổi schema phải có migration gắn version và thứ tự rõ ràng qua Alembic.
- Không phá hủy dữ liệu người dùng để né lỗi schema.
- Cấm chạy destructive migration trên dữ liệu thật khi chưa có phê duyệt rõ ràng của người dùng.
- Kiểm tra đường nâng cấp migration từ phiên bản cũ và chiến lược rollback hoặc recovery khi khả thi.
- Không hardcode dữ liệu môi trường production vào test fixture.

### Dependencies
- Kiểm tra tính tương thích phiên bản và môi trường Windows trước khi thêm thư viện mới.
- Ưu tiên tái sử dụng dependency đã có trong dự án nếu đáp ứng đủ yêu cầu.
- Không thêm thư viện nặng chỉ để xử lý một tác vụ nhỏ gọn viết được sạch sẽ.
- Cập nhật đồng bộ manifest và lockfile tương ứng cùng lý do thêm hoặc thay thế dependency.
- Không tự ý nâng cấp hàng loạt các dependencies không liên quan tới task.

---

## Mục 9. Chi tiết Autonomous Main-Branch Git Workflow

Luồng chuẩn: `Task -> Implement -> Test -> Review Diff -> Security Check -> Commit -> Push -> Verify Remote -> Report`.

### 9.1. Chính sách Branch
- `main` là nhánh làm việc chính thức; các task và tiểu phase thông thường thực hiện trực tiếp trên `main`.
- Không tự tạo nhánh `feature/*`, `fix/*`, `docs/*` cho công việc thông thường và không yêu cầu Pull Request hay merge thủ công.
- Không tự chuyển sang nhánh khác ngoài `main` và tuyệt đối không tự xóa nhánh local hoặc remote.
- Chỉ tạo hoặc dùng nhánh riêng khi người dùng yêu cầu rõ ràng hoặc có tình huống kỹ thuật đặc biệt cần cô lập.

### 9.2. Commit tự động (7 bước)
1. Kiểm tra branch hiện tại, `git status` và `git fetch origin` khi cần đối chiếu remote.
2. Chạy đầy đủ kiểm thử tương ứng với phạm vi thay đổi.
3. Chạy kiểm tra chất lượng mã nguồn, static checks và `git diff --check`.
4. Rà soát toàn bộ `git diff` để bảo đảm đúng phạm vi công việc.
5. Kiểm tra không có secrets, mật khẩu, API key, thông tin xác thực hay dữ liệu runtime lọt vào thay đổi.
6. Chỉ stage các tệp thuộc phạm vi công việc đang thực hiện.
7. Tạo commit theo chuẩn Conventional Commits (ví dụ `feat(network): implement device discovery service`). Tuyệt đối không tạo commit rỗng.

Đồng bộ tiến độ đi kèm: chỉ đánh dấu `DONE` trong `docs/PROGRESS_V2.md` (hoặc `docs/PROGRESS.md` đối với hạng mục v1) khi toàn bộ tiêu chí nghiệm thu đã đạt và ghi nhận Commit SHA khi phù hợp. Không ghi nhận kết quả chưa thực sự chạy.

### 9.3. Push tự động và Xác minh Remote
Ngay sau khi commit hợp lệ trên `main`, thực thi `git push origin main` mà không cần xin phép lại từng lần, rồi bắt buộc:
1. Chạy `git fetch origin` để cập nhật tham chiếu từ xa.
2. Đối chiếu Commit SHA local tại `HEAD` với SHA của `origin/main`.
3. Xác nhận commit mới đã thực sự có mặt trên GitHub.
4. Báo cáo đầy đủ Commit SHA, commit message, tên branch và trạng thái đồng bộ.

### 9.4. Đồng bộ khi Remote thay đổi
Nếu `origin/main` có commit mới từ bên ngoài: chạy `git fetch origin`, kiểm tra quan hệ giữa local `main` với `origin/main`, fast-forward nếu an toàn. Luôn bảo toàn thay đổi local chưa commit; phân tích kỹ khi có conflict, tuyệt đối không dùng `git push --force`.

### 9.5. Điều kiện dừng Commit và Push
Dừng tự động commit/push, giữ nguyên thay đổi tại local và báo cáo rõ nếu gặp một trong các tình huống:
- Có bài kiểm thử bắt buộc bị thất bại.
- Phát hiện lỗi bảo mật nghiêm trọng.
- Có secrets, thông tin xác thực hoặc dữ liệu nhạy cảm trong thay đổi.
- Có thay đổi nằm ngoài phạm vi task chưa xác định nguồn gốc.
- Không xác định được trạng thái Git an toàn.
- Có conflict chưa được giải quyết.
- Có nguy cơ làm mất dữ liệu hoặc ghi đè thay đổi từ xa.

### 9.6. Bảo vệ nhánh `main` và Giới hạn an toàn
Nghiêm cấm tuyệt đối: `git push --force`, rewrite lịch sử Git, `git reset --hard` lên thay đổi chưa xác nhận, `git clean -fd` tùy tiện lên tệp chưa rõ nguồn gốc, xóa tag/nhánh/commit lịch sử, tự ý đổi branch protection, remote URL, credentials Git hoặc xóa repository. Nếu GitHub bật branch protection từ chối push lên `main`, giữ nguyên commit tại local và báo cáo nguyên văn lỗi.

---

## Mục 12. Điều kiện Hoàn thành Task và Mẫu Báo cáo chuẩn

### 12.1. Chín điều kiện hoàn thành Task
Đáp ứng yêu cầu chức năng; mã nguồn hoàn chỉnh; test phù hợp đã chạy đạt; không còn lỗi nghiêm trọng mở; không gây regression ở module liên quan; tài liệu liên quan đã cập nhật; đã rà soát `git diff`; không còn secrets hay file thừa; có báo cáo kèm bằng chứng thực tế. Nếu còn vướng, tách rõ bốn mục: `Đã hoàn thành`, `Chưa hoàn thành`, `Đang bị chặn`, `Chưa thể xác minh`; không báo cáo 100% khi chưa đủ điều kiện.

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

## Mục 13. Nguyên tắc Tự chủ Kỹ thuật và Bốn Giới hạn Bất biến

### 13.1. Bảy quy tắc từ Phase 0 đến Phase 14
1. **Tự nghiên cứu**: Chủ động tra cứu tài liệu chính thức, đặc tả API, SDK, giao thức mạng và thư viện phù hợp.
2. **Tự phát hiện thiếu sót**: Đối chiếu yêu cầu đề án với kiến trúc và mã nguồn hiện tại để tìm chức năng còn thiếu hoặc chưa tích hợp.
3. **Tự đề xuất và bổ sung**: Đánh giá tác động rồi cập nhật kế hoạch và `docs/PROGRESS.md` trước khi triển khai hạng mục bổ sung.
4. **Không chạy theo công nghệ**: Chỉ thêm thư viện/công nghệ khi giải quyết đúng vấn đề thực tế và hợp chuẩn Modular Monolith 5 tầng.
5. **Kiểm chứng thông tin**: Ưu tiên tài liệu chính thức của nhà sản xuất thiết bị và chuẩn giao thức đáng tin cậy.
6. **Tự kiểm thử đầy đủ**: Kiểm thử cả tính năng mới lẫn tương thích, bảo mật, hiệu năng và hồi quy.
7. **Không giả vờ hoàn thành**: Khi chưa có thiết bị thật hoặc simulator, ghi rõ nhãn xác minh thực tế đạt được.

### 13.2. Quyền tự chủ và Bốn giới hạn bất biến
Agent được tự chủ nghiên cứu, chọn giải pháp kỹ thuật và bổ sung task trong phạm vi NEA, nhưng giữ 4 giới hạn bất biến: không tự ý đổi mục tiêu sản phẩm hoặc kiến trúc 5 tầng; không tự ý loại bỏ yêu cầu đã xác định; không thêm tính năng ngoài phạm vi thiếu giá trị thiết thực; không thực hiện hành động thuộc diện Human Governance tại Mục 11 của `AGENTS.md` khi chưa được duyệt.
