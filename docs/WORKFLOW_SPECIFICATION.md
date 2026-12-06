# Đặc tả Workflow và Máy trạng thái - NEA Workflow Specification

Tài liệu này quy định máy trạng thái bền vững, cơ chế kiểm soát phụ thuộc, cổng phê duyệt L0-L3 và luồng thực thi chi tiết cho hai quy trình khởi đầu của **Network Engineer Agent - NEA**: **Incident Investigation** và **Network Deployment**.

---

## 1. Máy trạng thái bền vững và Khả năng phục hồi

Workflow Engine điều khiển mọi tiến trình thay vì để LLM tự đoán bước tiếp theo từ lịch sử hội thoại. Toàn bộ trạng thái workflow, từng task con, checkpoint thiết bị và lịch sử sự kiện được lưu trong SQLite theo transaction.

### Tám trạng thái chuẩn của Workflow và Task

| Trạng thái | Ý nghĩa | Điều kiện chuyển tiếp hợp lệ |
| :--- | :--- | :--- |
| `PENDING` | Đã khởi tạo trong hàng đợi nhưng chưa bắt đầu chạy | Chuyển sang `RUNNING` hoặc `CANCELLED` |
| `RUNNING` | Đang thực thi tác vụ hoặc thu thập dữ liệu qua engine | Chuyển sang `PAUSED`, `WAITING_APPROVAL`, `BLOCKED`, `FAILED` hoặc `COMPLETED` |
| `PAUSED` | Tạm dừng do người dùng yêu cầu hoặc thiếu thông tin/quyền truy cập bổ sung | Chuyển sang `RUNNING` hoặc `CANCELLED` |
| `WAITING_APPROVAL` | Đang dừng tại cổng phê duyệt L1, L2 hoặc L3 | Chuyển sang `RUNNING` sau khi duyệt, `PAUSED` nếu yêu cầu sửa lại, hoặc `CANCELLED` nếu từ chối |
| `BLOCKED` | Bị chặn do thiết bị tầng trên thất bại, sai lệch Reconciliation chưa xử lý hoặc tiêu chí nghiệm thu trọng yếu lỗi | Chỉ chuyển về `RUNNING` sau khi gỡ nguyên nhân gốc và xác nhận lại |
| `FAILED` | Tác vụ lỗi vượt ngưỡng retry cho phép và không thể tự phục hồi | Chuyển sang Recovery Manager hoặc chờ người dùng xử lý |
| `COMPLETED` | Đã hoàn thành toàn bộ bước và có bằng chứng kiểm chứng đạt chuẩn | Trạng thái kết thúc thành công |
| `CANCELLED` | Đã hủy có kiểm soát bởi người dùng trước khi hoàn tất | Trạng thái kết thúc đã hủy |

### Cơ chế khôi phục sau Restart hoặc Crash

```text
[Khởi động lại NEA]
        |
        v
[Quét bảng workflows có status = RUNNING hoặc WAITING_APPROVAL]
        |
        +---> [WAITING_APPROVAL] --> Giữ nguyên hàng đợi duyệt kèm exact diff & token
        |
        +---> [RUNNING] --> Đọc checkpoint cuối cùng & đối chiếu idempotency key
                                  |
                                  +--> Task đang chạy ở bước đọc (L0) --> Cho phép chạy lại an toàn
                                  +--> Task đang đẩy config (L2/L3) --> Kiểm tra trạng thái thực tế trước khi quyết định tiếp tục hay chuyển BLOCKED
```

Không đánh dấu toàn bộ Project ở trạng thái `COMPLETED` nếu bất kỳ thiết bị phụ thuộc nào mới chạy dở dang hoặc chưa qua bước Validation.

---

## 2. Dependency Graph, Approval Gate và Vô hiệu hóa Token

### Dependency Graph chống lan truyền lỗi
- Thứ tự triển khai được dựng động từ topology và phụ thuộc dịch vụ của từng Project, không gán cứng một thứ tự cho mọi mô hình mạng.
- Khi một nút cha như Core Switch hoặc Firewall gặp lỗi triển khai hoặc mất kết nối quản trị, toàn bộ nút phụ thuộc phía sau như Distribution Switch hay Access Switch lập tức bị chuyển sang trạng thái `BLOCKED` và không nhận lệnh ghi mới.

### Cổng phê duyệt L0-L3 và Khóa sai lệch cấu hình

| Mức duyệt | Thời điểm kích hoạt | Dữ liệu bắt buộc gắn vào Approval Token |
| :--- | :--- | :--- |
| `L0` | Khảo sát, đọc facts, thu thập config và xuất báo cáo | Không cần token riêng trong Project đã cấp quyền |
| `L1` | Sau `Network Design` và sau `Reconciliation` | Blueprint Version, Danh sách sai lệch nếu có, Người xác nhận, Timestamp |
| `L2` | Trước khi áp dụng thay đổi cục bộ trên thiết bị | Device ID, Config Version, Exact Diff, Deployment Plan, Approval Timestamp |
| `L3` | Trước khi áp dụng thay đổi ảnh hưởng WAN, routing, firewall hoặc management access | Giống L2 kèm đánh dấu High Impact và kiểm tra điều kiện an toàn bổ sung |

**Quy tắc vô hiệu hóa tự động**: Nếu cấu hình đích, tham số thiết bị hoặc diff thay đổi bất kỳ ký tự nào sau thời điểm người dùng nhấn duyệt, mã hash của diff thay đổi khiến Approval Token cũ lập tức mất hiệu lực. Deployment Engine từ chối thực thi và yêu cầu tạo bản diff mới để duyệt lại từ đầu.

---

## 3. Workflow 01 - Incident Investigation

Quy trình 10 giai đoạn chạy dưới Skill `incident-investigation`, mặc định ở chế độ chỉ đọc `read_only`:

```text
[1. Intake] --> [2. Discovery] --> [3. Evidence Collection] --> [4. Hypothesis Generation]
                                                                          |
   +----------------------------------------------------------------------+
   v
[5. Adaptive Investigation] <---+
   |                            | (Chưa đủ bằng chứng -> chọn phép kiểm tra kế tiếp)
   +----------------------------+
   |
   v (Đã đủ bằng chứng hoặc chạm ngưỡng bước tối đa)
[6. Root Cause Analysis] --> [7. Remediation Proposal]
                                     |
        +----------------------------+----------------------------+
        | (Không cần sửa config)                                  | (Cần sửa config)
        v                                                         v
 [Kết thúc báo cáo]                                     [8. Human Approval L2/L3]
                                                                  |
                                                                  v
                                                        [9. Remediation + Backup]
                                                                  |
                                                                  v
                                                        [10. Verification]
```

### Diễn giải luồng thực thi điển hình: Mất Internet tầng 3
1. **Intake**: Ghi nhận triệu chứng chỉ tầng 3 mất Internet trong khi các tầng khác bình thường, thời điểm phát sinh và ràng buộc không tự sửa cấu hình.
2. **Discovery**: Bắt đầu từ thiết bị đầu mối, chạy Multi-hop Discovery có giới hạn `Discovery Depth Limit` và `Network Scope`, gán trạng thái `Discovered`, `Reachable`, `Authenticated`. Nếu phát hiện switch tầng 3 chỉ ở trạng thái `Discovered` vì chưa mở SSH hoặc thiếu thông tin đăng nhập, dừng nhánh đó và yêu cầu kỹ sư cấp phương thức truy cập.
3. **Evidence Collection & Hypothesis Generation**: Thu thập trạng thái cổng, VLAN, trunk, MAC, ARP, DHCP, routing và DNS trên đường từ tầng 3 về Core/Router/Firewall, sau đó lập danh sách giả thuyết có thứ tự ưu tiên.
4. **Adaptive Investigation**: Kiểm tra đường uplink giữa Access Switch tầng 3 và Core trước. Nếu cổng uplink hoạt động và cho phép đúng VLAN, hệ thống loại bỏ giả thuyết lỗi VLAN Access và tự động chuyển hướng sang kiểm tra DHCP lease, default gateway, bảng định tuyến, NAT hoặc WAN thay vì chạy lặp lại các lệnh kiểm tra VLAN.
5. **Root Cause Analysis & Remediation Proposal**: Tách riêng danh sách bất thường đã có bằng chứng và các giả thuyết còn thiếu dữ liệu; nếu có hướng khắc phục cấu hình, gọi Configuration Engine sinh `Configuration Diff`.
6. **Human Approval, Remediation & Verification**: Chỉ khi kỹ sư phê duyệt exact diff tại bước 8, hệ thống mới sao lưu cấu hình hiện tại, đẩy thay đổi và chạy lại phép kiểm tra đích để xác nhận tầng 3 đã thông Internet.

---

## 4. Workflow 02 - Network Deployment

Quy trình 12 giai đoạn chạy dưới Skill `network-deployment` theo mô hình `Plan -> Reconcile -> Deploy`:

```text
[1. Project Import] --> [2. Network Design] --> [Approval L1] --> [3. Config Preparation]
                                                                           |
[6. Deployment Planning] <-- [Approval L1] <-- [5. Reconciliation] <-- [4. Site Discovery]
         |
         v
[7. Preflight & Backup] --> [8. Human Approval L2/L3] --> [9. Staged Deployment]
                                                                   |
         +---------------------------------------------------------+
         | (Thành công)                                            | (Lỗi thiết bị)
         v                                                         v
[10. Validation] --> [11. Documentation] --> [12. Handover]   [BLOCKED + Recovery Check]
```

### Trọng tâm Stage 5 - Reconciliation giữa Thiết kế và Hiện trường

Ở Stage 5, Reconciliation Engine đối chiếu từng phần tử giữa `Expected State` từ Stage 2 và `Discovered State` từ Stage 4:
- **Lệch cổng đấu nối**: Thiết kế dự kiến uplink trên cổng 48 nhưng LLDP ghi nhận đang nối ở cổng 47. Hệ thống đánh dấu xung đột cổng và chặn sinh lệnh đẩy cấu hình cũ vào cổng 48.
- **Lệch phần cứng hoặc firmware**: Model thực tế hoặc phiên bản OS khác inventory ban đầu làm thay đổi capability hỗ trợ. Hệ thống cập nhật lại Device Profile và kiểm tra lại template tương thích.
- **Lệch VLAN hoặc IP hiện có**: Phát hiện VLAN ID trùng tên khác mục đích hoặc dải IP đang cấp phát bị xung đột với thiết bị có sẵn.
- **Thiết bị chưa sẵn sàng**: Phát hiện thiết bị đang ở trạng thái `Discovered` nhưng chưa có IP quản trị hoặc chưa bật SSH; workflow giữ nhánh đó ở `PAUSED` chờ người dùng cấu hình truy cập ban đầu qua Console hoặc cập nhật Credential Vault.

Sau khi người dùng xác nhận điều chỉnh Blueprint, Stage 3 sinh lại cấu hình và Stage 6 lập **Deployment Plan** theo Dependency Graph.

### Triển khai phân tầng và Rollback có kiểm soát
- Tại Stage 7 và 9, mọi thiết bị đều được sao lưu cấu hình trước khi thay đổi.
- Khi thiết bị gặp lỗi hoặc mất kết nối sau khi đẩy lệnh, Deployment Engine chặn ngay các nút phụ thuộc và chuyển sang **Recovery Manager**.
- **Rollback Eligibility Check**: Hệ thống kiểm tra thiết bị có hỗ trợ hoàn tác nguyên bản theo model và firmware không, có kết nối out-of-band như Console hay không và nguy cơ tự khóa quản trị. Nếu không bảo đảm rollback an toàn tự động, hệ thống dừng và xuất **Manual Recovery Guide** từng bước để kỹ sư xử lý có kiểm soát.

---

## 5. Giám sát sự kiện WebSocket, Audit Log và Kiểm thử Workflow

Mỗi bước chuyển trạng thái trong cả hai workflow đều phát ra sự kiện có cấu trúc qua Event Bus tới WebSocket và bảng Audit Log gồm:
- `event_id`, `project_id`, `workflow_id`, `task_id`, `device_id` nếu liên quan
- `timestamp`, `event_type`, `severity` và `payload` đã qua bộ lọc redaction xóa hoàn toàn mật khẩu và PPPoE credentials

Các kịch bản kiểm thử bắt buộc đối với Workflow Engine bao gồm: ngắt ứng dụng giữa lúc chờ duyệt, ngắt ứng dụng khi đang triển khai, từ chối tại cổng phê duyệt, sửa cấu hình sau khi đã duyệt làm vô hiệu hóa token, lỗi thiết bị tầng trên làm `BLOCKED` thiết bị tầng dưới và phục hồi lỗi thiết bị không hỗ trợ rollback tự động.
