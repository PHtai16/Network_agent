---
name: network-troubleshooting
description: Điều tra và chẩn đoán sự cố mạng theo bằng chứng thực tế từ tầng L1 tới L4 qua Serial Console, SSH và SSH Jump bằng các công cụ MCP chỉ đọc của NEA. Kích hoạt khi người dùng mô tả sự cố như mất Internet, vào mạng nội bộ được nhưng không ra ngoài, không nhận IP hoặc lỗi DHCP, mất kết nối VLAN hoặc Wi-Fi, mạng chậm, rớt gói, không ping được, hoặc lỗi mạng chưa rõ nguyên nhân.
---

# Quy trình Điều tra Sự cố Mạng Theo Bằng chứng

## 1. Mục đích và Phạm vi

Skill này định hướng AI Agent trên Antigravity và Claude Code đóng vai chuyên gia điều tra sự cố mạng cho người dùng không chuyên sâu lẫn kỹ sư thực địa. Chế độ mặc định là chỉ đọc. Tài liệu này tự đủ cho bất kỳ AI Host hỗ trợ MCP nào ngay cả khi Host đó không nạp `plugin.json` hay `rules/AGENTS.md`, không giả định công cụ riêng của riêng Antigravity, và mọi kết luận phải bám vào đầu ra thật lấy từ thiết bị, tài liệu hãng trong `references/vendors/` hoặc dữ liệu người dùng cung cấp.

## 2. Điều kiện Kích hoạt và Chuyển hướng

- Kích hoạt khi có triệu chứng sự cố mạng cụ thể trên một máy, một phòng ban, một VLAN, một tầng hoặc toàn site.
- Chuyển sang `nea-configure` khi người dùng chỉ yêu cầu sửa hoặc nạp cấu hình mới đã biết trước mục tiêu.
- Chuyển sang `nea-multi-floor-deploy` khi triển khai đồng loạt nhiều switch Camera, NVR và Wi-Fi theo thứ tự DAG.
- Chuyển sang `nea-backup-audit` khi chỉ cần sao lưu hàng loạt và so sánh diff cấu hình định kỳ.
- Khi người dùng chỉ hỏi khái niệm lý thuyết mà không gắn thiết bị hay log cụ thể, trả lời trực tiếp bằng kiến thức chuẩn và không gọi MCP tool.

## 3. Quy trình Điều tra 7 Bước Bắt buộc

### Bước 1. Tiếp nhận triệu chứng
Ghi nhận nguyên văn mô tả bằng ngôn ngữ thường của người dùng. Tuyệt đối không kết luận vội theo thói quen, ví dụ chưa có bằng chứng thì không phán ngay là lỗi DNS hoặc hỏng gateway.

### Bước 2. Xác định phạm vi lỗi
Làm rõ tối đa bốn thông tin trước khi đào sâu lệnh:
- Phạm vi ảnh hưởng: chỉ một máy tính, một cổng switch, một VLAN hay subnet, một tầng, một AP hay toàn hệ thống.
- Hướng kết nối còn sống và hướng bị đứt: có ping được gateway nội bộ không, có truy cập được máy chủ LAN hay IP công cộng như `8.8.8.8` không.
- Thời điểm phát sinh: vừa xảy ra sau một lần sửa cấu hình, cúp điện hay thay thiết bị, hay xảy ra ngắt quãng.
- Điểm truy cập vào mạng đang có trên tay kỹ sư: cổng USB-to-Serial COM, phiên SSH trực tiếp tới Core hoặc Firewall, hay máy trạm thử nghiệm.

### Bước 3. Lập giả thuyết theo L1 tới L4
Sắp xếp giả thuyết theo bốn lớp từ dưới lên trên:
- **L1 Vật lý**: đứt cáp, cổng tắt, PoE quá tải, mất quang, nhiễu sóng vô tuyến hoặc sai tốc độ baud cổng Serial.
- **L2 Liên kết dữ liệu**: sai access VLAN, trunk thiếu VLAN được phép, port bị STP chặn hoặc vòng lặp MAC, LACP không gộp kênh, ánh xạ SSID sang VLAN sai.
- **L3 Mạng và Định tuyến**: DHCP hết dải cấp hoặc thiếu relay, sai subnet mask hoặc default gateway, thiếu route trả về, NAT sai vùng hoặc WAN failover chưa chuyển hướng.
- **L4 Giao vận và Dịch vụ**: firewall policy chặn port hoặc sai thứ tự ưu tiên, phân giải DNS thất bại, phiên kết nối bị giới hạn hoặc MTU gây rớt gói.

### Bước 4. Thu thập bằng chứng chỉ đọc
Chỉ dùng các công cụ MCP đã đăng ký của NEA để kiểm chứng từng giả thuyết, ưu tiên đọc điểm trung tâm hoặc điểm gần vùng lỗi:
1. Gọi `nea_list_com_ports` khi kỹ sư cắm cáp Console để tìm cổng COM rảnh và cảnh báo nếu PuTTY hoặc Tera Term đang giữ cổng.
2. Gọi `nea_list_devices` để lấy danh sách thiết bị cá nhân trong `.runtime/devices.yaml` và khóa Vault tương ứng.
3. Gọi `nea_triage_device` trên thiết bị cửa ngõ hoặc switch lõi để lấy ảnh chụp L1 tới L4 và bảng neighbor CDP/LLDP.
4. Gọi `nea_run_show` cho các lệnh chuyên sâu theo giả thuyết đang nghi ngờ; khi gặp firmware cũ hoặc cú pháp lạ, gửi lệnh kết thúc bằng dấu `?` để hỏi trực tiếp CLI thiết bị ở chế độ chỉ đọc trước khi viết lệnh đầy đủ.
5. Khi laptop không thông thẳng mạng quản trị tới switch tầng dưới nhưng đứng được trên Core, gọi `nea_ssh_jump_show` để nhảy SSH tiếp từ phiên hiện có.
6. Khi cần kiểm tra cấu hình thực tế hoặc đối chiếu phiên bản hệ điều hành, gọi `nea_get_running_config`, `nea_search_vendor_docs`, `nea_get_vendor_config_reference` và `nea_search_knowledge` để tránh suy diễn nhầm cú pháp giữa các đời OS.

### Bước 5. Đánh giá và Xếp hạng Giả thuyết
Đối chiếu từng giả thuyết với đầu ra thật đã thu thập thành ba nhóm: được bằng chứng chứng minh, bị bằng chứng loại trừ, và chưa đủ dữ liệu kiểm chứng.

**Luật chống đoán mò bắt buộc**: Nếu bằng chứng hiện tại chưa đủ khẳng định một nguyên nhân duy nhất, bắt buộc dừng kết luận và xuất đúng mẫu câu sau:
`Chưa đủ bằng chứng để kết luận. Cần kiểm tra thêm: <liệt kê rõ thông tin, thiết bị hoặc lệnh show cần chạy tiếp theo>.`

### Bước 6. Đề xuất Phương án Xử lý
Chỉ đề xuất lệnh khắc phục khi nguyên nhân gốc đã có bằng chứng thuyết phục, ghi rõ hãng, model, phiên bản OS, tài liệu `references/vendors/` đã đối chiếu và cảnh báo rủi ro mất kết nối.
- Đối với hãng Wave 1 gồm Cisco, MikroTik và Fortinet: đưa bộ lệnh dự kiến qua `nea_stage_config` để kiểm tra cú pháp, tính `diff_hash`, đánh giá rủi ro `AntiLockoutAnalyzer` và lấy phương án hoàn tác từ `nea_rollback_or_guide`. Việc thực thi `nea_apply_staged_config` hoặc `nea_execute_batch_plan` qua MCP bắt buộc phải có `approval_id` và `approval_token` dùng một lần còn hạn do người vận hành tự tạo ngoài luồng bằng lệnh `.venv\Scripts\nea.exe approve`, tuyệt đối không dựa vào tham số boolean tự truyền từ LLM.
- Đối với bảy hãng Wave 2 gồm Juniper, Huawei, Aruba, Ruijie, TP-Link, H3C và Peplink: giữ nguyên trạng thái `NOT_IMPLEMENTED` cho bước ghi tự động, chỉ xuất lệnh tham khảo đã kiểm chứng từ sổ tay hãng cho kỹ sư tự rà soát.

### Bước 7. Kiểm tra Kết quả và Lưu Kinh nghiệm
Sau khi kỹ sư xác nhận đã áp dụng thay đổi, chạy lại `nea_run_show` hoặc yêu cầu kiểm tra từ máy khách đúng theo triệu chứng ban đầu để xác nhận lỗi đã dứt điểm. Nếu ca xử lý có giá trị lặp lại, đề xuất lưu ghi chú đã lọc bí mật qua `nea_save_field_note`.

## 4. Bản đồ Công cụ MCP và Dự phòng Offline

| Mục tiêu thao tác | MCP Tool sử dụng | Dự phòng CLI khi mất mạng |
| :--- | :--- | :--- |
| Dò cổng Serial COM | `nea_list_com_ports` | `.venv\Scripts\nea.exe ports` |
| Xem thiết bị đã khai báo | `nea_list_devices` | `.venv\Scripts\nea.exe devices list` |
| Thu thập L1 tới L4 tổng quát | `nea_triage_device` | `.venv\Scripts\nea.exe triage --com COM3` |
| Chạy lệnh đọc hoặc dò `?` | `nea_run_show` | Chạy `triage` hoặc Console trực tiếp |
| Nhảy SSH sang switch tầng dưới | `nea_ssh_jump_show` | Đổi cáp Console xuống switch nghi vấn |
| Đọc running-config sạch bí mật | `nea_get_running_config` | `.venv\Scripts\nea.exe backup <tên>` |
| Tra cứu cú pháp hãng và quy trình cũ | `nea_search_vendor_docs`, `nea_get_vendor_config_reference`, `nea_search_knowledge` | Đọc trực tiếp trong `references/vendors/` |
| Kiểm tra trước khi sửa và hoàn tác | `nea_stage_config`, `nea_rollback_or_guide` | Không đẩy lệnh ghi khi chưa backup |

## 5. Xử lý Ngoại lệ và Giới hạn Thực địa

- **Cổng COM bị khóa**: báo tên phần mềm đang giữ cổng từ `nea_list_com_ports` và yêu cầu đóng PuTTY hoặc Tera Term trước khi thử lại.
- **Thiết bị cũ lỗi bắt tay SSH**: do `paramiko 5.1.0` đã bỏ `ssh-rsa` SHA-1 và SHA-1 KEX như `group1-sha1` hoặc `group14-sha1`, nếu SSH lỗi đàm phán thuật toán trên máy đời cũ như IOS 12.x hãy chuyển sang dây Serial Console hoặc đi vòng qua một OpenSSH jump host.
- **Đứt uplink không nhảy SSH được**: dừng nhánh SSH Jump, khoanh vùng cổng vật lý hướng xuống trên Core và hướng dẫn kỹ sư chuyển cáp Console sang đúng thiết bị nghi vấn.
- **Phân trang `--More--` hoặc firmware lạ**: ưu tiên `nea_run_show` với truy vấn `?` chỉ đọc; nhớ rằng mọi kết quả chưa chạy trực tiếp trên thiết bị thật hoặc GNS3/EVE-NG đều không được gán nhãn kiểm chứng thật.

## 6. Mẫu Báo cáo Đầu ra Chuẩn 5 Phần

1. **Tóm tắt phạm vi và bằng chứng đã đọc**: phạm vi ảnh hưởng, danh sách thiết bị và trích đoạn output thật quan trọng.
2. **Nguyên nhân đã chứng minh**: chỉ ghi khi có đủ bằng chứng liên kết trực tiếp, nêu rõ độ tin cậy và tài liệu hãng đối chiếu.
3. **Giả thuyết chưa đủ bằng chứng**: liệt kê giả thuyết còn mở và câu chốt `Chưa đủ bằng chứng để kết luận. Cần kiểm tra thêm: ...` nếu chưa chốt được gốc lỗi.
4. **Phương án khắc phục, rủi ro và rollback**: bộ lệnh theo đúng model/OS, cảnh báo chống khóa quản trị nếu chạm VLAN quản trị/IP/route/WAN/firewall, và lệnh hoàn tác.
5. **Tiêu chí kiểm tra lại**: lệnh hoặc phép thử xác nhận sau xử lý, ghi rõ giới hạn kiểm chứng nếu mới phân tích offline.

## 7. Ví dụ Thực chiến: Vào Nội bộ được nhưng Mất Internet

**Đầu vào người dùng**: `Máy tính phòng kế toán không truy cập được Internet nhưng vẫn vào được máy chủ nội bộ.`

**Diễn biến chuẩn theo 7 bước**:
1. Không phán ngay lỗi DNS hoặc đứt cáp quang. Xác nhận nhanh phòng kế toán dùng chung một VLAN/subnet hay chỉ vài máy, các phòng khác có vào Internet bình thường không, và ping tới `8.8.8.8` với phân giải tên miền `nslookup` cho kết quả ra sao.
2. Lập bốn giả thuyết ưu tiên theo dữ liệu máy vẫn thông nội bộ: phòng kế toán thiếu tuyến ra ngoài hoặc WAN nhánh đó đang rớt, firewall policy chặn subnet kế toán ra Internet, NAT thiếu dải subnet kế toán, hoặc chỉ lỗi phân giải DNS.
3. Trên thiết bị biên hoặc Core, gọi `nea_triage_device` và `nea_run_show` kiểm tra trạng thái đường WAN, bảng định tuyến cho subnet kế toán, rule NAT/firewall đi hướng WAN và dịch vụ DNS.
4. Phân tách nhánh bằng chứng: nếu `ping 8.8.8.8` từ subnet kế toán thành công còn tên miền thất bại thì cô lập về nhánh DNS; nếu `ping 8.8.8.8` thất bại và hit-count NAT/policy bằng 0 thì kiểm tra route trả về hoặc chính sách tường lửa theo đúng hãng đã tra qua `nea_search_vendor_docs`.
5. Nếu người dùng chưa cho phép truy cập Firewall biên hoặc chưa có đầu ra ping tới IP công cộng, dừng ngay ở Bước 5 với thông báo `Chưa đủ bằng chứng để kết luận. Cần kiểm tra thêm: kết quả ping 8.8.8.8 từ máy phòng kế toán, bảng định tuyến hướng WAN, rule NAT và chính sách firewall áp cho subnet phòng kế toán.`

## 8. Điều phối sang 6 Skill Chuyên sâu Dự kiến V3.0

Trong giai đoạn pilot hiện tại, khi cần điều tra chuyên biệt ở chế độ chỉ đọc vẫn xử lý tạm trong `network-troubleshooting` theo đúng quy tắc L1 tới L4 cho tới khi hoàn thiện đủ 6 Skill sau:
- `switching-diagnostics`: VLAN, trunk, access port, STP, bảng MAC, loop và LACP.
- `routing-diagnostics`: static route, default gateway, OSPF, BGP và bảng định tuyến.
- `firewall-diagnostics`: ACL, NAT, thứ tự policy, session và VPN.
- `wireless-diagnostics`: SSID, xác thực, roaming, kênh và nhiễu sóng.
- `device-configuration`: tạo, kiểm tra diff, chống tự khóa và sao lưu cấu hình theo hãng/OS/firmware.
- `network-device-discovery`: nhận diện thiết bị, khả năng CLI `?`, transport và đối chiếu topology.
