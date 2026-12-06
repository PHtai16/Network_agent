# Sổ tay Kỹ sư Peplink Balance, MAX, SD Switch và InControl 2

| Thuộc tính | Giá trị |
| :--- | :--- |
| Hãng / Hệ điều hành | Peplink Firmware 8.x và InControl 2 |
| Đợt hỗ trợ | Wave 2 |
| Trạng thái Driver NEA | `NOT_IMPLEMENTED` |
| Nguồn chính thức | [Peplink Firmware Downloads](https://www.peplink.com/support/downloads/) và [InControl 2 API](https://api.ic.peplink.com/) |

## Đặc thù SSH CLI Cổng 8822 và Ranh giới Ghi Cấu hình

Dịch vụ CLI SSH của Peplink chạy mặc định trên cổng TCP `8822` qua lệnh `ssh <ADMIN_USER>@<ROUTER_IP> -p 8822`. Phiên SSH này phục vụ đọc trạng thái `get` và `support` cùng một số lệnh bảo trì hệ thống, hoàn toàn không có cây lệnh cấu hình tương tác VLAN, định tuyến hay tường lửa như Cisco hoặc MikroTik. Mọi thay đổi cấu hình phải đi qua Web Admin tại `192.168.1.1` trên Balance hoặc `192.168.50.1` trên MAX, hoặc đẩy từ đám mây InControl 2.

```text
# Tuyệt đối chặn trong chế độ chỉ đọc:
# system clionly   -> tắt luôn giao diện Web Admin HTTP/HTTPS
# system restore   -> đưa router về mặc định nhà sản xuất
# system reboot    -> khởi động lại thiết bị
# support cellular-mdreset -> reset cứng modem di động
```

## Sao lưu, Apply Changes và Quản trị InControl 2

- Trước khi chỉnh sửa cục bộ, vào `System > Configuration` trong Web Admin để tải tệp `.conf` đang chạy về máy, tải lại tệp khi cần khôi phục rồi nhấn `Apply Changes` ở bước xác nhận thứ hai.
- Khi thiết bị hoặc Peplink SD Switch gắn vào tổ chức InControl 2, hệ thống tự động tạo bản sao lưu cấu hình theo mốc thời gian và có thể đẩy template tập trung ghi đè cấu hình cục bộ.
- Tự động hóa quy mô nhiều site sử dụng OAuth2 REST API của InControl 2 tại `https://api.ic.peplink.com/api/...` với `<IC2_OAUTH_TOKEN>` lưu trong Windows Credential Vault.

## SpeedFusion, PepVPN và SD Switch

- SpeedFusion và PepVPN đảm nhiệm gộp băng thông đa đường WAN, làm mượt gói tin và chuyển mạch nóng; thiết lập cục bộ tại `Network > SpeedFusion` hoặc qua trình dựng Hub-and-Spoke trên InControl 2.
- Peplink SD Switch cấu hình cơ bản qua Web Admin nội bộ nhưng khi đưa vào nhóm InControl 2 thì toàn bộ cổng và VLAN chịu sự điều phối từ template đám mây.

## Chuỗi lệnh Chẩn đoán Chỉ đọc qua SSH 8822

```text
get system
get uptime
get cpuload
get ha
get wan
get pepvpn
get cellular-operator
get clientlist
get session
get bandwidth transferred
get bandwidth aggregated
get bandwidth wan 0
get bandwidth daily
get bandwidth monthly
get eventlog 50
support arp
support cellular-mdstatus
```
