# Tài liệu Cấu hình CLI Ruijie Networks RGOS

- Pack YAML: [configs/vendor_docs/ruijie.yaml](../../configs/vendor_docs/ruijie.yaml)
- Trạng thái Driver trong NEA: `NOT_IMPLEMENTED`
- Nguồn chính thức: [Ruijie Networks Support Portal](https://www.ruijienetworks.com/support/)

## Lưu ý Lưu Cấu hình và Đồng bộ Cloud CWMP

RGOS 10.x đến 12.x trên switch và gateway EG áp dụng lệnh tức thì trong `configure terminal` và ghi xuống flash bằng `write` hoặc `copy running-config startup-config`. Hệ điều hành này không có lệnh `commit confirmed` tự hoàn tác như Junos. Trước khi chỉnh sửa, luôn chạy `show cwmp configuration` để biết thiết bị có đang nhận chính sách từ Ruijie Cloud hay MACC qua giao thức CWMP/TR-069 hay không, tránh xung đột giữa CLI cục bộ và cloud template.

## Lưu ý Cú pháp RGOS và Gateway EG

- Khi thêm VLAN vào đường trunk đang chạy, dùng `switchport trunk allowed vlan add 10,20` để không xóa nhầm danh sách VLAN quản trị sẵn có.
- Giao diện gộp đường truyền LACP trên RGOS đặt tên là `interface aggregateport <id>` kết hợp `port-group <id> mode active` trên từng cổng vật lý.
- Lệnh thời hạn thuê IP trong `ip dhcp pool` trên nhiều bản RGOS yêu cầu đủ ba tham số `lease <ngày> <giờ> <phút>`.
- Trên gateway EG chạy PPPoE và NAT overload, luôn khai báo `ip nat inside` trên từng `interface vlan` nội bộ và `ip nat outside` trên `interface Dialer 1`.
- Sinh khóa SSH RSA 2048 bit thay cho khóa DSA cũ để bảo đảm tương thích với OpenSSH hiện đại. Một số tính năng trên dòng Reyee tối giản chỉ phơi qua giao diện Web hoặc Cloud thay vì CLI đầy đủ.
