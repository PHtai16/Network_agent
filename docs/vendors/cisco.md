# Tài liệu Cấu hình CLI Cisco Systems

- Pack YAML: [configs/vendor_docs/cisco.yaml](../../configs/vendor_docs/cisco.yaml)
- Trạng thái Driver trong NEA: `OFFLINE_INTEGRATION_VERIFIED`
- Nguồn chính thức: [Cisco Support Documentation](https://www.cisco.com/c/en/us/support/docs/)

## Nguyên tắc Vận hành và Rollback An toàn

IOS và IOS-XE 17.x áp dụng lệnh ngay vào `running-config`, chỉ giữ lại sau khởi động nếu lưu bằng `copy running-config startup-config`. Khi đổi cấu hình nhạy cảm từ xa, cần bật `archive` với `path flash:archive-cfg` rồi mở phiên `configure terminal revert timer 5` và xác nhận bằng `configure confirm` sau khi kiểm tra kết nối thành công. Trên NX-OS, luôn tạo `checkpoint pre-change-snapshot`, xem diff bằng `show rollback diff checkpoint pre-change-snapshot running-config`, và quay lui bằng `rollback running-config checkpoint pre-change-snapshot atomic`.

## Các Bẫy Cú pháp Thường gặp

- Catalyst 9000 chạy IOS-XE 17.x chỉ hỗ trợ 802.1Q nên từ chối lệnh `switchport trunk encapsulation dot1q`. Switch Catalyst đời cũ như 2960/3560/3750 chạy IOS 15 vẫn yêu cầu lệnh này trên một số bản phần mềm.
- LACP EtherChannel bắt buộc khai báo `channel-group <id> mode active` trên từng cổng vật lý thành viên, tuyệt đối không đặt lệnh này bên trong `interface Port-channel<id>`.
- NX-OS tắt sẵn các mô-đun giao thức cho tới khi khai báo `feature lacp`, `feature interface-vlan`, `feature ospf` và `feature dhcp`, đồng thời dùng `spanning-tree port type edge` thay cho `spanning-tree portfast`.
- ACL tiêu chuẩn cho NAT overload dùng `ip access-list standard NAT_LAN` hoặc số từ 1 đến 99, không dùng số 100 vì dải 100 trở lên thuộc ACL mở rộng.
- PPPoE client trên Dialer luôn đặt `ip mtu 1492` và `ip tcp adjust-mss 1452` để tránh rớt gói HTTPS hoặc VPN do phân mảnh.
- Làm cứng đăng nhập bằng hàm băm Type 9 `enable algorithm-type scrypt secret <VAULT_SECRET>`, khóa RSA 2048 bit và `transport input ssh` trên VTY.
