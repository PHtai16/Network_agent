# Tài liệu Cấu hình CLI TP-Link Omada và JetStream

- Pack YAML: [configs/vendor_docs/tp_link.yaml](../../configs/vendor_docs/tp_link.yaml)
- Trạng thái Driver trong NEA: `NOT_IMPLEMENTED`
- Nguồn chính thức: [TP-Link Official Support](https://www.tp-link.com/support/)

## Lưu ý giữa Chế độ Độc lập và Omada SDN Controller

Switch JetStream chạy độc lập chấp nhận cấu hình CLI qua `enable` rồi `configure`, thoát ra ngoài và lưu bằng `copy running-config startup-config`. Nếu switch đang được quản lý bởi Omada SDN Controller, Controller sẽ ghi đè mọi chỉnh sửa CLI cục bộ mỗi lần đồng bộ lại thiết bị. Với switch đã adopt vào Controller, quản trị viên cần cấu hình qua Controller CLI Profiles thay vì SSH sửa trực tiếp.

## Lưu ý Kỹ thuật

- Cổng switch JetStream hỗ trợ ba chế độ gồm `access`, `trunk` và `general`. Chế độ `general` cho phép gắn đồng thời VLAN `untagged` cùng `tagged` và PVID trên cùng một cổng, nhưng dễ gây rớt gói quản trị nếu đặt lệch PVID.
- Các mẫu switch chỉ chạy Layer 2 thuần thường giới hạn một SVI quản trị dùng `ip default-gateway`, không hỗ trợ đầy đủ `ip route` đa tuyến hay DHCP relay như các dòng L2+ và L3.
- Bật `ip ssh server enable` cùng `user name <ADMIN_USER> privilege admin secret 0 <VAULT_SECRET>` và xác minh đăng nhập thành công trước khi tắt `http` hay `telnet`.
- Một số bản firmware tự sinh khóa RSA khi bật SSH hoặc đòi chạy trước `crypto key generate rsa`.
