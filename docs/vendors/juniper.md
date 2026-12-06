# Tài liệu Cấu hình CLI Juniper Junos OS

- Pack YAML: [configs/vendor_docs/juniper.yaml](../../configs/vendor_docs/juniper.yaml)
- Trạng thái Driver trong NEA: `NOT_IMPLEMENTED`
- Nguồn chính thức: [Juniper Technical Documentation](https://www.juniper.net/documentation/)

## Nguyên tắc Commit và Rollback

Junos OS tách biệt candidate configuration khỏi active configuration trên toàn bộ dòng switch EX, QFX và tường lửa SRX. Mọi lệnh `set` hoặc `delete` chưa có hiệu lực cho tới khi chạy `commit`. Quy trình chuẩn luôn đi qua `show | compare`, kiểm tra cú pháp bằng `commit check`, rồi kích hoạt thử với `commit confirmed 5` trước khi gõ `commit` lần hai để xác nhận giữ lâu dài. Dùng `rollback 0` để hủy nháp đang sửa hoặc `rollback 1` kèm `commit` để quay lại bản ngay trước đó. Nên lưu một mốc dự phòng sạch bằng `request system configuration rescue save`.

## Khác biệt Legacy EX và Enhanced Layer 2 Software

- Switch EX đời cũ như EX3200, EX3300, EX4200 dùng `port-mode access|trunk`, RVI `interfaces vlan unit <id>` và `system services dhcp`.
- Switch EX2300, EX3400, EX4300 và QFX chạy ELS chuyển sang `interface-mode access|trunk`, IRB `interfaces irb unit <id>` gắn qua `set vlans <tên> l3-interface irb.<id>`, cùng jdhcpd mở rộng gồm `set access address-assignment pool` và `set system services dhcp-local-server`.
- Ngưỡng phiên bản phân tách chính xác giữa legacy DHCP và jdhcpd thay đổi nhẹ tùy dòng EX và SRX, cần kiểm tra bằng `show version` trên thiết bị mục tiêu.

## Lưu ý LACP và Bảo mật SRX

- Trước khi gộp cổng vào `ae0`, cần cấp `chassis aggregated-devices ethernet device-count` và xóa `unit 0` trên mọi cổng thành viên vật lý, nếu không `commit` báo lỗi.
- Trên SRX, khai báo đầy đủ cặp security zone `trust`/`untrust`, source NAT `interface` và policy `from-zone` đến `to-zone`.
