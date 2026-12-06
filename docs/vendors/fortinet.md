# Tài liệu Cấu hình CLI Fortinet FortiGate

- Pack YAML: [configs/vendor_docs/fortinet.yaml](../../configs/vendor_docs/fortinet.yaml)
- Trạng thái Driver trong NEA: `OFFLINE_INTEGRATION_VERIFIED`
- Nguồn chính thức: [Fortinet Documentation Library](https://docs.fortinet.com/)

## Nguyên tắc Vận hành và Rollback An toàn

FortiOS mặc định dùng `cfg-save automatic`, lưu cấu hình ngay khi thoát block bằng `end`. Với thay đổi mạng diện rộng, có thể dùng workspace transaction qua `execute config-transaction start 5`, kiểm tra lại bằng `diagnose sys config-transaction show txn-cli-commands` rồi chọn `commit` hoặc `abort`. Nếu chuyển sang `set cfg-save revert` cùng `set cfg-revert-timeout 300`, firewall sẽ tự khởi động lại về cấu hình đã lưu trước đó nếu không chạy `execute cfg save` đúng hạn.

## Các Bẫy Cú pháp Thường gặp

- Mọi khối `config ...` phải đóng bằng `end` và mọi mục `edit ...` phải đóng bằng `next`. Driver FortiOS trong NEA kiểm tra cân bằng cặp khối này ngay tại bước render.
- Bảng `config system dhcp server` bắt buộc mở sub-table lồng nhau `config ip-range` rồi đóng `next` và `end` trước khi đi tiếp các thuộc tính DNS hoặc đóng mục DHCP chính.
- Quy tắc `config firewall policy` đòi hỏi đủ toàn bộ trường bắt buộc gồm `srcintf`, `dstintf`, `srcaddr`, `dstaddr`, `action`, `schedule` và `service`.
- Các phiên bản FortiOS 7.2 và 7.4 ưu tiên SD-WAN zone tự định nghĩa trong `config system sdwan` thay cho tên giao diện `virtual-wan-link` cũ; khi dùng đa WAN cần căn chỉnh `distance` tuyến tĩnh đồng bộ với sức khỏe link SD-WAN.
- Khi bắt gói qua `diagnose debug flow`, luôn gắn bộ lọc IP hẹp trước, đặt số gói giới hạn như `trace start 20`, và bắt buộc kết thúc bằng `diagnose debug disable` cùng `diagnose debug reset`.
