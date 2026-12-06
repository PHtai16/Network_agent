# Tài liệu Cấu hình CLI Huawei VRP

- Pack YAML: [configs/vendor_docs/huawei.yaml](../../configs/vendor_docs/huawei.yaml)
- Trạng thái Driver trong NEA: `NOT_IMPLEMENTED`
- Nguồn chính thức: [Huawei Enterprise Technical Support](https://support.huawei.com/enterprise/)

## Khác biệt VRP 5 và VRP 8 CloudEngine

VRP 5 trên các dòng switch S-Series và router AR phổ thông thực thi từng lệnh ngay khi nhấn Enter và lưu cấu hình bằng lệnh `save`. Dòng CloudEngine chạy VRP 8 chuyển sang chế độ hai pha trong `system-view`, hiển thị dấu nhắc nháp `[~HUAWEI]`, cho phép rà thay đổi bằng `display configuration candidate changes`, thử nghiệm có hồi quy tự động qua `commit trial 300`, xác nhận bằng `commit`, hoặc khôi phục theo lịch sử bằng `rollback configuration last 1`. Chế độ `system-view immediately` trên VRP 8 tắt cơ chế hai pha trong phiên hiện tại nên cần hạn chế khi đổi từ xa.

## Lưu ý Cấu hình và Bảo mật

- Tạo nhiều VLAN nhanh bằng `vlan batch 10 20 99`. Lưu ý dùng `port link-type trunk` cho đường uplink 802.1Q thông thường vì chế độ `hybrid` của Huawei khác hành vi trunk chuẩn.
- Trong Eth-Trunk, từ khóa `mode lacp-static` trên Huawei tương ứng LACP chủ động IEEE 802.3ad chứ không phải liên kết tĩnh không đàm phán.
- DHCP dùng global pool bắt buộc bật đồng thời `dhcp enable` ở mức toàn cục và `dhcp select global` trên từng `interface Vlanif`.
- Tài khoản quản trị SSH STELNET dùng `password irreversible-cipher <VAULT_SECRET>` trên bản VRP mới và phải khai báo đủ cặp `aaa local-user` lẫn `ssh user ... authentication-type password`.
