# Tài liệu Cấu hình CLI MikroTik RouterOS

- Pack YAML: [configs/vendor_docs/mikrotik.yaml](../../configs/vendor_docs/mikrotik.yaml)
- Trạng thái Driver trong NEA: `OFFLINE_INTEGRATION_VERIFIED`
- Nguồn chính thức: [MikroTik Help Documentation](https://help.mikrotik.com/docs/)

## Nguyên tắc Vận hành và Rollback An toàn

Mỗi lệnh đường dẫn trên RouterOS ghi hiệu lực ngay lập tức. Trước khi chỉnh sửa lớn, hãy lưu bản nhị phân qua `/system/backup/save name=nea-pre-change` và xuất script sạch qua `/export file=nea-pre-change-sanitized`. Trong phiên SSH/Winbox tương tác, nhấn `Ctrl+X` để vào Safe Mode với giới hạn tối đa 100 thay đổi được theo dõi; nếu đứt phiên đột ngột, RouterOS chờ timeout TCP keepalive tối đa khoảng 9 phút trước khi tự hoàn tác.

## Khác biệt Chính giữa RouterOS v6 và RouterOS v7

- Bảng định tuyến tùy biến trên v7 phải tạo trước bằng `/routing/table/add name=<tên> fib`. Luật định tuyến chuyển từ `/ip/route/rule` sang `/routing/rule`, còn bảng tuyến hợp nhất xem qua `/routing/route/print`.
- OSPF trên v7 dùng bộ ba `/routing/ospf/instance/add`, `/routing/ospf/area/add` và `/routing/ospf/interface-template/add`.
- BGP trên v7 tách `/routing/bgp/peer` cũ thành `template`, `connection` và `session`; bộ lọc định tuyến dùng cú pháp điều kiện dạng script `if (...) { accept }`.
- Lệnh `/export` trên v7 mặc định ẩn bí mật theo chế độ `hide-sensitive`; chỉ truyền `show-sensitive` trên v7 khi cần xuất sao lưu mã hóa ngoại tuyến vì v6 báo lỗi cú pháp với tham số này.

## Các Bẫy Cú pháp Thường gặp

- Khởi tạo Bridge VLAN Filtering luôn tạo bridge với `vlan-filtering=no` trước, khai báo `/interface/bridge/port` cùng `/interface/bridge/vlan` với `bridge` nằm trong danh sách `tagged` cho các VLAN có SVI CPU, sau cùng mới bật `vlan-filtering=yes`. RouterOS v7 bật mặc định `ingress-filtering=yes` trên cổng bridge.
- DHCP Server đầy đủ phải đủ ba khối `/ip/pool/add`, `/ip/dhcp-server/add` và `/ip/dhcp-server/network/add`.
- FastTrack trên v7 bỏ qua simple queue, queue tree chiều forward, policy IPsec và đánh dấu mangle nếu lưu lượng không được loại trừ trước quy tắc `fasttrack-connection`.
