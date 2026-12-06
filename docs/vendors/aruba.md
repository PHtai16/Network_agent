# Tài liệu Cấu hình CLI HPE Aruba Networking

- Pack YAML: [configs/vendor_docs/aruba.yaml](../../configs/vendor_docs/aruba.yaml)
- Trạng thái Driver trong NEA: `NOT_IMPLEMENTED`
- Nguồn chính thức: [Aruba TechDocs Portal](https://www.arubanetworks.com/techdocs/)

## Nguyên tắc Checkpoint và Rollback trên AOS-CX

AOS-CX 10.x thực thi tức thì vào `running-config` và lưu bằng `write memory` hoặc `copy running-config startup-config`. Trước mọi thay đổi rủi ro cao, hãy chụp mốc bằng `copy running-config checkpoint pre-change-cx` hoặc bật bộ đếm tự hoàn tác `checkpoint auto 5`. Một số bản dựng 10.x dùng lệnh xác nhận `checkpoint confirm`, trong khi bản khác dùng `checkpoint auto confirm`, nên cần kiểm tra trước trên phần mềm mục tiêu.

## Khác biệt AOS-CX và AOS-S

- AOS-CX 10.x định hướng theo từng cổng: cổng L2 bắt buộc khai báo `no routing` trước khi gán `vlan access <id>` hay `vlan trunk allowed <list>`, còn cổng L3 bật `routing`. Trong khi đó AOS-S đời cũ như 2930F hay 3810M lại định hướng theo VLAN như `vlan 10 -> untagged A1`.
- Giao thức OSPF trên AOS-CX cấu hình tiến trình và `router-id` ở ngữ cảnh toàn cục rồi gắn vùng trực tiếp vào từng `interface vlan` bằng `ip ospf 1 area 0.0.0.0`.
- Dịch vụ SSH trên AOS-CX tách biệt theo VRF, dùng `ssh server vrf mgmt` cho cổng quản trị riêng OOB hoặc `ssh server vrf default` khi quản trị qua SVI trong băng.
- Kết hợp LACP dùng `interface lag 1` với `no routing` và `lacp mode active`, sau đó gán `lag 1` lên từng cổng vật lý đã dọn sạch cấu hình cũ.
