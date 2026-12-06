# Sổ tay Kỹ sư H3C Comware V7 và V9

| Thuộc tính | Giá trị |
| :--- | :--- |
| Hãng / Hệ điều hành | H3C Comware V7 / V9 (Switch và Router MSR) |
| Đợt hỗ trợ | Wave 2 |
| Trạng thái Driver NEA | `NOT_IMPLEMENTED` |
| Nguồn chính thức | [H3C Technical Documents Resource Center](https://www.h3c.com/en/Support/Resource_Center/Technical_Documents) |

## Commit, Lưu và Hoàn tác An toàn

Comware V7 và V9 áp dụng lệnh ngay trong `system-view` và ghi vào bộ nhớ flash qua `save` hoặc `save force`. Khi bật lưu trữ cấu hình, kỹ sư có thể chụp checkpoint bằng `archive configuration` và hoàn tác nóng không cần khởi động lại bằng `configuration replace file`. Trước thao tác nhạy cảm từ xa, hãy đặt `scheduler reboot delay <phút>` và hủy bằng `undo scheduler reboot` sau khi kiểm tra thành công.

```text
screen-length disable
system-view
 archive configuration location flash:/archive/
 archive configuration interval 60
 archive configuration max 10
 scheduler reboot delay 10
 quit
archive configuration
save force
! Hoan tac nong hoac huy hen gio khoi dong lai:
! configuration replace file flash:/archive/baseline.cfg
! undo scheduler reboot
```

## VLAN, Trunk và Vlan-interface

Comware dùng `port trunk permit vlan` để cho phép VLAN trên cổng trunk, khác với lệnh `port trunk allow-pass vlan` của Huawei VRP.

```text
system-view
 vlan 10
  name MGMT
 vlan 20
  name CAMERA
 quit
 interface gigabitethernet 1/0/1
  port link-type trunk
  port trunk permit vlan 10 20
 quit
 interface vlan-interface 10
  ip address 192.168.10.1 255.255.255.0
 quit
```

## Cộng gộp đường truyền Bridge-Aggregation LACP

Liên kết LACP trên H3C khai báo qua `interface bridge-aggregation <id>` kết hợp `link-aggregation mode dynamic`, rồi gán cổng vật lý bằng `port link-aggregation group <id>`.

```text
system-view
 interface bridge-aggregation 1
  description Link-Agg-To-Core-Switch
  link-aggregation mode dynamic
  port link-type trunk
  port trunk permit vlan 10 20
 quit
 interface range gigabitethernet 1/0/1 to gigabitethernet 1/0/2
  port link-aggregation group 1
 quit
```

## STP BPDU Protection, PoE, DHCP, OSPF và NAT Outbound

- Bảo vệ biên STP và cấp nguồn PoE dùng `stp bpdu-protection` ở `system-view` và `poe enable` trên từng giao diện cổng vật lý.
- Dịch vụ DHCP cấu hình qua `dhcp enable`, `dhcp server ip-pool <ten>`, `network 192.168.10.0 mask 24` và `gateway-list 192.168.10.1`.
- OSPF và NAT đầu ra dùng `ospf 1 router-id <id>`, `acl basic 2000`, `nat address-group 0` và `nat outbound 2000 address-group 0`.

## Làm cứng SSH và Tài khoản Manage RBAC

Comware V7 dùng mô hình RBAC tách lớp `class manage` kèm `authorization-attribute user-role network-admin` thay cho cấp quyền `level 3` cũ ở Comware V5.

```text
system-view
 public-key local create rsa
 ssh server enable
 user-interface vty 0 4
  authentication-mode scheme
  protocol inbound ssh
 quit
 local-user <ADMIN_USER> class manage
  password hash <VAULT_PASSWORD_HASH>
  service-type ssh
  authorization-attribute user-role network-admin
 quit
```

## Chuỗi lệnh Chẩn đoán Chỉ đọc

```text
screen-length disable
display version
display lldp local-information
display lldp neighbor-information
display link-aggregation summary
display interface bridge-aggregation 1
display interface brief
display vlan
display ip routing-table
display arp
display mac-address
display logbuffer
```
