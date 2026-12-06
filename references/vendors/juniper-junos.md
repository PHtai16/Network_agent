# Sổ tay Tham chiếu Juniper Junos OS (Legacy & ELS)

| Thuộc tính | Giá trị |
| :--- | :--- |
| Hãng / Hệ điều hành | Juniper Networks Junos OS EX / QFX / SRX |
| Đợt hỗ trợ | Wave 2 chỉ tham chiếu |
| Trạng thái Driver NEA | `NOT_IMPLEMENTED` |
| Nguồn chính thức | [Juniper Technical Documentation](https://www.juniper.net/documentation/) |

## Commit Check, Commit Confirmed và Rollback

Junos tách hoàn toàn candidate config khỏi active config. Mọi sửa đổi từ xa nên đi qua `show | compare`, kiểm lỗi bằng `commit check`, rồi đẩy tạm bằng `commit confirmed 5` trước khi chạy `commit` lần hai.

```junos
configure
show | compare
commit check
commit confirmed 5
commit
rollback 0
rollback 1
commit
request system configuration rescue save
rollback rescue
```

## Khác biệt Legacy EX và Enhanced Layer 2 Software

Switch EX2300, EX3400, EX4300 và QFX chạy ELS chuyển sang `interface-mode access|trunk`, giao diện `irb.<id>` và extended `jdhcpd` thay cho `port-mode`, `vlan.<id>` và `system services dhcp` trên EX3200/EX3300/EX4200 đời cũ.

```junos
set vlans CAMERA vlan-id 20 l3-interface irb.20
set interfaces irb unit 20 family inet address 192.168.20.1/24
set interfaces ge-0/0/10 unit 0 family ethernet-switching interface-mode access
set interfaces ge-0/0/10 unit 0 family ethernet-switching vlan members CAMERA
set interfaces ge-0/0/24 unit 0 family ethernet-switching interface-mode trunk
set interfaces ge-0/0/24 unit 0 family ethernet-switching vlan members [ MGMT CAMERA ]
```

## LACP ae0, Extended DHCP Server và OSPF

Xóa sạch `unit 0` trên từng cổng vật lý trước khi gộp vào `ae0`, nếu không `commit` sẽ báo lỗi.

```junos
set chassis aggregated-devices ethernet device-count 4
delete interfaces ge-0/0/23 unit 0
delete interfaces ge-0/0/24 unit 0
set interfaces ge-0/0/23 ether-options 802.3ad ae0
set interfaces ge-0/0/24 ether-options 802.3ad ae0
set interfaces ae0 aggregated-ether-options lacp active
set access address-assignment pool pool-cam family inet network 192.168.20.0/24
set access address-assignment pool pool-cam family inet range r1 low 192.168.20.20
set access address-assignment pool pool-cam family inet range r1 high 192.168.20.250
set access address-assignment pool pool-cam family inet dhcp-attributes router 192.168.20.1
set system services dhcp-local-server group grp-cam interface irb.20
set protocols ospf area 0.0.0.0 interface irb.20 passive
```

## SRX Security Zones, Source NAT và Lệnh Chẩn đoán

```junos
set security zones security-zone trust interfaces irb.20
set security zones security-zone untrust interfaces ge-0/0/0.0
set security nat source rule-set rs-outbound from zone trust
set security nat source rule-set rs-outbound to zone untrust
set security nat source rule-set rs-outbound rule snat-1 match source-address 192.168.20.0/24
set security nat source rule-set rs-outbound rule snat-1 then source-nat interface
show interfaces terse
show vlans
show lacp interfaces
show route
show ospf neighbor
show dhcp-local-server binding
show security flow session
```
