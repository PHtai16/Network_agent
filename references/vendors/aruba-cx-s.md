# Sổ tay Tham chiếu HPE Aruba AOS-CX và AOS-S

| Thuộc tính | Giá trị |
| :--- | :--- |
| Hãng / Hệ điều hành | HPE Aruba AOS-CX 10.x và Legacy AOS-S |
| Đợt hỗ trợ | Wave 2 chỉ tham chiếu |
| Trạng thái Driver NEA | `NOT_IMPLEMENTED` |
| Nguồn chính thức | [Aruba TechDocs Portal](https://www.arubanetworks.com/techdocs/) |

## Checkpoint Auto-Rollback và Write Memory trên AOS-CX

```aruba
copy running-config checkpoint pre-change-cx
checkpoint auto 5
! Xac nhan sau khi kiem tra ket noi:
checkpoint confirm
write memory
! Hoac quay lui thu cong:
! rollback checkpoint pre-change-cx
```

## Khác biệt AOS-CX 10.x và AOS-S Legacy

| Thành phần | AOS-CX 10.x | AOS-S Legacy |
| :--- | :--- | :--- |
| Chế độ cổng L2 | `no routing` + `vlan access 20` | `vlan 20` -> `untagged A1` |
| Trunk VLAN | `no routing` + `vlan trunk allowed 10,20` | `vlan 20` -> `tagged A24` |
| LACP LAG | `interface lag 1` + `lacp mode active` | `trunk A23-A24 trk1 lacp` |
| OSPF | Khai báo `ip ospf 1 area 0.0.0.0` dưới từng interface | Khai báo `network` dưới `router ospf` |

## Cấu hình VLAN, SVI, LACP và SSH VRF trên AOS-CX

Dịch vụ SSH trên AOS-CX tách riêng theo từng VRF; bật `ssh server vrf mgmt` cho cổng quản trị ngoài băng hoặc `ssh server vrf default` cho quản trị qua SVI trong băng.

```aruba
configure terminal
 vlan 10,20,99
 interface 1/1/10
  no shutdown
  no routing
  vlan access 20
 interface lag 1
  no shutdown
  no routing
  vlan trunk native 99
  vlan trunk allowed 10,20,99
  lacp mode active
 interface 1/1/23
  no shutdown
  lag 1
 interface vlan 20
  ip address 192.168.20.1/24
  ip helper-address 192.168.10.10
  no shutdown
 ssh server vrf mgmt
 ssh server vrf default
 write memory
```

## Lệnh Chẩn đoán AOS-CX

```aruba
show version
show checkpoint list
show interface brief
show vlan
show lacp aggregates
show ip route
show ip ospf neighbors
show lldp neighbor-info
show ssh server
```
