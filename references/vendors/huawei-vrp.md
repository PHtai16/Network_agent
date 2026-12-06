# Sổ tay Tham chiếu Huawei VRP 5 và VRP 8 CloudEngine

| Thuộc tính | Giá trị |
| :--- | :--- |
| Hãng / Hệ điều hành | Huawei VRP 5 S-Switch/AR và VRP 8 CloudEngine |
| Đợt hỗ trợ | Wave 2 chỉ tham chiếu |
| Trạng thái Driver NEA | `NOT_IMPLEMENTED` |
| Nguồn chính thức | [Huawei Enterprise Technical Support](https://support.huawei.com/enterprise/) |

## VRP 5 Tức thì vs VRP 8 Hai pha và Commit Trial

VRP 5 thực thi từng lệnh ngay khi nhấn Enter và lưu cấu hình bằng `save`. VRP 8 CloudEngine chạy hai pha `[~HUAWEI]`, hỗ trợ thử nghiệm có tự hoàn tác qua `commit trial 300`, xác nhận qua `commit` hoặc quay lui qua `rollback configuration last 1`.

```huawei
system-view
display configuration candidate changes
commit trial 300
commit
return
save
! Quay lui tren VRP 8:
! display configuration commit list
! rollback configuration last 1
```

## VLAN Batch, Vlanif và Eth-Trunk

Từ khóa `mode lacp-static` trên Eth-Trunk tương ứng chế độ LACP chủ động IEEE 802.3ad.

```huawei
system-view
 vlan batch 10 20 99
 interface GigabitEthernet0/0/10
  port link-type access
  port default vlan 20
  quit
 interface Vlanif20
  ip address 192.168.20.1 255.255.255.0
  quit
 interface Eth-Trunk1
  mode lacp-static
  port link-type trunk
  port trunk allow-pass vlan 10 20 99
  quit
 interface GigabitEthernet0/0/23
  eth-trunk 1
  quit
```

## DHCP Global Pool, Dialer PPPoE và STELNET

```huawei
system-view
 dhcp enable
 ip pool POOL_CAM
  network 192.168.20.0 mask 255.255.255.0
  gateway-list 192.168.20.1
  dns-list 192.168.20.1
  quit
 interface Vlanif20
  dhcp select global
  quit
 stelnet server enable
 aaa
  local-user <ADMIN_USER> password irreversible-cipher <VAULT_SECRET>
  local-user <ADMIN_USER> privilege level 15
  local-user <ADMIN_USER> service-type ssh
  quit
 user-interface vty 0 4
  authentication-mode aaa
  protocol inbound ssh
  quit
```

## Bộ lệnh Display Điều tra Sự cố

```huawei
display version
display interface brief
display vlan
display eth-trunk
display ip routing-table
display ospf peer brief
display nat session all
display logbuffer
```
