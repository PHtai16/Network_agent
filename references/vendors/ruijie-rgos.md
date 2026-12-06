# Sổ tay Tham chiếu Ruijie RGOS Switches và EG Gateways

| Thuộc tính | Giá trị |
| :--- | :--- |
| Hãng / Hệ điều hành | Ruijie Networks RGOS 10.x–12.x và EG Gateway |
| Đợt hỗ trợ | Wave 2 chỉ tham chiếu |
| Trạng thái Driver NEA | `NOT_IMPLEMENTED` |
| Nguồn chính thức | [Ruijie Networks Support Portal](https://www.ruijienetworks.com/support/) |

## Lưu ý Ruijie Cloud CWMP và Lưu Cấu hình

Trước khi chỉnh sửa cấu hình switch hay gateway Ruijie qua SSH/Console, chạy `show cwmp configuration` để kiểm tra thiết bị có đang đồng bộ từ Ruijie Cloud hay MACC hay không. Nếu đang bật quản trị cloud tập trung, chỉnh sửa cục bộ có thể bị ghi đè sau chu kỳ đồng bộ. Lưu cục bộ bằng `write`.

## VLAN, Trunk Add-Safe và AggregatePort LACP

```ruijie
enable
configure terminal
 vlan 10
  name MGMT
  exit
 vlan 20
  name CAMERA
  exit
 interface GigabitEthernet 0/24
  switchport mode trunk
  switchport trunk allowed vlan add 10,20
  exit
 interface range GigabitEthernet 0/21-22
  port-group 1 mode active
  exit
 interface aggregateport 1
  switchport mode trunk
  switchport trunk allowed vlan add 10,20
  exit
 end
write
```

## Cấp nguồn PoE cho Camera và Đầu ghi trên RGOS

Dùng lệnh `poe enable` trên cổng gắn camera IP nếu cần bật cưỡng bức, và kiểm tra ngân sách nguồn PSU tổng qua `show poe powersupply` cùng trạng thái từng cổng qua `show poe interfaces status`.

```ruijie
enable
configure terminal
 interface GigabitEthernet 0/1
  description CAM_GATE_01
  switchport mode access
  switchport access vlan 20
  poe enable
  exit
 end
show poe powersupply
show poe interfaces status
show poe interface GigabitEthernet 0/1
```

## DHCP, PPPoE Gateway EG và SSH RSA-2048

Một số bản RGOS yêu cầu `lease <ngày> <giờ> <phút>` đủ 3 số nguyên. Trên gateway EG phải gán đủ `ip nat inside` cho LAN SVI và `ip nat outside` cho Dialer.

```ruijie
enable
configure terminal
 enable service ssh-server
 crypto key generate rsa
 username <ADMIN_USER> password <VAULT_SECRET>
 line vty 0 4
  login local
  transport input ssh
  exit
 service dhcp
 ip dhcp pool POOL_CAMERA
  network 192.168.20.0 255.255.255.0
  default-router 192.168.20.1
  dns-server 192.168.20.1
  lease 1 0 0
  exit
 end
show interfaces status
show aggregateport summary
show cwmp configuration
```
