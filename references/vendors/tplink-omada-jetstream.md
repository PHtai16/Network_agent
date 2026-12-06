# Sổ tay Tham chiếu TP-Link Omada và JetStream Switches

| Thuộc tính | Giá trị |
| :--- | :--- |
| Hãng / Hệ điều hành | TP-Link JetStream Managed CLI / Omada SDN |
| Đợt hỗ trợ | Wave 2 chỉ tham chiếu |
| Trạng thái Driver NEA | `NOT_IMPLEMENTED` |
| Nguồn chính thức | [TP-Link Official Support](https://www.tp-link.com/support/) |

## Khác biệt Standalone CLI vs Omada SDN Controller

Khi switch chạy độc lập, lệnh `configure` có hiệu lực tức thì và lưu bền vững bằng `copy running-config startup-config` ở chế độ privileged `#`. Nếu switch đã adopt vào Omada Controller, Controller sẽ ghi đè cấu hình CLI cục bộ mỗi lần đồng bộ lại; trường hợp đó cần đẩy lệnh qua Controller CLI Profiles.

## Chế độ Cổng Access, Trunk và General PVID

```tplink
enable
configure
 vlan 10
  name MGMT
  exit
 vlan 20
  name CAMERA
  exit
 interface gigabitEthernet 1/0/10
  switchport mode access
  switchport access vlan 20
  exit
 interface gigabitEthernet 1/0/12
  switchport general allowed vlan 20 untagged
  switchport general allowed vlan 10 tagged
  switchport pvid 20
  exit
 interface gigabitEthernet 1/0/24
  switchport mode trunk
  switchport trunk allowed vlan 10,20
  exit
 exit
copy running-config startup-config
```

## LACP Channel-Group, SVI, DHCP Relay và Làm cứng SSH

Switch L2 thuần thường chỉ hỗ trợ một SVI quản trị với `ip default-gateway`, trong khi dòng L2+ và L3 hỗ trợ nhiều SVI, `ip route` tĩnh và DHCP relay. Sinh khóa RSA trước hoặc khi bật SSHv2 rồi mới tắt HTTP và Telnet.

```tplink
enable
configure
 interface range gigabitEthernet 1/0/23 - 24
  channel-group 1 mode active
  exit
 interface port-channel 1
  switchport mode trunk
  switchport trunk allowed vlan 10,20
  exit
 interface vlan 20
  ip address 192.168.20.1 255.255.255.0
  ip dhcp relay helper-address 192.168.10.10
  exit
 user name <ADMIN_USER> privilege admin secret 0 <VAULT_SECRET>
 ip ssh server enable
 no ip http server
 no telnet enable
 exit
show system-info
show vlan brief
show etherchannel summary
show interface status
show ip ssh
```
