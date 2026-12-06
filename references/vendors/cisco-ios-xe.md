# Sổ tay Kỹ sư Cisco IOS và IOS-XE 17.x

| Thuộc tính | Giá trị |
| :--- | :--- |
| Hãng / Hệ điều hành | Cisco IOS 15.x / Catalyst IOS-XE 17.x |
| Đợt hỗ trợ | Wave 1 |
| Trạng thái Driver NEA | `OFFLINE_INTEGRATION_VERIFIED` |
| Nguồn chính thức | [Cisco Support Documentation](https://www.cisco.com/c/en/us/support/docs/) |

## Commit, Lưu và Rollback An toàn

IOS và IOS-XE áp dụng từng dòng lệnh trực tiếp vào `running-config`, chỉ giữ sau khởi động lại khi lưu bằng `copy running-config startup-config`. Khi chỉnh ACL, IP quản trị, SVI hoặc trunk uplink từ xa, hãy dùng bộ hẹn giờ tự khởi động lại `reload in 10` và hủy bằng `reload cancel` khi kiểm tra xong, hoặc dùng `archive` với `configure terminal revert timer 5` và xác nhận bằng `configure confirm`.

```cisco
configure terminal
 archive
  path flash:archive-cfg
  maximum 14
  write-memory
 end
! Phien an toan tu dong rollback sau 5 phut neu khong confirm:
configure terminal revert timer 5
! Xac nhan giu cau hinh va luu startup-config:
configure confirm
copy running-config startup-config
! Hoac dung hen gio reboot du phong:
! reload in 10
! reload cancel
```

## VLAN, Access Port và 802.1Q Trunk

Switch Catalyst 9000 chạy IOS-XE 17.x chỉ dùng đóng gói 802.1Q nên không dùng `switchport trunk encapsulation dot1q`, trong khi Catalyst đời cũ như 2960/3560/3750 chạy IOS 15 có thể vẫn cần dòng này.

```cisco
configure terminal
 vlan 10
  name MGMT
 vlan 20
  name CAMERA
 vlan 99
  name NATIVE_UNUSED
 interface GigabitEthernet1/0/10
  description ACCESS_CAMERA
  switchport mode access
  switchport access vlan 20
  switchport nonegotiate
  no shutdown
 interface GigabitEthernet1/0/24
  description UPLINK_TRUNK
  switchport trunk native vlan 99
  switchport trunk allowed vlan 10,20,99
  switchport mode trunk
  switchport nonegotiate
  no shutdown
 end
```

## LACP EtherChannel, STP PortFast và BPDU Guard

Khai báo `channel-group <số> mode active` chỉ đặt trên các cổng vật lý thành viên, không đặt trong `interface Port-channel`. Cổng access gắn camera hoặc máy trạm bật `spanning-tree portfast` và `spanning-tree bpduguard enable`.

```cisco
configure terminal
 spanning-tree mode rapid-pvst
 interface Port-channel10
  description CORE_UPLINK_LAG
  switchport trunk native vlan 99
  switchport trunk allowed vlan 10,20,99
  switchport mode trunk
 interface range GigabitEthernet1/0/23 - 24
  switchport trunk native vlan 99
  switchport trunk allowed vlan 10,20,99
  switchport mode trunk
  channel-group 10 mode active
 interface GigabitEthernet1/0/10
  spanning-tree portfast
  spanning-tree bpduguard enable
 end
```

## PoE Camera trên Switch Catalyst

Bật cấp nguồn tự động theo chuẩn 802.3af/at bằng `power inline auto`, hoặc cấp cố định công suất bằng `power inline static max <milliwatts>` cho camera quay quét PTZ. Kiểm tra ngân sách nguồn và lỗi cổng PoE qua `show power inline`.

```cisco
configure terminal
 interface GigabitEthernet1/0/10
  description CAM_HALL_01
  power inline auto
  no shutdown
 end
show power inline
show power inline GigabitEthernet1/0/10 detail
```

## SVI Layer 3 và DHCP Server nội bộ

Đặt dải loại trừ gateway và đầu ghi NVR trước khi tạo `ip dhcp pool` để tránh trùng IP cấp động.

```cisco
configure terminal
 ip routing
 interface Vlan20
  description CAMERA_GW
  ip address 192.168.20.1 255.255.255.0
  no shutdown
 service dhcp
 ip dhcp excluded-address 192.168.20.1 192.168.20.20
 ip dhcp pool POOL_CAMERA
  network 192.168.20.0 255.255.255.0
  default-router 192.168.20.1
  dns-server 192.168.20.1
  lease 1
 end
```

## Định tuyến Static, OSPFv2 và BGP cơ bản

Luôn dùng `passive-interface default` kết hợp `no passive-interface` đúng cổng trung kế L3 khi chạy OSPF để tránh thiết lập neighbor xuống cổng access.

```cisco
configure terminal
 ip route 0.0.0.0 0.0.0.0 10.255.0.2
 router ospf 1
  router-id 1.1.1.1
  passive-interface default
  no passive-interface GigabitEthernet0/0/1
  network 192.168.20.0 0.0.0.255 area 0
  network 10.255.0.0 0.0.0.3 area 0
 ! BGP eBGP tham chieu:
 ! router bgp 65001
 !  bgp router-id 1.1.1.1
 !  neighbor 198.51.100.2 remote-as 65002
 end
```

## WAN PPPoE, NAT Overload và ACL

ACL tiêu chuẩn phục vụ PAT dùng tên như `NAT_LAN` hoặc số từ 1 đến 99, không dùng số 100. Giao diện `Dialer1` giữ `ip mtu 1492` và `ip tcp adjust-mss 1452`.

```cisco
configure terminal
 interface GigabitEthernet0/0/0
  no ip address
  pppoe enable group global
  pppoe-client dial-pool-number 1
  no shutdown
 interface Dialer1
  ip address negotiated
  ip mtu 1492
  ip tcp adjust-mss 1452
  encapsulation ppp
  dialer pool 1
  ppp authentication chap pap callin
  ppp chap hostname <PPPOE_USER>
  ppp chap password 0 <PPPOE_PASSWORD_REF>
  ip nat outside
 interface Vlan20
  ip nat inside
 ip access-list standard NAT_LAN
  permit 192.168.20.0 0.0.0.255
 ip nat inside source list NAT_LAN interface Dialer1 overload
 ip route 0.0.0.0 0.0.0.0 Dialer1
 end
```

## Làm cứng SSH, Scrypt Type 9, AAA, NTP và Syslog

Sử dụng thuật toán băm Type 9 `scrypt` cho tài khoản và mật khẩu `enable`, đồng bộ giờ NTP và đẩy log ra syslog server nội bộ trước khi khóa hoàn toàn VTY sang SSHv2.

```cisco
configure terminal
 enable algorithm-type scrypt secret <VAULT_SECRET>
 username <ADMIN_USER> privilege 15 algorithm-type scrypt secret <VAULT_SECRET>
 ip domain name corp.local
 crypto key generate rsa modulus 2048
 ip ssh version 2
 ntp server 192.168.10.5
 logging host 192.168.10.5
 logging buffered 65536
 line vty 0 4
  login local
  transport input ssh
 end
```

## Bộ lệnh Show Điều tra Sự cố L1 đến L4

1. Tầng L1 và phần cứng: `show version`, `show interfaces status`, `show interfaces status err-disabled`, `show interfaces counters errors`, `show power inline`.
2. Tầng L2 và láng giềng: `show cdp neighbors detail`, `show lldp neighbors detail`, `show vlan brief`, `show interfaces trunk`, `show etherchannel summary`, `show spanning-tree`, `show mac address-table`.
3. Tầng L3 và NAT: `show ip interface brief`, `show arp`, `show ip route`, `show ip ospf neighbor`, `show ip dhcp binding`, `show ip nat translations`, `show pppoe session`.
4. Nhật ký và hệ thống: `show processes cpu sorted`, `show memory statistics`, `show logging`, `show archive`.
