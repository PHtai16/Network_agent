# Sổ tay Kỹ sư Cisco NX-OS Data Center

| Thuộc tính | Giá trị |
| :--- | :--- |
| Hãng / Hệ điều hành | Cisco Nexus NX-OS 9.x / 10.x |
| Đợt hỗ trợ | Wave 1 tham chiếu mở rộng |
| Trạng thái Driver NEA | Dùng chung nhánh kiểm tra cú pháp Cisco |
| Nguồn chính thức | [Cisco Support Documentation](https://www.cisco.com/c/en/us/support/docs/) |

## Kiến trúc Modular Feature và Checkpoint Rollback

NX-OS tắt sẵn các giao thức ở trạng thái nhàn rỗi; trước khi cấu hình phải bật `feature <tên>`. Trước các thay đổi phức tạp trên switch trung tâm, hãy tạo snapshot bằng `checkpoint` để so sánh và quay lui nguyên khối bằng chế độ `atomic`.

```cisco
configure terminal
 feature interface-vlan
 feature lacp
 feature ospf
 feature dhcp
 feature vpc
 end
checkpoint pre-change-nxos
show rollback diff checkpoint pre-change-nxos running-config
! Quay lui khi loi:
! rollback running-config checkpoint pre-change-nxos atomic
copy running-config startup-config
```

## Virtual PortChannel và Peer-Keepalive

Triển khai cặp Nexus chạy vPC bắt buộc cấu hình `vpc domain`, đường heartbeat `peer-keepalive` trên VRF quản trị riêng và `peer-link` bằng Port-Channel trunk LACP tốc độ cao giữa hai thiết bị.

```cisco
configure terminal
 vpc domain 10
  peer-keepalive destination 10.255.255.2 source 10.255.255.1 vrf management
 interface port-channel100
  description VPC_PEER_LINK
  switchport mode trunk
  spanning-tree port type network
  vpc peer-link
 interface Ethernet1/49 - 50
  channel-group 100 mode active
 end
show vpc
show vpc peer-keepalive
```

## VLAN, SVI, Port Edge và LACP trên NX-OS

Khác với IOS-XE dùng `spanning-tree portfast`, NX-OS sử dụng `spanning-tree port type edge` trên cổng nối máy chủ hoặc endpoint.

```cisco
configure terminal
 vlan 10,20
 interface Vlan10
  ip address 192.168.10.1/24
  no shutdown
 interface Ethernet1/10
  switchport mode access
  switchport access vlan 10
  spanning-tree port type edge
  spanning-tree bpduguard enable
 end
```

## Lệnh Show Chẩn đoán NX-OS

```cisco
show version
show feature
show interface status
show interface brief
show port-channel summary
show vpc brief
show vlan brief
show ip route
show ip ospf neighbors
show logging last 50
```
