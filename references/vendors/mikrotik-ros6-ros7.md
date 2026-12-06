# Sổ tay Kỹ sư MikroTik RouterOS v6 và v7

| Thuộc tính | Giá trị |
| :--- | :--- |
| Hãng / Hệ điều hành | MikroTik RouterOS 6.x và 7.x |
| Đợt hỗ trợ | Wave 1 |
| Trạng thái Driver NEA | `OFFLINE_INTEGRATION_VERIFIED` |
| Nguồn chính thức | [MikroTik Help Documentation](https://help.mikrotik.com/docs/) |

## Khác biệt Chính Giữa RouterOS v6 và v7

Bảng dưới tóm tắt khác biệt kỹ thuật giữa hai nhánh lớn của RouterOS.

| Tính năng | RouterOS v6 | RouterOS v7 |
| :--- | :--- | :--- |
| Bảng định tuyến tùy biến | Gắn `routing-mark` trực tiếp | Phải tạo trước `/routing/table/add name=<tên> fib` |
| Quy tắc định tuyến | `/ip/route/rule` | `/routing/rule` |
| Xem bảng tuyến tổng | `/ip/route/print detail` | `/routing/route/print` |
| OSPF | `/routing/ospf/network` + `instance` | `/routing/ospf/instance`, `area`, `interface-template` |
| BGP | `/routing/bgp/peer` phẳng | Tách `/routing/bgp/template`, `connection`, `session` |
| Routing Filter | Chuỗi rule tuyến tính | Script điều kiện `if (...) { accept }` |
| `/export` | Hiện bí mật trừ khi thêm `hide-sensitive` | Mặc định ẩn bí mật; cần `show-sensitive` nếu xuất đầy đủ |
| WireGuard | Không hỗ trợ gốc | Hỗ trợ gốc tại `/interface/wireguard` |

## Safe Mode, Sao lưu và Phục hồi

RouterOS ghi thay đổi trực tiếp ngay sau mỗi lệnh đường dẫn. Luôn sao lưu nhị phân lẫn xuất cấu hình sạch trước khi sửa, và bật Safe Mode bằng `Ctrl+X` trong phiên tương tác để giới hạn tối đa 100 bước có khả năng tự hoàn tác nếu rớt kết nối.

```mikrotik
/system/backup/save name=nea-pre-change
/export file=nea-pre-change-clean
# Trong RouterOS v7, lenh /export mac dinh an secret; tham so show-sensitive khong hop le tren v6.
```

## Bridge VLAN Filtering và Chống Khóa Quản trị

Luôn khởi tạo bridge với `vlan-filtering=no`, cấu hình port PVID/tagged và gán chính giao diện `bridge` làm thành viên `tagged` cho mọi VLAN cần L3 SVI, sau cùng mới bật `vlan-filtering=yes`. Trên RouterOS v7, thuộc tính `ingress-filtering=yes` bật mặc định trên port bridge nên sai bảng VLAN sẽ rớt gói âm thầm.

```mikrotik
/interface/bridge/add name=bridge vlan-filtering=no
/interface/bridge/port/add bridge=bridge interface=ether2 pvid=20 frame-types=admit-only-untagged-and-priority-tagged
/interface/bridge/port/add bridge=bridge interface=ether3 frame-types=admit-only-vlan-tagged
/interface/bridge/vlan/add bridge=bridge tagged=bridge,ether3 untagged=ether2 vlan-ids=20
/interface/vlan/add name=vlan20-cam vlan-id=20 interface=bridge
/ip/address/add address=192.168.20.1/24 interface=vlan20-cam network=192.168.20.0
/interface/bridge/set bridge vlan-filtering=yes
```

## Chuỗi DHCP Server 3 Bước Đầy đủ

RouterOS bắt buộc đủ cả pool IP, DHCP server gắn vào giao diện và network option cấp gateway cùng DNS.

```mikrotik
/ip/pool/add name=pool-v20 ranges=192.168.20.20-192.168.20.250
/ip/dhcp-server/add name=dhcp-v20 interface=vlan20-cam address-pool=pool-v20 lease-time=1d disabled=no
/ip/dhcp-server/network/add address=192.168.20.0/24 gateway=192.168.20.1 dns-server=192.168.20.1
```

## WAN PPPoE, Masquerade và Hairpin NAT

Hairpin NAT cho phép máy nội bộ truy cập đầu ghi NVR qua IP public WAN mà không bị lệch đường trả về.

```mikrotik
/interface/vlan/add name=vlan35-wan vlan-id=35 interface=ether1
/interface/pppoe-client/add name=pppoe-out1 interface=vlan35-wan user="<PPPOE_USER>" password="<PPPOE_PASSWORD_REF>" add-default-route=yes use-peer-dns=no max-mtu=1492 disabled=no
/ip/firewall/nat/add chain=srcnat out-interface=pppoe-out1 action=masquerade comment="WAN Masquerade"
/ip/firewall/nat/add chain=srcnat src-address=192.168.20.0/24 dst-address=192.168.20.0/24 action=masquerade comment="Hairpin NAT LAN-to-NVR"
```

## Firewall Filter và Lưu ý FastTrack

Đặt quy tắc ngoại lệ QoS hoặc IPsec phía trên `fasttrack-connection` vì lưu lượng đi qua FastTrack bỏ qua hàng đợi đơn giản và bảng mangle chiều `forward`.

```mikrotik
/ip/firewall/filter/add chain=input action=accept connection-state=established,related,untracked
/ip/firewall/filter/add chain=input in-interface=pppoe-out1 action=drop comment="Drop WAN input"
/ip/firewall/filter/add chain=forward action=fasttrack-connection connection-state=established,related hw-offload=yes
/ip/firewall/filter/add chain=forward action=accept connection-state=established,related,untracked
```

## OSPF, BGP và WireGuard VPN trên RouterOS v7

```mikrotik
/routing/table/add name=ISP2 fib
/routing/ospf/instance/add name=ospf-v2 router-id=1.1.1.1 version=2
/routing/ospf/area/add name=backbone area-id=0.0.0.0 instance=ospf-v2
/routing/ospf/interface-template/add area=backbone networks=192.168.20.0/24 passive=yes
# BGP v7:
/routing/bgp/template/add name=ebgp-tpl as=65001 routing-table=main
/routing/bgp/connection/add name=peer-isp remote.address=198.51.100.2 remote.as=65002 template=ebgp-tpl
# WireGuard v7:
/interface/wireguard/add name=wg0 listen-port=51820
/interface/wireguard/peers/add interface=wg0 public-key="<PEER_PUBLIC_KEY>" allowed-address=10.200.0.2/32 endpoint-address=203.0.113.5 endpoint-port=51820
```

## Bộ lệnh Điều tra Sự cố Chỉ đọc

1. Giao diện và Bridge VLAN: `/interface/print`, `/interface/ethernet/print`, `/interface/bridge/vlan/print`, `/interface/bridge/host/print`.
2. IP, DHCP, PPPoE: `/ip/address/print`, `/ip/arp/print`, `/ip/dhcp-server/lease/print`, `/interface/pppoe-client/monitor pppoe-out1 once`.
3. Định tuyến và Firewall: `/routing/route/print`, `/ip/firewall/nat/print`, `/ip/firewall/filter/print`, `/log/print`.
4. Kiểm tra lưu lượng thời gian thực: `/tool/ping 1.1.1.1 count=4`, `/tool/torch interface=ether1 duration=5`. Lưu ý gói đã FastTrack hoặc offloaded trên chip switch sẽ không hiện đủ trên Torch CPU.
