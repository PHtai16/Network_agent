# Sổ tay Kỹ sư Fortinet FortiOS 7.0 đến 7.4

| Thuộc tính | Giá trị |
| :--- | :--- |
| Hãng / Hệ điều hành | Fortinet FortiGate FortiOS 7.0 / 7.2 / 7.4 |
| Đợt hỗ trợ | Wave 1 |
| Trạng thái Driver NEA | `OFFLINE_INTEGRATION_VERIFIED` |
| Nguồn chính thức | [Fortinet Documentation Library](https://docs.fortinet.com/) |

## Cơ chế Lưu, Revert Timeout và Config Transaction

Mọi mục `edit` phải đóng bằng `next` và mọi khối `config` phải đóng bằng `end`. Chế độ mặc định `cfg-save automatic` lưu ngay khi thoát `end`; khi thao tác từ xa, có thể dùng `cfg-save revert` với bộ đếm tự reboot về bản cũ hoặc mở phiên `execute config-transaction start`.

```fortigate
config system global
    set cfg-save revert
    set cfg-revert-timeout 300
end
# Sau khi xac nhan ket noi on dinh:
execute cfg save
# Hoac dung giao dich CLI:
execute config-transaction start 5
diagnose sys config-transaction show txn-cli-commands
execute config-transaction commit
```

## Giao diện VLAN, LACP Aggregate và Zone

Khai báo `config system zone` để gom nhóm giao diện nội bộ hoặc VPN, đặt `set intrazone deny` mặc định nếu muốn kiểm soát chặt chéo giữa các VLAN cùng zone qua firewall policy.

```fortigate
config system interface
    edit "vlan20_cam"
        set vdom "root"
        set type vlan
        set interface "port2"
        set vlanid 20
        set ip 192.168.20.1 255.255.255.0
        set allowaccess ping
    next
    edit "lag_core"
        set vdom "root"
        set type aggregate
        set member "port3" "port4"
        set lacp-mode active
    next
end
config system zone
    edit "ZONE_CAM_LAN"
        set interface "vlan20_cam"
        set intrazone deny
    next
end
```

## SD-WAN và PPPoE WAN

```fortigate
config system interface
    edit "wan1_pppoe"
        set vdom "root"
        set type vlan
        set interface "wan1"
        set vlanid 35
        set mode pppoe
        set username "<PPPOE_USER>"
        set password "<PPPOE_PASSWORD_REF>"
        set defaultgw enable
        set mtu-override enable
        set mtu 1492
    next
end
config system sdwan
    set status enable
    config zone
        edit "virtual-wan-link"
        next
    end
    config members
        edit 1
            set interface "wan1_pppoe"
        next
    end
end
```

## DHCP Server với Sub-table ip-range lồng nhau

```fortigate
config system dhcp server
    edit 1
        set status enable
        set interface "vlan20_cam"
        set netmask 255.255.255.0
        set default-gateway 192.168.20.1
        config ip-range
            edit 1
                set start-ip 192.168.20.21
                set end-ip 192.168.20.250
            next
        end
        set dns-server1 192.168.20.1
    next
end
```

## Firewall Policy, VIP DNAT và IP Pool SNAT

`config firewall policy` đòi đủ 7 thuộc tính bắt buộc gồm `srcintf`, `dstintf`, `srcaddr`, `dstaddr`, `action`, `schedule` và `service`.

```fortigate
config firewall vip
    edit "VIP_NVR_HTTPS"
        set extintf "wan1_pppoe"
        set extip 198.51.100.10
        set mappedip "192.168.20.10"
        set portforward enable
        set protocol tcp
        set extport 8443
        set mappedport 443
    next
end
config firewall ippool
    edit "SNAT_EDGE"
        set type overload
        set startip 198.51.100.20
        set endip 198.51.100.20
    next
end
config firewall policy
    edit 1
        set name "CAM_TO_WAN"
        set srcintf "vlan20_cam"
        set dstintf "wan1_pppoe"
        set srcaddr "all"
        set dstaddr "all"
        set action accept
        set schedule "always"
        set service "ALL"
        set nat enable
        set logtraffic all
    next
end
```

## Định tuyến Static, OSPFv2 và BGP

```fortigate
config router static
    edit 1
        set dst 0.0.0.0 0.0.0.0
        set gateway 198.51.100.1
        set device "wan1"
        set distance 10
    next
end
config router ospf
    set router-id 1.1.1.1
    config area
        edit 0.0.0.0
        next
    end
    config network
        edit 1
            set prefix 192.168.20.0 255.255.255.0
            set area 0.0.0.0
        next
    end
end
config router bgp
    set as 65001
    set router-id 10.251.1.1
    config neighbor
        edit "10.251.1.2"
            set remote-as 65002
            set soft-reconfiguration enable
        next
    end
end
```

## Site-to-Site IPsec VPN Phase 1 và Phase 2

```fortigate
config vpn ipsec phase1-interface
    edit "VPN_HQ"
        set interface "wan1"
        set peertype any
        set net-device enable
        set proposal aes256gcm-prfsha256
        set dhgrp 14 21
        set remote-gw 203.0.113.10
        set psksecret "<PSK_VAULT_REF>"
        set ike-version 2
    next
end
config vpn ipsec phase2-interface
    edit "VPN_HQ_P2"
        set phase1name "VPN_HQ"
        set proposal aes256gcm-prfsha256
        set dhgrp 14 21
    next
end
```

## Chẩn đoán Lưu lượng và Hệ thống

Luôn tắt debug ngay khi xong `trace start` để tránh quá tải CPU quản trị.

```fortigate
get system status
get system performance status
get system interface physical
get router info routing-table all
get router info ospf neighbor
get router info bgp neighbors
diagnose sys sdwan member
diagnose sys session stat
diagnose debug reset
diagnose debug flow filter addr 192.168.20.10
diagnose debug flow show iprop enable
diagnose debug flow show function-name enable
diagnose debug enable
diagnose debug flow trace start 20
diagnose debug disable
diagnose debug reset
diagnose sniffer packet any "icmp" 4 20 a
```
