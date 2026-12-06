"""Deterministic IPv4 IPAM calculator, DHCP pool planner, and conflict detector."""

from __future__ import annotations

import ipaddress

from core.exceptions import ValidationError
from network.planning.models import (
    DhcpPoolSpec,
    IpConflict,
    IpPlanEntry,
    VlanPlanSpec,
)


class IpamPlanner:
    """Pure algorithmic IPv4 calculator requiring zero LLM calls."""

    def plan_vlans(
        self,
        vlans: list[VlanPlanSpec],
        *,
        dns_servers: list[str],
    ) -> tuple[list[IpPlanEntry], list[IpConflict]]:
        """Calculate gateway, netmask, DHCP pool, and detect overlaps or duplicate IPs."""
        entries: list[IpPlanEntry] = []
        conflicts: list[IpConflict] = []
        networks: list[tuple[int, ipaddress.IPv4Network]] = []
        used_ips: dict[str, list[str]] = {}
        seen_vlans: set[int] = set()

        for vlan in vlans:
            if vlan.vlan_id in seen_vlans:
                conflicts.append(
                    IpConflict(
                        code="DUPLICATE_VLAN_ID",
                        message=f"VLAN ID {vlan.vlan_id} appears more than once in plan.",
                        involved_values=[str(vlan.vlan_id)],
                    )
                )
            seen_vlans.add(vlan.vlan_id)

            try:
                net = ipaddress.ip_network(vlan.cidr, strict=False)
            except ValueError as exc:
                raise ValidationError(
                    f"Invalid CIDR '{vlan.cidr}' on VLAN {vlan.vlan_id}: {exc}"
                ) from exc
            if not isinstance(net, ipaddress.IPv4Network):
                raise ValidationError(f"Only IPv4 CIDRs are supported in IPAM: {vlan.cidr}")
            if net.prefixlen > 30:
                raise ValidationError(
                    f"Subnet {vlan.cidr} on VLAN {vlan.vlan_id} has fewer than 2 usable hosts"
                )

            for other_vid, other_net in networks:
                if net.overlaps(other_net):
                    conflicts.append(
                        IpConflict(
                            code="SUBNET_OVERLAP",
                            message=(
                                f"VLAN {vlan.vlan_id} ({net}) overlaps "
                                f"VLAN {other_vid} ({other_net})."
                            ),
                            involved_values=[str(net), str(other_net)],
                        )
                    )
            networks.append((vlan.vlan_id, net))

            hosts = list(net.hosts())
            gateway = vlan.gateway_ip or str(hosts[0])
            gw_addr = ipaddress.IPv4Address(gateway)
            if gw_addr not in net or gw_addr in {net.network_address, net.broadcast_address}:
                conflicts.append(
                    IpConflict(
                        code="INVALID_GATEWAY_IP",
                        message=f"Gateway {gateway} is outside usable range of {net}.",
                        involved_values=[gateway, str(net)],
                    )
                )
            used_ips.setdefault(gateway, []).append(f"VLAN {vlan.vlan_id} gateway")

            reserved = {gw_addr}
            for st in vlan.static_assignments:
                try:
                    st_addr = ipaddress.IPv4Address(st.ip_address)
                except ValueError as exc:
                    raise ValidationError(
                        f"Invalid static IP '{st.ip_address}': {exc}"
                    ) from exc
                if st_addr not in net:
                    conflicts.append(
                        IpConflict(
                            code="STATIC_IP_OUTSIDE_SUBNET",
                            message=(
                                f"Static IP {st.ip_address} ({st.hostname}) not in {net}."
                            ),
                            involved_values=[st.ip_address, str(net)],
                        )
                    )
                reserved.add(st_addr)
                used_ips.setdefault(st.ip_address, []).append(st.hostname)

            dhcp_pool: DhcpPoolSpec | None = None
            if vlan.enable_dhcp and len(hosts) >= 4:
                pool_candidates = [h for h in hosts if h not in reserved]
                if len(pool_candidates) >= 2:
                    # Leave bottom 10% (min 1) free after gateway for infrastructure statics
                    offset = min(max(len(pool_candidates) // 10, 1), len(pool_candidates) - 2)
                    dhcp_pool = DhcpPoolSpec(
                        vlan_id=vlan.vlan_id,
                        start_ip=str(pool_candidates[offset]),
                        end_ip=str(pool_candidates[-1]),
                        gateway_ip=gateway,
                        dns_servers=dns_servers,
                    )

            entries.append(
                IpPlanEntry(
                    vlan_id=vlan.vlan_id,
                    cidr=str(net),
                    network_address=str(net.network_address),
                    broadcast_address=str(net.broadcast_address),
                    netmask=str(net.netmask),
                    gateway_ip=gateway,
                    usable_hosts=len(hosts),
                    dhcp_pool=dhcp_pool,
                    static_assignments=vlan.static_assignments,
                )
            )

        for ip_str, holders in used_ips.items():
            if len(holders) > 1:
                conflicts.append(
                    IpConflict(
                        code="DUPLICATE_IP_ALLOCATION",
                        message=f"IP {ip_str} allocated multiple times: {holders}.",
                        involved_values=[ip_str, *holders],
                    )
                )
        return entries, conflicts
