"""Vendor-specific configuration template renderers separated from Device Drivers."""

from __future__ import annotations

from core.exceptions import ValidationError
from network.planning.models import DeviceRolePlan, NetworkBlueprint


def render_vendor_configuration(
    *,
    vendor: str,
    hostname: str,
    blueprint: NetworkBlueprint,
    device_plan: DeviceRolePlan | None = None,
) -> list[str]:
    """Render idiomatic vendor CLI configuration lines from a verified NetworkBlueprint.

    Never reads or emits plaintext credentials; WAN/PPPoE entries reference Vault keys.
    """
    norm_vendor = vendor.strip().lower()
    if norm_vendor == "cisco":
        return _render_cisco(hostname=hostname, blueprint=blueprint, device_plan=device_plan)
    if norm_vendor == "mikrotik":
        return _render_mikrotik(hostname=hostname, blueprint=blueprint, device_plan=device_plan)
    if norm_vendor == "fortinet":
        return _render_fortinet(hostname=hostname, blueprint=blueprint, device_plan=device_plan)
    raise ValidationError(
        f"Configuration template rendering is not implemented for vendor '{vendor}'"
    )


def _render_cisco(
    *,
    hostname: str,
    blueprint: NetworkBlueprint,
    device_plan: DeviceRolePlan | None,
) -> list[str]:
    del device_plan
    lines: list[str] = [f"hostname {hostname}"]
    ip_by_vlan = {entry.vlan_id: entry for entry in blueprint.ip_plans if entry.vlan_id is not None}

    for vlan in blueprint.vlans:
        lines.append(f"vlan {vlan.vlan_id}")
        lines.append(f" name {vlan.name}")

    for vlan in blueprint.vlans:
        ip_entry = ip_by_vlan.get(vlan.vlan_id)
        if ip_entry is not None:
            lines.append(f"interface Vlan{vlan.vlan_id}")
            lines.append(f" description {vlan.purpose or vlan.name}")
            lines.append(f" ip address {ip_entry.gateway_ip} {ip_entry.netmask}")
            lines.append(" no shutdown")
            if ip_entry.dhcp_pool is not None:
                lines.append(f"ip dhcp pool POOL_VLAN_{vlan.vlan_id}")
                lines.append(f" network {ip_entry.network_address} {ip_entry.netmask}")
                lines.append(f" default-router {ip_entry.gateway_ip}")
                if ip_entry.dhcp_pool.dns_servers:
                    dns_joined = " ".join(ip_entry.dhcp_pool.dns_servers)
                    lines.append(f" dns-server {dns_joined}")

    for route in blueprint.routes:
        if route.prefix == "0.0.0.0/0" and route.next_hop:
            lines.append(f"ip route 0.0.0.0 0.0.0.0 {route.next_hop}")
    return lines


def _render_mikrotik(
    *,
    hostname: str,
    blueprint: NetworkBlueprint,
    device_plan: DeviceRolePlan | None,
) -> list[str]:
    del device_plan
    lines: list[str] = [f"/system/identity/set name={hostname}"]
    ip_by_vlan = {entry.vlan_id: entry for entry in blueprint.ip_plans if entry.vlan_id is not None}

    for vlan in blueprint.vlans:
        lines.append(
            f"/interface/vlan/add name=vlan{vlan.vlan_id}-{vlan.name.lower()} "
            f"vlan-id={vlan.vlan_id} interface=bridge"
        )
        ip_entry = ip_by_vlan.get(vlan.vlan_id)
        if ip_entry is not None:
            prefix_len = ip_entry.cidr.split("/", 1)[1]
            lines.append(
                f"/ip/address/add address={ip_entry.gateway_ip}/{prefix_len} "
                f"interface=vlan{vlan.vlan_id}-{vlan.name.lower()}"
            )
            if ip_entry.dhcp_pool is not None:
                pool = ip_entry.dhcp_pool
                lines.append(
                    f"/ip/pool/add name=pool-v{vlan.vlan_id} ranges={pool.start_ip}-{pool.end_ip}"
                )
                lines.append(
                    f"/ip/dhcp-server/add name=dhcp-v{vlan.vlan_id} "
                    f"interface=vlan{vlan.vlan_id}-{vlan.name.lower()} "
                    f"address-pool=pool-v{vlan.vlan_id} disabled=no"
                )
                lines.append(
                    f"/ip/dhcp-server/network/add address={ip_entry.cidr} "
                    f"gateway={pool.gateway_ip}"
                )

    if blueprint.wan_pppoe is not None:
        wan = blueprint.wan_pppoe
        lines.append(
            f"/interface/vlan/add name=vlan{wan.isp_vlan_id}-wan "
            f"vlan-id={wan.isp_vlan_id} interface={wan.wan_interface}"
        )
        lines.append(
            f"/interface/pppoe-client/add name=pppoe-out1 interface=vlan{wan.isp_vlan_id}-wan "
            f"vault-key={wan.credential_vault_key} max-mtu={wan.mtu} disabled=no"
        )

    for nat in blueprint.nat_rules:
        lines.append(
            f"/ip/firewall/nat/add chain=srcnat src-address={nat.source_cidr} "
            f"out-interface={nat.outbound_interface} action={nat.mode}"
        )

    for route in blueprint.routes:
        if route.next_hop:
            lines.append(f"/ip/route/add dst-address={route.prefix} gateway={route.next_hop}")
    return lines


def _render_fortinet(
    *,
    hostname: str,
    blueprint: NetworkBlueprint,
    device_plan: DeviceRolePlan | None,
) -> list[str]:
    del device_plan
    lines: list[str] = [
        "config system global",
        f"    set hostname {hostname}",
        "end",
        "config system interface",
    ]
    ip_by_vlan = {entry.vlan_id: entry for entry in blueprint.ip_plans if entry.vlan_id is not None}

    for vlan in blueprint.vlans:
        ip_entry = ip_by_vlan.get(vlan.vlan_id)
        lines.append(f"    edit vlan{vlan.vlan_id}_{vlan.name.lower()}")
        lines.append('        set vdom "root"')
        lines.append("        set type vlan")
        lines.append("        set interface port2")
        lines.append(f"        set vlanid {vlan.vlan_id}")
        if ip_entry is not None:
            lines.append(f"        set ip {ip_entry.gateway_ip} {ip_entry.netmask}")
        lines.append("    next")
    lines.append("end")

    if blueprint.routes:
        lines.append("config router static")
        for idx, route in enumerate(blueprint.routes, start=1):
            if route.next_hop:
                lines.append(f"    edit {idx}")
                lines.append(f"        set dst {route.prefix}")
                lines.append(f"        set gateway {route.next_hop}")
                lines.append("    next")
        lines.append("end")

    if blueprint.policies:
        lines.append("config firewall policy")
        for idx, pol in enumerate(blueprint.policies, start=1):
            action_val = "accept" if pol.action == "allow" else "deny"
            svc_val = "ALL" if pol.service.strip().lower() == "any" else pol.service.strip().upper()
            lines.append(f"    edit {idx}")
            lines.append(f"        set name {pol.name}")
            lines.append('        set srcintf "any"')
            lines.append('        set dstintf "any"')
            lines.append(f'        set srcaddr "{pol.source}"')
            lines.append(f'        set dstaddr "{pol.destination}"')
            lines.append(f"        set action {action_val}")
            lines.append('        set schedule "always"')
            lines.append(f'        set service "{svc_val}"')
            lines.append("    next")
        lines.append("end")

    return lines
