"""Multi-hop Discovery Engine with 3 strict states and 7 mandatory safety controls."""

from __future__ import annotations

import ipaddress
import logging
from collections import deque
from collections.abc import Callable
from datetime import UTC, datetime

from pydantic import BaseModel, Field

from core.exceptions import AuthenticationError, ConnectionError, TimeoutError
from drivers.base.models import DiscoveredNeighbor
from drivers.base.registry import DriverRegistry, identify_vendor_from_output
from network.inventory.service import (
    DeviceDTO,
    DeviceRegistrationRequest,
    DiscoveryState,
    InventoryService,
)
from transports.base import ConnectionConfig, DeviceTransport, TransportType
from transports.session_manager.manager import ConnectionSessionManager

logger = logging.getLogger(__name__)


class CredentialProfileRef(BaseModel):
    """Reference to an ordered credential profile without storing raw secrets."""

    profile_id: str
    username: str
    credential_vault_key: str
    enable_vault_key: str | None = None


class DiscoverySeed(BaseModel):
    """Initial entry point for multi-hop discovery."""

    hostname: str | None = None
    transport_type: TransportType = TransportType.SSH
    host: str | None = None
    port: int | None = None
    serial_port: str | None = None
    baud_rate: int = 9600
    vendor_hint: str | None = None


class DiscoveryRequest(BaseModel):
    """Validated Multi-hop Discovery job configuration enforcing 7 controls."""

    project_id: str
    seeds: list[DiscoverySeed] = Field(min_length=1)
    max_depth: int = Field(default=3, ge=0, le=10)
    network_scope_cidrs: list[str] = Field(default_factory=list)
    connection_budget: int = Field(default=32, ge=1, le=500)
    credential_profiles: list[CredentialProfileRef] = Field(default_factory=list)


class DiscoveryEvidence(BaseModel):
    """Provenance record showing how a device or neighbor link was discovered."""

    source_hostname: str
    local_interface: str
    target_hostname: str
    remote_interface: str | None = None
    protocol: str
    depth: int
    recorded_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


class DiscoveredDeviceSummary(BaseModel):
    """Per-device outcome produced by MultiHopDiscoveryEngine."""

    device_id: str
    hostname: str
    management_ip: str | None = None
    vendor: str = "unknown"
    discovery_state: DiscoveryState
    depth: int
    user_action_required: str | None = None


class DiscoveryReport(BaseModel):
    """Complete Multi-hop Discovery summary including control metrics and evidence."""

    project_id: str
    connections_attempted: int
    budget_remaining: int
    devices: list[DiscoveredDeviceSummary] = Field(default_factory=list)
    evidence: list[DiscoveryEvidence] = Field(default_factory=list)
    out_of_scope_targets: list[str] = Field(default_factory=list)
    auth_locked_targets: list[str] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)


TransportFactory = Callable[[ConnectionConfig], DeviceTransport]


class _QueueItem(BaseModel):
    seed: DiscoverySeed
    depth: int
    parent_device_id: str | None = None
    parent_hostname: str | None = None
    neighbor_record: DiscoveredNeighbor | None = None


class MultiHopDiscoveryEngine:
    """BFS multi-hop topology discovery respecting depth, scope, budget, and dedup."""

    def __init__(
        self,
        *,
        inventory_service: InventoryService,
        session_manager: ConnectionSessionManager,
        driver_registry: DriverRegistry,
    ) -> None:
        self._inventory = inventory_service
        self._sessions = session_manager
        self._drivers = driver_registry

    def run_discovery(
        self,
        request: DiscoveryRequest,
        *,
        transport_factory: TransportFactory | None = None,
    ) -> DiscoveryReport:
        """Execute bounded multi-hop discovery and persist all discovered inventory."""
        networks = [
            ipaddress.ip_network(cidr, strict=False) for cidr in request.network_scope_cidrs
        ]
        queue: deque[_QueueItem] = deque(
            _QueueItem(seed=seed, depth=0) for seed in request.seeds
        )
        visited_keys: set[str] = set()
        auth_failed_profiles: dict[str, set[str]] = {}
        evidence_records: list[DiscoveryEvidence] = []
        summaries: dict[str, DiscoveredDeviceSummary] = {}
        out_of_scope_targets: list[str] = []
        auth_locked_targets: list[str] = []
        warnings: list[str] = []
        connections_used = 0

        while queue:
            item = queue.popleft()
            dedup_key = self._dedup_key(item.seed)
            if dedup_key in visited_keys:
                continue

            # Control 4: Network Scope enforcement before probing IP targets
            if item.seed.host and networks and not self._ip_in_scope(item.seed.host, networks):
                out_of_scope_targets.append(item.seed.host)
                visited_keys.add(dedup_key)
                if item.seed.hostname:
                    dto = self._inventory.register_or_update_device(
                        request.project_id,
                        DeviceRegistrationRequest(
                            hostname=item.seed.hostname,
                            management_ip=item.seed.host,
                            discovery_state=DiscoveryState.DISCOVERED,
                            confidence_score=0.5,
                        ),
                    )
                    self._link_if_child(
                        request.project_id, item, dto.id, item.depth, evidence_records
                    )
                    summaries[dto.id] = DiscoveredDeviceSummary(
                        device_id=dto.id,
                        hostname=dto.hostname,
                        management_ip=dto.management_ip,
                        vendor=dto.vendor,
                        discovery_state=dto.discovery_state,
                        depth=item.depth,
                        user_action_required=(
                            f"Target IP {item.seed.host} is outside configured Network Scope."
                        ),
                    )
                continue

            # Control: P04.05 safe handling when IP/serial access method is missing
            if item.seed.transport_type != TransportType.SERIAL and not item.seed.host:
                visited_keys.add(dedup_key)
                dto = self._inventory.register_or_update_device(
                    request.project_id,
                    DeviceRegistrationRequest(
                        hostname=item.seed.hostname or "unknown-neighbor",
                        discovery_state=DiscoveryState.DISCOVERED,
                        confidence_score=0.6,
                    ),
                )
                self._link_if_child(
                    request.project_id, item, dto.id, item.depth, evidence_records
                )
                summaries[dto.id] = DiscoveredDeviceSummary(
                    device_id=dto.id,
                    hostname=dto.hostname,
                    management_ip=None,
                    vendor=dto.vendor,
                    discovery_state=DiscoveryState.DISCOVERED,
                    depth=item.depth,
                    user_action_required=(
                        "Neighbor discovered via CDP/LLDP without management IP; "
                        "manual access information required."
                    ),
                )
                continue

            # Control 5: Connection Budget enforcement
            if connections_used >= request.connection_budget:
                warnings.append(
                    f"Connection budget exhausted ({request.connection_budget}); "
                    f"left {item.seed.hostname or item.seed.host} unprobed."
                )
                visited_keys.add(dedup_key)
                dto = self._inventory.register_or_update_device(
                    request.project_id,
                    DeviceRegistrationRequest(
                        hostname=item.seed.hostname or item.seed.host or "budget-deferred",
                        management_ip=item.seed.host,
                        discovery_state=DiscoveryState.DISCOVERED,
                        confidence_score=0.4,
                    ),
                )
                summaries[dto.id] = DiscoveredDeviceSummary(
                    device_id=dto.id,
                    hostname=dto.hostname,
                    management_ip=dto.management_ip,
                    vendor=dto.vendor,
                    discovery_state=DiscoveryState.DISCOVERED,
                    depth=item.depth,
                    user_action_required="Deferred because Connection Budget reached.",
                )
                continue

            visited_keys.add(dedup_key)
            connections_used += 1

            # Attempt connection across credential profiles with anti-lockout tracking
            probe_outcome = self._probe_seed(
                project_id=request.project_id,
                seed=item.seed,
                profiles=request.credential_profiles,
                failed_profiles=auth_failed_profiles,
                transport_factory=transport_factory,
            )
            dto = probe_outcome.device_dto
            if dto.serial_number:
                visited_keys.add(f"serial:{dto.serial_number.lower()}")
            if dto.management_ip:
                visited_keys.add(f"ip:{dto.management_ip}")
            visited_keys.add(f"host:{dto.hostname.lower()}")

            self._link_if_child(request.project_id, item, dto.id, item.depth, evidence_records)

            if probe_outcome.auth_exhausted:
                auth_locked_targets.append(dto.management_ip or dto.hostname)

            summaries[dto.id] = DiscoveredDeviceSummary(
                device_id=dto.id,
                hostname=dto.hostname,
                management_ip=dto.management_ip,
                vendor=dto.vendor,
                discovery_state=dto.discovery_state,
                depth=item.depth,
                user_action_required=probe_outcome.user_action_required,
            )

            # Control 2: Depth Limit enforcement before queuing neighbors
            if item.depth < request.max_depth:
                for neighbor in probe_outcome.neighbors:
                    next_seed = DiscoverySeed(
                        hostname=neighbor.neighbor_hostname,
                        transport_type=TransportType.SSH,
                        host=neighbor.neighbor_ip,
                        vendor_hint=self._infer_vendor_from_platform(neighbor.platform),
                    )
                    if self._dedup_key(next_seed) in visited_keys:
                        # Record topology link even when target device was already visited (cycle!)
                        existing_match = self._find_summary_by_neighbor(
                            summaries, neighbor.neighbor_hostname, neighbor.neighbor_ip
                        )
                        if existing_match is not None and existing_match.device_id != dto.id:
                            self._inventory.record_discovered_link(
                                project_id=request.project_id,
                                source_device_id=dto.id,
                                target_device_id=existing_match.device_id,
                                source_interface=neighbor.local_interface,
                                target_interface=neighbor.neighbor_interface or "unknown",
                                verification_method=neighbor.protocol,
                                evidence={
                                    "source_hostname": dto.hostname,
                                    "evidence_source": neighbor.evidence_source,
                                    "depth": item.depth,
                                },
                            )
                            evidence_records.append(
                                DiscoveryEvidence(
                                    source_hostname=dto.hostname,
                                    local_interface=neighbor.local_interface,
                                    target_hostname=neighbor.neighbor_hostname,
                                    remote_interface=neighbor.neighbor_interface,
                                    protocol=neighbor.protocol,
                                    depth=item.depth + 1,
                                )
                            )
                        continue
                    queue.append(
                        _QueueItem(
                            seed=next_seed,
                            depth=item.depth + 1,
                            parent_device_id=dto.id,
                            parent_hostname=dto.hostname,
                            neighbor_record=neighbor,
                        )
                    )

        return DiscoveryReport(
            project_id=request.project_id,
            connections_attempted=connections_used,
            budget_remaining=max(request.connection_budget - connections_used, 0),
            devices=list(summaries.values()),
            evidence=evidence_records,
            out_of_scope_targets=out_of_scope_targets,
            auth_locked_targets=auth_locked_targets,
            warnings=warnings,
        )

    def _probe_seed(
        self,
        *,
        project_id: str,
        seed: DiscoverySeed,
        profiles: list[CredentialProfileRef],
        failed_profiles: dict[str, set[str]],
        transport_factory: TransportFactory | None,
    ) -> _ProbeOutcome:
        target_id_key = seed.host or seed.serial_port or seed.hostname or "unknown"
        already_failed = failed_profiles.setdefault(target_id_key, set())
        candidate_profiles: list[CredentialProfileRef | None] = (
            [p for p in profiles if p.profile_id not in already_failed]
            if profiles
            else [None]
        )

        # Register provisional record before session open so DeviceSessionModel FK exists cleanly
        provisional = self._inventory.register_or_update_device(
            project_id,
            DeviceRegistrationRequest(
                hostname=seed.hostname or seed.host or seed.serial_port or "seed-device",
                vendor=seed.vendor_hint or "unknown",
                management_ip=seed.host,
                discovery_state=DiscoveryState.DISCOVERED,
                confidence_score=0.3,
            ),
        )

        reachable = False
        auth_exhausted = False
        last_error: str | None = None

        for profile in candidate_profiles:
            cfg = ConnectionConfig(
                transport_type=seed.transport_type,
                host=seed.host,
                port=seed.port,
                serial_port=seed.serial_port,
                baud_rate=seed.baud_rate,
                username=profile.username if profile else None,
                credential_id=profile.credential_vault_key if profile else None,
            )
            transport = transport_factory(cfg) if transport_factory else None
            session_id: str | None = None
            try:
                session_info = self._sessions.open_session(
                    device_id=provisional.id,
                    project_id=project_id,
                    config=cfg,
                    transport=transport,
                )
                session_id = session_info.session_id
                reachable = True
                vendor = self._detect_vendor(session_id, seed.vendor_hint)
                if not self._drivers.has_driver(vendor):
                    dto = self._inventory.register_or_update_device(
                        project_id,
                        DeviceRegistrationRequest(
                            hostname=seed.hostname or seed.host or "device",
                            vendor=vendor,
                            management_ip=seed.host,
                            discovery_state=DiscoveryState.AUTHENTICATED,
                            confidence_score=0.75,
                            credential_vault_key=(
                                profile.credential_vault_key if profile else None
                            ),
                        ),
                    )
                    return _ProbeOutcome(
                        device_dto=dto,
                        neighbors=[],
                        user_action_required=(
                            f"Authenticated device '{vendor}' has no Wave 1 driver implemented yet."
                        ),
                    )

                driver = self._drivers.get_driver(vendor, session_manager=self._sessions)
                facts = driver.collect_facts(session_id)
                interfaces = driver.discover_interfaces(session_id)
                vlans = driver.discover_vlans(session_id)
                neighbors = driver.discover_neighbors(session_id)
                dto = self._inventory.register_or_update_device(
                    project_id,
                    DeviceRegistrationRequest(
                        hostname=facts.hostname,
                        vendor=facts.vendor,
                        model=facts.model,
                        os_version=facts.os_version,
                        management_ip=facts.management_ip or seed.host,
                        discovery_state=DiscoveryState.AUTHENTICATED,
                        confidence_score=0.95,
                        credential_vault_key=(profile.credential_vault_key if profile else None),
                        serial_number=facts.serial_number,
                    ),
                    facts=facts,
                    interfaces=interfaces,
                    vlans=vlans,
                )
                return _ProbeOutcome(device_dto=dto, neighbors=neighbors)
            except AuthenticationError as exc:
                reachable = True
                last_error = str(exc)
                if profile is not None:
                    already_failed.add(profile.profile_id)
                auth_exhausted = True
                logger.warning("Auth rejected on %s (anti-lockout skip): %s", target_id_key, exc)
            except (ConnectionError, TimeoutError, OSError) as exc:
                last_error = str(exc)
                logger.info("Target %s unreachable: %s", target_id_key, exc)
                break
            finally:
                if session_id is not None:
                    self._sessions.close_session(session_id)

        state = DiscoveryState.REACHABLE if reachable else DiscoveryState.DISCOVERED
        updated = self._inventory.register_or_update_device(
            project_id,
            DeviceRegistrationRequest(
                hostname=provisional.hostname,
                vendor=seed.vendor_hint or "unknown",
                management_ip=seed.host,
                discovery_state=state,
                confidence_score=0.5 if reachable else 0.3,
            ),
        )
        action_msg = (
            "Device reachable on network but credentials rejected/missing; "
            "please supply valid Credential Vault profile."
            if reachable
            else f"Device unreachable ({last_error or 'connection failed'}); manual check needed."
        )
        return _ProbeOutcome(
            device_dto=updated,
            neighbors=[],
            auth_exhausted=auth_exhausted,
            user_action_required=action_msg,
        )

    def _detect_vendor(self, session_id: str, vendor_hint: str | None) -> str:
        if vendor_hint and self._drivers.has_driver(vendor_hint):
            return vendor_hint.lower()
        for probe_cmd in ("show version", "/system/resource/print", "get system status"):
            try:
                res = self._sessions.execute(session_id, probe_cmd)
                ident = identify_vendor_from_output(res.output)
                if ident.vendor != "unknown" and ident.confidence >= 0.7:
                    return ident.vendor
            except Exception as exc:
                logger.debug("Vendor probe '%s' failed: %s", probe_cmd, exc)
                continue
        return vendor_hint.lower() if vendor_hint else "unknown"

    def _link_if_child(
        self,
        project_id: str,
        item: _QueueItem,
        target_device_id: str,
        depth: int,
        evidence_records: list[DiscoveryEvidence],
    ) -> None:
        if item.parent_device_id is None or item.neighbor_record is None:
            return
        nbr = item.neighbor_record
        self._inventory.record_discovered_link(
            project_id=project_id,
            source_device_id=item.parent_device_id,
            target_device_id=target_device_id,
            source_interface=nbr.local_interface,
            target_interface=nbr.neighbor_interface or "unknown",
            verification_method=nbr.protocol,
            evidence={
                "source_hostname": item.parent_hostname or "",
                "evidence_source": nbr.evidence_source,
                "depth": depth,
            },
        )
        evidence_records.append(
            DiscoveryEvidence(
                source_hostname=item.parent_hostname or "",
                local_interface=nbr.local_interface,
                target_hostname=nbr.neighbor_hostname,
                remote_interface=nbr.neighbor_interface,
                protocol=nbr.protocol,
                depth=depth,
            )
        )

    @staticmethod
    def _dedup_key(seed: DiscoverySeed) -> str:
        if seed.host:
            return f"ip:{seed.host}"
        if seed.serial_port:
            return f"serial:{seed.serial_port.upper()}"
        return f"host:{(seed.hostname or 'unknown').lower()}"

    @staticmethod
    def _ip_in_scope(
        host: str,
        networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network],
    ) -> bool:
        try:
            addr = ipaddress.ip_address(host)
        except ValueError:
            return False
        return any(addr in net for net in networks)

    @staticmethod
    def _infer_vendor_from_platform(platform: str | None) -> str | None:
        if not platform:
            return None
        lower = platform.lower()
        for vendor in ("cisco", "mikrotik", "fortinet", "fortigate"):
            if vendor in lower:
                return "fortinet" if vendor == "fortigate" else vendor
        return None

    @staticmethod
    def _find_summary_by_neighbor(
        summaries: dict[str, DiscoveredDeviceSummary],
        hostname: str,
        ip: str | None,
    ) -> DiscoveredDeviceSummary | None:
        for summary in summaries.values():
            if ip and summary.management_ip == ip:
                return summary
            if summary.hostname.lower() == hostname.lower():
                return summary
        return None


class _ProbeOutcome:
    def __init__(
        self,
        *,
        device_dto: DeviceDTO,
        neighbors: list[DiscoveredNeighbor],
        auth_exhausted: bool = False,
        user_action_required: str | None = None,
    ) -> None:
        self.device_dto = device_dto
        self.neighbors = neighbors
        self.auth_exhausted = auth_exhausted
        self.user_action_required = user_action_required
