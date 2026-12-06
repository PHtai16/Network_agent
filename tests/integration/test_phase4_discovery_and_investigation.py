"""Phase 4 integration tests: Multi-hop Discovery, Adaptive Investigation, Inventory, and API."""

from __future__ import annotations

from fastapi.testclient import TestClient
from pydantic import SecretStr

from apps.api.main import create_app
from configs.settings import NEASettings
from core.application_services import CreateProjectRequest
from core.application_services.container import AppContainer
from core.exceptions import AuthenticationError, ConnectionError
from network.discovery.engine import (
    CredentialProfileRef,
    DiscoveryRequest,
    DiscoverySeed,
)
from network.inventory.service import DiscoveryState
from network.investigation.engine import (
    HypothesisStatus,
    InvestigationProbeResult,
    InvestigationRequest,
)
from security.credentials.vault import CredentialStoreRequest, InMemoryCredentialBackend
from transports.base import ConnectionConfig, RetryPolicy, TransportType
from transports.ssh.connector import SshTransport


class MockTopologySshBackend:
    """In-memory SSH backend keyed by host IP for multi-hop discovery simulation."""

    def __init__(
        self,
        host_map: dict[str, dict[str, str]],
        *,
        valid_secret: str,
        auth_fail_hosts: set[str] | None = None,
        unreachable_hosts: set[str] | None = None,
        attempts_counter: dict[str, int] | None = None,
    ) -> None:
        self._host_map = host_map
        self._valid_secret = valid_secret
        self._auth_fail_hosts = auth_fail_hosts or set()
        self._unreachable_hosts = unreachable_hosts or set()
        self._attempts = attempts_counter if attempts_counter is not None else {}
        self._active_host = ""
        self._connected = False

    def connect(
        self,
        *,
        host: str,
        port: int,
        username: str,
        secret: str | None,
        enable_secret: str | None,
        device_type: str,
        timeout_seconds: float,
    ) -> None:
        del port, username, enable_secret, device_type, timeout_seconds
        self._attempts[host] = self._attempts.get(host, 0) + 1
        if host in self._unreachable_hosts:
            raise ConnectionError(f"Connection timed out to {host}")
        if host in self._auth_fail_hosts or secret != self._valid_secret:
            raise AuthenticationError(f"Rejected auth on {host}")
        self._active_host = host
        self._connected = True

    def disconnect(self) -> None:
        self._connected = False

    def is_connected(self) -> bool:
        return self._connected

    def send_command(self, command: str, *, timeout_seconds: float) -> str:
        del timeout_seconds
        return self._host_map.get(self._active_host, {}).get(command, "")

    def send_config_set(self, commands: list[str], *, timeout_seconds: float) -> str:
        del commands, timeout_seconds
        return "ok"


def test_multihop_discovery_enforces_7_controls_and_3_states(
    tmp_runtime_settings: NEASettings,
) -> None:
    container = AppContainer(
        tmp_runtime_settings,
        credential_backend=InMemoryCredentialBackend(),
    )
    container.startup()
    try:
        project = container.project_service.create_project(
            CreateProjectRequest(name="Phase4 Discovery Lab", environment="lab")
        )
        container.vault_service.store_credential(
            CredentialStoreRequest(
                vault_key="prof-bad",
                scope="discovery",
                secret_value=SecretStr("WrongPass"),
                username_hint="netops",
            )
        )
        container.vault_service.store_credential(
            CredentialStoreRequest(
                vault_key="prof-good",
                scope="discovery",
                secret_value=SecretStr("LabSecret!1"),
                username_hint="netops",
            )
        )

        host_responses: dict[str, dict[str, str]] = {
            "10.40.0.1": {
                "show version": (
                    "Cisco IOS XE Software, Version 17.9.4a\n"
                    "CORE-SW1 uptime is 4 days, 1 hour, 5 minutes\n"
                    "Processor board ID SN-CORE-01\nModel Number: C9300-48P\n"
                ),
                "show ip interface brief": "Vlan10 10.40.0.1 YES NVRAM up up\n",
                "show vlan brief": "10 MGMT active Gi1/0/1\n20 CAM active Gi1/0/2\n",
                "show cdp neighbors detail": (
                    "-------------------------\n"
                    "Device ID: DIST-SW1\nIP address: 10.40.0.2\nPlatform: cisco C9200,\n"
                    "Interface: Gi1/0/48, Port ID (outgoing port): Gi1/0/24\n"
                    "-------------------------\n"
                    "Device ID: UNMANAGED-AP\nPlatform: Generic AP,\n"
                    "Interface: Gi1/0/5, Port ID (outgoing port): eth0\n"
                    "-------------------------\n"
                    "Device ID: EXT-ISP-GW\nIP address: 192.0.2.50\nPlatform: cisco ISR4331,\n"
                    "Interface: Gi1/0/47, Port ID (outgoing port): Gi0/0/0\n"
                ),
                "show lldp neighbors detail": "",
            },
            "10.40.0.2": {
                "show version": (
                    "Cisco IOS XE Software, Version 17.6.5\n"
                    "DIST-SW1 uptime is 2 days, 2 hours, 0 minutes\n"
                    "Processor board ID SN-DIST-02\nModel Number: C9200-24P\n"
                ),
                "show ip interface brief": "Vlan10 10.40.0.2 YES NVRAM up up\n",
                "show vlan brief": "10 MGMT active Gi1/0/1\n",
                "show cdp neighbors detail": (
                    "-------------------------\n"
                    "Device ID: CORE-SW1\nIP address: 10.40.0.1\nPlatform: cisco C9300,\n"
                    "Interface: Gi1/0/24, Port ID (outgoing port): Gi1/0/48\n"
                    "-------------------------\n"
                    "Device ID: AUTH-LOCKED-SW\nIP address: 10.40.0.99\nPlatform: cisco C2960,\n"
                    "Interface: Gi1/0/2, Port ID (outgoing port): Gi0/1\n"
                ),
                "show lldp neighbors detail": "",
            },
        }
        attempts: dict[str, int] = {}

        def _transport_factory(cfg: ConnectionConfig) -> SshTransport:
            backend = MockTopologySshBackend(
                host_responses,
                valid_secret="LabSecret!1",
                auth_fail_hosts={"10.40.0.99"},
                attempts_counter=attempts,
            )
            cfg_copy = cfg.model_copy(
                update={"retry_policy": RetryPolicy(max_attempts=1, initial_delay_seconds=0.0)}
            )
            return SshTransport(cfg_copy, backend=backend, sleep_fn=lambda _: None)

        report = container.discovery_engine.run_discovery(
            DiscoveryRequest(
                project_id=project.id,
                seeds=[
                    DiscoverySeed(
                        hostname="CORE-SW1",
                        transport_type=TransportType.SSH,
                        host="10.40.0.1",
                    )
                ],
                max_depth=2,
                network_scope_cidrs=["10.40.0.0/24"],
                connection_budget=10,
                credential_profiles=[
                    CredentialProfileRef(
                        profile_id="p1", username="netops", credential_vault_key="prof-bad"
                    ),
                    CredentialProfileRef(
                        profile_id="p2", username="netops", credential_vault_key="prof-good"
                    ),
                ],
            ),
            transport_factory=_transport_factory,
        )

        by_host = {d.hostname: d for d in report.devices}
        # Authenticated Cisco neighbors + cyclic edge back to CORE-SW1 cleanly deduped
        assert by_host["CORE-SW1"].discovery_state == DiscoveryState.AUTHENTICATED
        assert by_host["DIST-SW1"].discovery_state == DiscoveryState.AUTHENTICATED
        assert attempts["10.40.0.1"] == 2  # once bad profile, once good profile, not re-probed

        # P04.05: neighbor without IP stays Discovered with explicit user action prompt
        assert by_host["UNMANAGED-AP"].discovery_state == DiscoveryState.DISCOVERED
        assert by_host["UNMANAGED-AP"].user_action_required is not None

        # Reachable but all profiles auth-failed -> Reachable (not Authenticated)
        assert by_host["AUTH-LOCKED-SW"].discovery_state == DiscoveryState.REACHABLE
        assert "10.40.0.99" in report.auth_locked_targets

        # Out-of-scope IP 192.0.2.50 was NEVER probed by transport
        assert "192.0.2.50" in report.out_of_scope_targets
        assert "192.0.2.50" not in attempts

        # Topology edges & nodes persisted cleanly in SQLite
        nodes = container.inventory_service.list_topology_nodes(project.id)
        edges = container.inventory_service.list_topology_edges(project.id)
        assert len(nodes) >= 4
        assert len(edges) >= 3
        assert len(report.evidence) >= 3
    finally:
        container.shutdown()


def test_adaptive_investigation_branches_prunes_and_persists(
    tmp_runtime_settings: NEASettings,
) -> None:
    container = AppContainer(
        tmp_runtime_settings,
        credential_backend=InMemoryCredentialBackend(),
    )
    container.startup()
    try:
        project = container.project_service.create_project(
            CreateProjectRequest(name="Phase4 Investigation Lab", environment="lab")
        )
        p2 = container.project_service.create_project(
            CreateProjectRequest(name="Other Isolated Project", environment="lab")
        )

        def _probe_runner(
            probe_id: str,
            request: InvestigationRequest,
        ) -> InvestigationProbeResult:
            del request
            if probe_id == "l1_l2_access_link":
                return InvestigationProbeResult(
                    probe_id=probe_id,
                    healthy=True,
                    evidence="Access interface Gi1/0/10 up/up, 0 CRC errors.",
                )
            if probe_id == "dhcp_arp_gateway":
                return InvestigationProbeResult(
                    probe_id=probe_id,
                    healthy=True,
                    evidence="Gateway 10.40.10.1 ARP resolved via MAC 00:11:22:33:44:55.",
                )
            if probe_id == "l3_routing_default_route":
                return InvestigationProbeResult(
                    probe_id=probe_id,
                    healthy=False,
                    evidence="0.0.0.0/0 default route absent while PPPoE interface down.",
                )
            if probe_id == "wan_pppoe_session":
                return InvestigationProbeResult(
                    probe_id=probe_id,
                    healthy=False,
                    root_cause_confirmed=True,
                    confirmed_cause_title="PPPoE WAN authentication failed (CHAP timeout)",
                    evidence="pppoe-out1 status: terminating - CHAP authentication failure.",
                )
            return InvestigationProbeResult(
                probe_id=probe_id,
                healthy=True,
                evidence="Unreachable branch",
            )

        report = container.investigation_engine.run_investigation(
            InvestigationRequest(
                project_id=project.id,
                symptom="Mat ket noi Internet tang 3",
                max_steps=8,
            ),
            probe_runner=_probe_runner,
        )

        assert report.stopped_reason == "root_cause_confirmed"
        assert "vlan_trunk_verification" not in report.executed_probes
        assert len(report.verified_root_causes) == 1
        assert report.verified_root_causes[0].status == HypothesisStatus.CONFIRMED
        assert len(report.eliminated_hypotheses) >= 2

        # Cap guard check
        capped = container.investigation_engine.run_investigation(
            InvestigationRequest(
                project_id=project.id,
                symptom="Unknown intermittent drop",
                max_steps=1,
            ),
            probe_runner=_probe_runner,
        )
        assert capped.stopped_reason == "max_steps_reached"
        assert len(capped.unverified_hypotheses) >= 1

        # API surface + project isolation check
        with TestClient(create_app(container=container)) as client:
            com_resp = client.get("/api/v1/discovery/serial-ports")
            assert com_resp.status_code == 200
            cap_resp = client.get("/api/v1/drivers/capabilities")
            assert cap_resp.status_code == 200
            assert len(cap_resp.json()) >= 8

            add_dev = client.post(
                f"/api/v1/projects/{project.id}/devices",
                json={"hostname": "GW-EDGE", "vendor": "mikrotik", "management_ip": "10.40.0.254"},
            )
            assert add_dev.status_code == 201
            assert len(client.get(f"/api/v1/projects/{project.id}/devices").json()) == 1
            assert client.get(f"/api/v1/projects/{p2.id}/devices").json() == []
            assert client.get(f"/api/v1/projects/{project.id}/sessions").status_code == 200
            hyps = client.get(f"/api/v1/projects/{project.id}/hypotheses").json()
            assert len(hyps) >= 4
            assert client.get(f"/api/v1/projects/{p2.id}/hypotheses").json() == []
    finally:
        container.shutdown()
