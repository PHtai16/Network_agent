"""Unit and security tests for redaction, structured logging, vault, and L0-L3 policy."""

from __future__ import annotations

import json

import pytest
from pydantic import SecretStr
from pydantic import ValidationError as PydanticValidationError

from configs.settings import NEASettings
from core.exceptions import NotFoundError
from core.logging import configure_logging, correlation_context
from core.policy.approval_levels import (
    ActionCategory,
    ApprovalLevel,
    EnvironmentMode,
    evaluate_action_policy,
)
from security.credentials.vault import (
    CredentialAuditEvent,
    CredentialStoreRequest,
    CredentialVaultService,
    InMemoryCredentialBackend,
)
from security.redaction.redactor import REDACTED_TOKEN, SecretRedactor, redact_mapping, redact_text


@pytest.mark.unit
@pytest.mark.security
def test_redactor_masks_vendor_cli_and_nested_secrets() -> None:
    """Redactor masks Cisco/MikroTik/FortiGate CLI passwords, keys, and nested dicts."""
    raw_config = "\n".join(
        [
            "enable secret 5 $1$abc$CiscoSecret123",
            "username netadmin privilege 15 secret AdminPass99",
            "snmp-server community PrivateCommRW RW",
            "ppp pap sent-username ispuser password 0 PppoeSecret77",
            'add name=pppoe-out1 user=isp01 password="MikroTikPass!2"',
            "set psksecret FortinetPsk44",
            "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig",
            "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQE...\n-----END RSA PRIVATE KEY-----",
        ]
    )

    masked = redact_text(raw_config)
    for leaked in (
        "CiscoSecret123",
        "AdminPass99",
        "PrivateCommRW",
        "PppoeSecret77",
        "MikroTikPass!2",
        "FortinetPsk44",
        "eyJhbGciOiJIUzI1NiJ9.payload.sig",
        "MIIEowIBAAKCAQE",
    ):
        assert leaked not in masked

    nested = {
        "device_id": "sw-01",
        "vault_key": "cred_sw_01",
        "username_hint": "netadmin",
        "ssh_password": "PlainPassword!",
        "nested": [{"api_key": "sk-live-secret-999", "note": "token=abc123xyz"}],
    }
    safe = redact_mapping(nested)
    assert safe["device_id"] == "sw-01"
    assert safe["vault_key"] == "cred_sw_01"
    assert safe["username_hint"] == "netadmin"
    assert safe["ssh_password"] == REDACTED_TOKEN
    assert safe["nested"][0]["api_key"] == REDACTED_TOKEN
    assert "abc123xyz" not in safe["nested"][0]["note"]


@pytest.mark.unit
@pytest.mark.security
def test_structured_logging_writes_json_with_correlation_and_redaction(
    tmp_runtime_settings: NEASettings,
) -> None:
    """Structured logger emits JSON with correlation ID and zero secret leakage."""
    redactor = SecretRedactor()
    redactor.register_secret("MyRawDeviceSecret#88")
    logger = configure_logging(
        tmp_runtime_settings,
        redactor=redactor,
        logger_name="nea.test.audit",
        log_filename="test_nea.log",
        enable_console=False,
    )

    with correlation_context("corr-abc-123"):
        logger.info(
            "Connected using MyRawDeviceSecret#88 and api_key=tok-987654",
            extra={"context": {"device_id": "core-sw-1", "password": "HiddenPassword!"}},
        )

    for handler in list(logger.handlers):
        handler.flush()
        handler.close()
        logger.removeHandler(handler)

    log_file = tmp_runtime_settings.logs_dir / "test_nea.log"
    content = log_file.read_text(encoding="utf-8")
    assert "MyRawDeviceSecret#88" not in content
    assert "tok-987654" not in content
    assert "HiddenPassword!" not in content

    record = json.loads(content.strip())
    assert record["level"] == "INFO"
    assert record["correlation_id"] == "corr-abc-123"
    assert record["context"]["device_id"] == "core-sw-1"
    assert record["context"]["password"] == REDACTED_TOKEN


@pytest.mark.unit
@pytest.mark.security
def test_credential_vault_lifecycle_and_safe_audit() -> None:
    """Vault stores, retrieves, registers redaction, and revokes without exposing secrets."""
    events: list[CredentialAuditEvent] = []
    redactor = SecretRedactor()
    vault = CredentialVaultService(
        service_name="nea-unit-vault",
        backend=InMemoryCredentialBackend(),
        redactor=redactor,
        audit_callback=events.append,
    )

    ref = vault.store_credential(
        CredentialStoreRequest(
            vault_key="rtr_wan_pppoe",
            scope="pppoe",
            secret_value=SecretStr("IspSecret#2026"),
            username_hint="ftth_user_01",
            project_id="proj-1",
            device_id="rtr-1",
        )
    )
    assert ref.vault_key == "rtr_wan_pppoe"
    assert vault.exists("rtr_wan_pppoe") is True
    assert vault.retrieve_secret("rtr_wan_pppoe") == "IspSecret#2026"
    assert "IspSecret#2026" not in redactor.redact_text("PPPoE fail IspSecret#2026")

    vault.revoke_credential("rtr_wan_pppoe")
    assert vault.exists("rtr_wan_pppoe") is False
    with pytest.raises(NotFoundError):
        vault.retrieve_secret("rtr_wan_pppoe")

    assert len(events) == 4
    assert [event.outcome for event in events] == ["success", "success", "success", "not_found"]
    for event in events:
        assert "IspSecret#2026" not in event.model_dump_json()


@pytest.mark.unit
def test_credential_store_request_rejects_bad_keys_and_empty_secrets() -> None:
    """Vault request rejects path traversal keys and blank secrets."""
    with pytest.raises(PydanticValidationError):
        CredentialStoreRequest(
            vault_key="../bad key",
            scope="ssh",
            secret_value=SecretStr("abc"),
        )
    with pytest.raises(PydanticValidationError):
        CredentialStoreRequest(
            vault_key="valid_key",
            scope="ssh",
            secret_value=SecretStr(""),
        )


@pytest.mark.unit
@pytest.mark.security
def test_policy_enforces_l0_to_l3_and_blocks_out_of_scope() -> None:
    """Policy engine maps every action category to strict L0-L3 approval rules."""
    out_of_scope = evaluate_action_policy(
        category=ActionCategory.READ_ONLY_DISCOVERY,
        environment=EnvironmentMode.LAB,
        has_project_scope=False,
    )
    assert out_of_scope.allowed is False
    assert out_of_scope.cannot_bypass is True

    l0 = evaluate_action_policy(
        category=ActionCategory.READ_ONLY_DISCOVERY,
        environment=EnvironmentMode.PRODUCTION,
        has_project_scope=True,
    )
    assert l0.allowed is True
    assert l0.required_level == ApprovalLevel.L0
    assert l0.requires_exact_diff is False

    l1 = evaluate_action_policy(
        category=ActionCategory.RECONCILIATION_SIGNOFF,
        environment=EnvironmentMode.PRODUCTION,
        has_project_scope=True,
    )
    assert l1.required_level == ApprovalLevel.L1

    l2 = evaluate_action_policy(
        category=ActionCategory.LOCAL_CONFIG_CHANGE,
        environment=EnvironmentMode.PRODUCTION,
        has_project_scope=True,
    )
    assert l2.required_level == ApprovalLevel.L2
    assert l2.requires_exact_diff is True
    assert l2.requires_pre_backup is True

    for high_impact in (
        ActionCategory.WAN_CHANGE,
        ActionCategory.ROUTING_CHANGE,
        ActionCategory.FIREWALL_CHANGE,
        ActionCategory.MANAGEMENT_ACCESS_CHANGE,
    ):
        decision = evaluate_action_policy(
            category=high_impact,
            environment=EnvironmentMode.LAB,
            has_project_scope=True,
        )
        assert decision.required_level == ApprovalLevel.L3
        assert decision.requires_exact_diff is True
        assert decision.requires_pre_backup is True
        assert decision.cannot_bypass is True
