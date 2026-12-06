"""Integration tests for V2.3 engineer handbooks, INDEX.yaml, and FieldDocStore."""

from __future__ import annotations

import re
from pathlib import Path

from ai.knowledge import FieldDocStore, KnowledgeStatus
from configs.settings import NEASettings
from core.application_services.container import AppContainer
from security.credentials.vault import InMemoryCredentialBackend
from security.redaction.redactor import REDACTED_TOKEN, SecretRedactor

_FORBIDDEN_SAMPLE_SECRET_RE = re.compile(
    r"(?i)(StrongEnableP@ss|StrongUserP@ss|your_password|cisco123|admin123|YourStrongPreSharedKey)"
)


def test_nine_vendor_handbooks_index_safety_and_focused_search(tmp_path: Path) -> None:
    redactor = SecretRedactor()
    store = FieldDocStore(
        Path("references"),
        redactor=redactor,
        notes_dir=tmp_path / "notes",
    )
    entries = store.list_handbooks()
    assert len(entries) == 11

    by_id = {e.id: e for e in entries}
    assert set(by_id) == {
        "cisco-ios-xe",
        "cisco-nxos",
        "mikrotik-ros6-ros7",
        "fortinet-fortios7",
        "juniper-junos",
        "huawei-vrp",
        "aruba-cx-s",
        "ruijie-rgos",
        "tplink-omada-jetstream",
        "h3c-comware",
        "peplink-firmware8",
    }
    for wave2_id in (
        "juniper-junos",
        "huawei-vrp",
        "aruba-cx-s",
        "ruijie-rgos",
        "tplink-omada-jetstream",
        "h3c-comware",
        "peplink-firmware8",
    ):
        assert by_id[wave2_id].wave == 2
        assert by_id[wave2_id].driver_status == "NOT_IMPLEMENTED"

    for entry in entries:
        md_file = Path("references/vendors") / entry.file
        assert md_file.is_file()
        content = md_file.read_text(encoding="utf-8")
        assert "vertexaisearch.cloud.google.com" not in content
        assert not _FORBIDDEN_SAMPLE_SECRET_RE.search(content)

    # Focused section searches across key operational topics
    poe_hits = store.search(vendor="cisco", query="power inline camera", limit=3)
    assert any("power inline auto" in h.snippet for h in poe_hits)

    vpc_hits = store.search(vendor="cisco", query="vpc peer-keepalive", limit=3)
    assert any(h.handbook_id == "cisco-nxos" for h in vpc_hits)

    mt_hits = store.search(vendor="mikrotik", query="wireguard hairpin", limit=3)
    assert any("wireguard" in h.snippet.lower() for h in mt_hits)

    fg_hits = store.search(vendor="fortinet", query="ipsec sniffer", limit=3)
    assert any("phase1-interface" in h.snippet for h in fg_hits)

    rj_hits = store.search(vendor="ruijie", query="poe powersupply", limit=3)
    assert any("show poe powersupply" in h.snippet for h in rj_hits)

    h3c_hits = store.search(vendor="h3c", query="bridge-aggregation", limit=3)
    assert any("bridge-aggregation" in h.snippet for h in h3c_hits)

    pep_hits = store.search(vendor="peplink", query="8822 pepvpn", limit=3)
    assert any("8822" in h.snippet for h in pep_hits)


def test_save_field_note_sanitizes_secrets_and_indexes_experimental_kb(
    tmp_runtime_settings: NEASettings,
    tmp_path: Path,
) -> None:
    container = AppContainer(
        tmp_runtime_settings,
        credential_backend=InMemoryCredentialBackend(),
    )
    container.startup()
    try:
        leaked_pw = "UltraSecretField#2026"
        container.redactor.register_secret(leaked_pw)
        store = FieldDocStore(
            Path("references"),
            redactor=container.redactor,
            notes_dir=tmp_path / "my-notes",
        )
        saved = store.save_field_note(
            title="PoE Camera Err-Disabled on Floor 3",
            vendor="cisco",
            symptom=f"Port Gi1/0/8 down on 192.168.20.5 with enable secret {leaked_pw}",
            root_cause="Bad RJ45 pair caused PoE fault and bpduguard trip",
            fix_commands=["show interfaces status err-disabled", f"enable secret {leaked_pw}"],
            tags=["poe", "camera"],
            author="field-tech",
            knowledge_service=container.knowledge_service,
        )
        note_text = Path(saved.note_path).read_text(encoding="utf-8")
        assert leaked_pw not in note_text
        assert REDACTED_TOKEN in note_text
        assert saved.knowledge_item_id is not None

        item = container.knowledge_service.get_item(saved.knowledge_item_id)
        assert item.status == KnowledgeStatus.EXPERIMENTAL
        assert leaked_pw not in item.content
    finally:
        container.shutdown()
