"""Lightweight personal device metadata inventory stored in .runtime/devices.yaml."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from core.exceptions import NotFoundError, ValidationError
from transports.base import (
    ConnectionConfig,
    RetryPolicy,
    TransportType,
    default_baud_rate_for_vendor,
    default_ssh_port_for_vendor,
)


class FieldDeviceRecord(BaseModel):
    """Secret-free metadata describing a device managed by the engineer in the field."""

    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=64)
    host: str | None = None
    port: int = Field(default=22, ge=1, le=65535)
    com_port: str | None = None
    baudrate: int = Field(default=9600, ge=300, le=921600)
    vendor: str = Field(default="auto", min_length=2, max_length=32)
    os_family: str = ""
    role: str = "switch"
    floor: str = ""
    username: str = ""
    vault_key: str | None = None
    enable_vault_key: str | None = None
    jump_via: str | None = None
    management_vlan: int | None = Field(default=None, ge=1, le=4094)
    tags: list[str] = Field(default_factory=list)
    notes: str = ""
    allow_legacy_ssh: bool = False

    @model_validator(mode="before")
    @classmethod
    def _apply_vendor_defaults(cls, raw: Any) -> Any:
        if not isinstance(raw, dict):
            return raw
        data = dict(raw)
        vendor = str(data.get("vendor") or "auto")
        os_family = str(data.get("os_family") or "")
        if data.get("baudrate") is None:
            data["baudrate"] = default_baud_rate_for_vendor(vendor, os_family=os_family)
        if data.get("port") is None:
            data["port"] = default_ssh_port_for_vendor(vendor)
        return data

    @field_validator("name")
    @classmethod
    def _normalize_name(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned or any(ch.isspace() for ch in cleaned):
            raise ValueError("Device name must be non-empty without whitespace")
        return cleaned

    @field_validator("vendor")
    @classmethod
    def _normalize_vendor(cls, value: str) -> str:
        return value.strip().lower()


class _InventoryDocument(BaseModel):
    version: int = 1
    devices: list[FieldDeviceRecord] = Field(default_factory=list)


class FieldDeviceInventory:
    """YAML-backed personal inventory storing metadata cleanly separated from Vault secrets."""

    def __init__(self, inventory_path: Path) -> None:
        self._path = inventory_path

    @property
    def path(self) -> Path:
        """Return filesystem path of devices.yaml."""
        return self._path

    def list_devices(
        self,
        *,
        floor: str | None = None,
        vendor: str | None = None,
        role: str | None = None,
    ) -> list[FieldDeviceRecord]:
        """Return registered personal devices optionally filtered by floor, vendor, or role."""
        doc = self._load_doc()
        results = doc.devices
        if floor:
            f_low = floor.strip().lower()
            results = [d for d in results if d.floor.lower() == f_low]
        if vendor:
            v_low = vendor.strip().lower()
            results = [d for d in results if d.vendor.lower() == v_low]
        if role:
            r_low = role.strip().lower()
            results = [d for d in results if d.role.lower() == r_low]
        return sorted(results, key=lambda d: (d.floor, d.name.lower()))

    def get_device(self, name: str) -> FieldDeviceRecord:
        """Return one personal device record by exact or case-insensitive name."""
        target = name.strip().lower()
        for dev in self._load_doc().devices:
            if dev.name.lower() == target:
                return dev
        raise NotFoundError(f"Field device not found in inventory: {name}")

    def upsert_device(self, record: FieldDeviceRecord) -> FieldDeviceRecord:
        """Create or update one device entry atomically without storing credentials."""
        if not record.host and not record.com_port:
            raise ValidationError("FieldDeviceRecord requires at least 'host' or 'com_port'")
        doc = self._load_doc()
        replaced = False
        new_list: list[FieldDeviceRecord] = []
        for existing in doc.devices:
            if existing.name.lower() == record.name.lower():
                new_list.append(record)
                replaced = True
            else:
                new_list.append(existing)
        if not replaced:
            new_list.append(record)
        self._write_doc(_InventoryDocument(devices=new_list))
        return record

    def remove_device(self, name: str) -> bool:
        """Delete a device entry by name; returns True if removed."""
        doc = self._load_doc()
        filtered = [d for d in doc.devices if d.name.lower() != name.strip().lower()]
        if len(filtered) == len(doc.devices):
            return False
        self._write_doc(_InventoryDocument(devices=filtered))
        return True

    def to_connection_config(
        self,
        name: str,
        *,
        prefer_serial: bool = False,
        timeout_seconds: float = 12.0,
    ) -> ConnectionConfig:
        """Build a ConnectionConfig referencing Vault keys cleanly without secrets."""
        dev = self.get_device(name)
        use_serial = bool(prefer_serial and dev.com_port) or (
            dev.com_port is not None and not dev.host
        )
        if use_serial and dev.com_port:
            return ConnectionConfig(
                transport_type=TransportType.SERIAL,
                serial_port=dev.com_port,
                baud_rate=dev.baudrate,
                username=dev.username or None,
                credential_id=dev.vault_key,
                timeout_seconds=timeout_seconds,
                retry_policy=RetryPolicy(max_attempts=2, initial_delay_seconds=0.1),
                device_type_hint=dev.vendor,
            )
        if not dev.host:
            raise ValidationError(f"Device '{dev.name}' has no host configured for SSH")
        return ConnectionConfig(
            transport_type=TransportType.SSH,
            host=dev.host,
            port=dev.port,
            username=dev.username or "admin",
            credential_id=dev.vault_key,
            timeout_seconds=timeout_seconds,
            retry_policy=RetryPolicy(max_attempts=2, initial_delay_seconds=0.2),
            device_type_hint=dev.vendor,
            allow_legacy_ssh=dev.allow_legacy_ssh,
        )

    def _load_doc(self) -> _InventoryDocument:
        if not self._path.is_file():
            return _InventoryDocument()
        raw = yaml.safe_load(self._path.read_text(encoding="utf-8"))
        if raw is None:
            return _InventoryDocument()
        return _InventoryDocument.model_validate(raw)

    def _write_doc(self, doc: _InventoryDocument) -> None:
        self._path.parent.mkdir(parents=True, exist_ok=True)
        tmp_path = self._path.with_suffix(".yaml.tmp")
        payload = yaml.safe_dump(doc.model_dump(mode="json"), sort_keys=False, allow_unicode=True)
        tmp_path.write_text(payload, encoding="utf-8")
        tmp_path.replace(self._path)
