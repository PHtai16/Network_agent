"""Offline Field CLI (`nea`) and optional Local Web UI launcher."""

from __future__ import annotations

import argparse
import getpass
import hashlib
import hmac
import importlib.metadata
import json
import os
import secrets
import sys
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any, Literal

import httpx
import uvicorn
from pydantic import SecretStr
from rich.console import Console
from rich.table import Table

from apps.api.main import create_app
from configs.settings import load_settings
from core.application_services.container import AppContainer
from core.exceptions import ApprovalRequiredError, NEAError
from network.field.service import OperatorConfirmationProof, format_approval_challenge_phrase
from network.inventory.field_inventory import FieldDeviceRecord
from security.credentials.vault import CredentialBackend, CredentialStoreRequest
from transports.base import (
    ConnectionConfig,
    DeviceTransport,
    TransportType,
    default_baud_rate_for_vendor,
)
from transports.serial.connector import detect_vendor_from_text

console = Console()


def _shared_runtime_parser() -> argparse.ArgumentParser:
    parent = argparse.ArgumentParser(add_help=False)
    parent.add_argument(
        "--runtime-dir",
        type=Path,
        default=argparse.SUPPRESS,
        help="Runtime directory holding nea.db, devices.yaml, backups, and triage reports",
    )
    return parent


def build_parser() -> argparse.ArgumentParser:
    """Create argument parser supporting both legacy flags and V2 offline field subcommands."""
    common = _shared_runtime_parser()
    parser = argparse.ArgumentParser(
        prog="nea",
        description="Network Engineer Agent (NEA V2) - Field CLI & Runtime Launcher",
    )
    parser.add_argument("--host", default=None, help="Bind address for Web GUI")
    parser.add_argument("--port", type=int, default=None, help="TCP port for Web GUI")
    parser.add_argument(
        "--runtime-dir",
        type=Path,
        default=None,
        help="Runtime directory holding nea.db, devices.yaml, logs, backups, and exports",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="Verify Alembic, database, transport libraries, handbooks, and exit",
    )
    parser.add_argument(
        "--seed-vendor-docs",
        action="store_true",
        help="Sequentially and idempotently ingest all 10 vendor CLI packs into KnowledgeDB",
    )
    parser.add_argument(
        "--vendor",
        action="append",
        default=None,
        help="Optional vendor filter when used with --seed-vendor-docs (repeatable)",
    )

    sub = parser.add_subparsers(dest="command", help="Offline Field CLI subcommands")

    # nea ports
    p_ports = sub.add_parser("ports", parents=[common], help="List Windows COM serial ports")
    p_ports.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output")

    # nea devices
    p_dev = sub.add_parser(
        "devices",
        parents=[common],
        help="Manage personal device inventory (.runtime/devices.yaml) and Vault passwords",
    )
    dev_sub = p_dev.add_subparsers(dest="devices_action", required=True)

    p_dev_list = dev_sub.add_parser("list", parents=[common], help="List registered devices")
    p_dev_list.add_argument("--floor", default=None)
    p_dev_list.add_argument("--vendor", default=None)
    p_dev_list.add_argument("--role", default=None)
    p_dev_list.add_argument("--json", action="store_true", dest="as_json")

    p_dev_add = dev_sub.add_parser("add", parents=[common], help="Add or update device metadata")
    p_dev_add.add_argument("--name", required=True)
    p_dev_add.add_argument("--vendor", required=True)
    p_dev_add.add_argument("--host", default=None, dest="device_host")
    p_dev_add.add_argument("--port", type=int, default=None, dest="device_port")
    p_dev_add.add_argument("--com-port", default=None)
    p_dev_add.add_argument("--baudrate", type=int, default=None)
    p_dev_add.add_argument("--legacy-ssh", action="store_true", dest="allow_legacy_ssh")
    p_dev_add.add_argument("--username", default="")
    p_dev_add.add_argument("--role", default="switch")
    p_dev_add.add_argument("--floor", default="")
    p_dev_add.add_argument("--vault-key", default=None)
    p_dev_add.add_argument("--enable-vault-key", default=None)
    p_dev_add.add_argument("--jump-via", default=None)
    p_dev_add.add_argument("--mgmt-vlan", type=int, default=None)

    p_dev_pw = dev_sub.add_parser(
        "set-password",
        parents=[common],
        help="Store SSH/enable password cleanly in Windows Credential Vault",
    )
    p_dev_pw.add_argument("--name", required=True, help="Device name from inventory")
    p_dev_pw.add_argument("--enable", action="store_true", help="Store enable secret instead")
    p_dev_pw.add_argument(
        "--password-stdin",
        action="store_true",
        help="Read password line from stdin instead of interactive prompt",
    )

    # nea triage
    p_triage = sub.add_parser(
        "triage",
        parents=[common],
        help="Run read-only L1-L4 diagnostics over COM or SSH and save redacted Markdown",
    )
    t_grp = p_triage.add_mutually_exclusive_group(required=True)
    t_grp.add_argument("--com", dest="com_port", help="Serial COM port (e.g. COM3)")
    t_grp.add_argument("--device", dest="device_name", help="Registered device name")
    p_triage.add_argument("--vendor", default="auto")
    p_triage.add_argument("--baudrate", type=int, default=None)
    p_triage.add_argument("--ollama-model", default=None, help="Optional local Ollama model name")
    p_triage.add_argument("--ollama-url", default="http://127.0.0.1:11434")
    p_triage.add_argument("--json", action="store_true", dest="as_json")

    # nea backup
    p_bkp = sub.add_parser(
        "backup",
        parents=[common],
        help="Capture running-config backup(s) with SHA-256 and optional diff against latest",
    )
    b_grp = p_bkp.add_mutually_exclusive_group(required=True)
    b_grp.add_argument("--device", dest="device_name")
    b_grp.add_argument("--all", action="store_true", dest="all_devices")
    p_bkp.add_argument("--diff-latest", action="store_true")
    p_bkp.add_argument("--json", action="store_true", dest="as_json")

    # nea bootstrap
    p_boot = sub.add_parser(
        "bootstrap",
        parents=[common],
        help="Push initial hostname + mgmt IP + SSH config over Serial COM after confirm",
    )
    p_boot.add_argument("--com", required=True, dest="com_port")
    p_boot.add_argument("--file", required=True, type=Path, dest="config_file")
    p_boot.add_argument("--vendor", default="auto")
    p_boot.add_argument("--baudrate", type=int, default=None)
    p_boot.add_argument("--dry-run", action="store_true")
    p_boot.add_argument("--yes", action="store_true", help="Confirm apply non-interactively")

    # nea deploy
    p_dep = sub.add_parser(
        "deploy",
        parents=[common],
        help="Execute offline multi-floor YAML deployment plan in DAG order",
    )
    p_dep.add_argument("--plan", required=True, type=Path, dest="manifest_path")
    p_dep.add_argument("--dry-run", action="store_true")
    p_dep.add_argument("--yes", action="store_true", help="Skip interactive YES confirmation")
    p_dep.add_argument("--json", action="store_true", dest="as_json")

    # nea approve (out-of-band single-use expiring approval token for MCP writes)
    p_apr = sub.add_parser(
        "approve",
        parents=[common],
        help="Issue an out-of-band single-use expiring approval token for MCP write tools",
    )
    apr_tgt = p_apr.add_mutually_exclusive_group(required=True)
    apr_tgt.add_argument("--change", dest="change_id", help="Staged change_id to approve")
    apr_tgt.add_argument("--plan", dest="plan_id", help="Staged batch plan_id to approve")
    apr_tgt.add_argument(
        "--set-pin",
        action="store_true",
        help="Configure an interactive PBKDF2-hashed operator approval PIN in Credential Vault",
    )
    p_apr.add_argument(
        "--hash",
        "--diff-hash",
        "--plan-hash",
        required=False,
        default="",
        dest="expected_hash",
        help="Exact diff_hash or plan_hash shown during staging",
    )
    p_apr.add_argument(
        "--approver",
        default=getpass.getuser(),
        help="Human operator identity issuing approval",
    )
    p_apr.add_argument(
        "--ttl-minutes",
        type=int,
        default=15,
        help="Approval expiration window in minutes (1-120)",
    )
    p_apr.add_argument(
        "--ack-lockout",
        action="store_true",
        help="Required when anti-lockout risk is HIGH or CRITICAL",
    )
    p_apr.add_argument("--json", action="store_true", dest="as_json")

    # nea docs
    p_docs = sub.add_parser("docs", parents=[common], help="Search offline vendor handbooks")
    docs_sub = p_docs.add_subparsers(dest="docs_action", required=True)
    p_docs_search = docs_sub.add_parser("search", parents=[common], help="Search CLI sections")
    p_docs_search.add_argument("query")
    p_docs_search.add_argument("--vendor", default=None)
    p_docs_search.add_argument("--limit", type=int, default=5)
    p_docs_search.add_argument("--json", action="store_true", dest="as_json")

    # nea ui
    p_ui = sub.add_parser("ui", parents=[common], help="Launch optional Local Web GUI")
    p_ui.add_argument("--host", default=None)
    p_ui.add_argument("--port", type=int, default=None)

    # nea train
    p_train = sub.add_parser(
        "train",
        parents=[common],
        help="Run offline scenario simulation and bounded learning cycle",
    )
    p_train.add_argument("--vendor", default="all", help="Vendor key or 'all'")
    p_train.add_argument("--group", default=None, help="Scenario group filter")
    p_train.add_argument("--difficulty", default=None, help="Difficulty filter (easy/medium/hard)")
    p_train.add_argument("--count", type=int, default=10, help="Scenarios to run (1-100)")
    p_train.add_argument("--all", action="store_true", dest="run_all", help="Run all 47 scenarios")
    p_train.add_argument("--max-rounds", type=int, default=2, help="Learning rounds (1-5)")
    p_train.add_argument(
        "--export-drafts",
        action="store_true",
        help="Synthesize draft SKILL.md files for existing VERIFIED workflows",
    )
    p_train.add_argument(
        "--no-record",
        action="store_true",
        help="Run simulation without writing candidate items to KnowledgeDB",
    )
    p_train.add_argument("--json", action="store_true", dest="as_json")

    return parser


def _installed_library_versions() -> dict[str, str | None]:
    libs = ("netmiko", "paramiko", "ncclient", "pyserial", "rich")
    versions: dict[str, str | None] = {}
    for name in libs:
        try:
            versions[name] = importlib.metadata.version(name)
        except importlib.metadata.PackageNotFoundError:
            versions[name] = None
    return versions


def _summarize_with_ollama(
    *,
    report_summary: str,
    model_name: str,
    ollama_url: str,
) -> str:
    endpoint = f"{ollama_url.rstrip('/')}/api/generate"
    prompt = (
        "Ban la ky su mang. Hay tom tat nguyen nhan kha di va buoc kiem tra ke tiep "
        "tu bao cao triage da loc bi mat duoi day:\n\n" + report_summary[:6000]
    )
    try:
        with httpx.Client(timeout=10.0) as client:
            resp = client.post(
                endpoint,
                json={"model": model_name, "prompt": prompt, "stream": False},
            )
            resp.raise_for_status()
            data = resp.json()
            return str(data.get("response") or "").strip() or "Ollama returned empty response."
    except (httpx.HTTPError, OSError, ValueError) as exc:
        return f"Local Ollama unavailable ({exc}); deterministic findings remain valid."


def main(
    argv: list[str] | None = None,
    *,
    transport_factory: Callable[[ConnectionConfig], DeviceTransport] | None = None,
    credential_backend: CredentialBackend | None = None,
    input_fn: Callable[[str], str] = input,
    password_fn: Callable[[str], str] = getpass.getpass,
    is_tty_fn: Callable[[], bool] | None = None,
    env: Mapping[str, str] | None = None,
) -> int:
    """Run Offline Field CLI subcommands, health checks, or optional Web GUI."""
    args = build_parser().parse_args(argv)
    overrides: dict[str, object] = {}
    if args.command in {None, "ui"}:
        if getattr(args, "host", None):
            overrides["api_host"] = args.host
        if getattr(args, "port", None):
            overrides["api_port"] = args.port
    if getattr(args, "runtime_dir", None) is not None:
        rt: Path = args.runtime_dir
        overrides["runtime_dir"] = rt
        overrides["database_url"] = f"sqlite:///{(rt / 'nea.db').resolve().as_posix()}"

    settings = load_settings(**overrides)
    container = AppContainer(settings, credential_backend=credential_backend)
    if transport_factory is not None:
        container.field_ops._transport_factory = transport_factory

    if args.command == "ui":
        container.engine.dispose()
        app = create_app(settings)
        uvicorn.run(app, host=settings.api_host, port=settings.api_port)
        return 0

    container.startup()
    try:
        if args.seed_vendor_docs:
            report = container.seed_vendor_docs(vendors=args.vendor or None)
            print(report.model_dump_json(indent=2))
            return 0

        if args.check:
            projects = len(container.project_service.list_projects(include_archived=True))
            skills = len(container.skill_registry.list_all())
            vendor_packs = len(container.vendor_docs.list_vendors())
            handbooks = len(container.field_docs.list_handbooks())
            payload = {
                "status": "ok",
                "env": settings.env,
                "runtime_dir": str(settings.runtime_dir),
                "registered_skills": skills,
                "vendor_doc_packs": vendor_packs,
                "field_handbooks": handbooks,
                "libraries": _installed_library_versions(),
                "projects": projects,
            }
            print(json.dumps(payload))
            return 0

        if args.command == "ports":
            ports = container.field_ops.list_com_ports()
            if args.as_json:
                print(json.dumps([p.model_dump(mode="json") for p in ports], indent=2))
                return 0
            table = Table(title="Windows Serial COM Ports")
            table.add_column("Port")
            table.add_column("Status")
            table.add_column("Blocking App")
            table.add_column("Description")
            for p in ports:
                table.add_row(
                    p.device,
                    "BUSY" if p.is_busy else "FREE",
                    p.blocking_process or "-",
                    p.description,
                )
            console.print(table)
            return 0

        if args.command == "devices":
            return _handle_devices_cli(args, container, password_fn=password_fn)

        if args.command == "triage":
            return _handle_triage_cli(args, container)

        if args.command == "backup":
            return _handle_backup_cli(args, container)

        if args.command == "bootstrap":
            return _handle_bootstrap_cli(
                args,
                container,
                input_fn=input_fn,
                password_fn=password_fn,
                is_tty_fn=is_tty_fn,
                env=env,
            )

        if args.command == "deploy":
            return _handle_deploy_cli(
                args,
                container,
                input_fn=input_fn,
                password_fn=password_fn,
                is_tty_fn=is_tty_fn,
                env=env,
            )

        if args.command == "approve":
            return _handle_approve_cli(
                args,
                container,
                input_fn=input_fn,
                password_fn=password_fn,
                is_tty_fn=is_tty_fn,
                env=env,
            )

        if args.command == "docs":
            return _handle_docs_cli(args, container)

        if args.command == "train":
            return _handle_train_cli(args, container)
    finally:
        container.shutdown()

    app = create_app(settings)
    uvicorn.run(app, host=settings.api_host, port=settings.api_port)
    return 0


def _handle_devices_cli(
    args: argparse.Namespace,
    container: AppContainer,
    *,
    password_fn: Callable[[str], str],
) -> int:
    if args.devices_action == "list":
        devs = container.field_ops.list_devices(
            floor=args.floor,
            vendor=args.vendor,
            role=args.role,
        )
        if args.as_json:
            print(json.dumps([d.model_dump(mode="json") for d in devs], indent=2))
            return 0
        table = Table(title=f"Field Devices ({len(devs)})")
        table.add_column("Name")
        table.add_column("Vendor")
        table.add_column("Floor")
        table.add_column("Host / COM")
        table.add_column("Vault Key")
        for d in devs:
            ep = d.host or d.com_port or "-"
            table.add_row(d.name, d.vendor, d.floor or "-", ep, d.vault_key or "-")
        console.print(table)
        return 0

    if args.devices_action == "add":
        payload_dev: dict[str, Any] = {
            "name": args.name,
            "vendor": args.vendor,
            "host": args.device_host,
            "com_port": args.com_port,
            "username": args.username,
            "role": args.role,
            "floor": args.floor,
            "vault_key": args.vault_key,
            "enable_vault_key": args.enable_vault_key,
            "jump_via": args.jump_via,
            "management_vlan": args.mgmt_vlan,
            "allow_legacy_ssh": args.allow_legacy_ssh,
        }
        if args.device_port is not None:
            payload_dev["port"] = args.device_port
        if args.baudrate is not None:
            payload_dev["baudrate"] = args.baudrate
        rec = FieldDeviceRecord.model_validate(payload_dev)
        saved = container.field_ops.upsert_device(rec)
        print(saved.model_dump_json(indent=2))
        return 0

    if args.devices_action == "set-password":
        dev = container.field_inventory.get_device(args.name)
        raw_pw = (
            sys.stdin.readline().rstrip("\r\n")
            if args.password_stdin
            else password_fn(f"Secret for '{dev.name}' ({'enable' if args.enable else 'ssh'}): ")
        )
        if args.enable:
            key = dev.enable_vault_key or f"field-{dev.name}-enable"
            updated = dev.model_copy(update={"enable_vault_key": key})
            scope = "enable"
        else:
            key = dev.vault_key or f"field-{dev.name}-ssh"
            updated = dev.model_copy(update={"vault_key": key})
            scope = "ssh"
        container.vault_service.store_credential(
            CredentialStoreRequest(
                vault_key=key,
                scope=scope,
                secret_value=SecretStr(raw_pw),
                username_hint=dev.username or "admin",
            )
        )
        container.field_ops.upsert_device(updated)
        print(json.dumps({"device": dev.name, "vault_key": key, "scope": scope, "stored": True}))
        return 0

    return 1


def _handle_triage_cli(args: argparse.Namespace, container: AppContainer) -> int:
    report = container.field_ops.triage_device(
        device_name=args.device_name,
        com_port=args.com_port,
        baudrate=args.baudrate,
        vendor=args.vendor,
        save_markdown=True,
    )
    ollama_notes: str | None = None
    if args.ollama_model and report.report_path:
        rep_text = Path(report.report_path).read_text(encoding="utf-8")
        ollama_notes = _summarize_with_ollama(
            report_summary=rep_text,
            model_name=args.ollama_model,
            ollama_url=args.ollama_url,
        )

    if args.as_json:
        payload: dict[str, Any] = report.model_dump(mode="json")
        if ollama_notes is not None:
            payload["ollama_analysis"] = ollama_notes
        print(json.dumps(payload, indent=2, ensure_ascii=False))
        return 0

    console.print(f"[bold]Triage Target:[/bold] {report.target} ({report.detected_vendor})")
    for f in report.findings:
        console.print(f"  - [{f.severity}] {f.category}: {f.summary} ({f.evidence_excerpt})")
    console.print(f"[bold]Next Step:[/bold] {report.next_hop_guidance}")
    if report.report_path:
        console.print(f"[bold]Saved Markdown:[/bold] {report.report_path}")
    if ollama_notes is not None:
        console.print(f"[bold]Local Ollama:[/bold]\n{ollama_notes}")
    return 0


def _handle_backup_cli(args: argparse.Namespace, container: AppContainer) -> int:
    targets = (
        [d.name for d in container.field_ops.list_devices()]
        if args.all_devices
        else [args.device_name]
    )
    results: list[dict[str, Any]] = []
    for name in targets:
        prior = container.field_ops.list_backups(name)
        prev_path = prior[0].file_path if prior else None
        captured = container.field_ops.backup_config(name, kind="cli")
        entry = captured.model_dump(mode="json")
        if args.diff_latest and prev_path:
            entry["diff"] = container.field_ops.diff_configs(
                left_path=prev_path,
                right_path=captured.file_path,
                label_left=Path(prev_path).name,
                label_right=Path(captured.file_path).name,
            )
        results.append(entry)

    if args.as_json:
        print(json.dumps(results, indent=2))
        return 0

    for item in results:
        console.print(
            f"[green]Backed up[/green] {item['device_name']} -> {item['file_path']} "
            f"(sha256={item['sha256'][:12]})"
        )
        diff_info = item.get("diff")
        if isinstance(diff_info, dict) and diff_info.get("diff_text"):
            console.print(str(diff_info["diff_text"]))
    return 0


def _handle_bootstrap_cli(
    args: argparse.Namespace,
    container: AppContainer,
    *,
    input_fn: Callable[[str], str],
    password_fn: Callable[[str], str] = getpass.getpass,
    is_tty_fn: Callable[[], bool] | None = None,
    env: Mapping[str, str] | None = None,
) -> int:
    raw_text = args.config_file.read_text(encoding="utf-8")
    lines = [ln.rstrip() for ln in raw_text.splitlines() if ln.strip()]
    vendor = args.vendor.strip().lower()
    if vendor == "auto":
        inferred = detect_vendor_from_text(raw_text)
        vendor = inferred if inferred != "unknown" else "cisco"

    if not container.driver_registry.has_driver(vendor):
        console.print(f"[red]Bootstrap blocked:[/red] driver '{vendor}' is NOT_IMPLEMENTED.")
        return 2

    driver = container.driver_registry.get_driver(
        vendor,
        session_manager=container.session_manager,
    )
    syntax = driver.validate_vendor_syntax(lines)
    if not syntax.valid:
        console.print("[red]Syntax validation failed:[/red] " + "; ".join(syntax.errors))
        return 2

    lockout = container.field_ops._lockout.analyze(lines, vendor=vendor)
    console.print(f"Bootstrap target={args.com_port}, vendor={vendor}, lines={len(lines)}")
    console.print(
        f"Anti-Lockout Risk: {lockout.risk_level} | {lockout.recommended_safety_mechanism}"
    )
    if args.dry_run:
        console.print("[cyan]Dry-run mode: no commands sent to serial console.[/cyan]")
        return 0

    if args.yes:
        if container.audit_service is not None:
            container.audit_service.record(
                actor=getpass.getuser(),
                action="field.approval.denied",
                resource_type="bootstrap",
                resource_id=str(args.com_port),
                outcome="denied",
                details={"reason": "non_interactive_yes_blocked"},
            )
        console.print(
            "[red]Blocked:[/red] non-interactive '--yes' bypass is disabled for live bootstrap."
        )
        return 1

    cfg_hash = hashlib.sha256("\n".join(lines).encode("utf-8")).hexdigest()
    try:
        _prompt_interactive_confirmation(
            target_kind="bootstrap",
            target_id=str(args.com_port),
            expected_hash=cfg_hash,
            devices=[str(args.com_port)],
            highest_risk=lockout.risk_level,
            container=container,
            approver=getpass.getuser(),
            input_fn=input_fn,
            password_fn=password_fn,
            is_tty_fn=is_tty_fn,
            env=env,
        )
    except NEAError as exc:
        console.print(f"[red]Bootstrap approval blocked:[/red] {exc.message}")
        return 1

    effective_baud = (
        args.baudrate
        if args.baudrate is not None
        else default_baud_rate_for_vendor(vendor)
    )
    cfg = ConnectionConfig(
        transport_type=TransportType.SERIAL,
        serial_port=args.com_port,
        baud_rate=effective_baud,
        device_type_hint=vendor,
    )
    transport = container.field_ops._transport_factory(cfg)
    transport.connect()
    try:
        transport.send_config_commands(lines)
    finally:
        transport.disconnect()
    console.print(f"[green]Bootstrap applied cleanly to {args.com_port}.[/green]")
    return 0


def _handle_deploy_cli(
    args: argparse.Namespace,
    container: AppContainer,
    *,
    input_fn: Callable[[str], str],
    password_fn: Callable[[str], str] = getpass.getpass,
    is_tty_fn: Callable[[], bool] | None = None,
    env: Mapping[str, str] | None = None,
) -> int:
    plan = container.field_ops.stage_batch_plan(args.manifest_path)
    if not args.as_json:
        table = Table(title=f"Batch Plan: {plan.name} (Risk={plan.highest_risk})")
        table.add_column("Step")
        table.add_column("Device")
        table.add_column("Syntax")
        table.add_column("Lockout Risk")
        table.add_column("Diff Hash")
        for step_id, st in zip(plan.execution_order, plan.staged_changes, strict=True):
            table.add_row(
                step_id,
                st.device_name,
                "OK" if st.syntax_valid else "INVALID",
                st.anti_lockout.risk_level,
                st.diff_hash[:12],
            )
        console.print(table)

    if args.dry_run:
        report = container.field_ops.execute_batch_plan(
            plan.plan_id,
            confirm_plan_hash=plan.plan_hash,
            confirmed_by_human=False,
            dry_run=True,
        )
        if args.as_json:
            print(report.model_dump_json(indent=2))
        else:
            console.print(f"Dry-run complete: {report.dry_run_count} step(s) validated.")
        return 0

    if args.yes:
        if container.audit_service is not None:
            container.audit_service.record(
                actor=getpass.getuser(),
                action="field.approval.denied",
                resource_type="batch_plan",
                resource_id=plan.plan_id,
                outcome="denied",
                details={"reason": "non_interactive_yes_blocked"},
            )
        sys.stderr.write(
            "Blocked: non-interactive '--yes' bypass is disabled for live deploy writes.\n"
        )
        return 1

    devices = [s.device_name for s in plan.staged_changes]
    try:
        proof = _prompt_interactive_confirmation(
            target_kind="batch_plan",
            target_id=plan.plan_id,
            expected_hash=plan.plan_hash,
            devices=devices,
            highest_risk=plan.highest_risk,
            container=container,
            approver=getpass.getuser(),
            input_fn=input_fn,
            password_fn=password_fn,
            is_tty_fn=is_tty_fn,
            env=env,
        )
        issued = container.field_ops.issue_approval(
            target_kind="batch_plan",
            target_id=plan.plan_id,
            expected_hash=plan.plan_hash,
            approver=getpass.getuser(),
            acknowledge_lockout_risk=plan.highest_risk in {"HIGH", "CRITICAL"},
            confirmation_proof=proof,
        )
        report = container.field_ops.execute_batch_plan(
            plan.plan_id,
            confirm_plan_hash=plan.plan_hash,
            approval_id=issued.record.approval_id,
            approval_token=issued.approval_token,
            require_approval_token=True,
            actor=getpass.getuser(),
            dry_run=False,
        )
    except NEAError as exc:
        sys.stderr.write(f"Deploy approval blocked: {exc.message}\n")
        return 1

    if args.as_json:
        print(report.model_dump_json(indent=2))
    else:
        console.print(
            f"Deploy result: PASS={report.passed_count}, FAIL={report.failed_count}, "
            f"BLOCKED={report.blocked_count}. Report: {report.report_path}"
        )
    return 0 if report.failed_count == 0 else 2


_AUTOMATED_SHELL_ENV_VARS: tuple[str, ...] = (
    "CI",
    "GITHUB_ACTIONS",
    "CLAUDECODE",
    "ANTIGRAVITY_AGENT",
    "NEA_NON_INTERACTIVE",
    "NEA_DISABLE_INTERACTIVE_APPROVAL",
)


def _default_is_tty() -> bool:
    return bool(getattr(sys.stdin, "isatty", lambda: False)()) and bool(
        getattr(sys.stdout, "isatty", lambda: False)()
    )


def _assert_interactive_operator_channel(
    *,
    target_kind: str,
    target_id: str,
    container: AppContainer,
    approver: str,
    is_tty_fn: Callable[[], bool] | None,
    env: Mapping[str, str] | None,
) -> Mapping[str, str]:
    active_env = os.environ if env is None else env
    for key in _AUTOMATED_SHELL_ENV_VARS:
        val = str(active_env.get(key, "")).strip().lower()
        if val and val not in {"0", "false", "no"}:
            if container.audit_service is not None:
                container.audit_service.record(
                    actor=approver,
                    action="field.approval.denied",
                    resource_type=target_kind,
                    resource_id=target_id,
                    outcome="denied",
                    details={"reason": "automated_agent_env", "env_var": key},
                )
            raise ApprovalRequiredError(
                f"Interactive approval blocked in automated environment ({key} is set)."
            )
    tty_checker = is_tty_fn or _default_is_tty
    if not tty_checker():
        if container.audit_service is not None:
            container.audit_service.record(
                actor=approver,
                action="field.approval.denied",
                resource_type=target_kind,
                resource_id=target_id,
                outcome="denied",
                details={"reason": "non_interactive_tty"},
            )
        raise ApprovalRequiredError(
            "Interactive operator approval requires a real TTY; piped or headless shell denied."
        )
    return active_env


def _prompt_interactive_confirmation(
    *,
    target_kind: str,
    target_id: str,
    expected_hash: str,
    devices: Sequence[str],
    highest_risk: str,
    container: AppContainer,
    approver: str,
    input_fn: Callable[[str], str],
    password_fn: Callable[[str], str],
    is_tty_fn: Callable[[], bool] | None,
    env: Mapping[str, str] | None,
) -> OperatorConfirmationProof:
    active_env = _assert_interactive_operator_channel(
        target_kind=target_kind,
        target_id=target_id,
        container=container,
        approver=approver,
        is_tty_fn=is_tty_fn,
        env=env,
    )
    challenge = secrets.token_hex(3).upper()
    expected_phrase = format_approval_challenge_phrase(expected_hash, challenge)
    device_list = ", ".join(devices)
    prompt_msg = (
        f"[NEA Approval] kind={target_kind} id={target_id} devices=[{device_list}] "
        f"risk={highest_risk} hash={expected_hash[:12]}\n"
        f"Type exact phrase '{expected_phrase}' to authorize: "
    )
    typed = input_fn(prompt_msg).strip()
    if not hmac.compare_digest(typed, expected_phrase):
        if container.audit_service is not None:
            container.audit_service.record(
                actor=approver,
                action="field.approval.denied",
                resource_type=target_kind,
                resource_id=target_id,
                outcome="denied",
                details={"reason": "challenge_mismatch"},
            )
        raise ApprovalRequiredError("Interactive challenge phrase did not match; approval denied.")

    pin_required = (
        container.field_ops.has_operator_approval_pin()
        or str(active_env.get("NEA_REQUIRE_APPROVAL_PIN", "")).strip() == "1"
    )
    pin_verified = False
    if pin_required:
        if not container.field_ops.has_operator_approval_pin():
            if container.audit_service is not None:
                container.audit_service.record(
                    actor=approver,
                    action="field.approval.denied",
                    resource_type=target_kind,
                    resource_id=target_id,
                    outcome="denied",
                    details={"reason": "pin_not_configured"},
                )
            raise ApprovalRequiredError(
                "NEA_REQUIRE_APPROVAL_PIN=1 is set but no operator PIN is configured; "
                "run 'nea approve --set-pin' interactively first."
            )
        raw_pin = password_fn("Operator approval PIN: ")
        if not container.field_ops.verify_operator_approval_pin(raw_pin):
            if container.audit_service is not None:
                container.audit_service.record(
                    actor=approver,
                    action="field.approval.denied",
                    resource_type=target_kind,
                    resource_id=target_id,
                    outcome="denied",
                    details={"reason": "invalid_operator_pin"},
                )
            raise ApprovalRequiredError("Operator approval PIN verification failed.")
        pin_verified = True

    return OperatorConfirmationProof(
        challenge_code=challenge,
        confirmation_phrase=typed,
        tty_verified=True,
        pin_verified=pin_verified,
        verification_strength=(
            "interactive_tty_challenge_plus_pin"
            if pin_verified
            else "interactive_tty_challenge"
        ),
    )


def _handle_approve_cli(
    args: argparse.Namespace,
    container: AppContainer,
    *,
    input_fn: Callable[[str], str],
    password_fn: Callable[[str], str],
    is_tty_fn: Callable[[], bool] | None,
    env: Mapping[str, str] | None,
) -> int:
    if args.set_pin:
        try:
            _assert_interactive_operator_channel(
                target_kind="operator_pin",
                target_id="nea-operator-approval-pin",
                container=container,
                approver=args.approver,
                is_tty_fn=is_tty_fn,
                env=env,
            )
            pin1 = password_fn("Enter new operator approval PIN (min 6 chars): ")
            pin2 = password_fn("Confirm operator approval PIN: ")
            if not hmac.compare_digest(pin1.strip(), pin2.strip()):
                sys.stderr.write("Approval PIN entries did not match.\n")
                return 1
            container.field_ops.set_operator_approval_pin(pin1, actor=args.approver)
            console.print(
                "[green]Operator approval PIN stored securely in Credential Vault.[/green]"
            )
            return 0
        except NEAError as exc:
            sys.stderr.write(f"Approval PIN setup blocked: {exc.message}\n")
            return 1

    if not args.expected_hash:
        sys.stderr.write("--hash is required when approving a --change or --plan.\n")
        return 1

    target_kind: Literal["staged_change", "batch_plan"] = (
        "staged_change" if args.change_id else "batch_plan"
    )
    target_id = str(args.change_id or args.plan_id)
    try:
        if target_kind == "staged_change":
            staged = container.field_ops._load_staged(target_id)
            devices = [staged.device_name]
            highest_risk: str = staged.anti_lockout.risk_level
        else:
            plan = container.field_ops._load_plan(target_id)
            devices = [s.device_name for s in plan.staged_changes]
            highest_risk = plan.highest_risk
        proof = _prompt_interactive_confirmation(
            target_kind=target_kind,
            target_id=target_id,
            expected_hash=args.expected_hash,
            devices=devices,
            highest_risk=highest_risk,
            container=container,
            approver=args.approver,
            input_fn=input_fn,
            password_fn=password_fn,
            is_tty_fn=is_tty_fn,
            env=env,
        )
        issued = container.field_ops.issue_approval(
            target_kind=target_kind,
            target_id=target_id,
            expected_hash=args.expected_hash,
            approver=args.approver,
            ttl_minutes=args.ttl_minutes,
            acknowledge_lockout_risk=args.ack_lockout,
            confirmation_proof=proof,
        )
    except NEAError as exc:
        sys.stderr.write(f"Approval denied: {exc.message}\n")
        return 1

    if args.as_json:
        print(
            json.dumps(
                {
                    "approval_id": issued.record.approval_id,
                    "approval_token": issued.approval_token,
                    "target_kind": issued.record.target_kind,
                    "target_id": issued.record.target_id,
                    "device_scope": issued.record.device_scope,
                    "content_hash": issued.record.content_hash,
                    "highest_risk": issued.record.highest_risk,
                    "verification_strength": issued.record.verification_strength,
                    "expires_at": issued.record.expires_at.isoformat(),
                },
                indent=2,
            )
        )
    else:
        console.print(f"Approval ID: {issued.record.approval_id}")
        console.print(f"Approval Token (one-time): {issued.approval_token}")
        console.print(f"Devices: {', '.join(issued.record.device_scope)}")
        console.print(f"Verification Strength: {issued.record.verification_strength}")
        console.print(f"Expires At: {issued.record.expires_at.isoformat()}")
    return 0


def _handle_docs_cli(args: argparse.Namespace, container: AppContainer) -> int:
    if args.docs_action == "search":
        hits = container.field_docs.search(
            query=args.query,
            vendor=args.vendor,
            limit=args.limit,
        )
        if args.as_json:
            print(json.dumps([h.model_dump(mode="json") for h in hits], indent=2))
            return 0
        for h in hits:
            console.print(
                f"\n[bold][{h.vendor} · {h.section_title}][/bold] ({h.source_file})\n"
                f"{h.snippet[:600]}"
            )
        return 0
    return 1


def _handle_train_cli(args: argparse.Namespace, container: AppContainer) -> int:
    from ai.training import build_training_loop

    loop, _, _ = build_training_loop(container)
    report = loop.run_cycle(
        vendor=args.vendor,
        group=args.group,
        difficulty=args.difficulty,
        count=args.count,
        run_all=args.run_all,
        max_rounds=args.max_rounds,
        record_workflows=not args.no_record,
        export_verified_drafts=args.export_drafts,
    )
    if args.as_json:
        print(report.model_dump_json(indent=2))
    else:
        table = Table(
            title=(
                f"Offline Training Cycle (Rounds={report.rounds_executed}, "
                f"Pass={report.passed_count}/{report.scenarios_run}, "
                f"AvgScore={report.average_score})"
            )
        )
        table.add_column("Scenario")
        table.add_column("Group")
        table.add_column("Diff")
        table.add_column("Vendor")
        table.add_column("Passed")
        table.add_column("Score")
        for r in report.reports:
            table.add_row(
                r.scenario_id,
                r.group.value,
                r.difficulty.value,
                r.vendor,
                str(r.passed),
                str(r.score),
            )
        console.print(table)
        vb = report.verification_breakdown
        console.print(
            "Verification: "
            f"OFFLINE_INTEGRATION_VERIFIED={vb.get('OFFLINE_INTEGRATION_VERIFIED', 0)}, "
            f"SIMULATOR_VERIFIED={vb.get('SIMULATOR_VERIFIED', 0)}, "
            f"PHYSICAL_DEVICE_VERIFIED={vb.get('PHYSICAL_DEVICE_VERIFIED', 0)}"
        )
        for label, buckets in (
            ("By Group", report.scores_by_group),
            ("By Vendor", report.scores_by_vendor),
            ("By Difficulty", report.scores_by_difficulty),
        ):
            summary_items = [
                f"{k}={b.passed}/{b.total}({b.average_score})" for k, b in buckets.items()
            ]
            console.print(f"{label}: " + ", ".join(summary_items))
    return 0 if report.failed_count == 0 else 2


if __name__ == "__main__":
    raise SystemExit(main())
