"""Strict read-only CLI command guard separating inspection from config writes."""

from __future__ import annotations

import re

from pydantic import BaseModel

from core.exceptions import AuthorizationError

_SHELL_OR_CHAIN_TOKENS: tuple[str, ...] = (
    "\r",
    "\n",
    ";",
    "&&",
    "||",
    "`",
    "$(",
    "| tee",
    "| redirect",
)

_FORBIDDEN_EXACT_OR_PREFIXES: tuple[str, ...] = (
    "conf",
    "conf t",
    "configure",
    "system-view",
    "enable secret",
    "edit ",
    "set ",
    "delete ",
    "unset ",
    "write",
    "copy ",
    "save",
    "commit",
    "rollback",
    "reload",
    "reboot",
    "shutdown",
    "no shutdown",
    "no ",
    "erase",
    "format",
    "reset-configuration",
    "factoryreset",
    "execute reboot",
    "execute factoryreset",
    "execute format",
    "execute cfg",
    "execute restore",
    "execute backup",
    "request system reboot",
    "request system halt",
    "request system zeroize",
    "bash",
    "shell",
    "start shell",
    "tclsh",
    "guestshell",
    "python",
    "fnsysctl",
    "clear ",
    "debug all",
    "undebug",
    "checkpoint ",
    "diagnose sys kill",
    "diagnose sys flash",
    "diagnose sys reboot",
    "diagnose sys halt",
    "diagnose sys top",
    "diagnose debug reset",
    "undo ",
    "reset ",
    "scheduler ",
    "configuration replace",
    "archive configuration",
    "system reboot",
    "system restore",
    "system debugmode",
    "system clionly",
    "system backup",
    "support cellular-mdreset",
)

_EXACT_SAFE_SETUP: frozenset[str] = frozenset(
    {
        "terminal length 0",
        "terminal width 511",
        "terminal width 0",
        "no page",
        "screen-length disable",
        "screen-length 0 temporary",
        "set cli screen-length 0",
        "set cli screen-width 511",
    }
)

_MIKROTIK_MUTATING_WORDS_RE = re.compile(
    r"(?:^|[/\s])(add|set|remove|enable|disable|reset|reset-configuration|"
    r"reboot|shutdown|import|load|unset|comment|edit|run-after-reset|find|"
    r"run|execute|backup|save|upgrade|install|downgrade|fetch|format-drive|"
    r"check-installation|password|undo|redo|quit)\b",
    re.IGNORECASE,
)

_MIKROTIK_READ_ENDPOINTS_RE = re.compile(
    r"^/[a-z0-9_-]+(?:[/\s]+[a-z0-9_-]+)*[/\s]+(?:print(?:\s|$)|monitor\b.*\bonce\b)|"
    r"^/export(?:\s+compact|\s+terse)?$|"
    r"^/(?:tool/)?(?:ping|traceroute)\b|"
    r"^/ping\b|"
    r"^/(?:tool/)?torch\b.*\bduration=",
    re.IGNORECASE,
)

_CISCO_FAMILY_ALLOW_PREFIXES: tuple[str, ...] = (
    "show",
    "dir",
    "ping",
    "traceroute",
    "where",
)

_HUAWEI_ALLOW_PREFIXES: tuple[str, ...] = (
    "display",
    "ping",
    "tracert",
    "dir",
)

_FORTINET_ALLOW_PREFIXES: tuple[str, ...] = (
    "get",
    "show",
    "diagnose",
    "execute ping",
    "execute ping-options",
    "execute traceroute",
    "execute traceroute-options",
)

_PEPLINK_ALLOW_PREFIXES: tuple[str, ...] = (
    "get",
    "ping",
    "traceroute",
    "support arp",
    "support cellular-mdstatus",
)

_SAFE_HELP_QUERY_RE = re.compile(r"^[a-z0-9/_ .:-]{0,80}\?$")


class CommandGuardResult(BaseModel):
    """Structured outcome returned by ReadOnlyCommandGuard."""

    allowed: bool
    command: str
    vendor: str
    reason: str


class ReadOnlyCommandGuard:
    """Enforces read-only inspection boundaries across multi-vendor CLI sessions."""

    def evaluate(self, command: str, *, vendor: str = "auto") -> CommandGuardResult:
        """Evaluate whether a CLI command is strictly non-mutating for ``vendor``."""
        raw = command.strip()
        norm_vendor = (vendor or "auto").strip().lower()
        if not raw:
            return CommandGuardResult(
                allowed=False,
                command=command,
                vendor=norm_vendor,
                reason="Empty command is not allowed",
            )

        for token in _SHELL_OR_CHAIN_TOKENS:
            if token in raw.lower():
                return CommandGuardResult(
                    allowed=False,
                    command=raw,
                    vendor=norm_vendor,
                    reason=f"Shell chaining or control token '{token!r}' is forbidden",
                )

        lower = " ".join(raw.lower().split())

        if lower in _EXACT_SAFE_SETUP:
            return CommandGuardResult(
                allowed=True,
                command=raw,
                vendor=norm_vendor,
                reason="Session-only pagination disable command is allowed",
            )

        if "show-sensitive" in lower or re.search(r"\bfile\s*=", lower):
            return CommandGuardResult(
                allowed=False,
                command=raw,
                vendor=norm_vendor,
                reason="Writing exports to disk or exposing sensitive fields is blocked",
            )

        for blocked in _FORBIDDEN_EXACT_OR_PREFIXES:
            b_norm = blocked.strip()
            if lower == b_norm or lower.startswith(f"{b_norm} "):
                return CommandGuardResult(
                    allowed=False,
                    command=raw,
                    vendor=norm_vendor,
                    reason=f"Mutating or restricted command prefix '{b_norm}' blocked",
                )

        if lower == "?":
            return CommandGuardResult(
                allowed=True,
                command=raw,
                vendor=norm_vendor,
                reason="Read-only CLI context help '?' is allowed",
            )

        if lower.endswith("?") and lower.count("?") == 1 and _SAFE_HELP_QUERY_RE.match(lower):
            return self._check_help_query(raw, lower[:-1].strip(), norm_vendor)

        if raw.startswith("/"):
            return self._check_mikrotik(raw, lower, norm_vendor)

        return self._check_non_mikrotik(raw, lower, norm_vendor)

    def _check_help_query(self, raw: str, prefix: str, norm_vendor: str) -> CommandGuardResult:
        if not prefix:
            return CommandGuardResult(
                allowed=True,
                command=raw,
                vendor=norm_vendor,
                reason="Read-only CLI context help '?' is allowed",
            )
        for blocked in _FORBIDDEN_EXACT_OR_PREFIXES:
            b_norm = blocked.strip()
            if prefix == b_norm or prefix.startswith(f"{b_norm} "):
                return CommandGuardResult(
                    allowed=False,
                    command=raw,
                    vendor=norm_vendor,
                    reason=f"Mutating help probe for '{b_norm}' is blocked",
                )
        if prefix.startswith("/"):
            if norm_vendor not in {"auto", "mikrotik", "routeros", "unknown"}:
                return CommandGuardResult(
                    allowed=False,
                    command=raw,
                    vendor=norm_vendor,
                    reason=f"MikroTik slash command is incompatible with vendor '{norm_vendor}'",
                )
            if _MIKROTIK_MUTATING_WORDS_RE.search(prefix):
                return CommandGuardResult(
                    allowed=False,
                    command=raw,
                    vendor=norm_vendor,
                    reason="Mutating RouterOS verb is forbidden in read-only help probe",
                )
            return CommandGuardResult(
                allowed=True,
                command=raw,
                vendor=norm_vendor,
                reason="Read-only RouterOS context help query allowed",
            )
        if norm_vendor in {"peplink", "pepwave"} and prefix == "support":
            return CommandGuardResult(
                allowed=True,
                command=raw,
                vendor=norm_vendor,
                reason="Read-only Peplink 'support ?' context help allowed",
            )
        res = self._check_non_mikrotik(raw, prefix, norm_vendor)
        if res.allowed:
            return res.model_copy(
                update={"reason": "Read-only CLI context help query allowed"}
            )
        return res

    def assert_read_only(self, command: str, *, vendor: str = "auto") -> CommandGuardResult:
        """Raise AuthorizationError if command violates read-only guardrails."""
        res = self.evaluate(command, vendor=vendor)
        if not res.allowed:
            raise AuthorizationError(
                f"ReadOnlyCommandGuard blocked '{res.command}' ({res.vendor}): {res.reason}"
            )
        return res

    @staticmethod
    def _check_mikrotik(raw: str, lower: str, norm_vendor: str) -> CommandGuardResult:
        if norm_vendor not in {"auto", "mikrotik", "routeros", "unknown"}:
            return CommandGuardResult(
                allowed=False,
                command=raw,
                vendor=norm_vendor,
                reason=f"MikroTik slash command is incompatible with vendor '{norm_vendor}'",
            )
        if _MIKROTIK_MUTATING_WORDS_RE.search(lower):
            return CommandGuardResult(
                allowed=False,
                command=raw,
                vendor=norm_vendor,
                reason="Mutating RouterOS verb is forbidden in read-only mode",
            )
        if _MIKROTIK_READ_ENDPOINTS_RE.match(lower):
            return CommandGuardResult(
                allowed=True,
                command=raw,
                vendor=norm_vendor,
                reason="Read-only RouterOS diagnostic command allowed",
            )
        return CommandGuardResult(
            allowed=False,
            command=raw,
            vendor=norm_vendor,
            reason="Only explicit print, export, ping, traceroute, monitor once, or torch allowed",
        )

    @staticmethod
    def _check_non_mikrotik(raw: str, lower: str, norm_vendor: str) -> CommandGuardResult:
        vendor_key = norm_vendor.replace("_", "-")
        if vendor_key in {
            "cisco",
            "ios",
            "ios-xe",
            "nxos",
            "nx-os",
            "cisco-asa",
            "asa",
            "cisco-s300",
            "cisco-cbs",
            "sg300",
            "cbs",
            "cisco-wlc",
            "aireos",
            "aruba",
            "aruba-s",
            "aos-cx",
            "aos-s",
            "hp-procurve",
            "procurve",
            "ruijie",
            "rgos",
            "tp-link",
            "tplink",
            "juniper",
            "junos",
        }:
            allowed_prefixes = _CISCO_FAMILY_ALLOW_PREFIXES
        elif vendor_key in {
            "huawei",
            "vrp",
            "h3c",
            "comware",
            "comware-v5",
            "comware-v7",
            "comware-v9",
        }:
            allowed_prefixes = _HUAWEI_ALLOW_PREFIXES
        elif vendor_key in {"fortinet", "fortios"}:
            allowed_prefixes = _FORTINET_ALLOW_PREFIXES
        elif vendor_key in {"peplink", "pepwave"}:
            allowed_prefixes = _PEPLINK_ALLOW_PREFIXES
        else:
            allowed_prefixes = tuple(
                dict.fromkeys(
                    _CISCO_FAMILY_ALLOW_PREFIXES
                    + _HUAWEI_ALLOW_PREFIXES
                    + _FORTINET_ALLOW_PREFIXES
                    + _PEPLINK_ALLOW_PREFIXES
                )
            )

        for prefix in allowed_prefixes:
            if lower == prefix or lower.startswith(f"{prefix} "):
                return CommandGuardResult(
                    allowed=True,
                    command=raw,
                    vendor=norm_vendor,
                    reason=f"Read-only '{prefix}' command allowed",
                )

        return CommandGuardResult(
            allowed=False,
            command=raw,
            vendor=norm_vendor,
            reason=f"Command not in read-only allowlist for vendor '{norm_vendor}'",
        )
