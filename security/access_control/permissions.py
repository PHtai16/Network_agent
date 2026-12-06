"""Access control and Human Approval L0-L3 policy rules."""

from __future__ import annotations

from enum import StrEnum

from pydantic import BaseModel


class EnvironmentMode(StrEnum):
    """Operational environment distinction for network projects."""

    LAB = "lab"
    PRODUCTION = "production"


class ApprovalLevel(StrEnum):
    """Mandatory four-tier human approval hierarchy."""

    L0 = "L0"
    L1 = "L1"
    L2 = "L2"
    L3 = "L3"


class ActionCategory(StrEnum):
    """High-level categories of operations evaluated by Policy Engine."""

    READ_ONLY_DISCOVERY = "read_only_discovery"
    REPORT_EXPORT = "report_export"
    DESIGN_BLUEPRINT = "design_blueprint"
    RECONCILIATION_SIGNOFF = "reconciliation_signoff"
    LOCAL_CONFIG_CHANGE = "local_config_change"
    WAN_CHANGE = "wan_change"
    ROUTING_CHANGE = "routing_change"
    FIREWALL_CHANGE = "firewall_change"
    MANAGEMENT_ACCESS_CHANGE = "management_access_change"
    FIRMWARE_OR_RESET = "firmware_or_reset"


class PolicyDecision(BaseModel):
    """Deterministic policy evaluation result for an action request."""

    allowed: bool
    required_level: ApprovalLevel
    requires_exact_diff: bool
    requires_pre_backup: bool
    reason: str
    cannot_bypass: bool = True


_L3_CATEGORIES: frozenset[ActionCategory] = frozenset(
    {
        ActionCategory.WAN_CHANGE,
        ActionCategory.ROUTING_CHANGE,
        ActionCategory.FIREWALL_CHANGE,
        ActionCategory.MANAGEMENT_ACCESS_CHANGE,
        ActionCategory.FIRMWARE_OR_RESET,
    }
)

_L1_CATEGORIES: frozenset[ActionCategory] = frozenset(
    {
        ActionCategory.DESIGN_BLUEPRINT,
        ActionCategory.RECONCILIATION_SIGNOFF,
    }
)

_L0_CATEGORIES: frozenset[ActionCategory] = frozenset(
    {
        ActionCategory.READ_ONLY_DISCOVERY,
        ActionCategory.REPORT_EXPORT,
    }
)


def evaluate_action_policy(
    *,
    category: ActionCategory,
    environment: EnvironmentMode,
    has_project_scope: bool,
    strict_mode: bool = True,
) -> PolicyDecision:
    """Determine mandatory approval tier and safety gates for an action.

    Args:
        category: Target operation category.
        environment: Project environment (lab or production).
        has_project_scope: Whether caller is authorized within the target project scope.
        strict_mode: Enforce L2/L3 approvals even in lab when ``True``.

    Returns:
        ``PolicyDecision`` detailing the required approval tier and gates.
    """
    if not has_project_scope:
        return PolicyDecision(
            allowed=False,
            required_level=ApprovalLevel.L3,
            requires_exact_diff=True,
            requires_pre_backup=True,
            reason="Target device or project is outside authorized scope",
        )

    if category in _L0_CATEGORIES:
        return PolicyDecision(
            allowed=True,
            required_level=ApprovalLevel.L0,
            requires_exact_diff=False,
            requires_pre_backup=False,
            reason="Read-only discovery and report export permitted within project scope",
        )

    if category in _L1_CATEGORIES:
        return PolicyDecision(
            allowed=True,
            required_level=ApprovalLevel.L1,
            requires_exact_diff=False,
            requires_pre_backup=False,
            reason="L1 human sign-off required for design blueprint or reconciliation",
        )

    if category in _L3_CATEGORIES:
        return PolicyDecision(
            allowed=True,
            required_level=ApprovalLevel.L3,
            requires_exact_diff=True,
            requires_pre_backup=True,
            reason=(
                f"L3 individual approval and pre-backup required for {category.value} "
                f"in {environment.value}"
            ),
        )

    requires_diff = strict_mode or environment == EnvironmentMode.PRODUCTION
    return PolicyDecision(
        allowed=True,
        required_level=ApprovalLevel.L2,
        requires_exact_diff=requires_diff,
        requires_pre_backup=True,
        reason=(
            f"L2 change approval and pre-backup required for local config change "
            f"in {environment.value}"
        ),
    )
