"""5-Category Action-Aware Policy Gatekeeper & UDP Anti-Spoofing Guardrail."""

from __future__ import annotations

import ipaddress
from typing import Any

from pydantic import BaseModel

from aishield.a2a.models import MitigationProposalPayload
from aishield.config import PoliciesConfig, WhitelistConfig, load_policies, load_whitelist


class PolicyDecision(BaseModel):
    """Deterministic decision returned by PolicyGate.evaluate(proposal)."""

    allowed: bool
    requires_hitl: bool
    reason: str
    violated_category: str | None = None


def _ip_in_entries(addr: ipaddress.IPv4Address, entries: list[str]) -> bool:
    for entry in entries:
        try:
            if "/" in entry:
                if addr in ipaddress.IPv4Network(entry, strict=False):
                    return True
            elif addr == ipaddress.IPv4Address(entry):
                return True
        except ValueError:
            continue
    return False


class PolicyGate:
    """Enforces 5-category whitelist safety guardrails and HITL policy controls."""

    def __init__(
        self,
        whitelist: WhitelistConfig | None = None,
        policies: PoliciesConfig | None = None,
    ) -> None:
        self.whitelist = whitelist or load_whitelist()
        self.policies = policies or load_policies()

    def _check_block_ip_whitelist(self, target_ip: str) -> tuple[str, str] | None:
        try:
            addr = ipaddress.IPv4Address(target_ip.strip())
        except ValueError:
            return ("invalid_target_ip", f"Invalid IPv4 address for block_ip: {target_ip!r}.")

        ip_str = str(addr)
        if _ip_in_entries(addr, self.whitelist.protected_sources):
            return (
                "protected_sources",
                f"Whitelist Violation: {ip_str} is in protected_sources and must never be blocked.",
            )
        if _ip_in_entries(addr, self.whitelist.protected_destinations):
            return (
                "protected_destinations",
                f"Whitelist Violation: {ip_str} is in protected_destinations "
                "(victim service outage prevention).",
            )
        if _ip_in_entries(addr, self.whitelist.legitimate_client_exemptions):
            return (
                "legitimate_client_exemptions",
                f"Whitelist Violation: {ip_str} is in legitimate_client_exemptions.",
            )
        if _ip_in_entries(addr, self.whitelist.management_cidrs):
            return (
                "management_cidrs",
                f"Whitelist Violation: {ip_str} falls inside management_cidrs.",
            )
        return None

    def evaluate(self, proposal: MitigationProposalPayload | dict[str, Any]) -> PolicyDecision:
        """Evaluate a mitigation proposal against config/whitelist.yaml and config/policies.yaml."""
        prop = (
            proposal
            if isinstance(proposal, MitigationProposalPayload)
            else MitigationProposalPayload.model_validate(proposal)
        )
        defaults = self.policies.defaults

        if prop.action == "block_ip":
            if not prop.target_ip:
                return PolicyDecision(
                    allowed=False,
                    requires_hitl=False,
                    reason="block_ip requires a valid target_ip.",
                    violated_category="invalid_target_ip",
                )

            violation = self._check_block_ip_whitelist(prop.target_ip)
            if violation is not None:
                category, reason = violation
                return PolicyDecision(
                    allowed=False,
                    requires_hitl=False,
                    reason=reason,
                    violated_category=category,
                )

            # Anti-UDP-spoofing guardrail: reject single-window UDP IP block; require HITL otherwise
            if prop.protocol == "udp":
                if prop.sustained_windows < defaults.min_sustained_windows:
                    return PolicyDecision(
                        allowed=False,
                        requires_hitl=False,
                        reason=(
                            f"UDP Anti-Spoof: block_ip requires at least "
                            f"{defaults.min_sustained_windows} sustained windows "
                            f"(observed {prop.sustained_windows})."
                        ),
                        violated_category="udp_anti_spoof",
                    )
                if not defaults.udp_auto_block_enabled:
                    return PolicyDecision(
                        allowed=True,
                        requires_hitl=True,
                        reason=(
                            "UDP auto-block is disabled (anti-spoofing guardrail); "
                            "operator HITL approval is required."
                        ),
                        violated_category=None,
                    )

            requires_hitl = prop.requires_hitl or defaults.hitl_require_approval_for_block_ip
            return PolicyDecision(
                allowed=True,
                requires_hitl=requires_hitl,
                reason=(
                    f"block_ip({prop.target_ip}) passed 5-category whitelist checks."
                    if not requires_hitl
                    else f"block_ip({prop.target_ip}) passed whitelist; HITL approval required."
                ),
                violated_category=None,
            )

        if prop.action == "rate_limit_port":
            if prop.port is None:
                return PolicyDecision(
                    allowed=False,
                    requires_hitl=False,
                    reason="rate_limit_port requires a valid destination port.",
                    violated_category="invalid_port",
                )

            if (
                prop.port in self.whitelist.protected_service_ports
                and prop.hashlimit_mode != "srcip"
            ):
                return PolicyDecision(
                    allowed=False,
                    requires_hitl=False,
                    reason=(
                        f"Whitelist Violation: protected_service_ports ({prop.port}) "
                        "only permits per-source ('srcip') rate limiting."
                    ),
                    violated_category="protected_service_ports",
                )

            requires_hitl = (
                prop.requires_hitl
                or defaults.hitl_require_approval_for_rate_limit
                or prop.port in self.whitelist.protected_service_ports
            )
            return PolicyDecision(
                allowed=True,
                requires_hitl=requires_hitl,
                reason=(
                    f"Per-source rate_limit_port({prop.port}/{prop.protocol}) passed whitelist; "
                    "HITL approval required before kernel mutation."
                    if requires_hitl
                    else f"rate_limit_port({prop.port}/{prop.protocol}) approved."
                ),
                violated_category=None,
            )

        if prop.action in ("unblock_ip", "remove_rate_limit"):
            return PolicyDecision(
                allowed=True,
                requires_hitl=prop.requires_hitl,
                reason=f"Rollback action {prop.action} permitted.",
                violated_category=None,
            )

        return PolicyDecision(
            allowed=False,
            requires_hitl=False,
            reason=f"Unsupported mitigation action: {prop.action}",
            violated_category="unsupported_action",
        )
