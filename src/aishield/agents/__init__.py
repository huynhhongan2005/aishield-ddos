"""A2A 1.0 security agents package with lazy exports to avoid runpy RuntimeWarnings."""

from __future__ import annotations

import importlib
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from aishield.agents.analyzer_agent import (
        AnalyzerAgent,
        build_analyzer_agent_card,
        create_analyzer_agent,
    )
    from aishield.agents.approval_agent import (
        DryRunFirewallMCPClient,
        FirewallMCPClientProtocol,
        LocalPolicyGate,
        PolicyApprovalAgent,
        PolicyDecision,
        PolicyGateProtocol,
        build_approval_agent_card,
        create_approval_agent,
    )
    from aishield.agents.planner_agent import (
        ResponsePlannerAgent,
        build_planner_agent_card,
        create_planner_agent,
    )

_ANALYZER_EXPORTS = frozenset(
    {
        "AnalyzerAgent",
        "build_analyzer_agent_card",
        "create_analyzer_agent",
    }
)

_PLANNER_EXPORTS = frozenset(
    {
        "ResponsePlannerAgent",
        "build_planner_agent_card",
        "create_planner_agent",
    }
)

_APPROVAL_EXPORTS = frozenset(
    {
        "DryRunFirewallMCPClient",
        "FirewallMCPClientProtocol",
        "LocalPolicyGate",
        "PolicyApprovalAgent",
        "PolicyDecision",
        "PolicyGateProtocol",
        "build_approval_agent_card",
        "create_approval_agent",
    }
)


def __getattr__(name: str) -> Any:
    if name in _ANALYZER_EXPORTS:
        module = importlib.import_module("aishield.agents.analyzer_agent")
        return getattr(module, name)
    if name in _PLANNER_EXPORTS:
        module = importlib.import_module("aishield.agents.planner_agent")
        return getattr(module, name)
    if name in _APPROVAL_EXPORTS:
        module = importlib.import_module("aishield.agents.approval_agent")
        return getattr(module, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


__all__ = [
    "AnalyzerAgent",
    "DryRunFirewallMCPClient",
    "FirewallMCPClientProtocol",
    "LocalPolicyGate",
    "PolicyApprovalAgent",
    "PolicyDecision",
    "PolicyGateProtocol",
    "ResponsePlannerAgent",
    "build_analyzer_agent_card",
    "build_approval_agent_card",
    "build_planner_agent_card",
    "create_analyzer_agent",
    "create_approval_agent",
    "create_planner_agent",
]
