"""Firewall enforcement package: models, state store, adapters, Tier-3 helper, PolicyGate."""

from __future__ import annotations

import importlib
from typing import TYPE_CHECKING, Any

from aishield.firewall.models import (
    ActiveRule,
    BlockIPRequest,
    FirewallResult,
    HelperRequest,
    RateLimitPortRequest,
    RemoveRateLimitRequest,
    UnblockIPRequest,
)
from aishield.firewall.policy_gate import PolicyDecision, PolicyGate
from aishield.firewall.store import RuleStateStore

if TYPE_CHECKING:
    from aishield.firewall.helper_daemon import FirewallHelperClient, FirewallHelperDaemon

__all__ = [
    "ActiveRule",
    "BlockIPRequest",
    "FirewallHelperClient",
    "FirewallHelperDaemon",
    "FirewallResult",
    "HelperRequest",
    "PolicyDecision",
    "PolicyGate",
    "RateLimitPortRequest",
    "RemoveRateLimitRequest",
    "RuleStateStore",
    "UnblockIPRequest",
]


def __getattr__(name: str) -> Any:
    """Lazy-export helper_daemon symbols so `-m aishield.firewall.helper_daemon` stays clean."""
    if name in ("FirewallHelperClient", "FirewallHelperDaemon"):
        mod = importlib.import_module("aishield.firewall.helper_daemon")
        return getattr(mod, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
