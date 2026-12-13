"""Firewall execution adapters (Linux kernel iptables-nft and dry-run)."""

from __future__ import annotations

from aishield.firewall.adapters.base import BaseFirewallAdapter
from aishield.firewall.adapters.dry_run import DryRunFirewallAdapter
from aishield.firewall.adapters.iptables_nft import (
    CommandResult,
    IPTablesNftAdapter,
    parse_iptables_verbose_counters,
)

__all__ = [
    "BaseFirewallAdapter",
    "CommandResult",
    "DryRunFirewallAdapter",
    "IPTablesNftAdapter",
    "parse_iptables_verbose_counters",
]
