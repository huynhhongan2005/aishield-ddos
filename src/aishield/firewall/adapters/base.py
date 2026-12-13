"""Abstract base interface for firewall execution adapters."""

from __future__ import annotations

from abc import ABC, abstractmethod

from aishield.firewall.models import (
    BlockIPRequest,
    FirewallResult,
    RateLimitPortRequest,
    RemoveRateLimitRequest,
    UnblockIPRequest,
)


class BaseFirewallAdapter(ABC):
    """Deterministic interface shared by iptables-nft (live) and dry-run (CI) adapters."""

    @abstractmethod
    def block_ip(self, req: BlockIPRequest) -> FirewallResult:
        """Idempotently drop packets from req.ip_address."""

    @abstractmethod
    def unblock_ip(self, req: UnblockIPRequest) -> FirewallResult:
        """Idempotently remove drop rules targeting req.ip_address."""

    @abstractmethod
    def rate_limit_port(self, req: RateLimitPortRequest) -> FirewallResult:
        """Apply per-source hashlimit rate limiting on req.port with exempt_ips."""

    @abstractmethod
    def remove_rate_limit(self, req: RemoveRateLimitRequest) -> FirewallResult:
        """Remove per-source rate limiting on req.port."""

    @abstractmethod
    def get_active_rules(self) -> FirewallResult:
        """Return active AIShield-owned rules with current packet/byte drop counters."""

    @abstractmethod
    def prune_expired(self) -> FirewallResult:
        """Expire rules whose TTL has elapsed."""

    @abstractmethod
    def admin_flush_chain(self) -> FirewallResult:
        """Administrative-only chain reset (never exposed as an AI agent MCP tool)."""
