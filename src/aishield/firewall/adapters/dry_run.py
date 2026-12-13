"""In-memory Dry-Run firewall adapter strictly for unprivileged CI and unit tests."""

from __future__ import annotations

import threading
import time
from pathlib import Path

from aishield.firewall.adapters.base import BaseFirewallAdapter
from aishield.firewall.models import (
    ActiveRule,
    BlockIPRequest,
    FirewallResult,
    RateLimitPortRequest,
    RemoveRateLimitRequest,
    UnblockIPRequest,
    compute_receipt_sha256,
    utc_iso_now,
)
from aishield.firewall.store import RuleStateStore


def _ttl_remaining(expires_at: float | None, now: float) -> int | None:
    if expires_at is None:
        return None
    return max(0, int(round(expires_at - now)))


class DryRunFirewallAdapter(BaseFirewallAdapter):
    """Thread-safe dry-run adapter mirroring iptables-nft idempotency and comment ownership."""

    def __init__(
        self,
        state_store_path: Path | None = None,
        comment_prefix: str = "aishield:",
    ) -> None:
        self._lock = threading.Lock()
        self.comment_prefix = comment_prefix
        self._store = RuleStateStore(state_store_path) if state_store_path else None
        self._rules: dict[str, ActiveRule] = {}
        self._exempt_ips: set[str] = set()
        if self._store:
            for rule in self._store.list_all():
                self._rules[rule.rule_id] = rule

    @staticmethod
    def _ip_rule_id(ip_address: str, protocol: str) -> str:
        return f"block_{protocol}_{ip_address.replace('.', '_')}"

    @staticmethod
    def _rl_rule_id(port: int, protocol: str) -> str:
        return f"rl_{protocol}_{port}"

    def block_ip(self, req: BlockIPRequest) -> FirewallResult:
        with self._lock:
            self._prune_locked()
            rule_id = self._ip_rule_id(req.ip_address, req.protocol)
            now = time.time()
            applied_at = utc_iso_now()
            existing = self._rules.get(rule_id)
            rule = ActiveRule(
                rule_id=rule_id,
                action="DROP_IP",
                target=req.ip_address,
                protocol=req.protocol,
                created_at=existing.created_at if existing else now,
                expires_at=now + req.ttl_seconds,
                ttl_remaining_seconds=req.ttl_seconds,
                packets_dropped=existing.packets_dropped if existing else 0,
                bytes_dropped=existing.bytes_dropped if existing else 0,
                packets=existing.packets if existing else 0,
                bytes=existing.bytes if existing else 0,
                reason=req.reason,
                comment=f"{self.comment_prefix}{rule_id}",
                mode="DRY_RUN",
            )
            self._rules[rule_id] = rule
            if self._store:
                self._store.upsert(rule)
            status = "NOOP" if existing else "SUCCESS"
            msg = (
                f"[DRY-RUN] Refreshed block rule for {req.ip_address}"
                if existing
                else f"[DRY-RUN] Blocked {req.ip_address} ({req.protocol}, TTL {req.ttl_seconds}s)"
            )
            receipt = compute_receipt_sha256(
                {
                    "action": "block_ip",
                    "rule_id": rule_id,
                    "status": status,
                    "target": req.ip_address,
                    "applied_at": applied_at,
                }
            )
            return FirewallResult(
                status=status,
                action="block_ip",
                rule_id=rule_id,
                message=msg,
                mode="DRY_RUN",
                applied_at=applied_at,
                receipt_sha256=receipt,
                details=rule.model_dump(),
            )

    def unblock_ip(self, req: UnblockIPRequest) -> FirewallResult:
        with self._lock:
            applied_at = utc_iso_now()
            removed_ids: list[str] = []
            for rid, rule in list(self._rules.items()):
                if rule.action == "DROP_IP" and rule.target == req.ip_address:
                    self._rules.pop(rid, None)
                    if self._store:
                        self._store.remove(rid)
                    removed_ids.append(rid)
            if not removed_ids:
                receipt = compute_receipt_sha256(
                    {
                        "action": "unblock_ip",
                        "status": "NOT_FOUND",
                        "target": req.ip_address,
                        "applied_at": applied_at,
                    }
                )
                return FirewallResult(
                    status="NOT_FOUND",
                    action="unblock_ip",
                    message=f"[DRY-RUN] No active block rule found for {req.ip_address}",
                    mode="DRY_RUN",
                    applied_at=applied_at,
                    receipt_sha256=receipt,
                )
            receipt = compute_receipt_sha256(
                {
                    "action": "unblock_ip",
                    "rule_id": removed_ids[0],
                    "status": "SUCCESS",
                    "target": req.ip_address,
                    "applied_at": applied_at,
                }
            )
            return FirewallResult(
                status="SUCCESS",
                action="unblock_ip",
                rule_id=removed_ids[0],
                message=f"[DRY-RUN] Removed {len(removed_ids)} rule(s) for {req.ip_address}",
                mode="DRY_RUN",
                applied_at=applied_at,
                receipt_sha256=receipt,
                details={"removed_rule_ids": removed_ids},
            )

    def rate_limit_port(self, req: RateLimitPortRequest) -> FirewallResult:
        with self._lock:
            self._prune_locked()
            self._exempt_ips.update(req.exempt_ips)
            rule_id = self._rl_rule_id(req.port, req.protocol)
            now = time.time()
            applied_at = utc_iso_now()
            existing = self._rules.get(rule_id)
            rule = ActiveRule(
                rule_id=rule_id,
                action="RATE_LIMIT_PORT",
                target=f"{req.protocol}/{req.port}",
                protocol=req.protocol,
                port=req.port,
                rate=req.rate,
                burst=req.burst,
                created_at=existing.created_at if existing else now,
                expires_at=None,
                ttl_remaining_seconds=None,
                packets_dropped=existing.packets_dropped if existing else 0,
                bytes_dropped=existing.bytes_dropped if existing else 0,
                packets=existing.packets if existing else 0,
                bytes=existing.bytes if existing else 0,
                reason=req.reason,
                comment=f"{self.comment_prefix}{rule_id}",
                mode="DRY_RUN",
            )
            self._rules[rule_id] = rule
            if self._store:
                self._store.upsert(rule)
            status = "NOOP" if existing else "SUCCESS"
            receipt = compute_receipt_sha256(
                {
                    "action": "rate_limit_port",
                    "rule_id": rule_id,
                    "status": status,
                    "port": req.port,
                    "protocol": req.protocol,
                    "applied_at": applied_at,
                }
            )
            return FirewallResult(
                status=status,
                action="rate_limit_port",
                rule_id=rule_id,
                message=(
                    f"[DRY-RUN] Applied per-source hashlimit {req.rate} "
                    f"(burst {req.burst}) on {req.protocol}/{req.port}"
                ),
                mode="DRY_RUN",
                applied_at=applied_at,
                receipt_sha256=receipt,
                details={
                    **rule.model_dump(),
                    "exempt_ips": sorted(self._exempt_ips),
                },
            )

    def remove_rate_limit(self, req: RemoveRateLimitRequest) -> FirewallResult:
        with self._lock:
            applied_at = utc_iso_now()
            rule_id = self._rl_rule_id(req.port, req.protocol)
            removed = self._rules.pop(rule_id, None)
            if self._store:
                self._store.remove(rule_id)
            if removed is None:
                receipt = compute_receipt_sha256(
                    {
                        "action": "remove_rate_limit",
                        "rule_id": rule_id,
                        "status": "NOT_FOUND",
                        "applied_at": applied_at,
                    }
                )
                return FirewallResult(
                    status="NOT_FOUND",
                    action="remove_rate_limit",
                    message=f"[DRY-RUN] No rate limit on {req.protocol}/{req.port}",
                    mode="DRY_RUN",
                    applied_at=applied_at,
                    receipt_sha256=receipt,
                )
            receipt = compute_receipt_sha256(
                {
                    "action": "remove_rate_limit",
                    "rule_id": rule_id,
                    "status": "SUCCESS",
                    "applied_at": applied_at,
                }
            )
            return FirewallResult(
                status="SUCCESS",
                action="remove_rate_limit",
                rule_id=rule_id,
                message=f"[DRY-RUN] Removed rate limit on {req.protocol}/{req.port}",
                mode="DRY_RUN",
                applied_at=applied_at,
                receipt_sha256=receipt,
            )

    def _prune_locked(self) -> list[str]:
        now = time.time()
        expired = [
            rid
            for rid, rule in self._rules.items()
            if rule.expires_at is not None and rule.expires_at <= now
        ]
        for rid in expired:
            self._rules.pop(rid, None)
            if self._store:
                self._store.remove(rid)
        return expired

    def prune_expired(self) -> FirewallResult:
        with self._lock:
            expired = self._prune_locked()
            return FirewallResult(
                status="SUCCESS",
                action="prune_expired",
                message=f"[DRY-RUN] Pruned {len(expired)} expired rule(s)",
                mode="DRY_RUN",
                details={"expired_rule_ids": expired},
            )

    def get_active_rules(self) -> FirewallResult:
        with self._lock:
            self._prune_locked()
            now = time.time()
            rules: list[ActiveRule] = []
            for r in self._rules.values():
                copy_rule = r.model_copy(deep=True)
                copy_rule.ttl_remaining_seconds = _ttl_remaining(copy_rule.expires_at, now)
                rules.append(copy_rule)
            return FirewallResult(
                status="SUCCESS",
                action="get_firewall_rules",
                message=f"[DRY-RUN] {len(rules)} active rule(s)",
                mode="DRY_RUN",
                rules=rules,
            )

    def admin_flush_chain(self) -> FirewallResult:
        with self._lock:
            applied_at = utc_iso_now()
            count = len(self._rules)
            self._rules.clear()
            self._exempt_ips.clear()
            if self._store:
                self._store.clear()
            receipt = compute_receipt_sha256(
                {"action": "admin_flush_chain", "count": count, "applied_at": applied_at}
            )
            return FirewallResult(
                status="SUCCESS",
                action="admin_flush_chain",
                message=f"[DRY-RUN] Flushed {count} rule(s)",
                mode="DRY_RUN",
                applied_at=applied_at,
                receipt_sha256=receipt,
                details={"flushed_count": count},
            )

    def is_blocked(self, ip_address: str) -> bool:
        with self._lock:
            self._prune_locked()
            return any(
                r.action == "DROP_IP" and r.target == ip_address for r in self._rules.values()
            )

    def record_simulated_drop(self, rule_id: str, packets: int = 1, size_bytes: int = 128) -> None:
        """Helper for unit tests simulating dropped traffic telemetry."""
        with self._lock:
            if rule_id in self._rules:
                self._rules[rule_id].packets_dropped += packets
                self._rules[rule_id].bytes_dropped += size_bytes
                self._rules[rule_id].packets += packets
                self._rules[rule_id].bytes += size_bytes
