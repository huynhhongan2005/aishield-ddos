"""Real Linux kernel iptables-nft adapter executing inside ns-victim (shell=False)."""

from __future__ import annotations

import re
import shlex
import subprocess
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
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

COMMENT_RE = re.compile(r"/\*\s*(aishield:[a-zA-Z0-9_.:-]+)\s*\*/")


@dataclass(frozen=True)
class CommandResult:
    returncode: int
    stdout: str
    stderr: str


CommandRunner = Callable[[list[str]], CommandResult]


def default_subprocess_runner(argv: list[str]) -> CommandResult:
    """Execute argv with shell=False to prevent command injection."""
    proc = subprocess.run(argv, capture_output=True, text=True, check=False, timeout=10)
    return CommandResult(returncode=proc.returncode, stdout=proc.stdout, stderr=proc.stderr)


def parse_iptables_verbose_counters(
    output: str, comment_prefix: str = "aishield:"
) -> dict[str, tuple[int, int]]:
    """Parse `iptables-nft -L <CHAIN> -v -n -x` output into {comment: (pkts, bytes)}."""
    counters: dict[str, tuple[int, int]] = {}
    for line in output.splitlines():
        match = COMMENT_RE.search(line)
        if not match:
            continue
        comment = match.group(1)
        if not comment.startswith(comment_prefix):
            continue
        parts = line.split()
        if len(parts) >= 3 and parts[0].isdigit() and parts[1].isdigit():
            pkts = int(parts[0])
            num_bytes = int(parts[1])
            prev_pkts, prev_bytes = counters.get(comment, (0, 0))
            counters[comment] = (prev_pkts + pkts, prev_bytes + num_bytes)
    return counters


class IPTablesNftAdapter(BaseFirewallAdapter):
    """Linux iptables-nft adapter with comment ownership and per-source hashlimit."""

    def __init__(
        self,
        binary: str = "/usr/sbin/iptables-nft",
        namespace: str | None = "ns-victim",
        chain_name: str = "AISHIELD_DDOS",
        comment_prefix: str = "aishield:",
        state_store_path: Path | None = None,
        runner: CommandRunner | None = None,
    ) -> None:
        self.binary = binary
        self.namespace = namespace
        self.chain_name = chain_name
        self.comment_prefix = comment_prefix
        self._runner = runner or default_subprocess_runner
        self._lock = threading.Lock()
        self._store = RuleStateStore(state_store_path) if state_store_path else None

    def _build_argv(self, iptables_args: list[str]) -> list[str]:
        if self.namespace:
            return ["ip", "netns", "exec", self.namespace, self.binary, *iptables_args]
        return [self.binary, *iptables_args]

    def _run(self, iptables_args: list[str]) -> CommandResult:
        return self._runner(self._build_argv(iptables_args))

    def ensure_chain(self) -> None:
        """Ensure the dedicated chain exists and is jumped from INPUT."""
        self._run(["-N", self.chain_name])
        chk = self._run(["-C", "INPUT", "-j", self.chain_name])
        if chk.returncode != 0:
            self._run(["-I", "INPUT", "1", "-j", self.chain_name])

    @staticmethod
    def _ip_rule_id(ip_address: str, protocol: str) -> str:
        return f"block_{protocol}_{ip_address.replace('.', '_')}"

    @staticmethod
    def _rl_rule_id(port: int, protocol: str) -> str:
        return f"rl_{protocol}_{port}"

    def _delete_rules_by_comment_locked(self, comment: str) -> int:
        """Delete AIShield-owned rules by matching -S output (never raw line numbers)."""
        listed = self._run(["-S", self.chain_name])
        if listed.returncode != 0:
            return 0
        removed = 0
        for line in listed.stdout.splitlines():
            if not line.startswith(f"-A {self.chain_name} "):
                continue
            if f"--comment {comment}" not in line and f'--comment "{comment}"' not in line:
                continue
            tokens = shlex.split(line)
            if tokens and tokens[0] == "-A":
                tokens[0] = "-D"
                res = self._run(tokens)
                if res.returncode == 0:
                    removed += 1
        return removed

    def _ensure_exempt_ip_locked(self, ip_address: str) -> None:
        """Insert a top-of-chain ACCEPT rule protecting legitimate clients from port throttling."""
        comment = f"{self.comment_prefix}exempt_{ip_address.replace('.', '_')}"
        rule_spec = [
            self.chain_name,
            "-s",
            ip_address,
            "-m",
            "comment",
            "--comment",
            comment,
            "-j",
            "ACCEPT",
        ]
        chk = self._run(["-C", *rule_spec])
        if chk.returncode != 0:
            self._run(["-I", self.chain_name, "1", *rule_spec[1:]])

    def block_ip(self, req: BlockIPRequest) -> FirewallResult:
        with self._lock:
            self.ensure_chain()
            rule_id = self._ip_rule_id(req.ip_address, req.protocol)
            comment = f"{self.comment_prefix}{rule_id}"
            now = time.time()
            applied_at = utc_iso_now()

            spec: list[str] = ["-s", req.ip_address]
            if req.protocol in ("tcp", "udp"):
                spec.extend(["-p", req.protocol])
            spec.extend(["-m", "comment", "--comment", comment, "-j", "DROP"])

            chk = self._run(["-C", self.chain_name, *spec])
            already_present = chk.returncode == 0
            if not already_present:
                res = self._run(["-I", self.chain_name, "1", *spec])
                if res.returncode != 0:
                    return FirewallResult(
                        status="ERROR",
                        action="block_ip",
                        rule_id=rule_id,
                        message=f"iptables-nft block_ip failed: {res.stderr.strip()}",
                        mode="LIVE_IPTABLES_NFT",
                        applied_at=applied_at,
                    )

            existing = self._store.get(rule_id) if self._store else None
            rule = ActiveRule(
                rule_id=rule_id,
                action="DROP_IP",
                target=req.ip_address,
                protocol=req.protocol,
                created_at=existing.created_at if existing else now,
                expires_at=now + req.ttl_seconds,
                ttl_remaining_seconds=req.ttl_seconds,
                reason=req.reason,
                comment=comment,
                mode="LIVE_IPTABLES_NFT",
            )
            if self._store:
                self._store.upsert(rule)

            status = "NOOP" if already_present else "SUCCESS"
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
                message=(
                    f"Refreshed TTL for existing block rule {rule_id}"
                    if already_present
                    else f"Injected kernel DROP rule {rule_id} for {req.ip_address}"
                ),
                mode="LIVE_IPTABLES_NFT",
                applied_at=applied_at,
                receipt_sha256=receipt,
                details=rule.model_dump(),
            )

    def unblock_ip(self, req: UnblockIPRequest) -> FirewallResult:
        with self._lock:
            applied_at = utc_iso_now()
            removed_total = 0
            removed_ids: list[str] = []
            for proto in ("all", "tcp", "udp"):
                rule_id = self._ip_rule_id(req.ip_address, proto)
                comment = f"{self.comment_prefix}{rule_id}"
                removed = self._delete_rules_by_comment_locked(comment)
                if removed > 0:
                    removed_total += removed
                    removed_ids.append(rule_id)
                if self._store:
                    self._store.remove(rule_id)

            if removed_total == 0:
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
                    message=f"No AIShield block rule found for {req.ip_address}",
                    mode="LIVE_IPTABLES_NFT",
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
                message=f"Removed {removed_total} kernel rule(s) for {req.ip_address}",
                mode="LIVE_IPTABLES_NFT",
                applied_at=applied_at,
                receipt_sha256=receipt,
                details={"removed_rule_ids": removed_ids},
            )

    def rate_limit_port(self, req: RateLimitPortRequest) -> FirewallResult:
        with self._lock:
            self.ensure_chain()
            for exempt_ip in req.exempt_ips:
                self._ensure_exempt_ip_locked(exempt_ip)

            rule_id = self._rl_rule_id(req.port, req.protocol)
            comment = f"{self.comment_prefix}{rule_id}"
            now = time.time()
            applied_at = utc_iso_now()

            self._delete_rules_by_comment_locked(comment)

            spec = [
                "-p",
                req.protocol,
                "--dport",
                str(req.port),
                "-m",
                "hashlimit",
                "--hashlimit-above",
                req.rate,
                "--hashlimit-burst",
                str(req.burst),
                "--hashlimit-mode",
                "srcip",
                "--hashlimit-name",
                rule_id,
                "-m",
                "comment",
                "--comment",
                comment,
                "-j",
                "DROP",
            ]
            res = self._run(["-A", self.chain_name, *spec])
            if res.returncode != 0:
                return FirewallResult(
                    status="ERROR",
                    action="rate_limit_port",
                    rule_id=rule_id,
                    message=f"iptables-nft hashlimit failed: {res.stderr.strip()}",
                    mode="LIVE_IPTABLES_NFT",
                    applied_at=applied_at,
                )

            rule = ActiveRule(
                rule_id=rule_id,
                action="RATE_LIMIT_PORT",
                target=f"{req.protocol}/{req.port}",
                protocol=req.protocol,
                port=req.port,
                rate=req.rate,
                burst=req.burst,
                created_at=now,
                expires_at=None,
                ttl_remaining_seconds=None,
                reason=req.reason,
                comment=comment,
                mode="LIVE_IPTABLES_NFT",
            )
            if self._store:
                self._store.upsert(rule)

            receipt = compute_receipt_sha256(
                {
                    "action": "rate_limit_port",
                    "rule_id": rule_id,
                    "status": "SUCCESS",
                    "port": req.port,
                    "protocol": req.protocol,
                    "applied_at": applied_at,
                }
            )
            return FirewallResult(
                status="SUCCESS",
                action="rate_limit_port",
                rule_id=rule_id,
                message=(
                    f"Applied per-source hashlimit {req.rate} (burst {req.burst}) "
                    f"on {req.protocol}/{req.port} (exempt: {req.exempt_ips})"
                ),
                mode="LIVE_IPTABLES_NFT",
                applied_at=applied_at,
                receipt_sha256=receipt,
                details={**rule.model_dump(), "exempt_ips": req.exempt_ips},
            )

    def remove_rate_limit(self, req: RemoveRateLimitRequest) -> FirewallResult:
        with self._lock:
            applied_at = utc_iso_now()
            rule_id = self._rl_rule_id(req.port, req.protocol)
            comment = f"{self.comment_prefix}{rule_id}"
            removed = self._delete_rules_by_comment_locked(comment)
            if self._store:
                self._store.remove(rule_id)
            if removed == 0:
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
                    message=f"No rate limit rule found on {req.protocol}/{req.port}",
                    mode="LIVE_IPTABLES_NFT",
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
                message=f"Removed rate limit rule {rule_id}",
                mode="LIVE_IPTABLES_NFT",
                applied_at=applied_at,
                receipt_sha256=receipt,
            )

    def prune_expired(self) -> FirewallResult:
        with self._lock:
            expired_ids: list[str] = []
            if self._store:
                for rule in self._store.find_expired():
                    self._delete_rules_by_comment_locked(rule.comment)
                    self._store.remove(rule.rule_id)
                    expired_ids.append(rule.rule_id)
            return FirewallResult(
                status="SUCCESS",
                action="prune_expired",
                message=f"Pruned {len(expired_ids)} expired kernel rule(s)",
                mode="LIVE_IPTABLES_NFT",
                details={"expired_rule_ids": expired_ids},
            )

    def get_active_rules(self) -> FirewallResult:
        with self._lock:
            res = self._run(["-L", self.chain_name, "-v", "-n", "-x"])
            if res.returncode != 0:
                return FirewallResult(
                    status="ERROR",
                    action="get_firewall_rules",
                    message=f"Failed to read {self.chain_name}: {res.stderr.strip()}",
                    mode="LIVE_IPTABLES_NFT",
                )

            now = time.time()
            counters = parse_iptables_verbose_counters(res.stdout, self.comment_prefix)
            rules: list[ActiveRule] = []
            stored_by_comment: dict[str, ActiveRule] = {}
            if self._store:
                for r in self._store.list_all():
                    stored_by_comment[r.comment] = r

            for comment, (pkts, num_bytes) in counters.items():
                if comment.startswith(f"{self.comment_prefix}exempt_"):
                    continue
                if comment in stored_by_comment:
                    rule = stored_by_comment[comment].model_copy(deep=True)
                    rule.packets_dropped = pkts
                    rule.bytes_dropped = num_bytes
                    rule.packets = pkts
                    rule.bytes = num_bytes
                    rule.ttl_remaining_seconds = (
                        max(0, int(round(rule.expires_at - now)))
                        if rule.expires_at is not None
                        else None
                    )
                    rules.append(rule)
                else:
                    rule_id = comment.removeprefix(self.comment_prefix)
                    action = "RATE_LIMIT_PORT" if rule_id.startswith("rl_") else "DROP_IP"
                    rules.append(
                        ActiveRule(
                            rule_id=rule_id,
                            action=action,
                            target=rule_id,
                            protocol="all",
                            created_at=now,
                            packets_dropped=pkts,
                            bytes_dropped=num_bytes,
                            packets=pkts,
                            bytes=num_bytes,
                            comment=comment,
                            mode="LIVE_IPTABLES_NFT",
                        )
                    )

            return FirewallResult(
                status="SUCCESS",
                action="get_firewall_rules",
                message=f"{len(rules)} active kernel rule(s) in {self.chain_name}",
                mode="LIVE_IPTABLES_NFT",
                rules=rules,
            )

    def admin_flush_chain(self) -> FirewallResult:
        with self._lock:
            applied_at = utc_iso_now()
            res = self._run(["-F", self.chain_name])
            cleared = self._store.clear() if self._store else 0
            if res.returncode != 0:
                return FirewallResult(
                    status="ERROR",
                    action="admin_flush_chain",
                    message=f"Failed to flush {self.chain_name}: {res.stderr.strip()}",
                    mode="LIVE_IPTABLES_NFT",
                    applied_at=applied_at,
                )
            receipt = compute_receipt_sha256(
                {"action": "admin_flush_chain", "cleared": cleared, "applied_at": applied_at}
            )
            return FirewallResult(
                status="SUCCESS",
                action="admin_flush_chain",
                message=f"Flushed chain {self.chain_name} ({cleared} tracked rules cleared)",
                mode="LIVE_IPTABLES_NFT",
                applied_at=applied_at,
                receipt_sha256=receipt,
                details={"cleared_count": cleared},
            )
