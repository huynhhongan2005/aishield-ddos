"""Unit tests for Tier 3 Unix-socket Firewall Helper daemon & persistent TTL store."""

from __future__ import annotations

import asyncio
import subprocess
import sys
import time
from pathlib import Path

from aishield.firewall.adapters import DryRunFirewallAdapter
from aishield.firewall.helper_daemon import (
    FirewallHelperClient,
    FirewallHelperDaemon,
    dispatch_helper_request,
)
from aishield.firewall.models import BlockIPRequest


async def test_unix_socket_helper_allowlist_and_ttl(tmp_path: Path) -> None:
    store_path = tmp_path / "rules.json"
    sock_path = tmp_path / "fw-helper.sock"
    adapter = DryRunFirewallAdapter(state_store_path=store_path)
    daemon = FirewallHelperDaemon(adapter=adapter, socket_path=sock_path, socket_mode=0o600)

    await daemon.start()
    try:
        client = FirewallHelperClient(socket_path=sock_path)

        # Valid block_ip RPC
        res = await asyncio.to_thread(
            client.call,
            "block_ip",
            {"ip_address": "10.200.0.50", "protocol": "tcp", "ttl_seconds": 60},
        )
        assert res.status == "SUCCESS"
        assert res.rule_id == "block_tcp_10_200_0_50"
        assert len(res.receipt_sha256) == 64

        # Idempotent re-block returns NOOP without duplicating rule
        res2 = await asyncio.to_thread(
            client.call,
            "block_ip",
            {"ip_address": "10.200.0.50", "protocol": "tcp", "ttl_seconds": 60},
        )
        assert res2.status == "NOOP"

        # Query rules returns 1 rule
        rules_res = await asyncio.to_thread(client.call, "get_firewall_rules")
        assert len(rules_res.rules) == 1

        # Persistence check: new adapter reading same store_path sees the rule
        reloaded = DryRunFirewallAdapter(state_store_path=store_path)
        assert reloaded.is_blocked("10.200.0.50") is True

        # Unblock works cleanly
        unblock = await asyncio.to_thread(
            client.call, "unblock_ip", {"ip_address": "10.200.0.50"}
        )
        assert unblock.status == "SUCCESS"

        # Operator admin_flush_chain convenience method works cleanly
        await asyncio.to_thread(client.call, "block_ip", {"ip_address": "10.200.0.52"})
        flushed = await asyncio.to_thread(client.admin_flush_chain)
        assert flushed.status == "SUCCESS"
        assert flushed.details["flushed_count"] == 1
    finally:
        await daemon.stop()


def test_ttl_expiration_and_allowlist_rejection(tmp_path: Path) -> None:
    adapter = DryRunFirewallAdapter(state_store_path=tmp_path / "ttl.json")
    adapter.block_ip(BlockIPRequest(ip_address="10.200.0.51", ttl_seconds=10))
    rule = next(iter(adapter._rules.values()))
    rule.expires_at = time.time() - 1.0
    pruned = adapter.prune_expired()
    assert pruned.details["expired_rule_ids"] == ["block_all_10_200_0_51"]
    assert adapter.is_blocked("10.200.0.51") is False

    # Disallowed operation rejected by strict HelperRequest allowlist
    rejected = dispatch_helper_request(
        adapter, {"operation": "exec_shell", "payload": {"cmd": "id"}}
    )
    assert rejected.status == "ERROR"
    assert "Validation failed" in rejected.message


def test_helper_daemon_module_runs_without_runpy_warning() -> None:
    proc = subprocess.run(
        [
            sys.executable,
            "-W",
            "error::RuntimeWarning",
            "-m",
            "aishield.firewall.helper_daemon",
            "--help",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0
    assert "RuntimeWarning" not in proc.stderr
