"""Unit tests for iptables-nft and DryRun firewall adapters."""

from __future__ import annotations

from pathlib import Path

import pytest

from aishield.firewall.adapters import (
    CommandResult,
    DryRunFirewallAdapter,
    IPTablesNftAdapter,
    parse_iptables_verbose_counters,
)
from aishield.firewall.models import (
    BlockIPRequest,
    RateLimitPortRequest,
    RemoveRateLimitRequest,
    UnblockIPRequest,
)


def test_parse_iptables_verbose_counters() -> None:
    sample_output = "\n".join(
        [
            "Chain AISHIELD_DDOS (1 references)",
            " pkts bytes target prot opt in out source destination",
            " 0 0 ACCEPT all -- * * 10.200.0.20 0.0.0.0/0 /* aishield:exempt_10_200_0_20 */",
            " 1452 112840 DROP tcp -- * * 10.200.0.50 0.0.0.0/0"
            " /* aishield:block_tcp_10_200_0_50 */",
            " 310 24800 DROP udp -- * * 0.0.0.0/0 0.0.0.0/0 udp dpt:9090"
            " /* aishield:rl_udp_9090 */",
        ]
    )
    counters = parse_iptables_verbose_counters(sample_output)
    assert counters["aishield:block_tcp_10_200_0_50"] == (1452, 112840)
    assert counters["aishield:rl_udp_9090"] == (310, 24800)


def test_iptables_adapter_generates_safe_argv_and_hashlimit(tmp_path: Path) -> None:
    recorded_cmds: list[list[str]] = []

    def fake_runner(argv: list[str]) -> CommandResult:
        recorded_cmds.append(argv)
        if "-C" in argv:
            return CommandResult(returncode=1, stdout="", stderr="Bad rule")
        if "-S" in argv:
            return CommandResult(
                returncode=0,
                stdout=(
                    "-N AISHIELD_DDOS\n"
                    '-A AISHIELD_DDOS -s 10.200.0.50/32 -p tcp -m comment '
                    '--comment "aishield:block_tcp_10_200_0_50" -j DROP\n'
                ),
                stderr="",
            )
        if "-L" in argv:
            return CommandResult(
                returncode=0,
                stdout=(
                    "Chain AISHIELD_DDOS (1 references)\n"
                    "    pkts      bytes target     prot opt in     out     source\n"
                    "      42     4200 DROP       tcp  --  *      *       10.200.0.50"
                    " /* aishield:block_tcp_10_200_0_50 */\n"
                ),
                stderr="",
            )
        return CommandResult(returncode=0, stdout="", stderr="")

    adapter = IPTablesNftAdapter(
        binary="/usr/sbin/iptables-nft",
        namespace="ns-victim",
        state_store_path=tmp_path / "rules.json",
        runner=fake_runner,
    )

    # 1. Block IP embeds comment ownership, uses pinned iptables-nft, and emits SHA-256 receipt
    res = adapter.block_ip(
        BlockIPRequest(ip_address="10.200.0.50", protocol="tcp", ttl_seconds=120)
    )
    assert res.status == "SUCCESS"
    assert len(res.receipt_sha256) == 64
    insert_cmd = [c for c in recorded_cmds if "-I" in c and "10.200.0.50" in c][0]
    assert insert_cmd[:5] == ["ip", "netns", "exec", "ns-victim", "/usr/sbin/iptables-nft"]
    assert "aishield:block_tcp_10_200_0_50" in insert_cmd

    # 2. Query active rules merges store TTL with live iptables -L -v -n -x counters
    listed = adapter.get_active_rules()
    assert listed.status == "SUCCESS"
    assert len(listed.rules) == 1
    assert listed.rules[0].packets == 42
    assert listed.rules[0].bytes == 4200
    assert listed.rules[0].ttl_remaining_seconds is not None

    # 3. Rate limit inserts legitimate client ACCEPT exemption + hashlimit --hashlimit-mode srcip
    rl_res = adapter.rate_limit_port(
        RateLimitPortRequest(
            port=8080,
            protocol="tcp",
            rate="25/sec",
            burst=40,
            exempt_ips=["10.200.0.20"],
        )
    )
    assert rl_res.status == "SUCCESS"
    exempt_cmds = [c for c in recorded_cmds if "aishield:exempt_10_200_0_20" in c and "-I" in c]
    assert len(exempt_cmds) == 1
    assert "ACCEPT" in exempt_cmds[0]
    hashlimit_cmds = [c for c in recorded_cmds if "hashlimit" in c]
    assert len(hashlimit_cmds) == 1
    assert "--hashlimit-mode" in hashlimit_cmds[0]
    assert "srcip" in hashlimit_cmds[0]
    assert "--hashlimit-above" in hashlimit_cmds[0]

    # 4. Unblock deletes deterministically by matching -S spec (never raw line numbers)
    unblock_res = adapter.unblock_ip(UnblockIPRequest(ip_address="10.200.0.50"))
    assert unblock_res.status == "SUCCESS"
    delete_cmds = [c for c in recorded_cmds if "-D" in c]
    assert len(delete_cmds) == 1
    assert "10.200.0.50/32" in delete_cmds[0]


def test_dry_run_adapter_idempotency_and_counters(tmp_path: Path) -> None:
    adapter = DryRunFirewallAdapter(state_store_path=tmp_path / "dry.json")
    first = adapter.block_ip(BlockIPRequest(ip_address="10.200.0.50", protocol="tcp"))
    assert first.status == "SUCCESS"
    assert len(first.receipt_sha256) == 64

    second = adapter.block_ip(BlockIPRequest(ip_address="10.200.0.50", protocol="tcp"))
    assert second.status == "NOOP"

    assert first.rule_id is not None
    adapter.record_simulated_drop(first.rule_id, packets=15, size_bytes=1500)
    rules = adapter.get_active_rules().rules
    assert len(rules) == 1
    assert rules[0].packets == 15
    assert rules[0].bytes_dropped == 1500

    rl = adapter.rate_limit_port(
        RateLimitPortRequest(port=9090, protocol="udp", exempt_ips=["10.200.0.20"])
    )
    assert rl.status == "SUCCESS"
    rm_rl = adapter.remove_rate_limit(RemoveRateLimitRequest(port=9090, protocol="udp"))
    assert rm_rl.status == "SUCCESS"


def test_input_validation_blocks_injection() -> None:
    with pytest.raises(ValueError):
        BlockIPRequest(ip_address="10.200.0.50; rm -rf /")
    with pytest.raises(ValueError):
        RateLimitPortRequest(port=8080, protocol="tcp", rate="25/sec; id")
    with pytest.raises(ValueError):
        RateLimitPortRequest(port=70000, protocol="tcp", rate="25/sec")
