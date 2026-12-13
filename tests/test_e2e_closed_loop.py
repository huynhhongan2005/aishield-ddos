"""Cross-platform dry-run closed-loop E2E tests covering Demo Beats 1-4."""

from __future__ import annotations

from collections.abc import AsyncIterator, Callable
from contextlib import AsyncExitStack, asynccontextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Literal, cast

import httpx

from aishield.a2a import (
    A2AClient,
    ApprovalOutcomePayload,
    MessageRole,
    MessageType,
    TaskState,
    ThreatAlertPayload,
)
from aishield.agents import (
    AnalyzerAgent,
    create_analyzer_agent,
    create_approval_agent,
    create_planner_agent,
)
from aishield.config import AppSettings, load_policies, load_whitelist
from aishield.firewall.adapters.dry_run import DryRunFirewallAdapter
from aishield.firewall.models import (
    ActiveRule,
    BlockIPRequest,
    FirewallResult,
    RateLimitPortRequest,
    RemoveRateLimitRequest,
    UnblockIPRequest,
)
from aishield.firewall.policy_gate import PolicyGate
from aishield.ml.trainer import train_in_memory
from aishield.telemetry.collector import TelemetryCollector
from aishield.telemetry.schemas import SourceStat
from aishield.telemetry.target_server import create_target_app

_BLOCK_PROTOCOLS = ("all", "tcp", "udp")
_PORT_PROTOCOLS = ("tcp", "udp")


class InProcessDryRunMCPBridge:
    """Bridges FirewallMCPClientProtocol calls directly to Track A's DryRunFirewallAdapter."""

    def __init__(
        self,
        adapter: DryRunFirewallAdapter,
        *,
        default_exempt_ips: list[str] | None = None,
    ) -> None:
        self.adapter = adapter
        self._default_exempt_ips = list(default_exempt_ips or [])
        self.results: list[FirewallResult] = []

    def _record(self, result: FirewallResult) -> FirewallResult:
        self.results.append(result)
        return result

    async def block_ip(
        self,
        ip_address: str,
        protocol: str = "tcp",
        ttl_seconds: int = 300,
        reason: str = "",
    ) -> FirewallResult:
        """Apply a temporary IP drop rule through DryRunFirewallAdapter."""
        if protocol not in _BLOCK_PROTOCOLS:
            raise ValueError(f"Unsupported block_ip protocol: {protocol!r}")
        return self._record(
            self.adapter.block_ip(
                BlockIPRequest(
                    ip_address=ip_address,
                    protocol=cast(Literal["all", "tcp", "udp"], protocol),
                    ttl_seconds=ttl_seconds,
                    reason=reason,
                )
            )
        )

    async def unblock_ip(self, ip_address: str) -> FirewallResult:
        """Remove an active IP block rule through DryRunFirewallAdapter."""
        return self._record(self.adapter.unblock_ip(UnblockIPRequest(ip_address=ip_address)))

    async def rate_limit_port(
        self,
        port: int,
        protocol: str = "tcp",
        rate: str = "25/sec",
        burst: int = 40,
        reason: str = "",
        *,
        exempt_ips: list[str] | None = None,
    ) -> FirewallResult:
        """Apply a per-source rate limit with whitelisted client exemptions merged in."""
        if protocol not in _PORT_PROTOCOLS:
            raise ValueError(f"Unsupported rate_limit_port protocol: {protocol!r}")
        merged_exempt = list(dict.fromkeys([*self._default_exempt_ips, *(exempt_ips or [])]))
        return self._record(
            self.adapter.rate_limit_port(
                RateLimitPortRequest(
                    port=port,
                    protocol=cast(Literal["tcp", "udp"], protocol),
                    rate=rate,
                    burst=burst,
                    exempt_ips=merged_exempt,
                    reason=reason,
                )
            )
        )

    async def remove_rate_limit(self, port: int, protocol: str = "tcp") -> FirewallResult:
        """Remove a port rate limit rule through DryRunFirewallAdapter."""
        if protocol not in _PORT_PROTOCOLS:
            raise ValueError(f"Unsupported remove_rate_limit protocol: {protocol!r}")
        return self._record(
            self.adapter.remove_rate_limit(
                RemoveRateLimitRequest(
                    port=port,
                    protocol=cast(Literal["tcp", "udp"], protocol),
                )
            )
        )

    async def get_firewall_rules(self) -> list[ActiveRule]:
        """Return currently active dry-run firewall rules."""
        return list(self.adapter.get_active_rules().rules)


@dataclass(slots=True)
class _ClosedLoopHarness:
    """Wired in-process telemetry, A2A agents, PolicyGate, and dry-run firewall harness."""

    collector: TelemetryCollector
    adapter: DryRunFirewallAdapter
    mcp_bridge: InProcessDryRunMCPBridge
    analyzer_agent: AnalyzerAgent
    target_http: httpx.AsyncClient
    planner_client: A2AClient
    approval_client: A2AClient


@asynccontextmanager
async def _build_closed_loop_harness(
    tmp_path: Path,
    clock: Callable[[], float],
    *,
    rules_filename: str = "firewall_rules.json",
) -> AsyncIterator[_ClosedLoopHarness]:
    """Assemble and safely tear down the full closed loop over httpx.ASGITransport."""
    settings = AppSettings(firewall_mode="dry_run")
    settings.ml.sustained_windows_required = 2
    settings.ml.alert_cooldown_seconds = 10.0
    whitelist = load_whitelist()
    policies = load_policies()

    collector = TelemetryCollector(proc_net_dev_path=tmp_path / "missing", clock=clock)
    target_app = create_target_app(collector)
    adapter = DryRunFirewallAdapter(state_store_path=tmp_path / rules_filename)
    mcp_bridge = InProcessDryRunMCPBridge(
        adapter,
        default_exempt_ips=list(whitelist.legitimate_client_exemptions),
    )

    approval_agent = create_approval_agent(
        settings=settings,
        whitelist=whitelist,
        policies=policies,
        policy_gate=PolicyGate(whitelist=whitelist, policies=policies),
        mcp_client=mcp_bridge,
    )

    async with AsyncExitStack() as stack:
        approval_http = await stack.enter_async_context(
            httpx.AsyncClient(
                transport=httpx.ASGITransport(app=approval_agent.app),
                base_url="http://approval.local",
            )
        )
        approval_client = A2AClient("http://approval.local", http_client=approval_http)
        planner_agent = create_planner_agent(
            settings=settings,
            policies=policies,
            approval_client=approval_client,
        )
        planner_http = await stack.enter_async_context(
            httpx.AsyncClient(
                transport=httpx.ASGITransport(app=planner_agent.app),
                base_url="http://planner.local",
            )
        )
        planner_client = A2AClient("http://planner.local", http_client=planner_http)
        target_http = await stack.enter_async_context(
            httpx.AsyncClient(
                transport=httpx.ASGITransport(app=target_app),
                base_url="http://target.local",
            )
        )
        detector, _metrics = train_in_memory(seed=42)
        analyzer_agent = create_analyzer_agent(
            settings=settings,
            detector=detector,
            planner_client=planner_client,
            clock=clock,
        )
        stack.push_async_callback(analyzer_agent.aclose)
        yield _ClosedLoopHarness(
            collector=collector,
            adapter=adapter,
            mcp_bridge=mcp_bridge,
            analyzer_agent=analyzer_agent,
            target_http=target_http,
            planner_client=planner_client,
            approval_client=approval_client,
        )


def _rules_by_id(adapter: DryRunFirewallAdapter) -> dict[str, ActiveRule]:
    return {rule.rule_id: rule for rule in adapter.get_active_rules().rules}


async def test_e2e_closed_loop_beats_1_through_4(tmp_path: Path) -> None:
    now = 1000.0
    async with _build_closed_loop_harness(tmp_path, clock=lambda: now) as harness:
        # Beat 1: Clean baseline traffic produces NORMAL and zero firewall rules.
        for _ in range(5):
            harness.collector.record_http(
                src_ip="10.200.0.20",
                byte_count=180,
                status_code=200,
                latency_ms=2.0,
            )
        telemetry_resp = await harness.target_http.get("/internal/telemetry")
        beat1 = await harness.analyzer_agent.analyze_snapshot(telemetry_resp.json())
        assert beat1.is_anomaly is False
        assert beat1.attack_type == "NORMAL"
        assert harness.adapter.get_active_rules().rules == []

        # Beat 2: Single-IP HTTP flood triggers autonomous block_ip after 2 sustained windows.
        for window in range(2):
            now += 1.5
            for _ in range(300):
                harness.collector.record_http(
                    src_ip="10.200.0.50",
                    byte_count=320,
                    status_code=200,
                    latency_ms=8.0,
                )
            snap_json = (await harness.target_http.get("/internal/telemetry")).json()
            res = await harness.analyzer_agent.analyze_snapshot(snap_json)
            assert res.is_anomaly is True
            assert res.attack_type == "HTTP_FLOOD"
            if window == 0:
                assert harness.adapter.get_active_rules().rules == []

        rules_after_beat2 = _rules_by_id(harness.adapter)
        assert set(rules_after_beat2.keys()) == {"block_tcp_10_200_0_50"}
        drop_rule = rules_after_beat2["block_tcp_10_200_0_50"]
        assert drop_rule.action == "DROP_IP"
        assert drop_rule.target == "10.200.0.50"
        assert drop_rule.mode == "DRY_RUN"

        # Beat 3: Distributed HTTP flood pauses in TASK_STATE_INPUT_REQUIRED, executes on HITL.
        now += 15.0
        for _ in range(2):
            now += 1.5
            for idx in range(5):
                ip = f"10.200.0.{50 + idx}"
                for _ in range(70):
                    harness.collector.record_http(
                        src_ip=ip,
                        byte_count=300,
                        status_code=200,
                        latency_ms=12.0,
                    )
            snap_json = (await harness.target_http.get("/internal/telemetry")).json()
            res = await harness.analyzer_agent.analyze_snapshot(snap_json)
            assert res.is_anomaly is True
            assert res.attack_type == "DISTRIBUTED_FLOOD"

        pending = await harness.approval_client.list_tasks(state=TaskState.INPUT_REQUIRED)
        assert pending.total == 1
        hitl_task = pending.tasks[0]
        assert hitl_task.metadata.get("policy_id") == "POL-002"

        resumed = await harness.approval_client.send_payload(
            ApprovalOutcomePayload(
                proposal_id="hitl-e2e-approve",
                decision="approved",
                approved_by="soc-operator",
                reason="Verified distributed flood on SOC Dashboard",
            ),
            message_type=MessageType.APPROVAL_DECISION.value,
            role=MessageRole.USER,
            task_id=hitl_task.id,
        )
        assert resumed.status.state == TaskState.COMPLETED
        assert len(resumed.artifacts) == 1
        assert resumed.artifacts[0].name == "execution-receipt"
        assert resumed.artifacts[0].metadata.get("receipt_sha256")

        rules_after_beat3 = _rules_by_id(harness.adapter)
        assert set(rules_after_beat3.keys()) == {"block_tcp_10_200_0_50", "rl_tcp_8080"}
        tcp_rl_rule = rules_after_beat3["rl_tcp_8080"]
        assert tcp_rl_rule.action == "RATE_LIMIT_PORT"
        assert tcp_rl_rule.port == 8080
        assert tcp_rl_rule.protocol == "tcp"
        assert tcp_rl_rule.rate == "25/sec"
        assert tcp_rl_rule.burst == 40
        assert tcp_rl_rule.mode == "DRY_RUN"
        assert harness.mcp_bridge.results[-1].details["exempt_ips"] == ["10.200.0.20"]

        # Beat 4: Spoofed alert targeting protected gateway 10.200.0.1 is rejected by PolicyGate.
        spoofed_alert = ThreatAlertPayload(
            attack_type="HTTP_FLOOD",
            severity="CRITICAL",
            anomaly_score=-0.30,
            top_sources=[SourceStat(ip="10.200.0.1", packets=500, share=0.95)],
            http_rps=500.0,
            top_ip_share=0.95,
            sustained_windows=2,
        )
        beat4_task = await harness.planner_client.send_payload(
            spoofed_alert,
            message_type=MessageType.THREAT_ALERT.value,
            role=MessageRole.AGENT,
        )
        assert beat4_task.status.state == TaskState.COMPLETED
        assert beat4_task.metadata["mitigation_required"] is True
        assert beat4_task.metadata["policy_id"] == "POL-001"
        assert beat4_task.metadata["approval_state"] == TaskState.REJECTED.value
        assert len(beat4_task.artifacts) == 1
        assert beat4_task.artifacts[0].name == "mitigation-proposal"
        assert beat4_task.artifacts[0].metadata["approval_state"] == TaskState.REJECTED.value

        child_task = await harness.approval_client.get_task(
            beat4_task.metadata["approval_task_id"]
        )
        assert child_task.status.state == TaskState.REJECTED
        assert child_task.metadata.get("violated_category") == "protected_sources"
        assert child_task.status.message is not None
        outcome = child_task.status.message.extract_payload(ApprovalOutcomePayload)
        assert outcome.decision == "rejected"
        assert outcome.violated_category == "protected_sources"
        assert len(harness.adapter.get_active_rules().rules) == 2


async def test_e2e_udp_flood_triggers_anti_spoof_hitl(tmp_path: Path) -> None:
    now = 2000.0
    async with _build_closed_loop_harness(
        tmp_path,
        clock=lambda: now,
        rules_filename="udp_rules.json",
    ) as harness:
        for _ in range(2):
            now += 1.5
            for _ in range(500):
                harness.collector.record_udp(src_ip="10.200.0.50", byte_count=256)
            snap_json = (await harness.target_http.get("/internal/telemetry")).json()
            res = await harness.analyzer_agent.analyze_snapshot(snap_json)
            assert res.is_anomaly is True
            assert res.attack_type == "UDP_FLOOD"

        # Anti-spoofing rule (POL-003) pauses for HITL rather than autonomous IP block.
        assert harness.adapter.get_active_rules().rules == []
        pending = await harness.approval_client.list_tasks(state=TaskState.INPUT_REQUIRED)
        assert pending.total == 1
        hitl_task = pending.tasks[0]
        assert hitl_task.metadata.get("policy_id") == "POL-003"
        assert hitl_task.metadata["proposal"]["action"] == "rate_limit_port"

        resumed = await harness.approval_client.send_payload(
            ApprovalOutcomePayload(
                proposal_id="hitl-udp-approve",
                decision="approved",
                approved_by="soc-operator",
                reason="Approve UDP anti-spoof rate limit",
            ),
            message_type=MessageType.APPROVAL_DECISION.value,
            role=MessageRole.USER,
            task_id=hitl_task.id,
        )
        assert resumed.status.state == TaskState.COMPLETED
        assert len(resumed.artifacts) == 1
        assert resumed.artifacts[0].name == "execution-receipt"
        assert resumed.artifacts[0].metadata.get("receipt_sha256")

        rules = _rules_by_id(harness.adapter)
        assert set(rules.keys()) == {"rl_udp_9090"}
        udp_rule = rules["rl_udp_9090"]
        assert udp_rule.action == "RATE_LIMIT_PORT"
        assert udp_rule.port == 9090
        assert udp_rule.protocol == "udp"
        assert udp_rule.rate == "30/sec"
        assert udp_rule.burst == 50
        assert udp_rule.mode == "DRY_RUN"
        assert harness.mcp_bridge.results[-1].details["exempt_ips"] == ["10.200.0.20"]
