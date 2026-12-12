"""Unit and integration tests for Track C PR 2 (Planner, Approval, PolicyGate & HITL)."""

from __future__ import annotations

import subprocess
import sys
from dataclasses import dataclass
from typing import Any

import httpx
import pytest

from aishield.a2a import (
    A2AClient,
    A2AMessage,
    ApprovalOutcomePayload,
    MessageRole,
    MessageType,
    MitigationProposalPayload,
    TaskState,
    TextPart,
    ThreatAlertPayload,
)
from aishield.agents import (
    DryRunFirewallMCPClient,
    LocalPolicyGate,
    PolicyDecision,
    create_approval_agent,
    create_planner_agent,
)
from aishield.config import AppSettings
from aishield.telemetry.schemas import SourceStat


class RecordingMCPClient(DryRunFirewallMCPClient):
    """Dry-run MCP client that records every tool call for assertions."""

    def __init__(self, *, fail_on_call: bool = False) -> None:
        super().__init__()
        self.calls: list[tuple[str, dict[str, Any]]] = []
        self.fail_on_call = fail_on_call

    async def block_ip(
        self,
        ip_address: str,
        protocol: str = "tcp",
        ttl_seconds: int = 300,
        reason: str = "",
    ) -> dict[str, Any]:
        self.calls.append(
            (
                "block_ip",
                {
                    "ip_address": ip_address,
                    "protocol": protocol,
                    "ttl_seconds": ttl_seconds,
                    "reason": reason,
                },
            )
        )
        if self.fail_on_call:
            raise RuntimeError("Simulated MCP transport failure")
        return await super().block_ip(
            ip_address=ip_address,
            protocol=protocol,
            ttl_seconds=ttl_seconds,
            reason=reason,
        )

    async def rate_limit_port(
        self,
        port: int,
        protocol: str = "tcp",
        rate: str = "25/sec",
        burst: int = 40,
        reason: str = "",
    ) -> dict[str, Any]:
        self.calls.append(
            (
                "rate_limit_port",
                {
                    "port": port,
                    "protocol": protocol,
                    "rate": rate,
                    "burst": burst,
                    "reason": reason,
                },
            )
        )
        if self.fail_on_call:
            raise RuntimeError("Simulated MCP transport failure")
        return await super().rate_limit_port(
            port=port,
            protocol=protocol,
            rate=rate,
            burst=burst,
            reason=reason,
        )


def _build_wired_agents(
    *,
    mcp_client: RecordingMCPClient | None = None,
    policy_gate: Any | None = None,
) -> tuple[Any, Any, RecordingMCPClient, httpx.AsyncClient, httpx.AsyncClient]:
    """Create in-process Planner & Approval agents wired via httpx.ASGITransport."""
    mcp = mcp_client or RecordingMCPClient()
    approval = create_approval_agent(
        policy_gate=policy_gate or LocalPolicyGate(),
        mcp_client=mcp,
    )
    approval_http = httpx.AsyncClient(
        transport=httpx.ASGITransport(app=approval.app),
        base_url="http://approval.local",
    )
    approval_client = A2AClient("http://approval.local", http_client=approval_http)
    planner = create_planner_agent(approval_client=approval_client)
    planner_http = httpx.AsyncClient(
        transport=httpx.ASGITransport(app=planner.app),
        base_url="http://planner.local",
    )
    return planner, approval, mcp, planner_http, approval_http


async def test_beat2_concentrated_http_flood_autonomous_block_ip() -> None:
    _planner, _approval, mcp, planner_http, approval_http = _build_wired_agents()
    try:
        planner_client = A2AClient("http://planner.local", http_client=planner_http)
        approval_client = A2AClient("http://approval.local", http_client=approval_http)

        alert = ThreatAlertPayload(
            attack_type="HTTP_FLOOD",
            severity="CRITICAL",
            anomaly_score=-0.45,
            deviations={"http_rps": 15.0, "top_ip_share": 8.0},
            top_sources=[SourceStat(ip="10.200.0.50", packets=400, share=0.92)],
            http_rps=450.0,
            top_ip_share=0.92,
            src_ip_entropy_norm=0.10,
            sustained_windows=2,
        )
        planner_task = await planner_client.send_payload(alert, summary="HTTP flood from .50")

        assert planner_task.status.state == TaskState.COMPLETED
        assert planner_task.metadata["policy_id"] == "POL-001"
        assert planner_task.metadata["approval_state"] == TaskState.COMPLETED.value

        approval_task_id = planner_task.metadata["approval_task_id"]
        approval_task = await approval_client.get_task(approval_task_id)
        assert approval_task.status.state == TaskState.COMPLETED
        assert approval_task.status.message is not None
        outcome = approval_task.status.message.extract_payload(ApprovalOutcomePayload)
        assert outcome.decision == "approved"
        assert outcome.approved_by == "policy_gate"
        assert outcome.action == "block_ip"
        assert outcome.rule_id is not None
        assert outcome.receipt_sha256 is not None
        assert len(outcome.receipt_sha256) == 64

        assert len(approval_task.artifacts) == 1
        assert approval_task.artifacts[0].name == "execution-receipt"

        assert len(mcp.calls) == 1
        tool_name, kwargs = mcp.calls[0]
        assert tool_name == "block_ip"
        assert kwargs["ip_address"] == "10.200.0.50"
        assert kwargs["protocol"] == "tcp"
        assert kwargs["ttl_seconds"] == 300
    finally:
        await planner_http.aclose()
        await approval_http.aclose()


async def test_diffuse_http_flood_falls_back_to_pol002_hitl_rate_limit() -> None:
    _planner, _approval, mcp, planner_http, approval_http = _build_wired_agents()
    try:
        planner_client = A2AClient("http://planner.local", http_client=planner_http)
        approval_client = A2AClient("http://approval.local", http_client=approval_http)

        # top_ip_share=0.30 < POL-001 threshold (0.45) -> safe fallback to POL-002 rate_limit_port.
        alert = ThreatAlertPayload(
            attack_type="HTTP_FLOOD",
            severity="HIGH",
            anomaly_score=-0.25,
            top_sources=[
                SourceStat(ip="10.200.0.50", packets=30, share=0.30),
                SourceStat(ip="10.200.0.51", packets=25, share=0.25),
            ],
            http_rps=250.0,
            top_ip_share=0.30,
            src_ip_entropy_norm=0.85,
            sustained_windows=2,
        )
        planner_task = await planner_client.send_payload(alert)

        assert planner_task.status.state == TaskState.COMPLETED
        assert planner_task.metadata["policy_id"] == "POL-002"
        assert planner_task.metadata["approval_state"] == TaskState.INPUT_REQUIRED.value
        assert mcp.calls == []

        paused = await approval_client.get_task(planner_task.metadata["approval_task_id"])
        assert paused.status.state == TaskState.INPUT_REQUIRED
        assert paused.metadata["proposal"]["action"] == "rate_limit_port"
        assert paused.metadata["proposal"]["port"] == 8080
    finally:
        await planner_http.aclose()
        await approval_http.aclose()


async def test_beat3_distributed_flood_hitl_approve_and_reject() -> None:
    _planner, _approval, mcp, planner_http, approval_http = _build_wired_agents()
    try:
        planner_client = A2AClient("http://planner.local", http_client=planner_http)
        approval_client = A2AClient("http://approval.local", http_client=approval_http)

        dist_alert = ThreatAlertPayload(
            attack_type="DISTRIBUTED_FLOOD",
            severity="CRITICAL",
            anomaly_score=-0.50,
            top_sources=[
                SourceStat(ip=f"10.200.0.{50 + idx}", packets=80, share=0.20)
                for idx in range(5)
            ],
            http_rps=400.0,
            top_ip_share=0.20,
            src_ip_entropy_norm=0.99,
            sustained_windows=2,
        )

        # Case 1: Operator approves HITL pause -> rate_limit_port executed with receipt.
        p_task_1 = await planner_client.send_payload(dist_alert)
        assert p_task_1.metadata["policy_id"] == "POL-002"
        assert p_task_1.metadata["approval_state"] == TaskState.INPUT_REQUIRED.value
        assert mcp.calls == []

        a_id_1 = p_task_1.metadata["approval_task_id"]
        paused_1 = await approval_client.get_task(a_id_1)
        proposal_id_1 = paused_1.metadata["proposal_id"]

        approve_msg = ApprovalOutcomePayload(
            proposal_id=proposal_id_1,
            alert_id=dist_alert.alert_id,
            decision="approved",
            approved_by="soc-operator",
            reason="Confirmed 5-IP distributed flood",
        )
        completed = await approval_client.send_payload(
            approve_msg,
            message_type=MessageType.APPROVAL_DECISION.value,
            role=MessageRole.USER,
            task_id=a_id_1,
        )
        assert completed.status.state == TaskState.COMPLETED
        assert [s.state for s in completed.status_history] == [
            TaskState.SUBMITTED,
            TaskState.WORKING,
            TaskState.INPUT_REQUIRED,
            TaskState.WORKING,
            TaskState.COMPLETED,
        ]
        assert completed.status.message is not None
        outcome = completed.status.message.extract_payload(ApprovalOutcomePayload)
        assert outcome.approved_by == "soc-operator"
        assert outcome.receipt_sha256 is not None
        assert len(mcp.calls) == 1
        assert mcp.calls[0][0] == "rate_limit_port"
        assert mcp.calls[0][1]["port"] == 8080
        assert mcp.calls[0][1]["protocol"] == "tcp"
        assert mcp.calls[0][1]["rate"] == "25/sec"
        assert mcp.calls[0][1]["burst"] == 40

        # Case 2: Operator rejects HITL pause -> TASK_STATE_REJECTED, zero additional MCP calls.
        p_task_2 = await planner_client.send_payload(dist_alert)
        a_id_2 = p_task_2.metadata["approval_task_id"]
        paused_2 = await approval_client.get_task(a_id_2)

        reject_msg = ApprovalOutcomePayload(
            proposal_id=paused_2.metadata["proposal_id"],
            alert_id=dist_alert.alert_id,
            decision="rejected",
            approved_by="soc-operator",
            reason="False positive drill",
        )
        rejected = await approval_client.send_payload(
            reject_msg,
            message_type=MessageType.APPROVAL_DECISION.value,
            role=MessageRole.USER,
            task_id=a_id_2,
        )
        assert rejected.status.state == TaskState.REJECTED
        assert len(mcp.calls) == 1  # Still only the approved call from Case 1.
    finally:
        await planner_http.aclose()
        await approval_http.aclose()


async def test_udp_flood_pol003_and_pol004_anti_spoof_hitl() -> None:
    _planner, _approval, mcp, planner_http, approval_http = _build_wired_agents()
    try:
        planner_client = A2AClient("http://planner.local", http_client=planner_http)
        approval_client = A2AClient("http://approval.local", http_client=approval_http)

        # Short UDP flood -> POL-003 (per-source rate_limit_port on 9090/udp, HITL required).
        short_udp = ThreatAlertPayload(
            attack_type="UDP_FLOOD",
            severity="HIGH",
            anomaly_score=-0.35,
            top_sources=[SourceStat(ip="10.200.0.50", packets=300, share=0.60)],
            udp_pps=500.0,
            top_ip_share=0.60,
            src_ip_entropy_norm=0.40,
            sustained_windows=2,
        )
        p_short = await planner_client.send_payload(short_udp)
        assert p_short.metadata["policy_id"] == "POL-003"
        assert p_short.metadata["approval_state"] == TaskState.INPUT_REQUIRED.value

        # Sustained single-source UDP flood -> POL-004 (block_ip udp, STILL requires HITL).
        sustained_udp = ThreatAlertPayload(
            attack_type="UDP_FLOOD",
            severity="CRITICAL",
            anomaly_score=-0.55,
            top_sources=[SourceStat(ip="10.200.0.50", packets=800, share=0.90)],
            udp_pps=900.0,
            top_ip_share=0.90,
            src_ip_entropy_norm=0.05,
            sustained_windows=4,
        )
        p_sustained = await planner_client.send_payload(sustained_udp)
        assert p_sustained.metadata["policy_id"] == "POL-004"
        assert p_sustained.metadata["approval_state"] == TaskState.INPUT_REQUIRED.value
        assert mcp.calls == []

        paused_udp = await approval_client.get_task(p_sustained.metadata["approval_task_id"])
        assert paused_udp.metadata["proposal"]["action"] == "block_ip"
        assert paused_udp.metadata["proposal"]["protocol"] == "udp"
        assert paused_udp.metadata["proposal"]["ttl_seconds"] == 180
    finally:
        await planner_http.aclose()
        await approval_http.aclose()


@pytest.mark.parametrize(
    ("target_ip", "expected_category"),
    [
        ("10.200.0.1", "protected_sources"),
        ("10.200.0.10", "protected_destinations"),
        ("10.200.0.20", "legitimate_client_exemptions"),
        ("169.254.10.5", "management_cidrs"),
    ],
)
async def test_beat4_whitelist_anti_self_dos_blocks_protected_ips(
    target_ip: str,
    expected_category: str,
) -> None:
    _planner, _approval, mcp, planner_http, approval_http = _build_wired_agents()
    try:
        planner_client = A2AClient("http://planner.local", http_client=planner_http)
        approval_client = A2AClient("http://approval.local", http_client=approval_http)

        spoofed_alert = ThreatAlertPayload(
            attack_type="HTTP_FLOOD",
            severity="CRITICAL",
            anomaly_score=-0.60,
            top_sources=[SourceStat(ip=target_ip, packets=500, share=0.95)],
            http_rps=500.0,
            top_ip_share=0.95,
            src_ip_entropy_norm=0.05,
            sustained_windows=2,
        )
        planner_task = await planner_client.send_payload(spoofed_alert)
        assert planner_task.status.state == TaskState.COMPLETED
        assert planner_task.metadata["approval_state"] == TaskState.REJECTED.value

        approval_task = await approval_client.get_task(planner_task.metadata["approval_task_id"])
        assert approval_task.status.state == TaskState.REJECTED
        assert approval_task.metadata["violated_category"] == expected_category
        assert approval_task.status.message is not None
        outcome = approval_task.status.message.extract_payload(ApprovalOutcomePayload)
        assert outcome.decision == "rejected"
        assert outcome.violated_category == expected_category
        assert mcp.calls == []
    finally:
        await planner_http.aclose()
        await approval_http.aclose()


async def test_protected_service_port_rejects_non_srcip_rate_limit() -> None:
    mcp = RecordingMCPClient()
    approval = create_approval_agent(policy_gate=LocalPolicyGate(), mcp_client=mcp)

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=approval.app),
        base_url="http://approval.local",
    ) as http_client:
        client = A2AClient("http://approval.local", http_client=http_client)
        bad_proposal = MitigationProposalPayload(
            alert_id="a-port",
            policy_id="POL-CUSTOM",
            action="rate_limit_port",
            attack_type="DISTRIBUTED_FLOOD",
            protocol="tcp",
            port=8080,
            rate="5/sec",
            burst=5,
            hashlimit_mode="global",
        )
        task = await client.send_payload(bad_proposal)
        assert task.status.state == TaskState.REJECTED
        assert task.metadata["violated_category"] == "protected_service_ports"
        assert mcp.calls == []


async def test_defense_in_depth_rechecks_policy_gate_on_hitl_approve() -> None:
    class TogglingPolicyGate:
        def __init__(self) -> None:
            self.calls = 0

        def evaluate(self, proposal: MitigationProposalPayload) -> PolicyDecision:
            self.calls += 1
            if self.calls == 1:
                return PolicyDecision(
                    allowed=True,
                    requires_hitl=True,
                    reason="Paused for HITL",
                )
            return PolicyDecision(
                allowed=False,
                requires_hitl=False,
                reason="Whitelist updated: target is now protected",
                violated_category="protected_sources",
            )

    gate = TogglingPolicyGate()
    mcp = RecordingMCPClient()
    approval = create_approval_agent(policy_gate=gate, mcp_client=mcp)

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=approval.app),
        base_url="http://approval.local",
    ) as http_client:
        client = A2AClient("http://approval.local", http_client=http_client)
        proposal = MitigationProposalPayload(
            alert_id="a-did",
            policy_id="POL-002",
            action="rate_limit_port",
            attack_type="DISTRIBUTED_FLOOD",
            protocol="tcp",
            port=8080,
            rate="25/sec",
            burst=40,
            hashlimit_mode="srcip",
            requires_hitl=True,
        )
        paused = await client.send_payload(proposal)
        assert paused.status.state == TaskState.INPUT_REQUIRED

        approve = ApprovalOutcomePayload(
            proposal_id=proposal.proposal_id,
            decision="approved",
            approved_by="operator",
        )
        resumed = await client.send_payload(approve, task_id=paused.id)
        assert resumed.status.state == TaskState.REJECTED
        assert resumed.metadata["violated_category"] == "protected_sources"
        assert gate.calls == 2
        assert mcp.calls == []


async def test_track_a_dataclass_policy_decision_and_object_mcp_receipt_interop() -> None:
    @dataclass
    class TrackADecision:
        allowed: bool
        requires_hitl: bool
        reason: str
        violated_category: str | None = None

    @dataclass
    class TrackAMcpReceipt:
        rule_id: str
        action: str
        status: str
        applied_at: str
        receipt_sha256: str

    class FakeTrackAPolicyGate:
        def evaluate(self, _proposal: MitigationProposalPayload) -> TrackADecision:
            return TrackADecision(allowed=True, requires_hitl=False, reason="Track A OK")

    class FakeTrackAMCPClient:
        async def block_ip(self, **_kwargs: Any) -> TrackAMcpReceipt:
            return TrackAMcpReceipt(
                rule_id="aishield-001",
                action="block_ip",
                status="applied",
                applied_at="2026-12-12T15:00:00Z",
                receipt_sha256="b" * 64,
            )

        async def unblock_ip(self, ip_address: str) -> Any:
            return {}

        async def rate_limit_port(self, **_kwargs: Any) -> Any:
            return {}

        async def remove_rate_limit(self, port: int, protocol: str = "tcp") -> Any:
            return {}

        async def get_firewall_rules(self) -> Any:
            return []

    approval = create_approval_agent(
        policy_gate=FakeTrackAPolicyGate(),
        mcp_client=FakeTrackAMCPClient(),
    )
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=approval.app),
        base_url="http://approval.local",
    ) as http_client:
        client = A2AClient("http://approval.local", http_client=http_client)
        proposal = MitigationProposalPayload(
            alert_id="a-interop",
            policy_id="POL-001",
            action="block_ip",
            attack_type="HTTP_FLOOD",
            protocol="tcp",
            target_ip="10.200.0.50",
            ttl_seconds=300,
        )
        task = await client.send_payload(proposal)
        assert task.status.state == TaskState.COMPLETED
        assert task.metadata["rule_id"] == "aishield-001"
        assert task.metadata["receipt_sha256"] == "b" * 64


async def test_normal_traffic_and_downstream_failures() -> None:
    _planner, _approval, mcp, planner_http, approval_http = _build_wired_agents()
    try:
        planner_client = A2AClient("http://planner.local", http_client=planner_http)
        normal = ThreatAlertPayload(
            attack_type="NORMAL",
            severity="NORMAL",
            anomaly_score=0.12,
        )
        task = await planner_client.send_payload(normal)
        assert task.status.state == TaskState.COMPLETED
        assert task.metadata["mitigation_required"] is False
        assert mcp.calls == []

        # Invalid payload on Planner -> REJECTED cleanly.
        bad_task = await planner_client.send_message(
            A2AMessage(role=MessageRole.USER, parts=[TextPart(text="not a threat alert")])
        )
        assert bad_task.status.state == TaskState.REJECTED
    finally:
        await planner_http.aclose()
        await approval_http.aclose()

    # Unreachable PolicyApprovalAgent -> Planner task transitions to TASK_STATE_FAILED.
    def _offline_handler(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(status_code=503, text="offline")

    async with httpx.AsyncClient(transport=httpx.MockTransport(_offline_handler)) as offline_http:
        offline_planner = create_planner_agent(
            approval_client=A2AClient("http://offline-approval", http_client=offline_http)
        )
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=offline_planner.app),
            base_url="http://planner.local",
        ) as p_http:
            p_client = A2AClient("http://planner.local", http_client=p_http)
            failed = await p_client.send_payload(
                ThreatAlertPayload(
                    attack_type="DISTRIBUTED_FLOOD",
                    severity="HIGH",
                    anomaly_score=-0.3,
                )
            )
            assert failed.status.state == TaskState.FAILED

    # Failing MCP execution -> Approval task transitions to TASK_STATE_FAILED.
    failing_mcp = RecordingMCPClient(fail_on_call=True)
    approval = create_approval_agent(policy_gate=LocalPolicyGate(), mcp_client=failing_mcp)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=approval.app),
        base_url="http://approval.local",
    ) as a_http:
        a_client = A2AClient("http://approval.local", http_client=a_http)
        failed_mcp = await a_client.send_payload(
            MitigationProposalPayload(
                alert_id="a-fail",
                policy_id="POL-001",
                action="block_ip",
                attack_type="HTTP_FLOOD",
                protocol="tcp",
                target_ip="10.200.0.50",
                ttl_seconds=300,
            )
        )
        assert failed_mcp.status.state == TaskState.FAILED


def test_dry_run_mode_fallback_vs_live_mode_requirement() -> None:
    dry_settings = AppSettings(firewall_mode="dry_run")
    agent = create_approval_agent(settings=dry_settings)
    assert isinstance(agent.mcp_client, DryRunFirewallMCPClient)


@pytest.mark.parametrize(
    "module_name",
    [
        "aishield.agents.planner_agent",
        "aishield.agents.approval_agent",
    ],
)
def test_agent_modules_run_without_runpy_warning(module_name: str) -> None:
    result = subprocess.run(
        [
            sys.executable,
            "-W",
            "error::RuntimeWarning",
            "-m",
            module_name,
            "--help",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0
    assert "RuntimeWarning" not in result.stderr
