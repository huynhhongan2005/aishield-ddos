"""Unit and integration tests for Track C PR 3 (Real-Time Dark SOC Dashboard)."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path
from typing import Any

import httpx
from fastapi.testclient import TestClient

from aishield.a2a import A2AClient, TaskState, ThreatAlertPayload
from aishield.agents import create_approval_agent, create_planner_agent
from aishield.config import AppSettings, load_policies, load_whitelist
from aishield.firewall import PolicyGate
from aishield.firewall.adapters import DryRunFirewallAdapter
from aishield.firewall.models import (
    ActiveRule,
    BlockIPRequest,
    FirewallResult,
    RateLimitPortRequest,
    RemoveRateLimitRequest,
    UnblockIPRequest,
)
from aishield.runtime import _resolve_optional_dashboard
from aishield.telemetry import ClientProbeReport, TelemetryCollector, create_target_app
from aishield.telemetry.schemas import SourceStat
from aishield.web import create_dashboard_app


class AdapterBackedMCPClient:
    """In-process MCP-contract client backed by Track A's DryRunFirewallAdapter (no flush)."""

    def __init__(self, adapter: DryRunFirewallAdapter) -> None:
        self.adapter = adapter
        self.calls: list[str] = []

    async def block_ip(
        self,
        ip_address: str,
        protocol: str = "tcp",
        ttl_seconds: int = 300,
        reason: str = "",
    ) -> FirewallResult:
        self.calls.append("block_ip")
        return self.adapter.block_ip(
            BlockIPRequest(
                ip_address=ip_address,
                protocol=protocol,  # type: ignore[arg-type]
                ttl_seconds=ttl_seconds,
                reason=reason or "Test block",
            )
        )

    async def unblock_ip(self, ip_address: str) -> FirewallResult:
        self.calls.append("unblock_ip")
        return self.adapter.unblock_ip(UnblockIPRequest(ip_address=ip_address))

    async def rate_limit_port(
        self,
        port: int,
        protocol: str = "tcp",
        rate: str = "25/sec",
        burst: int = 40,
        reason: str = "",
    ) -> FirewallResult:
        self.calls.append("rate_limit_port")
        return self.adapter.rate_limit_port(
            RateLimitPortRequest(
                port=port,
                protocol=protocol,  # type: ignore[arg-type]
                rate=rate,
                burst=burst,
                reason=reason or "Test rate limit",
            )
        )

    async def remove_rate_limit(self, port: int, protocol: str = "tcp") -> FirewallResult:
        self.calls.append("remove_rate_limit")
        return self.adapter.remove_rate_limit(
            RemoveRateLimitRequest(port=port, protocol=protocol)  # type: ignore[arg-type]
        )

    async def get_firewall_rules(self) -> list[ActiveRule]:
        self.calls.append("get_firewall_rules")
        return self.adapter.get_active_rules().rules


def _build_soc_stack(tmp_path: Path) -> dict[str, Any]:
    """Assemble full in-process Target + DryRunAdapter + PolicyGate + Agents + SOC Dashboard."""
    settings = AppSettings(
        firewall_mode="dry_run",
        admin_token="super-secret-soc-admin-token",
        mcp_auth_token="super-secret-mcp-token",
    )
    whitelist = load_whitelist()
    policies = load_policies()

    collector = TelemetryCollector(proc_net_dev_path=tmp_path / "no_proc_net")
    for _ in range(15):
        collector.record_http(
            src_ip="10.200.0.50",
            byte_count=256,
            status_code=200,
            latency_ms=3.5,
        )
    collector.record_client_probe(
        ClientProbeReport(
            client_ip="10.200.0.20",
            status_code=200,
            latency_ms=4.2,
            healthy=True,
        )
    )
    target_app = create_target_app(collector)
    target_http = httpx.AsyncClient(
        transport=httpx.ASGITransport(app=target_app),
        base_url="http://victim.local",
    )

    adapter = DryRunFirewallAdapter(state_store_path=tmp_path / "fw_rules.json")
    mcp_client = AdapterBackedMCPClient(adapter)

    approval = create_approval_agent(
        settings=settings,
        whitelist=whitelist,
        policies=policies,
        policy_gate=PolicyGate(whitelist=whitelist, policies=policies),
        mcp_client=mcp_client,
    )
    approval_http = httpx.AsyncClient(
        transport=httpx.ASGITransport(app=approval.app),
        base_url="http://approval.local",
    )
    approval_a2a = A2AClient("http://approval.local", http_client=approval_http)

    planner = create_planner_agent(
        settings=settings,
        policies=policies,
        approval_client=approval_a2a,
    )
    planner_http = httpx.AsyncClient(
        transport=httpx.ASGITransport(app=planner.app),
        base_url="http://planner.local",
    )
    planner_a2a = A2AClient("http://planner.local", http_client=planner_http)

    admin_calls: list[tuple[str, dict[str, Any]]] = []

    async def admin_firewall_call(op: str, payload: dict[str, Any]) -> FirewallResult:
        admin_calls.append((op, payload))
        if op == "admin_flush_chain":
            return adapter.admin_flush_chain()
        if op == "get_firewall_rules":
            return adapter.get_active_rules()
        return FirewallResult(status="ERROR", action=op, message="unsupported")

    dashboard_app = create_dashboard_app(
        settings=settings,
        planner=planner,
        approval=approval,
        admin_token=settings.admin_token,
        admin_firewall_call=admin_firewall_call,
        telemetry_url="http://victim.local/internal/telemetry",
        approval_client=approval_a2a,
        planner_client=planner_a2a,
        mcp_client=mcp_client,
        http_client=target_http,
        ws_push_interval=0.05,
    )

    return {
        "settings": settings,
        "adapter": adapter,
        "mcp_client": mcp_client,
        "admin_calls": admin_calls,
        "approval": approval,
        "planner": planner,
        "planner_a2a": planner_a2a,
        "dashboard_app": dashboard_app,
        "cleanup": [target_http, approval_http, planner_http],
    }


async def test_static_assets_health_and_no_token_leak(tmp_path: Path) -> None:
    stack = _build_soc_stack(tmp_path)
    try:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=stack["dashboard_app"]),
            base_url="http://soc.local",
        ) as client:
            index = await client.get("/")
            assert index.status_code == 200
            assert "AIShield DDoS" in index.text
            assert "traffic-chart" in index.text
            assert "latency-chart" in index.text
            assert "hitl-queue" in index.text
            assert "admin-flush-btn" in index.text
            assert stack["settings"].admin_token not in index.text

            css = await client.get("/static/styles.css")
            assert css.status_code == 200
            assert "--bg:" in css.text

            js = await client.get("/static/app.js")
            assert js.status_code == 200
            assert "/ws/telemetry" in js.text

            health = await client.get("/health")
            assert health.status_code == 200
            assert health.json()["status"] == "ok"
    finally:
        for cli in stack["cleanup"]:
            await cli.aclose()


async def test_state_and_rules_surface_live_telemetry_and_drop_counters(tmp_path: Path) -> None:
    stack = _build_soc_stack(tmp_path)
    try:
        # Inject a rule with simulated drop counters in DryRunFirewallAdapter.
        res = stack["adapter"].block_ip(
            BlockIPRequest(ip_address="10.200.0.50", protocol="tcp", ttl_seconds=300)
        )
        assert res.rule_id is not None
        stack["adapter"].record_simulated_drop(res.rule_id, packets=420, size_bytes=64000)

        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=stack["dashboard_app"]),
            base_url="http://soc.local",
        ) as client:
            state_resp = await client.get("/api/state")
            assert state_resp.status_code == 200
            state = state_resp.json()

            assert state["components"]["telemetry"] == "online"
            assert state["components"]["firewall"] == "online"
            assert state["components"]["approval_agent"] == "online"
            assert state["telemetry"]["network"]["http_rps"] >= 15.0
            assert state["telemetry"]["client_probe"]["latency_ms"] == 4.2
            assert state["totals"]["active_rules"] == 1
            assert state["totals"]["total_packets_dropped"] == 420
            assert state["totals"]["total_bytes_dropped"] == 64000
            assert len(state["history"]) == 1

            rules_resp = await client.get("/api/rules")
            assert rules_resp.status_code == 200
            rules_data = rules_resp.json()
            assert rules_data["total_packets_dropped"] == 420
            assert rules_data["rules"][0]["comment"].startswith("aishield:")
    finally:
        for cli in stack["cleanup"]:
            await cli.aclose()


def test_websocket_streams_realtime_snapshots_with_history(tmp_path: Path) -> None:
    stack = _build_soc_stack(tmp_path)
    with TestClient(stack["dashboard_app"]) as client:
        with client.websocket_connect("/ws/telemetry") as ws:
            frame1 = ws.receive_json()
            frame2 = ws.receive_json()

            assert frame1["firewall_mode"] == "dry_run"
            assert "telemetry" in frame1
            assert "rules" in frame1
            assert "pending_hitl" in frame1
            assert "tasks" in frame1
            assert len(frame1["history"]) == 1
            assert len(frame2["history"]) == 2
            assert frame2["telemetry"]["client_probe"]["healthy"] is True


async def test_token_protected_hitl_approve_reject_and_error_codes(tmp_path: Path) -> None:
    stack = _build_soc_stack(tmp_path)
    token = stack["settings"].admin_token
    try:
        dist_alert = ThreatAlertPayload(
            attack_type="DISTRIBUTED_FLOOD",
            severity="CRITICAL",
            anomaly_score=-0.55,
            top_sources=[
                SourceStat(ip=f"10.200.0.{50 + i}", packets=50, share=0.20) for i in range(5)
            ],
            http_rps=350.0,
            top_ip_share=0.20,
            src_ip_entropy_norm=0.98,
            sustained_windows=2,
        )
        p1 = await stack["planner_a2a"].send_payload(dist_alert)
        p2 = await stack["planner_a2a"].send_payload(dist_alert)
        task_id_1 = p1.metadata["approval_task_id"]
        task_id_2 = p2.metadata["approval_task_id"]

        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=stack["dashboard_app"]),
            base_url="http://soc.local",
        ) as client:
            tasks_resp = await client.get("/api/tasks")
            assert tasks_resp.status_code == 200
            assert len(tasks_resp.json()["pending_hitl"]) == 2

            # Missing token -> 401
            unauth = await client.post(f"/api/hitl/{task_id_1}/approve", json={})
            assert unauth.status_code == 401

            # Wrong token -> 401
            wrong = await client.post(
                f"/api/hitl/{task_id_1}/approve",
                headers={"Authorization": "Bearer wrong-token"},
                json={},
            )
            assert wrong.status_code == 401
            assert len(stack["adapter"].get_active_rules().rules) == 0

            # Valid Bearer token Approve -> TASK_STATE_COMPLETED + active rate_limit rule
            approved = await client.post(
                f"/api/hitl/{task_id_1}/approve",
                headers={"Authorization": f"Bearer {token}"},
                json={"operator": "lead-soc", "reason": "Confirmed distributed HTTP flood"},
            )
            assert approved.status_code == 200
            task_data = approved.json()["task"]
            assert task_data["state"] == TaskState.COMPLETED.value
            assert task_data["receipt_sha256"] is not None
            assert len(task_data["receipt_sha256"]) == 64
            assert len(stack["adapter"].get_active_rules().rules) == 1

            # Re-approving an already completed task -> 409 Conflict
            dup = await client.post(
                f"/api/hitl/{task_id_1}/approve",
                headers={"Authorization": f"Bearer {token}"},
                json={},
            )
            assert dup.status_code == 409

            # Unknown task -> 404 Not Found
            missing = await client.post(
                "/api/hitl/does-not-exist/approve",
                headers={"Authorization": f"Bearer {token}"},
                json={},
            )
            assert missing.status_code == 404

            # Valid X-Admin-Token Reject -> TASK_STATE_REJECTED, no new firewall rule
            rejected = await client.post(
                f"/api/hitl/{task_id_2}/reject",
                headers={"X-Admin-Token": token},
                json={"operator": "lead-soc", "reason": "Drill cancelled"},
            )
            assert rejected.status_code == 200
            assert rejected.json()["task"]["state"] == TaskState.REJECTED.value
            assert len(stack["adapter"].get_active_rules().rules) == 1
    finally:
        for cli in stack["cleanup"]:
            await cli.aclose()


async def test_admin_flush_bypasses_mcp_and_requires_token(tmp_path: Path) -> None:
    stack = _build_soc_stack(tmp_path)
    token = stack["settings"].admin_token
    try:
        stack["adapter"].block_ip(BlockIPRequest(ip_address="10.200.0.51", protocol="tcp"))
        assert len(stack["adapter"].get_active_rules().rules) == 1

        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=stack["dashboard_app"]),
            base_url="http://soc.local",
        ) as client:
            unauth = await client.post("/api/admin/flush")
            assert unauth.status_code == 401
            assert len(stack["adapter"].get_active_rules().rules) == 1

            flushed = await client.post(
                "/api/admin/flush",
                headers={"Authorization": f"Bearer {token}"},
            )
            assert flushed.status_code == 200
            res = flushed.json()["result"]
            assert res["status"] == "SUCCESS"
            assert len(res["receipt_sha256"]) == 64

            # Verify Tier-3 direct admin boundary was invoked and MCP never saw flush.
            assert ("admin_flush_chain", {}) in stack["admin_calls"]
            assert "admin_flush_chain" not in stack["mcp_client"].calls
            assert len(stack["adapter"].get_active_rules().rules) == 0
    finally:
        for cli in stack["cleanup"]:
            await cli.aclose()


async def test_beat4_whitelist_simulator_triggers_policy_gate_rejection(tmp_path: Path) -> None:
    stack = _build_soc_stack(tmp_path)
    token = stack["settings"].admin_token
    try:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=stack["dashboard_app"]),
            base_url="http://soc.local",
        ) as client:
            unauth = await client.post("/api/demo/simulate-whitelist-test", json={})
            assert unauth.status_code == 401

            sim = await client.post(
                "/api/demo/simulate-whitelist-test",
                headers={"Authorization": f"Bearer {token}"},
                json={},
            )
            assert sim.status_code == 200
            data = sim.json()
            assert data["target_ip"] == "10.200.0.1"
            assert data["approval_state"] == TaskState.REJECTED.value
            assert len(stack["adapter"].get_active_rules().rules) == 0

            tasks_resp = await client.get("/api/tasks")
            rejected_tasks = [
                t for t in tasks_resp.json()["tasks"] if t["state"] == TaskState.REJECTED.value
            ]
            assert len(rejected_tasks) == 1
            assert rejected_tasks[0]["violated_category"] == "protected_sources"
    finally:
        for cli in stack["cleanup"]:
            await cli.aclose()


def test_runtime_optional_dashboard_hook_integration(tmp_path: Path) -> None:
    stack = _build_soc_stack(tmp_path)

    async def dummy_admin_exec(op: str, payload: dict[str, Any]) -> FirewallResult:
        return stack["adapter"].admin_flush_chain()

    app = _resolve_optional_dashboard(
        settings=stack["settings"],
        planner=stack["planner"],
        approval=stack["approval"],
        analyzer=None,
        admin_executor=dummy_admin_exec,
    )
    assert app is not None
    assert hasattr(app.state, "dashboard")


async def test_dashboard_degrades_gracefully_when_downstream_offline() -> None:
    def _offline(_request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("connection refused")

    async with httpx.AsyncClient(transport=httpx.MockTransport(_offline)) as offline_http:
        settings = AppSettings(firewall_mode="dry_run", admin_token="offline-test-token")
        app = create_dashboard_app(
            settings=settings,
            telemetry_url="http://offline-victim/internal/telemetry",
            http_client=offline_http,
            approval_client=A2AClient("http://offline-approval", http_client=offline_http),
        )
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://soc.local",
        ) as client:
            resp = await client.get("/api/state")
            assert resp.status_code == 200
            data = resp.json()
            assert data["components"]["telemetry"] == "offline"
            assert data["components"]["approval_agent"] == "offline"


def test_web_app_module_runs_without_runpy_warning() -> None:
    result = subprocess.run(
        [
            sys.executable,
            "-W",
            "error::RuntimeWarning",
            "-m",
            "aishield.web.app",
            "--help",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0
    assert "RuntimeWarning" not in result.stderr


async def test_state_exposes_ml_detection_when_analyzer_present() -> None:
    class _StubAnalyzer:
        last_detection = {
            "is_anomaly": True,
            "anomaly_score": -0.42,
            "severity": "CRITICAL",
            "attack_type": "HTTP_FLOOD",
            "deviations": {"http_rps": 14.5, "top_ip_share": 1.1},
        }

    settings = AppSettings(firewall_mode="dry_run", admin_token="test-token")
    app = create_dashboard_app(settings=settings, analyzer=_StubAnalyzer())
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url="http://soc.local",
    ) as client:
        resp = await client.get("/api/state")
        assert resp.status_code == 200
        data = resp.json()
        assert data["ml_detection"]["severity"] == "CRITICAL"
        assert data["ml_detection"]["attack_type"] == "HTTP_FLOOD"
        assert data["ml_detection"]["deviations"]["http_rps"] == 14.5
