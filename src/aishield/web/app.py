"""FastAPI + WebSocket Dark SOC Dashboard bound to 127.0.0.1:8000."""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import secrets
from collections import deque
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx
import uvicorn
from fastapi import Depends, FastAPI, HTTPException, Request, WebSocket, WebSocketDisconnect, status
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from aishield.a2a import (
    A2AClient,
    A2AClientError,
    A2ARpcError,
    A2ATask,
    ApprovalOutcomePayload,
    MessageRole,
    MessageType,
    MitigationProposalPayload,
    TaskState,
    ThreatAlertPayload,
)
from aishield.config import AppSettings, load_settings
from aishield.firewall.adapters.dry_run import DryRunFirewallAdapter
from aishield.firewall.helper_daemon import FirewallHelperClient
from aishield.firewall.models import ActiveRule, FirewallResult
from aishield.logging_config import get_logger
from aishield.mcp_server.client import FirewallMCPClient
from aishield.telemetry.schemas import SourceStat, TelemetrySnapshot

logger = get_logger("aishield.web.app")

STATIC_DIR = Path(__file__).resolve().parent / "static"

AdminFirewallCallable = Callable[[str, dict[str, Any]], Awaitable[FirewallResult]]


class HitlDecisionRequest(BaseModel):
    """Operator request body for HITL Approve / Reject actions."""

    operator: str = Field(default="soc-operator", min_length=1, max_length=64)
    reason: str = Field(default="", max_length=300)


class SimulateWhitelistRequest(BaseModel):
    """Optional parameters for Beat 4 Anti-Self-DoS PolicyGate stress test."""

    target_ip: str | None = None


def _extract_token(request: Request) -> str | None:
    auth = request.headers.get("Authorization", "")
    if auth.lower().startswith("bearer "):
        return auth[7:].strip()
    header_token = request.headers.get("X-Admin-Token")
    if header_token:
        return header_token.strip()
    return None


def _serialize_rule(rule: ActiveRule | dict[str, Any]) -> dict[str, Any]:
    if isinstance(rule, BaseModel):
        data = rule.model_dump(mode="json")
    else:
        data = dict(rule)
    # Normalize packet/byte drop fields consistently across adapters.
    packets = int(data.get("packets_dropped") or data.get("packets") or 0)
    num_bytes = int(data.get("bytes_dropped") or data.get("bytes") or 0)
    data["packets_dropped"] = packets
    data["packets"] = packets
    data["bytes_dropped"] = num_bytes
    data["bytes"] = num_bytes
    return data


def _serialize_task_for_soc(task: A2ATask) -> dict[str, Any]:
    """Flatten an A2ATask into an audit-friendly JSON structure for the SOC UI."""
    proposal: dict[str, Any] | None = None
    raw_prop = task.metadata.get("proposal")
    if isinstance(raw_prop, dict):
        proposal = raw_prop
    else:
        for msg in task.history:
            with contextlib.suppress(Exception):
                proposal = msg.extract_payload(MitigationProposalPayload).model_dump(mode="json")
                break

    outcome: dict[str, Any] | None = None
    if task.status.message is not None:
        with contextlib.suppress(Exception):
            outcome = task.status.message.extract_payload(ApprovalOutcomePayload).model_dump(
                mode="json"
            )

    receipt_sha256 = (
        task.metadata.get("receipt_sha256")
        or (outcome.get("receipt_sha256") if outcome else None)
    )
    rule_id = task.metadata.get("rule_id") or (outcome.get("rule_id") if outcome else None)
    violated_category = (
        task.metadata.get("violated_category")
        or (outcome.get("violated_category") if outcome else None)
    )
    summary_text = task.status.message.extract_text() if task.status.message is not None else ""

    return {
        "id": task.id,
        "contextId": task.context_id,
        "state": task.status.state.value,
        "createdAt": task.created_at.isoformat(),
        "updatedAt": task.updated_at.isoformat(),
        "summary": summary_text,
        "proposal": proposal,
        "outcome": outcome,
        "rule_id": rule_id,
        "receipt_sha256": receipt_sha256,
        "violated_category": violated_category,
        "metadata": task.metadata,
        "statusHistory": [
            {
                "state": entry.state.value,
                "timestamp": entry.timestamp.isoformat(),
            }
            for entry in task.status_history
        ],
    }


class DashboardBackend:
    """Aggregates telemetry, firewall counters, A2A HITL tasks, and Tier-3 Admin Flush."""

    def __init__(
        self,
        *,
        settings: AppSettings,
        admin_token: str,
        planner: Any | None = None,
        approval: Any | None = None,
        analyzer: Any | None = None,
        admin_firewall_call: AdminFirewallCallable | None = None,
        telemetry_url: str | None = None,
        approval_client: A2AClient | None = None,
        planner_client: A2AClient | None = None,
        mcp_client: Any | None = None,
        helper_client: FirewallHelperClient | None = None,
        http_client: httpx.AsyncClient | None = None,
        ws_push_interval: float | None = None,
        history_size: int = 60,
    ) -> None:
        self.settings = settings
        self.admin_token = admin_token
        self.planner = planner
        self.approval = approval
        self.analyzer = analyzer
        self.admin_firewall_call = admin_firewall_call

        host = settings.control_plane.bind_host
        self.telemetry_url = telemetry_url or (
            f"http://{settings.lab_network.victim_ip}:"
            f"{settings.lab_network.victim_http_port}/internal/telemetry"
        )
        self.approval_url = f"http://{host}:{settings.control_plane.approval_port}"
        self.planner_url = f"http://{host}:{settings.control_plane.planner_port}"
        self.mcp_url = f"http://{host}:{settings.control_plane.mcp_port}/mcp"

        self._approval_client = approval_client
        self._planner_client = planner_client
        self._mcp_client = mcp_client or getattr(approval, "mcp_client", None)
        self._helper_client = helper_client
        self._http_client = http_client
        self._dry_run_adapter: DryRunFirewallAdapter | None = None

        self.ws_push_interval = (
            ws_push_interval
            if ws_push_interval is not None
            else settings.telemetry.poll_interval_seconds
        )
        self.history: deque[dict[str, Any]] = deque(maxlen=history_size)
        self._history_lock = asyncio.Lock()

    async def fetch_telemetry(self) -> tuple[dict[str, Any], bool]:
        """Fetch latest TelemetrySnapshot from Target Service; degrade gracefully if offline."""
        try:
            if self._http_client is not None:
                resp = await self._http_client.get(self.telemetry_url, timeout=1.5)
            else:
                async with httpx.AsyncClient(timeout=1.5) as cli:
                    resp = await cli.get(self.telemetry_url)
            if resp.status_code == 200:
                snap = TelemetrySnapshot.model_validate(resp.json())
                return snap.model_dump(mode="json"), True
        except Exception as exc:
            logger.debug("Telemetry poll skipped/offline (%s): %s", self.telemetry_url, exc)

        fallback = TelemetrySnapshot().model_dump(mode="json")
        return fallback, False

    async def fetch_firewall_rules(self) -> tuple[list[dict[str, Any]], bool]:
        """Fetch active firewall rules enriched with live iptables-nft drop counters."""
        # 1. Prefer MCP v2 get_firewall_rules() (read-only agent/dashboard contract).
        client = self._mcp_client
        if client is None and self.admin_firewall_call is None:
            client = FirewallMCPClient(
                url=self.mcp_url,
                auth_token=self.settings.mcp_auth_token,
                timeout=2.0,
            )

        if client is not None:
            try:
                raw_rules = await client.get_firewall_rules()
                return [_serialize_rule(r) for r in raw_rules], True
            except Exception as exc:
                logger.debug("MCP get_firewall_rules unavailable: %s", exc)

        # 2. Fall back to runtime's admin_firewall_call('get_firewall_rules') if wired.
        if self.admin_firewall_call is not None:
            try:
                res = await self.admin_firewall_call("get_firewall_rules", {})
                return [_serialize_rule(r) for r in res.rules], True
            except Exception as exc:
                logger.debug("Admin firewall get_firewall_rules failed: %s", exc)

        return [], False

    async def fetch_tasks(self, *, limit: int = 50) -> tuple[list[dict[str, Any]], bool]:
        """Fetch A2A 1.0 tasks from PolicyApprovalAgent (in-process or JSON-RPC)."""
        if self._approval_client is not None:
            try:
                res = await self._approval_client.list_tasks(limit=limit)
                return [_serialize_task_for_soc(t) for t in res.tasks], True
            except Exception as exc:
                logger.debug("A2AClient tasks/list failed: %s", exc)
                return [], False

        if self.approval is not None and hasattr(self.approval, "server"):
            tasks, _total = self.approval.server.list_tasks(limit=limit)
            return [_serialize_task_for_soc(t) for t in tasks], True

        try:
            async with A2AClient(self.approval_url, timeout=2.0) as client:
                res = await client.list_tasks(limit=limit)
                return [_serialize_task_for_soc(t) for t in res.tasks], True
        except Exception as exc:
            logger.debug("ApprovalAgent tasks/list offline: %s", exc)
            return [], False

    async def collect_snapshot(self, *, record_history: bool = True) -> dict[str, Any]:
        """Collect all SOC dashboard sources concurrently with independent fault isolation."""
        (telemetry, telemetry_ok), (rules, firewall_ok), (tasks, approval_ok) = (
            await asyncio.gather(
                self.fetch_telemetry(),
                self.fetch_firewall_rules(),
                self.fetch_tasks(),
            )
        )

        pending_hitl = [t for t in tasks if t["state"] == TaskState.INPUT_REQUIRED.value]
        total_packets_dropped = sum(int(r.get("packets_dropped", 0)) for r in rules)
        total_bytes_dropped = sum(int(r.get("bytes_dropped", 0)) for r in rules)

        net = telemetry.get("network", {})
        probe = telemetry.get("client_probe")
        now_iso = datetime.now(UTC).isoformat()

        point = {
            "timestamp": telemetry.get("timestamp") or now_iso,
            "http_rps": float(net.get("http_rps", 0.0)),
            "udp_pps": float(net.get("udp_pps", 0.0)),
            "bytes_per_sec": float(net.get("bytes_per_sec", 0.0)),
            "top_ip_share": float(net.get("top_ip_share", 0.0)),
            "src_ip_entropy_norm": float(net.get("src_ip_entropy_norm", 0.0)),
            "client_latency_ms": float(probe["latency_ms"]) if isinstance(probe, dict) else None,
            "client_status_code": int(probe["status_code"]) if isinstance(probe, dict) else None,
            "client_healthy": bool(probe["healthy"]) if isinstance(probe, dict) else None,
            "total_packets_dropped": total_packets_dropped,
        }

        async with self._history_lock:
            if record_history:
                self.history.append(point)
            history_copy = list(self.history)

        detection = (
            getattr(self.analyzer, "last_detection", None)
            if self.analyzer is not None
            else None
        )
        ml_detection: dict[str, Any] | None = None
        if detection is not None:
            if hasattr(detection, "model_dump"):
                ml_detection = detection.model_dump(mode="json")
            elif isinstance(detection, dict):
                ml_detection = dict(detection)

        return {
            "timestamp": now_iso,
            "firewall_mode": self.settings.firewall_mode,
            "telemetry": telemetry,
            "ml_detection": ml_detection,
            "rules": rules,
            "pending_hitl": pending_hitl,
            "tasks": tasks,
            "history": history_copy,
            "totals": {
                "active_rules": len(rules),
                "pending_hitl": len(pending_hitl),
                "total_tasks": len(tasks),
                "total_packets_dropped": total_packets_dropped,
                "total_bytes_dropped": total_bytes_dropped,
            },
            "components": {
                "telemetry": "online" if telemetry_ok else "offline",
                "firewall": "online" if firewall_ok else "offline",
                "approval_agent": "online" if approval_ok else "offline",
                "planner_agent": "online" if self.planner is not None else "remote",
                "analyzer_agent": "online" if self.analyzer is not None else "optional",
            },
        }

    async def submit_hitl_decision(
        self,
        *,
        task_id: str,
        decision: str,
        operator: str,
        reason: str,
    ) -> dict[str, Any]:
        """Forward an operator Approve/Reject decision via A2A 1.0 message/send with taskId."""
        payload = ApprovalOutcomePayload(
            proposal_id="hitl-operator-decision",
            decision="approved" if decision == "approved" else "rejected",
            approved_by=operator,
            reason=reason or f"Operator {decision} via SOC Dashboard",
        )

        try:
            if self._approval_client is not None:
                task = await self._approval_client.send_payload(
                    payload,
                    message_type=MessageType.APPROVAL_DECISION.value,
                    role=MessageRole.USER,
                    task_id=task_id,
                    summary=payload.reason,
                )
            elif self.approval is not None and hasattr(self.approval, "app"):
                transport = httpx.ASGITransport(app=self.approval.app)
                async with httpx.AsyncClient(
                    transport=transport,
                    base_url="http://approval.local",
                ) as http_cli:
                    client = A2AClient("http://approval.local", http_client=http_cli)
                    task = await client.send_payload(
                        payload,
                        message_type=MessageType.APPROVAL_DECISION.value,
                        role=MessageRole.USER,
                        task_id=task_id,
                        summary=payload.reason,
                    )
            else:
                async with A2AClient(self.approval_url, timeout=5.0) as client:
                    task = await client.send_payload(
                        payload,
                        message_type=MessageType.APPROVAL_DECISION.value,
                        role=MessageRole.USER,
                        task_id=task_id,
                        summary=payload.reason,
                    )
        except A2ARpcError as exc:
            status_code = (
                status.HTTP_404_NOT_FOUND
                if exc.code == -32001
                else status.HTTP_409_CONFLICT
                if exc.code == -32002
                else status.HTTP_400_BAD_REQUEST
            )
            raise HTTPException(status_code=status_code, detail=exc.message) from exc
        except A2AClientError as exc:
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail=f"Could not reach PolicyApprovalAgent: {exc}",
            ) from exc

        return _serialize_task_for_soc(task)

    async def execute_admin_flush(self) -> dict[str, Any]:
        """Reset AISHIELD_DDOS chain directly via Tier-3 Helper / dry-run adapter (NEVER MCP)."""
        if self.admin_firewall_call is not None:
            result = await self.admin_firewall_call("admin_flush_chain", {})
            return result.model_dump(mode="json")

        if self._helper_client is not None:
            result = await asyncio.to_thread(self._helper_client.admin_flush_chain)
            return result.model_dump(mode="json")

        if self.settings.firewall_mode == "dry_run":
            if self._dry_run_adapter is None:
                self._dry_run_adapter = DryRunFirewallAdapter()
            result = self._dry_run_adapter.admin_flush_chain()
            return result.model_dump(mode="json")

        socket_path = Path(self.settings.control_plane.helper_socket)
        helper = FirewallHelperClient(socket_path=socket_path)
        try:
            result = await asyncio.to_thread(helper.admin_flush_chain)
            return result.model_dump(mode="json")
        except OSError as exc:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail=f"Tier-3 Firewall Helper unavailable at {socket_path}: {exc}",
            ) from exc

    async def simulate_beat4_whitelist_test(
        self,
        *,
        target_ip: str | None = None,
    ) -> dict[str, Any]:
        """Send a real A2A threat.alert targeting a protected gateway IP to demonstrate Beat 4."""
        protected_ip = target_ip or self.settings.lab_network.gateway_ip
        alert = ThreatAlertPayload(
            attack_type="HTTP_FLOOD",
            severity="CRITICAL",
            anomaly_score=-0.65,
            deviations={"http_rps": 12.5, "top_ip_share": 9.1},
            top_sources=[SourceStat(ip=protected_ip, packets=500, share=0.96)],
            http_rps=520.0,
            top_ip_share=0.96,
            src_ip_entropy_norm=0.04,
            sustained_windows=2,
            summary=(
                f"Beat 4 Whitelist Stress Test: simulated spoofed alert targeting "
                f"protected IP {protected_ip}"
            ),
        )

        try:
            if self._planner_client is not None:
                planner_task = await self._planner_client.send_payload(
                    alert,
                    summary=alert.summary,
                )
            elif self.planner is not None and hasattr(self.planner, "app"):
                transport = httpx.ASGITransport(app=self.planner.app)
                async with httpx.AsyncClient(
                    transport=transport,
                    base_url="http://planner.local",
                ) as http_cli:
                    client = A2AClient("http://planner.local", http_client=http_cli)
                    planner_task = await client.send_payload(alert, summary=alert.summary)
            else:
                async with A2AClient(self.planner_url, timeout=5.0) as client:
                    planner_task = await client.send_payload(alert, summary=alert.summary)
        except A2AClientError as exc:
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail=f"Could not reach ResponsePlannerAgent: {exc}",
            ) from exc

        return {
            "target_ip": protected_ip,
            "planner_task": _serialize_task_for_soc(planner_task),
            "approval_task_id": planner_task.metadata.get("approval_task_id"),
            "approval_state": planner_task.metadata.get("approval_state"),
        }


def create_dashboard_app(
    *,
    settings: AppSettings | None = None,
    planner: Any | None = None,
    approval: Any | None = None,
    analyzer: Any | None = None,
    admin_token: str | None = None,
    admin_firewall_call: AdminFirewallCallable | None = None,
    telemetry_url: str | None = None,
    approval_client: A2AClient | None = None,
    planner_client: A2AClient | None = None,
    mcp_client: Any | None = None,
    helper_client: FirewallHelperClient | None = None,
    http_client: httpx.AsyncClient | None = None,
    ws_push_interval: float | None = None,
) -> FastAPI:
    """Create the FastAPI Dark SOC Dashboard application (compatible with runtime.py)."""
    resolved_settings = settings or load_settings()
    resolved_token = admin_token or resolved_settings.admin_token

    backend = DashboardBackend(
        settings=resolved_settings,
        admin_token=resolved_token,
        planner=planner,
        approval=approval,
        analyzer=analyzer,
        admin_firewall_call=admin_firewall_call,
        telemetry_url=telemetry_url,
        approval_client=approval_client,
        planner_client=planner_client,
        mcp_client=mcp_client,
        helper_client=helper_client,
        http_client=http_client,
        ws_push_interval=ws_push_interval,
    )

    app = FastAPI(
        title="AIShield DDoS — Real-Time SOC Dashboard",
        version="0.1.0",
    )
    app.state.dashboard = backend

    if STATIC_DIR.exists():
        app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

    def require_admin_token(request: Request) -> None:
        provided = _extract_token(request)
        if not provided or not secrets.compare_digest(provided, backend.admin_token):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid or missing operator admin token.",
                headers={"WWW-Authenticate": "Bearer"},
            )

    @app.get("/", include_in_schema=False)
    async def index() -> FileResponse:
        return FileResponse(STATIC_DIR / "index.html")

    @app.get("/health")
    async def health() -> dict[str, str]:
        return {
            "status": "ok",
            "component": "soc-dashboard",
            "firewall_mode": backend.settings.firewall_mode,
        }

    @app.get("/api/state")
    async def get_state() -> dict[str, Any]:
        return await backend.collect_snapshot(record_history=True)

    @app.get("/api/rules")
    async def get_rules() -> dict[str, Any]:
        rules, online = await backend.fetch_firewall_rules()
        return {
            "online": online,
            "rules": rules,
            "total_packets_dropped": sum(int(r.get("packets_dropped", 0)) for r in rules),
            "total_bytes_dropped": sum(int(r.get("bytes_dropped", 0)) for r in rules),
        }

    @app.get("/api/tasks")
    async def get_tasks(limit: int = 50) -> dict[str, Any]:
        clamped = max(1, min(limit, 200))
        tasks, online = await backend.fetch_tasks(limit=clamped)
        pending = [t for t in tasks if t["state"] == TaskState.INPUT_REQUIRED.value]
        return {
            "online": online,
            "tasks": tasks,
            "pending_hitl": pending,
            "total": len(tasks),
        }

    @app.post("/api/hitl/{task_id}/approve", dependencies=[Depends(require_admin_token)])
    async def approve_hitl(
        task_id: str,
        body: HitlDecisionRequest | None = None,
    ) -> dict[str, Any]:
        req = body or HitlDecisionRequest()
        updated = await backend.submit_hitl_decision(
            task_id=task_id,
            decision="approved",
            operator=req.operator,
            reason=req.reason,
        )
        return {"status": "ok", "task": updated}

    @app.post("/api/hitl/{task_id}/reject", dependencies=[Depends(require_admin_token)])
    async def reject_hitl(
        task_id: str,
        body: HitlDecisionRequest | None = None,
    ) -> dict[str, Any]:
        req = body or HitlDecisionRequest()
        updated = await backend.submit_hitl_decision(
            task_id=task_id,
            decision="rejected",
            operator=req.operator,
            reason=req.reason,
        )
        return {"status": "ok", "task": updated}

    @app.post("/api/admin/flush", dependencies=[Depends(require_admin_token)])
    async def admin_flush() -> dict[str, Any]:
        result = await backend.execute_admin_flush()
        return {"status": "ok", "result": result}

    @app.post(
        "/api/demo/simulate-whitelist-test",
        dependencies=[Depends(require_admin_token)],
    )
    async def simulate_whitelist_test(
        body: SimulateWhitelistRequest | None = None,
    ) -> dict[str, Any]:
        req = body or SimulateWhitelistRequest()
        return await backend.simulate_beat4_whitelist_test(target_ip=req.target_ip)

    @app.websocket("/ws/telemetry")
    async def ws_telemetry(websocket: WebSocket) -> None:
        await websocket.accept()
        try:
            while True:
                snapshot = await backend.collect_snapshot(record_history=True)
                await websocket.send_json(snapshot)
                await asyncio.sleep(backend.ws_push_interval)
        except WebSocketDisconnect:
            return
        except asyncio.CancelledError:
            return

    return app


def main(argv: list[str] | None = None) -> None:
    """CLI entrypoint to run the AIShield SOC Dashboard over Uvicorn."""
    settings = load_settings()
    parser = argparse.ArgumentParser(description="Run AIShield Real-Time SOC Dashboard")
    parser.add_argument("--host", default=settings.control_plane.bind_host)
    parser.add_argument("--port", type=int, default=settings.control_plane.dashboard_port)
    parser.add_argument("--telemetry-url", default=None)
    args = parser.parse_args(argv)

    app = create_dashboard_app(settings=settings, telemetry_url=args.telemetry_url)
    uvicorn.run(app, host=args.host, port=args.port)


if __name__ == "__main__":
    main()
