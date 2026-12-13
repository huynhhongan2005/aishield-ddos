"""Unprivileged Control-Plane Runtime launching MCP v2, A2A 1.0 Agents & optional modules."""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import importlib
from pathlib import Path
from typing import Any

import httpx
import uvicorn

from aishield.a2a import A2AClient
from aishield.agents import create_approval_agent, create_planner_agent
from aishield.config import AppSettings, load_policies, load_settings, load_whitelist
from aishield.firewall import PolicyGate
from aishield.firewall.adapters import DryRunFirewallAdapter
from aishield.firewall.models import FirewallResult
from aishield.logging_config import get_logger
from aishield.mcp_server.client import FirewallMCPClient
from aishield.mcp_server.server import (
    create_mcp_http_app,
    make_adapter_executor,
    make_helper_executor,
)

logger = get_logger("aishield.runtime")


async def _start_uvicorn(
    app: Any,
    host: str,
    port: int,
) -> tuple[uvicorn.Server, asyncio.Task[None]]:
    config = uvicorn.Config(app=app, host=host, port=port, log_level="warning")
    server = uvicorn.Server(config)
    task = asyncio.create_task(server.serve())
    return server, task


def _resolve_optional_analyzer(settings: AppSettings, planner_url: str) -> Any | None:
    """Resolve Track B's AnalyzerAgent dynamically once merged onto main."""
    try:
        mod = importlib.import_module("aishield.agents.analyzer_agent")
    except ImportError:
        logger.info("Track B analyzer_agent not present yet; running without ML analyzer.")
        return None
    factory = getattr(mod, "create_analyzer_agent", None) or getattr(mod, "AnalyzerAgent", None)
    if factory is None:
        return None
    try:
        return factory(
            settings=settings,
            planner_client=A2AClient(planner_url),
        )
    except Exception as exc:
        logger.warning("Could not initialize optional AnalyzerAgent: %s", exc)
        return None


def _resolve_optional_dashboard(
    settings: AppSettings,
    planner: Any,
    approval: Any,
    analyzer: Any | None,
    admin_executor: Any,
) -> Any | None:
    """Resolve Track C's FastAPI SOC Dashboard dynamically once merged onto main."""
    try:
        mod = importlib.import_module("aishield.web.app")
    except ImportError:
        logger.info("Track C web.app dashboard not present yet; running headless control plane.")
        return None
    factory = getattr(mod, "create_dashboard_app", None)
    if factory is None:
        return None
    try:
        import inspect

        sig = inspect.signature(factory)
        kwargs: dict[str, Any] = {}
        candidates = {
            "settings": settings,
            "planner": planner,
            "approval": approval,
            "analyzer": analyzer,
            "admin_token": settings.admin_token,
            "admin_firewall_call": admin_executor,
        }
        for key, val in candidates.items():
            if key in sig.parameters:
                kwargs[key] = val
        return factory(**kwargs)
    except Exception as exc:
        logger.warning("Could not initialize optional SOC dashboard: %s", exc)
        return None


async def run_control_plane(
    mode: str = "live",
    target_telemetry_url: str | None = None,
    poll_telemetry: bool = True,
) -> None:
    """Launch Tier-2 MCP v2 Server, A2A 1.0 agents, and any available optional Track B/C tiers."""
    settings = load_settings()
    whitelist = load_whitelist()
    policies = load_policies()

    host = settings.control_plane.bind_host
    mcp_port = settings.control_plane.mcp_port
    planner_port = settings.control_plane.planner_port
    approval_port = settings.control_plane.approval_port
    analyzer_port = settings.control_plane.analyzer_port
    dashboard_port = settings.control_plane.dashboard_port

    executor = (
        make_helper_executor(Path(settings.control_plane.helper_socket))
        if mode == "live"
        else make_adapter_executor(DryRunFirewallAdapter())
    )
    _, mcp_app = create_mcp_http_app(
        executor=executor,
        auth_token=settings.mcp_auth_token,
        host=host,
        whitelist=whitelist,
    )

    mcp_url = f"http://{host}:{mcp_port}/mcp"
    mcp_client = FirewallMCPClient(url=mcp_url, auth_token=settings.mcp_auth_token)

    approval_agent = create_approval_agent(
        settings=settings,
        whitelist=whitelist,
        policies=policies,
        policy_gate=PolicyGate(whitelist=whitelist, policies=policies),
        mcp_client=mcp_client,
        mcp_url=mcp_url,
        host=host,
        port=approval_port,
    )
    planner_agent = create_planner_agent(
        settings=settings,
        policies=policies,
        approval_client=A2AClient(f"http://{host}:{approval_port}"),
        host=host,
        port=planner_port,
    )

    async def admin_firewall_call(op: str, payload: dict[str, Any]) -> FirewallResult:
        return await asyncio.to_thread(executor, op, payload)

    analyzer_agent = _resolve_optional_analyzer(settings, f"http://{host}:{planner_port}")
    dashboard_app = _resolve_optional_dashboard(
        settings=settings,
        planner=planner_agent,
        approval=approval_agent,
        analyzer=analyzer_agent,
        admin_executor=admin_firewall_call,
    )

    running: list[tuple[uvicorn.Server, asyncio.Task[None]]] = [
        await _start_uvicorn(mcp_app, host, mcp_port),
        await _start_uvicorn(approval_agent.app, host, approval_port),
        await _start_uvicorn(planner_agent.app, host, planner_port),
    ]
    if analyzer_agent is not None and hasattr(analyzer_agent, "app"):
        running.append(await _start_uvicorn(analyzer_agent.app, host, analyzer_port))
    if dashboard_app is not None:
        running.append(await _start_uvicorn(dashboard_app, host, dashboard_port))

    logger.info("AIShield Unprivileged Control Plane UP (mode=%s)", mode)
    logger.info("  MCP v2 Server:        %s", mcp_url)
    logger.info(
        "  PlannerAgent (A2A):   http://%s:%d/.well-known/agent-card.json",
        host,
        planner_port,
    )
    logger.info(
        "  ApprovalAgent (A2A):  http://%s:%d/.well-known/agent-card.json",
        host,
        approval_port,
    )

    telemetry_url = (
        target_telemetry_url
        or f"http://{settings.lab_network.victim_ip}:{settings.lab_network.victim_http_port}"
        "/internal/telemetry"
    )

    try:
        async with httpx.AsyncClient(timeout=2.0) as http_cli:
            while True:
                await asyncio.sleep(settings.telemetry.poll_interval_seconds)
                if not poll_telemetry:
                    continue
                with contextlib.suppress(Exception):
                    await mcp_client.get_firewall_rules()
                with contextlib.suppress(Exception):
                    resp = await http_cli.get(telemetry_url)
                    if resp.status_code == 200 and analyzer_agent is not None:
                        analyze = getattr(analyzer_agent, "analyze_snapshot", None)
                        if analyze is not None:
                            await analyze(resp.json())
    except asyncio.CancelledError:
        pass
    finally:
        for srv, task in running:
            srv.should_exit = True
            await asyncio.gather(task, return_exceptions=True)


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description="Run AIShield Unprivileged Control Plane")
    parser.add_argument("--mode", choices=["live", "dry_run"], default="live")
    parser.add_argument("--telemetry-url", default=None)
    parser.add_argument("--no-telemetry-loop", action="store_true")
    args = parser.parse_args(argv)
    with contextlib.suppress(KeyboardInterrupt):
        asyncio.run(
            run_control_plane(
                mode=args.mode,
                target_telemetry_url=args.telemetry_url,
                poll_telemetry=not args.no_telemetry_loop,
            )
        )


if __name__ == "__main__":
    main()
