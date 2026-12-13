"""Unit and integration tests for Tier-2 MCP v2 Server, Client, and launcher."""

from __future__ import annotations

import asyncio
import contextlib
import shutil
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import httpx
import pytest
import uvicorn

from aishield.agents.approval_agent import create_approval_agent, resolve_mcp_client
from aishield.config import AppSettings, WhitelistConfig
from aishield.firewall.adapters import DryRunFirewallAdapter
from aishield.mcp_server.client import FirewallMCPClient
from aishield.mcp_server.server import (
    create_mcp_http_app,
    make_adapter_executor,
    parse_tool_json_result,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
ALLOWED_TOOLS = frozenset(
    {
        "block_ip",
        "unblock_ip",
        "rate_limit_port",
        "remove_rate_limit",
        "get_firewall_rules",
    }
)


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


@contextlib.contextmanager
def _running_uvicorn_mcp(
    *,
    auth_token: str,
    whitelist: WhitelistConfig | None = None,
):
    """Run MCPServer + Starlette app on an ephemeral localhost port for client tests."""
    port = _find_free_port()
    adapter = DryRunFirewallAdapter()
    base_executor = make_adapter_executor(adapter)
    recorded_calls: list[tuple[str, dict[str, Any]]] = []

    def executor(op: str, payload: dict[str, Any]):
        recorded_calls.append((op, dict(payload)))
        return base_executor(op, payload)

    wl = whitelist or WhitelistConfig(
        legitimate_client_exemptions=["10.200.0.20"],
        protected_source_ips=["10.200.0.20"],
    )
    _mcp, app = create_mcp_http_app(
        executor=executor,
        auth_token=auth_token,
        host="127.0.0.1",
        whitelist=wl,
    )
    config = uvicorn.Config(
        app,
        host="127.0.0.1",
        port=port,
        log_level="warning",
        access_log=False,
    )
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()

    health_url = f"http://127.0.0.1:{port}/health"
    deadline = time.monotonic() + 10.0
    while time.monotonic() < deadline:
        try:
            resp = httpx.get(health_url, timeout=0.5)
            if resp.status_code == 200:
                break
        except httpx.HTTPError:
            pass
        time.sleep(0.05)
    else:
        server.should_exit = True
        thread.join(timeout=2.0)
        raise RuntimeError(f"Uvicorn test server failed to start on port {port}")

    try:
        yield f"http://127.0.0.1:{port}/mcp", adapter, recorded_calls
    finally:
        server.should_exit = True
        thread.join(timeout=5.0)


@pytest.mark.asyncio
async def test_mcp_server_exposes_only_five_safe_tools() -> None:
    """MCPServer must register strictly the 5 agent-safe tools and exclude flush."""
    adapter = DryRunFirewallAdapter()
    executor = make_adapter_executor(adapter)
    mcp, _app = create_mcp_http_app(
        executor=executor,
        auth_token="test-token",
        host="127.0.0.1",
    )

    tools = await mcp.list_tools()
    tool_names = {tool.name for tool in tools}
    assert tool_names == ALLOWED_TOOLS
    assert "admin_flush_chain" not in tool_names
    assert "flush_rules" not in tool_names


@pytest.mark.asyncio
async def test_bearer_auth_middleware_enforces_token_and_allows_health() -> None:
    """Unauthenticated /mcp returns 401, wrong token 403, valid initialize 200, /health 200."""
    adapter = DryRunFirewallAdapter()
    executor = make_adapter_executor(adapter)
    secret = "super-secret-bearer"
    mcp, app = create_mcp_http_app(
        executor=executor,
        auth_token=secret,
        host="127.0.0.1",
    )

    init_payload = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-03-26",
            "capabilities": {},
            "clientInfo": {"name": "pytest", "version": "1.0.0"},
        },
    }
    headers_base = {"Accept": "application/json, text/event-stream"}

    async with mcp.session_manager.run():
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(
            transport=transport,
            base_url="http://127.0.0.1:8100",
        ) as http:
            health = await http.get("/health")
            assert health.status_code == 200
            assert health.json()["status"] == "ok"

            missing = await http.post("/mcp", json=init_payload, headers=headers_base)
            assert missing.status_code == 401

            wrong = await http.post(
                "/mcp",
                json=init_payload,
                headers={**headers_base, "Authorization": "Bearer wrong-token"},
            )
            assert wrong.status_code == 403

            valid = await http.post(
                "/mcp",
                json=init_payload,
                headers={**headers_base, "Authorization": f"Bearer {secret}"},
            )
            assert valid.status_code == 200


def test_parse_tool_json_result_handles_dict_and_call_result() -> None:
    """parse_tool_json_result unwraps dict payloads and CallToolResult objects cleanly."""
    assert parse_tool_json_result({"status": "SUCCESS", "rule_id": "abc"}) == {
        "status": "SUCCESS",
        "rule_id": "abc",
    }
    mock_result = SimpleNamespace(
        content=[SimpleNamespace(text='{"status": "ERROR", "message": "bad"}')]
    )
    assert parse_tool_json_result(mock_result) == {
        "status": "ERROR",
        "message": "bad",
    }
    assert parse_tool_json_result(SimpleNamespace(content=[]))["status"] == "ERROR"


def test_firewall_mcp_client_streamable_http_roundtrip() -> None:
    """FirewallMCPClient completes full lifecycle over live Uvicorn Streamable HTTP."""
    token = "roundtrip-token-123"
    with _running_uvicorn_mcp(auth_token=token) as (mcp_url, adapter, recorded_calls):
        client = FirewallMCPClient(url=mcp_url, auth_token=token, timeout=10.0)

        async def _exercise() -> None:
            tools = await client.list_tools()
            assert set(tools) == ALLOWED_TOOLS

            res_block = await client.block_ip(
                "10.200.0.50",
                protocol="tcp",
                ttl_seconds=120,
                reason="http_flood_test",
            )
            assert res_block.status == "SUCCESS"
            assert res_block.rule_id
            assert len(res_block.receipt_sha256) == 64

            res_rl = await client.rate_limit_port(
                8080,
                protocol="tcp",
                rate="25/sec",
                burst=40,
                reason="port_protection",
            )
            assert res_rl.status == "SUCCESS"
            assert res_rl.rule_id
            assert len(res_rl.receipt_sha256) == 64

            rl_payloads = [payload for op, payload in recorded_calls if op == "rate_limit_port"]
            assert len(rl_payloads) == 1
            assert "10.200.0.20" in rl_payloads[0]["exempt_ips"]

            rules = await client.get_firewall_rules()
            assert len(rules) == 2
            rl_rules = [r for r in rules if r.action == "RATE_LIMIT_PORT"]
            assert len(rl_rules) == 1
            assert rl_rules[0].port == 8080

            res_unblock = await client.unblock_ip("10.200.0.50")
            assert res_unblock.status == "SUCCESS"

            res_rm_rl = await client.remove_rate_limit(8080, protocol="tcp")
            assert res_rm_rl.status == "SUCCESS"

            rules_after = await client.get_firewall_rules()
            assert rules_after == []

            with pytest.raises(RuntimeError):
                await client.block_ip("not-an-ip")

        asyncio.run(_exercise())


def test_approval_agent_integration_with_mcp_v2_client(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """resolve_mcp_client + create_approval_agent execute through MCP v2 over HTTP."""
    token = "approval-agent-token-456"
    monkeypatch.setenv("AISHIELD_MCP_AUTH_TOKEN", token)

    with _running_uvicorn_mcp(auth_token=token) as (mcp_url, _adapter, _calls):
        live_settings = AppSettings(firewall_mode="live")
        resolved = resolve_mcp_client(settings=live_settings, mcp_url=mcp_url)
        assert isinstance(resolved, FirewallMCPClient)

        agent = create_approval_agent(
            settings=live_settings,
            mcp_url=mcp_url,
        )
        assert isinstance(agent.mcp_client, FirewallMCPClient)

        async def _verify_agent_call() -> None:
            result = await agent.mcp_client.block_ip(
                "10.200.0.51",
                protocol="tcp",
                ttl_seconds=60,
                reason="approval_agent_smoke",
            )
            assert result.status == "SUCCESS"
            assert result.rule_id
            assert len(result.receipt_sha256) == 64

            rules = await agent.mcp_client.get_firewall_rules()
            assert len(rules) == 1
            assert rules[0].target == "10.200.0.51"

        asyncio.run(_verify_agent_call())


def test_module_cli_entrypoints_emit_no_runtime_warning() -> None:
    """python -m entrypoints exit 0 cleanly with -W error::RuntimeWarning."""
    for module in ("aishield.mcp_server.server", "aishield.runtime"):
        proc = subprocess.run(
            [sys.executable, "-W", "error::RuntimeWarning", "-m", module, "--help"],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            timeout=15,
        )
        assert proc.returncode == 0, f"{module} --help failed: {proc.stderr}"


def test_start_live_lab_script_syntax() -> None:
    """scripts/start_live_lab.sh passes bash -n syntax validation."""
    script_path = REPO_ROOT / "scripts" / "start_live_lab.sh"
    assert script_path.exists()
    bash = shutil.which("bash")
    if bash is None:
        pytest.skip("bash binary not available in PATH")
    proc = subprocess.run(
        [bash, "-n", str(script_path)],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert proc.returncode == 0, f"bash -n failed: {proc.stderr}"
