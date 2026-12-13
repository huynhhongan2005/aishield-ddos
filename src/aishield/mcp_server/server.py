"""Tier 2 Unprivileged Official MCP SDK v2 Server (MCPServer over Streamable HTTP).

Exposes schema-validated firewall tools with Bearer token authentication and
delegates kernel enforcement to the Tier 3 Restricted Firewall Helper over Unix socket.
"""

from __future__ import annotations

import argparse
import hmac
import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import uvicorn
from mcp.server import MCPServer
from starlette.applications import Starlette
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse, Response

from aishield.config import WhitelistConfig, load_settings, load_whitelist
from aishield.firewall.adapters import BaseFirewallAdapter, DryRunFirewallAdapter
from aishield.firewall.helper_daemon import FirewallHelperClient, dispatch_helper_request
from aishield.firewall.models import FirewallResult
from aishield.logging_config import get_logger

logger = get_logger("aishield.mcp_server")

FirewallExecutor = Callable[[str, dict[str, Any]], FirewallResult]


class BearerAuthMiddleware(BaseHTTPMiddleware):
    """Constant-time Bearer token middleware protecting the MCP Streamable HTTP endpoint."""

    def __init__(self, app: Any, expected_token: str) -> None:
        super().__init__(app)
        self.expected_token = expected_token

    async def dispatch(self, request: Request, call_next: Any) -> Response:
        if request.url.path == "/health":
            return JSONResponse({"status": "ok", "service": "aishield-firewall-mcp-v2"})

        auth_header = request.headers.get("authorization", "")
        if not auth_header.startswith("Bearer "):
            return JSONResponse({"error": "Missing Bearer token"}, status_code=401)
        supplied = auth_header.removeprefix("Bearer ").strip()
        if not hmac.compare_digest(supplied, self.expected_token):
            return JSONResponse({"error": "Invalid Bearer token"}, status_code=403)
        return await call_next(request)


def make_adapter_executor(adapter: BaseFirewallAdapter) -> FirewallExecutor:
    """Wrap a BaseFirewallAdapter directly (used in unit/dry-run testing)."""

    def _exec(operation: str, payload: dict[str, Any]) -> FirewallResult:
        return dispatch_helper_request(adapter, {"operation": operation, "payload": payload})

    return _exec


def make_helper_executor(socket_path: Path) -> FirewallExecutor:
    """Delegate execution over Unix socket to the Tier 3 privileged helper daemon."""
    client = FirewallHelperClient(socket_path=socket_path)

    def _exec(operation: str, payload: dict[str, Any]) -> FirewallResult:
        return client.call(operation=operation, payload=payload)

    return _exec


def build_mcp_server(
    executor: FirewallExecutor,
    whitelist: WhitelistConfig | None = None,
) -> MCPServer:
    """Construct the Official MCP SDK v2 MCPServer with 5 agent-safe firewall tools.

    `admin_flush_chain` is intentionally NOT exposed to AI agents via MCP.
    """
    active_whitelist = whitelist or load_whitelist()
    default_exempt = list(active_whitelist.legitimate_client_exemptions)

    mcp = MCPServer(
        name="aishield-firewall-mcp",
        instructions=(
            "Controlled legacy Linux firewall MCP server. Executes validated IP blocks, "
            "per-source hashlimit rate limits, and live kernel rule counter queries."
        ),
    )

    @mcp.tool()
    def block_ip(
        ip_address: str,
        protocol: str = "tcp",
        ttl_seconds: int = 300,
        reason: str = "Autonomous DDoS mitigation",
    ) -> str:
        """Drop traffic from an offending IPv4 address inside the protected namespace."""
        res = executor(
            "block_ip",
            {
                "ip_address": ip_address,
                "protocol": protocol,
                "ttl_seconds": ttl_seconds,
                "reason": reason,
            },
        )
        return res.model_dump_json()

    @mcp.tool()
    def unblock_ip(ip_address: str) -> str:
        """Remove an active AIShield DROP rule targeting the given IPv4 address."""
        res = executor("unblock_ip", {"ip_address": ip_address})
        return res.model_dump_json()

    @mcp.tool()
    def rate_limit_port(
        port: int,
        protocol: str = "tcp",
        rate: str = "25/sec",
        burst: int = 40,
        exempt_ips: list[str] | None = None,
        reason: str = "Per-source hashlimit flood mitigation",
    ) -> str:
        """Apply per-source hashlimit throttling on a protected port with client exemptions."""
        merged_exempt = list(dict.fromkeys([*default_exempt, *(exempt_ips or [])]))
        res = executor(
            "rate_limit_port",
            {
                "port": port,
                "protocol": protocol,
                "rate": rate,
                "burst": burst,
                "exempt_ips": merged_exempt,
                "reason": reason,
            },
        )
        return res.model_dump_json()

    @mcp.tool()
    def remove_rate_limit(port: int, protocol: str = "tcp") -> str:
        """Remove per-source hashlimit throttling from a protected port."""
        res = executor("remove_rate_limit", {"port": port, "protocol": protocol})
        return res.model_dump_json()

    @mcp.tool()
    def get_firewall_rules() -> str:
        """List active AIShield firewall rules along with live kernel drop counters."""
        res = executor("get_firewall_rules", {})
        return res.model_dump_json()

    return mcp


def create_mcp_http_app(
    executor: FirewallExecutor,
    auth_token: str,
    host: str = "127.0.0.1",
    whitelist: WhitelistConfig | None = None,
) -> tuple[MCPServer, Starlette]:
    """Build the authenticated Streamable HTTP Starlette ASGI app for MCP SDK v2."""
    mcp = build_mcp_server(executor=executor, whitelist=whitelist)
    asgi_app = mcp.streamable_http_app(
        streamable_http_path="/mcp",
        json_response=True,
        stateless_http=True,
        host=host,
    )
    asgi_app.add_middleware(BearerAuthMiddleware, expected_token=auth_token)
    return mcp, asgi_app


def parse_tool_json_result(raw_result: Any) -> dict[str, Any]:
    """Extract JSON dict from an MCP SDK v2 CallToolResult."""
    if isinstance(raw_result, dict):
        return raw_result
    content = getattr(raw_result, "content", None)
    if content and len(content) > 0:
        text = getattr(content[0], "text", "")
        if text:
            return json.loads(text)
    return {"status": "ERROR", "message": "Empty MCP tool response"}


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description="AIShield Tier-2 Unprivileged MCP v2 Server")
    parser.add_argument("--host", default=None)
    parser.add_argument("--port", type=int, default=None)
    parser.add_argument("--mode", choices=["helper", "dry_run"], default="helper")
    parser.add_argument("--socket", default=None)
    args = parser.parse_args(argv)

    settings = load_settings()
    host = args.host or settings.control_plane.bind_host
    port = args.port or settings.control_plane.mcp_port
    sock_path = Path(args.socket or settings.control_plane.helper_socket)

    executor = (
        make_adapter_executor(DryRunFirewallAdapter())
        if args.mode == "dry_run"
        else make_helper_executor(sock_path)
    )
    _, asgi_app = create_mcp_http_app(
        executor=executor,
        auth_token=settings.mcp_auth_token,
        host=host,
    )
    logger.info(
        "Starting Official MCP SDK v2 Server (Streamable HTTP) on http://%s:%d/mcp",
        host,
        port,
    )
    uvicorn.run(asgi_app, host=host, port=port, log_level="warning")


if __name__ == "__main__":
    main()
