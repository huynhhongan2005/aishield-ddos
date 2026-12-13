"""Async MCP SDK v2 Streamable HTTP Client matching PolicyApprovalAgent's protocol."""

from __future__ import annotations

import json
from typing import Any

from mcp import ClientSession
from mcp.client.streamable_http import create_mcp_http_client, streamable_http_client

from aishield.firewall.models import ActiveRule, FirewallResult


class FirewallMCPClient:
    """Authenticates with Bearer token and invokes MCP v2 firewall tools."""

    def __init__(
        self,
        url: str,
        auth_token: str,
        timeout: float = 10.0,
    ) -> None:
        self.url = url
        self.auth_token = auth_token
        self.timeout = timeout

    def _headers(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self.auth_token}"}

    async def list_tools(self) -> list[str]:
        async with (
            create_mcp_http_client(headers=self._headers()) as http_client,
            streamable_http_client(self.url, http_client=http_client) as (read, write),
            ClientSession(read, write) as session,
        ):
            await session.initialize()
            result = await session.list_tools()
            return [t.name for t in result.tools]

    async def call_tool(self, tool_name: str, arguments: dict[str, Any]) -> FirewallResult:
        async with (
            create_mcp_http_client(headers=self._headers()) as http_client,
            streamable_http_client(self.url, http_client=http_client) as (read, write),
            ClientSession(read, write) as session,
        ):
            await session.initialize()
            res = await session.call_tool(tool_name, arguments=arguments)
            if not res.content:
                return FirewallResult(
                    status="ERROR",
                    action=tool_name,
                    message="Empty MCP tool response",
                )
            text = getattr(res.content[0], "text", "{}")
            return FirewallResult(**json.loads(text))

    async def _invoke_mutating(self, tool_name: str, arguments: dict[str, Any]) -> FirewallResult:
        res = await self.call_tool(tool_name, arguments)
        if res.status == "ERROR":
            raise RuntimeError(res.message or f"MCP tool {tool_name} failed")
        return res

    async def block_ip(
        self,
        ip_address: str,
        protocol: str = "tcp",
        ttl_seconds: int = 300,
        reason: str = "",
    ) -> FirewallResult:
        return await self._invoke_mutating(
            "block_ip",
            {
                "ip_address": ip_address,
                "protocol": protocol,
                "ttl_seconds": ttl_seconds,
                "reason": reason or "Autonomous DDoS mitigation",
            },
        )

    async def unblock_ip(self, ip_address: str) -> FirewallResult:
        return await self._invoke_mutating("unblock_ip", {"ip_address": ip_address})

    async def rate_limit_port(
        self,
        port: int,
        protocol: str = "tcp",
        rate: str = "25/sec",
        burst: int = 40,
        reason: str = "",
    ) -> FirewallResult:
        return await self._invoke_mutating(
            "rate_limit_port",
            {
                "port": port,
                "protocol": protocol,
                "rate": rate,
                "burst": burst,
                "reason": reason or "Per-source hashlimit flood mitigation",
            },
        )

    async def remove_rate_limit(self, port: int, protocol: str = "tcp") -> FirewallResult:
        return await self._invoke_mutating(
            "remove_rate_limit",
            {"port": port, "protocol": protocol},
        )

    async def get_firewall_rules(self) -> list[ActiveRule]:
        res = await self.call_tool("get_firewall_rules", {})
        if res.status == "ERROR":
            raise RuntimeError(res.message or "MCP tool get_firewall_rules failed")
        return res.rules
