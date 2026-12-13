"""Tier-2 Unprivileged Official MCP SDK v2 Server & Client package."""

from __future__ import annotations

import importlib
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from aishield.mcp_server.client import FirewallMCPClient
    from aishield.mcp_server.server import (
        build_mcp_server,
        create_mcp_http_app,
        make_adapter_executor,
        make_helper_executor,
    )

__all__ = [
    "FirewallMCPClient",
    "build_mcp_server",
    "create_mcp_http_app",
    "make_adapter_executor",
    "make_helper_executor",
]


def __getattr__(name: str) -> Any:
    """Lazy-export server/client symbols so `-m aishield.mcp_server.server` emits no warnings."""
    if name == "FirewallMCPClient":
        return getattr(importlib.import_module("aishield.mcp_server.client"), name)
    if name in (
        "build_mcp_server",
        "create_mcp_http_app",
        "make_adapter_executor",
        "make_helper_executor",
    ):
        return getattr(importlib.import_module("aishield.mcp_server.server"), name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
