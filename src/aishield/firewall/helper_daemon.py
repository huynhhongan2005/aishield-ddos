"""Tier 3 Narrow Privileged Firewall Helper Daemon & Unix Domain Socket Client.

Runs with CAP_NET_ADMIN only; accepts a fixed JSON allowlist over Unix socket so
unprivileged AI agents, Dashboard, and MCP Server never require root privileges.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import socket
import stat
from pathlib import Path
from typing import Any

from pydantic import ValidationError

from aishield.config import PROJECT_ROOT, load_settings
from aishield.firewall.adapters.base import BaseFirewallAdapter
from aishield.firewall.adapters.dry_run import DryRunFirewallAdapter
from aishield.firewall.adapters.iptables_nft import IPTablesNftAdapter
from aishield.firewall.models import (
    BlockIPRequest,
    FirewallResult,
    HelperRequest,
    RateLimitPortRequest,
    RemoveRateLimitRequest,
    UnblockIPRequest,
)
from aishield.logging_config import get_logger

logger = get_logger("aishield.firewall.helper_daemon")


def dispatch_helper_request(
    adapter: BaseFirewallAdapter, raw_data: dict[str, Any]
) -> FirewallResult:
    """Validate HelperRequest against strict allowlist and invoke adapter."""
    try:
        req = HelperRequest(**raw_data)
        op = req.operation
        payload = req.payload

        if op == "block_ip":
            return adapter.block_ip(BlockIPRequest(**payload))
        if op == "unblock_ip":
            return adapter.unblock_ip(UnblockIPRequest(**payload))
        if op == "rate_limit_port":
            return adapter.rate_limit_port(RateLimitPortRequest(**payload))
        if op == "remove_rate_limit":
            return adapter.remove_rate_limit(RemoveRateLimitRequest(**payload))
        if op == "get_firewall_rules":
            return adapter.get_active_rules()
        if op == "prune_expired":
            return adapter.prune_expired()
        if op == "admin_flush_chain":
            return adapter.admin_flush_chain()

        return FirewallResult(
            status="ERROR",
            action=str(op),
            message=f"Unsupported operation: {op}",
        )
    except (ValidationError, ValueError) as exc:
        return FirewallResult(
            status="ERROR",
            action=str(raw_data.get("operation", "unknown")),
            message=f"Validation failed: {exc}",
        )


class FirewallHelperDaemon:
    """Async Unix-domain-socket server wrapping BaseFirewallAdapter."""

    def __init__(
        self,
        adapter: BaseFirewallAdapter,
        socket_path: Path,
        socket_mode: int = 0o660,
        socket_gid: int | None = None,
    ) -> None:
        self.adapter = adapter
        self.socket_path = socket_path
        self.socket_mode = socket_mode
        self.socket_gid = socket_gid
        self._server: asyncio.AbstractServer | None = None
        self._prune_task: asyncio.Task[None] | None = None

    async def _handle_client(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        try:
            line = await asyncio.wait_for(reader.readline(), timeout=5.0)
            if not line:
                return
            raw = json.loads(line.decode("utf-8"))
            result = await asyncio.to_thread(dispatch_helper_request, self.adapter, raw)
            writer.write((result.model_dump_json() + "\n").encode("utf-8"))
            await writer.drain()
        except Exception as exc:
            err = FirewallResult(status="ERROR", action="rpc", message=str(exc))
            writer.write((err.model_dump_json() + "\n").encode("utf-8"))
            await writer.drain()
        finally:
            writer.close()
            await writer.wait_closed()

    async def _ttl_pruner_loop(self) -> None:
        while True:
            await asyncio.sleep(5.0)
            try:
                await asyncio.to_thread(self.adapter.prune_expired)
            except Exception as exc:
                logger.warning("TTL pruner error: %s", exc)

    async def start(self) -> None:
        self.socket_path.parent.mkdir(parents=True, exist_ok=True)
        if self.socket_path.exists():
            self.socket_path.unlink()

        self._server = await asyncio.start_unix_server(
            self._handle_client, path=str(self.socket_path)
        )
        os.chmod(self.socket_path, self.socket_mode)
        if self.socket_gid is not None:
            os.chown(self.socket_path, -1, self.socket_gid)
        # Socket directory must be group-traversable (0o750) for Tier 2 MCP Server
        dir_mode = stat.S_IRWXU | stat.S_IRGRP | stat.S_IXGRP
        os.chmod(self.socket_path.parent, dir_mode)  # noqa: S103
        if self.socket_gid is not None:
            os.chown(self.socket_path.parent, -1, self.socket_gid)
        self._prune_task = asyncio.create_task(self._ttl_pruner_loop())
        logger.info("FirewallHelperDaemon listening on %s", self.socket_path)

    async def stop(self) -> None:
        if self._prune_task:
            self._prune_task.cancel()
        if self._server:
            self._server.close()
            await self._server.wait_closed()
        if self.socket_path.exists():
            self.socket_path.unlink()


class FirewallHelperClient:
    """Unprivileged Unix-domain-socket RPC client communicating with Tier 3 Helper."""

    def __init__(self, socket_path: Path, timeout: float = 5.0) -> None:
        self.socket_path = socket_path
        self.timeout = timeout

    def call(self, operation: str, payload: dict[str, Any] | None = None) -> FirewallResult:
        req = HelperRequest(operation=operation, payload=payload or {})  # type: ignore[arg-type]
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.settimeout(self.timeout)
            sock.connect(str(self.socket_path))
            sock.sendall((req.model_dump_json() + "\n").encode("utf-8"))
            chunks: list[bytes] = []
            while True:
                chunk = sock.recv(65536)
                if not chunk:
                    break
                chunks.append(chunk)
                if b"\n" in chunk:
                    break
        raw = b"".join(chunks).decode("utf-8").strip()
        return FirewallResult(**json.loads(raw))

    def admin_flush_chain(self) -> FirewallResult:
        """Operator-authenticated chain reset over Unix socket (never exposed to MCP)."""
        return self.call("admin_flush_chain")


async def _serve_forever(daemon: FirewallHelperDaemon) -> None:
    await daemon.start()
    try:
        while True:
            await asyncio.sleep(3600)
    except asyncio.CancelledError:
        pass
    finally:
        await daemon.stop()


def main() -> None:
    parser = argparse.ArgumentParser(description="AIShield Tier-3 Privileged Firewall Helper")
    parser.add_argument("--socket", default=None, help="Unix socket path")
    parser.add_argument("--mode", choices=["live", "dry_run"], default="live")
    parser.add_argument("--gid", type=int, default=None, help="Group ID granted socket access")
    args = parser.parse_args()

    settings = load_settings()
    sock_path = Path(args.socket or settings.control_plane.helper_socket)
    state_path = PROJECT_ROOT / settings.firewall.state_store_path

    adapter: BaseFirewallAdapter
    if args.mode == "dry_run":
        adapter = DryRunFirewallAdapter(state_store_path=state_path)
    else:
        adapter = IPTablesNftAdapter(
            binary=settings.firewall.binary,
            namespace=settings.lab_network.victim_ns,
            chain_name=settings.firewall.chain_name,
            comment_prefix=settings.firewall.comment_prefix,
            state_store_path=state_path,
        )

    daemon = FirewallHelperDaemon(
        adapter=adapter,
        socket_path=sock_path,
        socket_mode=0o666 if args.gid is None else 0o660,
        socket_gid=args.gid,
    )
    try:
        asyncio.run(_serve_forever(daemon))
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
