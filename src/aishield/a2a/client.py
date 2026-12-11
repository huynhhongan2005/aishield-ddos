"""Async A2A 1.0 discovery and JSON-RPC 2.0 client."""

from __future__ import annotations

from typing import Any
from urllib.parse import urljoin
from uuid import uuid4

import httpx
from pydantic import BaseModel, ValidationError

from aishield.a2a.models import (
    A2A_PROTOCOL_VERSION,
    A2A_VERSION_HEADER,
    A2AMessage,
    A2ATask,
    AgentCard,
    JsonRpcRequest,
    JsonRpcResponse,
    MessageRole,
    MessageSendParams,
    TaskGetParams,
    TaskListParams,
    TaskListResult,
    TaskState,
)


class A2AClientError(Exception):
    """Base exception raised by A2AClient."""


class A2AProtocolError(A2AClientError):
    """Raised on HTTP transport failures, malformed JSON, or invalid A2A responses."""


class A2ARpcError(A2AClientError):
    """Raised when the remote A2A agent returns a JSON-RPC 2.0 error object."""

    def __init__(self, code: int, message: str, data: Any = None) -> None:
        super().__init__(f"JSON-RPC error {code}: {message}")
        self.code = code
        self.message = message
        self.data = data


class A2AClient:
    """Async A2A 1.0 client supporting AgentCard discovery and JSON-RPC 2.0 calls."""

    def __init__(
        self,
        base_url: str,
        *,
        timeout: float = 10.0,
        http_client: httpx.AsyncClient | None = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self._timeout = timeout
        self._http_client = http_client
        self._owns_client = http_client is None
        self._agent_card: AgentCard | None = None
        self._jsonrpc_url: str | None = None

    async def __aenter__(self) -> A2AClient:
        self._ensure_client()
        return self

    async def __aexit__(self, *_exc: object) -> None:
        await self.aclose()

    def _ensure_client(self) -> httpx.AsyncClient:
        if self._http_client is None:
            self._http_client = httpx.AsyncClient(timeout=self._timeout)
            self._owns_client = True
        return self._http_client

    async def aclose(self) -> None:
        """Close the underlying httpx.AsyncClient if owned by this instance."""
        if self._owns_client and self._http_client is not None:
            await self._http_client.aclose()
            self._http_client = None

    async def discover(self, *, refresh: bool = False) -> AgentCard:
        """Fetch and validate the remote agent's `/.well-known/agent-card.json`."""
        if self._agent_card is not None and not refresh:
            return self._agent_card

        client = self._ensure_client()
        url = f"{self.base_url}/.well-known/agent-card.json"
        try:
            response = await client.get(url, headers={A2A_VERSION_HEADER: A2A_PROTOCOL_VERSION})
            response.raise_for_status()
            card = AgentCard.model_validate(response.json())
        except (httpx.HTTPError, ValueError, ValidationError) as exc:
            raise A2AProtocolError(f"Failed to discover AgentCard from {url}: {exc}") from exc

        self._agent_card = card
        discovered_rpc = card.get_jsonrpc_url()
        if discovered_rpc is not None:
            self._jsonrpc_url = urljoin(f"{self.base_url}/", discovered_rpc)
        else:
            self._jsonrpc_url = f"{self.base_url}/a2a/jsonrpc"
        return card

    async def _resolve_jsonrpc_url(self, *, use_discovery: bool) -> str:
        if self._jsonrpc_url is not None:
            return self._jsonrpc_url
        if use_discovery:
            await self.discover()
            assert self._jsonrpc_url is not None
            return self._jsonrpc_url
        return f"{self.base_url}/a2a/jsonrpc"

    async def _rpc_call(
        self,
        method: str,
        params: dict[str, Any],
        *,
        use_discovery: bool = False,
    ) -> Any:
        client = self._ensure_client()
        endpoint = await self._resolve_jsonrpc_url(use_discovery=use_discovery)
        rpc_req = JsonRpcRequest(id=str(uuid4()), method=method, params=params)

        try:
            response = await client.post(
                endpoint,
                json=rpc_req.model_dump(by_alias=True, mode="json", exclude_none=True),
                headers={A2A_VERSION_HEADER: A2A_PROTOCOL_VERSION},
            )
        except httpx.HTTPError as exc:
            raise A2AProtocolError(f"HTTP error calling {method} at {endpoint}: {exc}") from exc

        try:
            payload = response.json()
            rpc_resp = JsonRpcResponse.model_validate(payload)
        except (ValueError, ValidationError) as exc:
            raise A2AProtocolError(
                f"Invalid JSON-RPC response from {endpoint} (HTTP {response.status_code}): {exc}"
            ) from exc

        if rpc_resp.error is not None:
            raise A2ARpcError(
                code=rpc_resp.error.code,
                message=rpc_resp.error.message,
                data=rpc_resp.error.data,
            )

        if response.status_code >= 400:
            raise A2AProtocolError(
                f"Unexpected HTTP {response.status_code} without JSON-RPC error from {endpoint}"
            )

        return rpc_resp.result

    async def send_message(
        self,
        message: A2AMessage,
        *,
        metadata: dict[str, Any] | None = None,
        use_discovery: bool = False,
    ) -> A2ATask:
        """Send an A2A 1.0 message via JSON-RPC `message/send` and return the resulting task."""
        params = MessageSendParams(message=message, metadata=metadata or {})
        result = await self._rpc_call(
            "message/send",
            params.model_dump(by_alias=True, mode="json", exclude_none=True),
            use_discovery=use_discovery,
        )
        try:
            return A2ATask.model_validate(result)
        except ValidationError as exc:
            raise A2AProtocolError(f"Invalid A2ATask returned from message/send: {exc}") from exc

    async def send_payload(
        self,
        payload: BaseModel,
        *,
        message_type: str | None = None,
        role: MessageRole = MessageRole.AGENT,
        summary: str | None = None,
        task_id: str | None = None,
        context_id: str | None = None,
        metadata: dict[str, Any] | None = None,
        use_discovery: bool = False,
    ) -> A2ATask:
        """Wrap a typed domain payload in an A2AMessage and submit it via `message/send`."""
        message = A2AMessage.from_payload(
            payload,
            message_type=message_type,
            role=role,
            summary=summary,
            task_id=task_id,
            context_id=context_id,
            metadata=metadata,
        )
        return await self.send_message(message, use_discovery=use_discovery)

    async def get_task(self, task_id: str, *, use_discovery: bool = False) -> A2ATask:
        """Retrieve a task by ID via JSON-RPC `tasks/get`."""
        params = TaskGetParams(id=task_id)
        result = await self._rpc_call(
            "tasks/get",
            params.model_dump(by_alias=True, mode="json", exclude_none=True),
            use_discovery=use_discovery,
        )
        try:
            return A2ATask.model_validate(result)
        except ValidationError as exc:
            raise A2AProtocolError(f"Invalid A2ATask returned from tasks/get: {exc}") from exc

    async def list_tasks(
        self,
        *,
        state: TaskState | None = None,
        limit: int = 50,
        offset: int = 0,
        use_discovery: bool = False,
    ) -> TaskListResult:
        """List tasks via JSON-RPC `tasks/list`, optionally filtered by state."""
        params = TaskListParams(state=state, limit=limit, offset=offset)
        result = await self._rpc_call(
            "tasks/list",
            params.model_dump(by_alias=True, mode="json", exclude_none=True),
            use_discovery=use_discovery,
        )
        try:
            return TaskListResult.model_validate(result)
        except ValidationError as exc:
            raise A2AProtocolError(
                f"Invalid TaskListResult returned from tasks/list: {exc}"
            ) from exc
