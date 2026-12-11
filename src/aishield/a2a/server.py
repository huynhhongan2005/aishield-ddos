"""Reusable FastAPI A2A 1.0 server with AgentCard discovery and stateful Task lifecycle."""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any
from uuid import uuid4

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from pydantic import ValidationError

from aishield.a2a.models import (
    A2A_INVALID_TASK_STATE,
    A2A_PROTOCOL_VERSION,
    A2A_TASK_NOT_FOUND,
    A2A_VERSION_HEADER,
    JSONRPC_INVALID_PARAMS,
    JSONRPC_INVALID_REQUEST,
    JSONRPC_METHOD_NOT_FOUND,
    JSONRPC_PARSE_ERROR,
    A2AMessage,
    A2ATask,
    AgentCard,
    JsonRpcError,
    JsonRpcRequest,
    JsonRpcResponse,
    MessageRole,
    MessageSendParams,
    TaskArtifact,
    TaskGetParams,
    TaskListParams,
    TaskListResult,
    TaskState,
    TaskStatus,
    TextPart,
)
from aishield.logging_config import get_logger

logger = get_logger("aishield.a2a.server")


@dataclass(slots=True)
class TaskOutcome:
    """Return value from an A2A message handler describing the next task state."""

    state: TaskState = TaskState.COMPLETED
    message: A2AMessage | None = None
    artifacts: list[TaskArtifact] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)


MessageHandler = Callable[[A2ATask, A2AMessage], Awaitable[TaskOutcome]]


async def _default_handler(task: A2ATask, message: A2AMessage) -> TaskOutcome:
    """Fallback handler when an agent does not supply a custom message handler."""
    reply = A2AMessage(
        role=MessageRole.AGENT,
        parts=[TextPart(text=f"Acknowledged message {message.message_id}")],
        task_id=task.id,
        context_id=task.context_id,
    )
    return TaskOutcome(state=TaskState.COMPLETED, message=reply)


class A2AServer:
    """Reusable A2A 1.0 FastAPI server supporting JSON-RPC 2.0 and Task state management."""

    def __init__(
        self,
        agent_card: AgentCard,
        *,
        handler: MessageHandler | None = None,
        resume_handler: MessageHandler | None = None,
    ) -> None:
        self.agent_card = agent_card
        self._handler: MessageHandler = handler or _default_handler
        self._resume_handler: MessageHandler | None = resume_handler

        self._tasks: dict[str, A2ATask] = {}
        self._task_locks: dict[str, asyncio.Lock] = {}
        self._store_lock = asyncio.Lock()

        self.app = self._build_app()

    def set_handler(self, handler: MessageHandler) -> None:
        """Register or replace the primary handler for new `message/send` tasks."""
        self._handler = handler

    def set_resume_handler(self, handler: MessageHandler) -> None:
        """Register a dedicated handler invoked when resuming `TASK_STATE_INPUT_REQUIRED`."""
        self._resume_handler = handler

    def on_message(self, func: MessageHandler) -> MessageHandler:
        """Decorator registering the primary message handler."""
        self.set_handler(func)
        return func

    def on_resume(self, func: MessageHandler) -> MessageHandler:
        """Decorator registering the HITL resume handler."""
        self.set_resume_handler(func)
        return func

    def get_task(self, task_id: str) -> A2ATask | None:
        """Return a deep copy of a stored task by ID, or None if missing."""
        task = self._tasks.get(task_id)
        return task.model_copy(deep=True) if task is not None else None

    def list_tasks(
        self,
        *,
        state: TaskState | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> tuple[list[A2ATask], int]:
        """Return tasks sorted newest-first, optionally filtered by state, plus total count."""
        tasks = list(self._tasks.values())
        if state is not None:
            tasks = [t for t in tasks if t.status.state == state]
        tasks.sort(key=lambda t: t.updated_at, reverse=True)
        total = len(tasks)
        sliced = [t.model_copy(deep=True) for t in tasks[offset : offset + limit]]
        return sliced, total

    def _build_app(self) -> FastAPI:
        app = FastAPI(
            title=f"AIShield A2A Agent — {self.agent_card.name}",
            version=self.agent_card.version,
        )

        @app.get("/health")
        async def health() -> dict[str, str]:
            return {
                "status": "ok",
                "agent": self.agent_card.name,
                "version": self.agent_card.version,
                "protocol_version": A2A_PROTOCOL_VERSION,
            }

        @app.get("/.well-known/agent-card.json")
        async def get_agent_card() -> JSONResponse:
            return JSONResponse(
                content=self.agent_card.model_dump(by_alias=True, mode="json"),
                headers={A2A_VERSION_HEADER: A2A_PROTOCOL_VERSION},
            )

        @app.post("/a2a/jsonrpc")
        async def handle_jsonrpc(request: Request) -> JSONResponse:
            return await self._handle_jsonrpc_request(request)

        return app

    @staticmethod
    def _rpc_response(
        *,
        req_id: str | int | None,
        result: Any = None,
        error: JsonRpcError | None = None,
        status_code: int = 200,
    ) -> JSONResponse:
        envelope = JsonRpcResponse(id=req_id, result=result, error=error)
        payload = envelope.model_dump(by_alias=True, mode="json", exclude_none=True)
        # JSON-RPC 2.0 requires `id` to be present even when null.
        if "id" not in payload:
            payload["id"] = None
        return JSONResponse(
            content=payload,
            status_code=status_code,
            headers={A2A_VERSION_HEADER: A2A_PROTOCOL_VERSION},
        )

    async def _handle_jsonrpc_request(self, request: Request) -> JSONResponse:
        raw_body: Any = None
        try:
            raw_body = await request.json()
        except Exception:
            raw_body = None

        req_id = raw_body.get("id") if isinstance(raw_body, dict) else None
        if not isinstance(req_id, str | int):
            req_id = None

        version_header = request.headers.get(A2A_VERSION_HEADER)
        if version_header != A2A_PROTOCOL_VERSION:
            return self._rpc_response(
                req_id=req_id,
                error=JsonRpcError(
                    code=JSONRPC_INVALID_REQUEST,
                    message=(
                        f"Missing or unsupported {A2A_VERSION_HEADER} header; "
                        f"expected '{A2A_PROTOCOL_VERSION}'."
                    ),
                    data={"received": version_header},
                ),
                status_code=400,
            )

        if raw_body is None or not isinstance(raw_body, dict):
            return self._rpc_response(
                req_id=None,
                error=JsonRpcError(
                    code=JSONRPC_PARSE_ERROR,
                    message="Malformed JSON-RPC 2.0 request body.",
                ),
                status_code=400,
            )

        try:
            rpc_req = JsonRpcRequest.model_validate(raw_body)
        except ValidationError as exc:
            return self._rpc_response(
                req_id=req_id,
                error=JsonRpcError(
                    code=JSONRPC_INVALID_REQUEST,
                    message="Invalid JSON-RPC 2.0 request envelope.",
                    data=exc.errors(),
                ),
                status_code=400,
            )

        if rpc_req.method == "message/send":
            return await self._dispatch_message_send(rpc_req)
        if rpc_req.method == "tasks/get":
            return await self._dispatch_tasks_get(rpc_req)
        if rpc_req.method == "tasks/list":
            return await self._dispatch_tasks_list(rpc_req)

        return self._rpc_response(
            req_id=rpc_req.id,
            error=JsonRpcError(
                code=JSONRPC_METHOD_NOT_FOUND,
                message=f"Unsupported A2A JSON-RPC method: '{rpc_req.method}'.",
            ),
        )

    async def _dispatch_message_send(self, rpc_req: JsonRpcRequest) -> JSONResponse:
        try:
            params = MessageSendParams.model_validate(rpc_req.params)
        except ValidationError as exc:
            return self._rpc_response(
                req_id=rpc_req.id,
                error=JsonRpcError(
                    code=JSONRPC_INVALID_PARAMS,
                    message="Invalid parameters for message/send.",
                    data=exc.errors(),
                ),
            )

        incoming = params.message
        if incoming.task_id is not None:
            return await self._resume_existing_task(rpc_req.id, incoming, params.metadata)
        return await self._create_and_run_task(rpc_req.id, incoming, params.metadata)

    async def _create_and_run_task(
        self,
        req_id: str | int,
        incoming: A2AMessage,
        extra_metadata: dict[str, Any],
    ) -> JSONResponse:
        now = datetime.now(UTC)
        task_id = str(uuid4())
        context_id = incoming.context_id or str(uuid4())
        normalized_msg = incoming.model_copy(
            update={"task_id": task_id, "context_id": context_id}
        )

        submitted_status = TaskStatus(state=TaskState.SUBMITTED, timestamp=now)
        task = A2ATask(
            id=task_id,
            context_id=context_id,
            status=submitted_status,
            history=[normalized_msg],
            status_history=[submitted_status],
            metadata=dict(extra_metadata),
            created_at=now,
            updated_at=now,
        )

        task_lock = asyncio.Lock()
        async with self._store_lock:
            self._tasks[task_id] = task
            self._task_locks[task_id] = task_lock

        async with task_lock:
            self._record_transition(task, TaskState.WORKING)
            task_snapshot = await self._execute_handler(
                task,
                normalized_msg,
                handler=self._handler,
            )

        return self._rpc_response(
            req_id=req_id,
            result=task_snapshot.model_dump(by_alias=True, mode="json", exclude_none=True),
        )

    async def _resume_existing_task(
        self,
        req_id: str | int,
        incoming: A2AMessage,
        extra_metadata: dict[str, Any],
    ) -> JSONResponse:
        task_id = incoming.task_id
        assert task_id is not None  # Guaranteed by caller

        async with self._store_lock:
            task = self._tasks.get(task_id)
            task_lock = self._task_locks.get(task_id)

        if task is None or task_lock is None:
            return self._rpc_response(
                req_id=req_id,
                error=JsonRpcError(
                    code=A2A_TASK_NOT_FOUND,
                    message=f"Task '{task_id}' was not found.",
                    data={"taskId": task_id},
                ),
            )

        async with task_lock:
            if task.status.state != TaskState.INPUT_REQUIRED:
                return self._rpc_response(
                    req_id=req_id,
                    error=JsonRpcError(
                        code=A2A_INVALID_TASK_STATE,
                        message=(
                            f"Task '{task_id}' cannot be resumed from state "
                            f"'{task.status.state.value}'; expected "
                            f"'{TaskState.INPUT_REQUIRED.value}'."
                        ),
                        data={
                            "taskId": task_id,
                            "currentState": task.status.state.value,
                        },
                    ),
                )

            normalized_msg = incoming.model_copy(
                update={"task_id": task.id, "context_id": task.context_id}
            )
            task.history.append(normalized_msg)
            if extra_metadata:
                task.metadata.update(extra_metadata)

            self._record_transition(task, TaskState.WORKING)
            handler = self._resume_handler or self._handler
            task_snapshot = await self._execute_handler(task, normalized_msg, handler=handler)

        return self._rpc_response(
            req_id=req_id,
            result=task_snapshot.model_dump(by_alias=True, mode="json", exclude_none=True),
        )

    async def _execute_handler(
        self,
        task: A2ATask,
        message: A2AMessage,
        *,
        handler: MessageHandler,
    ) -> A2ATask:
        try:
            outcome = await handler(task.model_copy(deep=True), message)
        except Exception as exc:
            logger.exception("Unhandled error while processing A2A task %s", task.id)
            err_msg = A2AMessage(
                role=MessageRole.AGENT,
                parts=[TextPart(text=f"Task processing failed: {exc}")],
                task_id=task.id,
                context_id=task.context_id,
                metadata={"error_type": type(exc).__name__},
            )
            task.history.append(err_msg)
            self._record_transition(task, TaskState.FAILED, message=err_msg)
            return task.model_copy(deep=True)

        reply_msg: A2AMessage | None = None
        if outcome.message is not None:
            reply_msg = outcome.message.model_copy(
                update={"task_id": task.id, "context_id": task.context_id}
            )
            task.history.append(reply_msg)

        if outcome.artifacts:
            task.artifacts.extend(outcome.artifacts)
        if outcome.metadata:
            task.metadata.update(outcome.metadata)

        self._record_transition(task, outcome.state, message=reply_msg)
        return task.model_copy(deep=True)

    @staticmethod
    def _record_transition(
        task: A2ATask,
        state: TaskState,
        *,
        message: A2AMessage | None = None,
    ) -> None:
        now = datetime.now(UTC)
        new_status = TaskStatus(state=state, message=message, timestamp=now)
        task.status = new_status
        task.status_history.append(new_status)
        task.updated_at = now

    async def _dispatch_tasks_get(self, rpc_req: JsonRpcRequest) -> JSONResponse:
        try:
            params = TaskGetParams.model_validate(rpc_req.params)
        except ValidationError as exc:
            return self._rpc_response(
                req_id=rpc_req.id,
                error=JsonRpcError(
                    code=JSONRPC_INVALID_PARAMS,
                    message="Invalid parameters for tasks/get.",
                    data=exc.errors(),
                ),
            )

        async with self._store_lock:
            task = self.get_task(params.id)

        if task is None:
            return self._rpc_response(
                req_id=rpc_req.id,
                error=JsonRpcError(
                    code=A2A_TASK_NOT_FOUND,
                    message=f"Task '{params.id}' was not found.",
                    data={"taskId": params.id},
                ),
            )

        return self._rpc_response(
            req_id=rpc_req.id,
            result=task.model_dump(by_alias=True, mode="json", exclude_none=True),
        )

    async def _dispatch_tasks_list(self, rpc_req: JsonRpcRequest) -> JSONResponse:
        try:
            params = TaskListParams.model_validate(rpc_req.params)
        except ValidationError as exc:
            return self._rpc_response(
                req_id=rpc_req.id,
                error=JsonRpcError(
                    code=JSONRPC_INVALID_PARAMS,
                    message="Invalid parameters for tasks/list.",
                    data=exc.errors(),
                ),
            )

        async with self._store_lock:
            tasks, total = self.list_tasks(
                state=params.state,
                limit=params.limit,
                offset=params.offset,
            )

        result = TaskListResult(tasks=tasks, total=total)
        return self._rpc_response(
            req_id=rpc_req.id,
            result=result.model_dump(by_alias=True, mode="json", exclude_none=True),
        )
