"""Pydantic v2 models for the A2A 1.0 protocol and AIShield domain payloads."""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from typing import Annotated, Any, Literal, TypeVar
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field, model_validator

from aishield.telemetry.schemas import SourceStat

A2A_PROTOCOL_VERSION = "1.0"
A2A_VERSION_HEADER = "A2A-Version"
JSONRPC_VERSION = "2.0"

# Standard JSON-RPC 2.0 error codes
JSONRPC_PARSE_ERROR = -32700
JSONRPC_INVALID_REQUEST = -32600
JSONRPC_METHOD_NOT_FOUND = -32601
JSONRPC_INVALID_PARAMS = -32602
JSONRPC_INTERNAL_ERROR = -32603

# A2A application-defined JSON-RPC error codes
A2A_TASK_NOT_FOUND = -32001
A2A_INVALID_TASK_STATE = -32002

TModel = TypeVar("TModel", bound=BaseModel)

SeverityLevel = Literal["NORMAL", "LOW", "MEDIUM", "HIGH", "CRITICAL"]
AttackType = Literal["NORMAL", "HTTP_FLOOD", "UDP_FLOOD", "DISTRIBUTED_FLOOD"]
MitigationAction = Literal["block_ip", "unblock_ip", "rate_limit_port", "remove_rate_limit"]


class TaskState(StrEnum):
    """A2A 1.0 task lifecycle states."""

    SUBMITTED = "TASK_STATE_SUBMITTED"
    WORKING = "TASK_STATE_WORKING"
    INPUT_REQUIRED = "TASK_STATE_INPUT_REQUIRED"
    COMPLETED = "TASK_STATE_COMPLETED"
    REJECTED = "TASK_STATE_REJECTED"
    FAILED = "TASK_STATE_FAILED"


class MessageRole(StrEnum):
    """Sender role in an A2A 1.0 message."""

    USER = "user"
    AGENT = "agent"


class MessageType(StrEnum):
    """AIShield semantic message types stored in A2AMessage.metadata['message_type']."""

    THREAT_ALERT = "threat.alert"
    RESPONSE_REQUEST = "response.request"
    APPROVAL_DECISION = "approval.decision"
    APPROVAL_OUTCOME = "approval.outcome"


class _A2ABaseModel(BaseModel):
    """Base model supporting both snake_case Python names and camelCase A2A wire aliases."""

    model_config = ConfigDict(populate_by_name=True)


class SupportedInterface(_A2ABaseModel):
    """A2A 1.0 AgentCard interface binding descriptor."""

    url: str
    protocol_binding: Literal["JSONRPC", "HTTP+JSON", "GRPC"] = Field(
        default="JSONRPC",
        alias="protocolBinding",
    )
    protocol_version: str = Field(
        default=A2A_PROTOCOL_VERSION,
        alias="protocolVersion",
    )


class AgentCapabilities(_A2ABaseModel):
    """A2A 1.0 optional protocol capability flags."""

    streaming: bool = False
    push_notifications: bool = Field(default=False, alias="pushNotifications")
    state_transition_history: bool = Field(default=True, alias="stateTransitionHistory")


class AgentSkill(_A2ABaseModel):
    """A2A 1.0 skill entry advertised inside an AgentCard."""

    id: str
    name: str
    description: str
    tags: list[str] = Field(default_factory=list)
    input_modes: list[str] = Field(
        default_factory=lambda: ["application/json"],
        alias="inputModes",
    )
    output_modes: list[str] = Field(
        default_factory=lambda: ["application/json"],
        alias="outputModes",
    )


class AgentCard(_A2ABaseModel):
    """A2A 1.0 AgentCard served at GET /.well-known/agent-card.json."""

    name: str
    description: str = ""
    version: str = "0.1.0"
    supported_interfaces: list[SupportedInterface] = Field(
        default_factory=list,
        alias="supportedInterfaces",
    )
    capabilities: AgentCapabilities = Field(default_factory=AgentCapabilities)
    skills: list[AgentSkill] = Field(default_factory=list)
    default_input_modes: list[str] = Field(
        default_factory=lambda: ["application/json"],
        alias="defaultInputModes",
    )
    default_output_modes: list[str] = Field(
        default_factory=lambda: ["application/json"],
        alias="defaultOutputModes",
    )

    def get_jsonrpc_url(self) -> str | None:
        """Return the first JSONRPC v1.0 interface URL, or None if unavailable."""
        for iface in self.supported_interfaces:
            if (
                iface.protocol_binding == "JSONRPC"
                and iface.protocol_version == A2A_PROTOCOL_VERSION
            ):
                return iface.url
        return None


class TextPart(_A2ABaseModel):
    """Human-readable text part inside an A2A message or artifact."""

    kind: Literal["text"] = "text"
    text: str


class DataPart(_A2ABaseModel):
    """Structured JSON data part inside an A2A message or artifact."""

    kind: Literal["data"] = "data"
    data: dict[str, Any]


MessagePart = Annotated[TextPart | DataPart, Field(discriminator="kind")]


class ThreatAlertPayload(BaseModel):
    """Domain payload for AnalyzerAgent -> ResponsePlannerAgent (threat.alert)."""

    alert_id: str = Field(default_factory=lambda: str(uuid4()))
    timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))
    attack_type: AttackType
    severity: SeverityLevel
    anomaly_score: float
    deviations: dict[str, float] = Field(default_factory=dict)
    top_sources: list[SourceStat] = Field(default_factory=list)
    http_rps: float = Field(default=0.0, ge=0.0)
    udp_pps: float = Field(default=0.0, ge=0.0)
    top_ip_share: float = Field(default=0.0, ge=0.0, le=1.0)
    src_ip_entropy_norm: float = Field(default=0.0, ge=0.0, le=1.0)
    sustained_windows: int = Field(default=1, ge=1)
    summary: str = ""


class MitigationProposalPayload(BaseModel):
    """Domain payload for ResponsePlannerAgent -> PolicyApprovalAgent (response.request)."""

    proposal_id: str = Field(default_factory=lambda: str(uuid4()))
    alert_id: str
    policy_id: str
    action: MitigationAction
    attack_type: AttackType
    severity: SeverityLevel = "HIGH"
    protocol: Literal["tcp", "udp", "all"] = "tcp"
    target_ip: str | None = None
    port: int | None = Field(default=None, ge=1, le=65535)
    ttl_seconds: int | None = Field(default=None, ge=1)
    rate: str | None = None
    burst: int | None = Field(default=None, ge=1)
    hashlimit_mode: str | None = None
    requires_hitl: bool = False
    top_ip_share: float = Field(default=0.0, ge=0.0, le=1.0)
    sustained_windows: int = Field(default=1, ge=1)
    reason: str = ""
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


class ApprovalOutcomePayload(BaseModel):
    """Domain payload for HITL operator decisions and PolicyApprovalAgent outcomes."""

    proposal_id: str
    alert_id: str | None = None
    decision: Literal["approved", "rejected", "pending_hitl"]
    approved_by: str = "policy_gate"
    reason: str = ""
    violated_category: str | None = None
    action: MitigationAction | None = None
    rule_id: str | None = None
    receipt_sha256: str | None = None
    applied_at: datetime | None = None


_DEFAULT_MESSAGE_TYPES: dict[type[BaseModel], str] = {
    ThreatAlertPayload: MessageType.THREAT_ALERT.value,
    MitigationProposalPayload: MessageType.RESPONSE_REQUEST.value,
    ApprovalOutcomePayload: MessageType.APPROVAL_OUTCOME.value,
}


class A2AMessage(_A2ABaseModel):
    """A2A 1.0 message carrying structured DataPart/TextPart content."""

    message_id: str = Field(default_factory=lambda: str(uuid4()), alias="messageId")
    role: MessageRole = MessageRole.USER
    parts: list[MessagePart] = Field(default_factory=list)
    task_id: str | None = Field(default=None, alias="taskId")
    context_id: str | None = Field(default=None, alias="contextId")
    metadata: dict[str, Any] = Field(default_factory=dict)

    @property
    def message_type(self) -> str | None:
        """Return the semantic AIShield message_type from metadata if set."""
        value = self.metadata.get("message_type")
        return str(value) if value is not None else None

    @classmethod
    def from_payload(
        cls,
        payload: BaseModel,
        *,
        message_type: str | None = None,
        role: MessageRole = MessageRole.AGENT,
        summary: str | None = None,
        task_id: str | None = None,
        context_id: str | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> A2AMessage:
        """Wrap a typed domain payload in a compliant A2A 1.0 message."""
        resolved_type = message_type or _DEFAULT_MESSAGE_TYPES.get(type(payload))
        msg_meta: dict[str, Any] = dict(metadata) if metadata else {}
        if resolved_type is not None:
            msg_meta["message_type"] = resolved_type

        parts: list[MessagePart] = []
        if summary:
            parts.append(TextPart(text=summary))
        parts.append(DataPart(data=payload.model_dump(mode="json")))

        return cls(
            role=role,
            parts=parts,
            task_id=task_id,
            context_id=context_id,
            metadata=msg_meta,
        )

    def extract_payload(self, model_cls: type[TModel]) -> TModel:
        """Validate and return the first DataPart as the requested Pydantic model."""
        for part in self.parts:
            if isinstance(part, DataPart):
                return model_cls.model_validate(part.data)
        raise ValueError(f"A2AMessage {self.message_id} does not contain a DataPart")

    def extract_text(self) -> str:
        """Join all TextPart segments in order."""
        return "\n".join(part.text for part in self.parts if isinstance(part, TextPart))


class TaskStatus(_A2ABaseModel):
    """Point-in-time status snapshot of an A2A 1.0 task."""

    state: TaskState
    message: A2AMessage | None = None
    timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))


class TaskArtifact(_A2ABaseModel):
    """Structured output artifact attached to a task (e.g., execution receipt)."""

    artifact_id: str = Field(default_factory=lambda: str(uuid4()), alias="artifactId")
    name: str
    parts: list[MessagePart] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=dict)


class A2ATask(_A2ABaseModel):
    """Stateful A2A 1.0 Task object with full message and state-transition history."""

    id: str = Field(default_factory=lambda: str(uuid4()))
    context_id: str = Field(default_factory=lambda: str(uuid4()), alias="contextId")
    status: TaskStatus
    history: list[A2AMessage] = Field(default_factory=list)
    status_history: list[TaskStatus] = Field(default_factory=list, alias="statusHistory")
    artifacts: list[TaskArtifact] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=dict)
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC), alias="createdAt")
    updated_at: datetime = Field(default_factory=lambda: datetime.now(UTC), alias="updatedAt")


class JsonRpcError(BaseModel):
    """JSON-RPC 2.0 error object."""

    code: int
    message: str
    data: Any = None


class JsonRpcRequest(BaseModel):
    """JSON-RPC 2.0 request envelope."""

    jsonrpc: Literal["2.0"] = JSONRPC_VERSION
    id: str | int
    method: str
    params: dict[str, Any] = Field(default_factory=dict)


class JsonRpcResponse(BaseModel):
    """JSON-RPC 2.0 response envelope."""

    jsonrpc: Literal["2.0"] = JSONRPC_VERSION
    id: str | int | None = None
    result: Any = None
    error: JsonRpcError | None = None

    @model_validator(mode="after")
    def _validate_result_or_error(self) -> JsonRpcResponse:
        if self.error is not None and self.result is not None:
            raise ValueError("JsonRpcResponse cannot contain both result and error")
        return self


class MessageSendParams(_A2ABaseModel):
    """Parameters for JSON-RPC method `message/send`."""

    message: A2AMessage
    metadata: dict[str, Any] = Field(default_factory=dict)


class TaskGetParams(_A2ABaseModel):
    """Parameters for JSON-RPC method `tasks/get`."""

    id: str

    @model_validator(mode="before")
    @classmethod
    def _accept_task_id_alias(cls, data: Any) -> Any:
        if isinstance(data, dict) and "id" not in data:
            if "taskId" in data:
                return {**data, "id": data["taskId"]}
            if "task_id" in data:
                return {**data, "id": data["task_id"]}
        return data


class TaskListParams(_A2ABaseModel):
    """Parameters for JSON-RPC method `tasks/list`."""

    state: TaskState | None = None
    limit: int = Field(default=50, ge=1, le=500)
    offset: int = Field(default=0, ge=0)


class TaskListResult(_A2ABaseModel):
    """Result envelope for JSON-RPC method `tasks/list`."""

    tasks: list[A2ATask] = Field(default_factory=list)
    total: int = Field(default=0, ge=0)
