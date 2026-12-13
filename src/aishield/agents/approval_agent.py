"""PolicyApprovalAgent (:9103) — PolicyGate enforcement, HITL pause/resume, and MCP execution."""

from __future__ import annotations

import argparse
import hashlib
import importlib
import inspect
import ipaddress
import json
from datetime import UTC, datetime
from typing import Any, Protocol, runtime_checkable
from uuid import uuid4

import uvicorn
from fastapi import FastAPI
from pydantic import BaseModel, ValidationError

from aishield.a2a import (
    A2A_PROTOCOL_VERSION,
    A2AMessage,
    A2AServer,
    A2ATask,
    AgentCapabilities,
    AgentCard,
    AgentSkill,
    ApprovalOutcomePayload,
    DataPart,
    MessageRole,
    MessageType,
    MitigationProposalPayload,
    SupportedInterface,
    TaskArtifact,
    TaskOutcome,
    TaskState,
    TextPart,
)
from aishield.config import (
    AppSettings,
    PoliciesConfig,
    WhitelistConfig,
    load_policies,
    load_settings,
    load_whitelist,
)
from aishield.logging_config import get_logger

logger = get_logger("aishield.agents.approval")


class PolicyDecision(BaseModel):
    """Contract-compatible decision returned by PolicyGate.evaluate(proposal)."""

    allowed: bool
    requires_hitl: bool
    reason: str
    violated_category: str | None = None


@runtime_checkable
class PolicyGateProtocol(Protocol):
    """Shared interface contract for Track A's PolicyGate (`aishield.firewall.policy_gate`)."""

    def evaluate(self, proposal: MitigationProposalPayload) -> Any: ...


@runtime_checkable
class FirewallMCPClientProtocol(Protocol):
    """Shared interface contract for Track A's FirewallMCPClient (`aishield.mcp_server.client`)."""

    async def block_ip(
        self,
        ip_address: str,
        protocol: str = "tcp",
        ttl_seconds: int = 300,
        reason: str = "",
    ) -> Any: ...

    async def unblock_ip(self, ip_address: str) -> Any: ...

    async def rate_limit_port(
        self,
        port: int,
        protocol: str = "tcp",
        rate: str = "25/sec",
        burst: int = 40,
        reason: str = "",
    ) -> Any: ...

    async def remove_rate_limit(self, port: int, protocol: str = "tcp") -> Any: ...

    async def get_firewall_rules(self) -> Any: ...


class LocalPolicyGate:
    """5-category action-aware fallback PolicyGate used before Track A's firewall module merges."""

    def __init__(
        self,
        whitelist: WhitelistConfig | None = None,
        policies: PoliciesConfig | None = None,
    ) -> None:
        self.whitelist = whitelist or load_whitelist()
        self.policies = policies or load_policies()

    def _check_block_ip_whitelist(self, target_ip: str) -> tuple[str, str] | None:
        try:
            addr = ipaddress.IPv4Address(target_ip)
        except ValueError:
            return ("invalid_target_ip", f"Invalid IPv4 address for block_ip: '{target_ip}'.")

        ip_str = str(addr)
        if ip_str in self.whitelist.protected_sources:
            return (
                "protected_sources",
                f"Whitelist Violation: {ip_str} is in protected_sources and must never be blocked.",
            )
        if ip_str in self.whitelist.protected_destinations:
            return (
                "protected_destinations",
                f"Whitelist Violation: {ip_str} is in protected_destinations "
                "(victim service outage prevention).",
            )
        if ip_str in self.whitelist.legitimate_client_exemptions:
            return (
                "legitimate_client_exemptions",
                f"Whitelist Violation: {ip_str} is in legitimate_client_exemptions.",
            )
        for cidr in self.whitelist.management_cidrs:
            try:
                net = ipaddress.IPv4Network(cidr, strict=False)
            except ValueError:
                continue
            if addr in net:
                return (
                    "management_cidrs",
                    f"Whitelist Violation: {ip_str} falls inside management CIDR {cidr}.",
                )
        return None

    def evaluate(self, proposal: MitigationProposalPayload) -> PolicyDecision:
        """Evaluate a mitigation proposal against whitelist.yaml and policies.yaml."""
        defaults = self.policies.defaults

        if proposal.action == "block_ip":
            if not proposal.target_ip:
                return PolicyDecision(
                    allowed=False,
                    requires_hitl=False,
                    reason="block_ip requires a valid target_ip.",
                    violated_category="invalid_target_ip",
                )
            violation = self._check_block_ip_whitelist(proposal.target_ip)
            if violation is not None:
                category, reason = violation
                return PolicyDecision(
                    allowed=False,
                    requires_hitl=False,
                    reason=reason,
                    violated_category=category,
                )

            if proposal.protocol == "udp" and not defaults.udp_auto_block_enabled:
                return PolicyDecision(
                    allowed=True,
                    requires_hitl=True,
                    reason=(
                        "UDP auto-block is disabled (anti-spoofing guardrail); "
                        "operator HITL approval is required."
                    ),
                    violated_category=None,
                )

            requires_hitl = proposal.requires_hitl or defaults.hitl_require_approval_for_block_ip
            return PolicyDecision(
                allowed=True,
                requires_hitl=requires_hitl,
                reason=(
                    f"block_ip({proposal.target_ip}) passed 5-category whitelist checks."
                    if not requires_hitl
                    else f"block_ip({proposal.target_ip}) passed whitelist; HITL approval required."
                ),
                violated_category=None,
            )

        if proposal.action == "rate_limit_port":
            if proposal.port is None:
                return PolicyDecision(
                    allowed=False,
                    requires_hitl=False,
                    reason="rate_limit_port requires a valid destination port.",
                    violated_category="invalid_port",
                )
            if (
                proposal.port in self.whitelist.protected_service_ports
                and proposal.hashlimit_mode != "srcip"
            ):
                return PolicyDecision(
                    allowed=False,
                    requires_hitl=False,
                    reason=(
                        f"Whitelist Violation: protected_service_ports ({proposal.port}) "
                        "only permits per-source ('srcip') rate limiting."
                    ),
                    violated_category="protected_service_ports",
                )

            requires_hitl = (
                proposal.requires_hitl
                or defaults.hitl_require_approval_for_rate_limit
                or proposal.port in self.whitelist.protected_service_ports
            )
            return PolicyDecision(
                allowed=True,
                requires_hitl=requires_hitl,
                reason=(
                    f"Per-source rate_limit_port({proposal.port}/{proposal.protocol}) "
                    "passed whitelist; HITL approval required before kernel mutation."
                    if requires_hitl
                    else f"rate_limit_port({proposal.port}/{proposal.protocol}) approved."
                ),
                violated_category=None,
            )

        if proposal.action in ("unblock_ip", "remove_rate_limit"):
            return PolicyDecision(
                allowed=True,
                requires_hitl=proposal.requires_hitl,
                reason=f"Rollback action {proposal.action} permitted.",
                violated_category=None,
            )

        return PolicyDecision(
            allowed=False,
            requires_hitl=False,
            reason=f"Unsupported mitigation action: {proposal.action}",
            violated_category="unsupported_action",
        )


class DryRunFirewallMCPClient:
    """In-memory dry-run MCP client fallback used only when firewall_mode == 'dry_run'."""

    def __init__(self) -> None:
        self._rules: dict[str, dict[str, Any]] = {}

    @staticmethod
    def _receipt(payload: dict[str, Any]) -> str:
        encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return hashlib.sha256(encoded).hexdigest()

    async def block_ip(
        self,
        ip_address: str,
        protocol: str = "tcp",
        ttl_seconds: int = 300,
        reason: str = "",
    ) -> dict[str, Any]:
        applied_at = datetime.now(UTC).isoformat()
        rule_id = f"dry-block-{uuid4().hex[:8]}"
        record = {
            "rule_id": rule_id,
            "action": "block_ip",
            "status": "applied",
            "ip_address": ip_address,
            "protocol": protocol,
            "ttl_seconds": ttl_seconds,
            "reason": reason,
            "applied_at": applied_at,
        }
        record["receipt_sha256"] = self._receipt(record)
        self._rules[rule_id] = record
        return dict(record)

    async def unblock_ip(self, ip_address: str) -> dict[str, Any]:
        applied_at = datetime.now(UTC).isoformat()
        removed = [
            rid
            for rid, rule in list(self._rules.items())
            if rule.get("action") == "block_ip" and rule.get("ip_address") == ip_address
        ]
        for rid in removed:
            self._rules.pop(rid, None)
        record = {
            "rule_id": removed[0] if removed else f"dry-unblock-{uuid4().hex[:8]}",
            "action": "unblock_ip",
            "status": "removed" if removed else "not_found",
            "ip_address": ip_address,
            "applied_at": applied_at,
        }
        record["receipt_sha256"] = self._receipt(record)
        return record

    async def rate_limit_port(
        self,
        port: int,
        protocol: str = "tcp",
        rate: str = "25/sec",
        burst: int = 40,
        reason: str = "",
    ) -> dict[str, Any]:
        applied_at = datetime.now(UTC).isoformat()
        rule_id = f"dry-rl-{uuid4().hex[:8]}"
        record = {
            "rule_id": rule_id,
            "action": "rate_limit_port",
            "status": "applied",
            "port": port,
            "protocol": protocol,
            "rate": rate,
            "burst": burst,
            "reason": reason,
            "applied_at": applied_at,
        }
        record["receipt_sha256"] = self._receipt(record)
        self._rules[rule_id] = record
        return dict(record)

    async def remove_rate_limit(self, port: int, protocol: str = "tcp") -> dict[str, Any]:
        applied_at = datetime.now(UTC).isoformat()
        removed = [
            rid
            for rid, rule in list(self._rules.items())
            if rule.get("action") == "rate_limit_port"
            and rule.get("port") == port
            and rule.get("protocol") == protocol
        ]
        for rid in removed:
            self._rules.pop(rid, None)
        record = {
            "rule_id": removed[0] if removed else f"dry-rm-rl-{uuid4().hex[:8]}",
            "action": "remove_rate_limit",
            "status": "removed" if removed else "not_found",
            "port": port,
            "protocol": protocol,
            "applied_at": applied_at,
        }
        record["receipt_sha256"] = self._receipt(record)
        return record

    async def get_firewall_rules(self) -> list[dict[str, Any]]:
        return list(self._rules.values())


def resolve_policy_gate(
    *,
    whitelist: WhitelistConfig | None = None,
    policies: PoliciesConfig | None = None,
) -> PolicyGateProtocol:
    """Import Track A's PolicyGate when available, otherwise fall back to LocalPolicyGate."""
    wl = whitelist or load_whitelist()
    pol = policies or load_policies()
    try:
        module = importlib.import_module("aishield.firewall.policy_gate")
        gate_cls = getattr(module, "PolicyGate", None)
        if gate_cls is not None:
            sig = inspect.signature(gate_cls)
            kwargs: dict[str, Any] = {}
            if "whitelist" in sig.parameters:
                kwargs["whitelist"] = wl
            if "policies" in sig.parameters:
                kwargs["policies"] = pol
            return gate_cls(**kwargs)
    except ImportError:
        logger.info(
            "Track A aishield.firewall.policy_gate not installed yet; using LocalPolicyGate."
        )
    return LocalPolicyGate(whitelist=wl, policies=pol)


def resolve_mcp_client(
    *,
    settings: AppSettings,
    mcp_url: str | None = None,
) -> FirewallMCPClientProtocol:
    """Import Track A's FirewallMCPClient when available; allow dry-run fallback only in dry_run."""
    if settings.firewall_mode == "dry_run" and mcp_url is None:
        return DryRunFirewallMCPClient()
    url = mcp_url or (
        f"http://{settings.control_plane.bind_host}:{settings.control_plane.mcp_port}/mcp"
    )
    try:
        module = importlib.import_module("aishield.mcp_server.client")
        client_cls = getattr(module, "FirewallMCPClient", None)
        if client_cls is not None:
            sig = inspect.signature(client_cls)
            kwargs: dict[str, Any] = {}
            for name in ("url", "mcp_url", "server_url", "base_url"):
                if name in sig.parameters:
                    kwargs[name] = url
                    break
            for name in ("auth_token", "token", "bearer_token"):
                if name in sig.parameters:
                    kwargs[name] = settings.mcp_auth_token
                    break
            return client_cls(**kwargs)
    except ImportError:
        if settings.firewall_mode == "dry_run":
            logger.info(
                "Track A aishield.mcp_server.client not installed; using DryRunFirewallMCPClient."
            )
            return DryRunFirewallMCPClient()
        raise RuntimeError(
            "Track A FirewallMCPClient (aishield.mcp_server.client) is not available yet. "
            "Inject mcp_client explicitly or run with AISHIELD_FIREWALL_MODE=dry_run."
        ) from None

    if settings.firewall_mode == "dry_run":
        return DryRunFirewallMCPClient()
    raise RuntimeError(
        "aishield.mcp_server.client does not expose FirewallMCPClient; "
        "inject mcp_client explicitly or run in dry_run mode."
    )


def _normalize_policy_decision(raw: Any) -> PolicyDecision:
    """Normalize a PolicyDecision returned as either a Pydantic/dataclass object or dict."""
    if isinstance(raw, PolicyDecision):
        return raw
    if isinstance(raw, dict):
        return PolicyDecision.model_validate(raw)
    return PolicyDecision(
        allowed=bool(raw.allowed),
        requires_hitl=bool(raw.requires_hitl),
        reason=str(getattr(raw, "reason", "")),
        violated_category=getattr(raw, "violated_category", None),
    )


def _normalize_mcp_receipt(raw: Any) -> tuple[str | None, str | None, datetime | None]:
    """Extract (rule_id, receipt_sha256, applied_at) from a dict or Pydantic MCP tool response."""
    if isinstance(raw, dict):
        rule_id = raw.get("rule_id")
        receipt = raw.get("receipt_sha256")
        applied_raw = raw.get("applied_at")
    else:
        rule_id = getattr(raw, "rule_id", None)
        receipt = getattr(raw, "receipt_sha256", None)
        applied_raw = getattr(raw, "applied_at", None)

    applied_at: datetime | None = None
    if isinstance(applied_raw, datetime):
        applied_at = applied_raw
    elif isinstance(applied_raw, str):
        try:
            applied_at = datetime.fromisoformat(applied_raw.replace("Z", "+00:00"))
        except ValueError:
            applied_at = datetime.now(UTC)
    else:
        applied_at = datetime.now(UTC)

    return (
        str(rule_id) if rule_id is not None else None,
        str(receipt) if receipt is not None else None,
        applied_at,
    )


def build_approval_agent_card(host: str = "127.0.0.1", port: int = 9103) -> AgentCard:
    """Create the A2A 1.0 AgentCard advertised by PolicyApprovalAgent."""
    return AgentCard(
        name="PolicyApprovalAgent",
        description=(
            "Enforces 5-category whitelist safety guardrails via PolicyGate, manages HITL "
            "(TASK_STATE_INPUT_REQUIRED) pauses, and executes approved firewall rules via MCP v2."
        ),
        version="0.1.0",
        supported_interfaces=[
            SupportedInterface(
                url=f"http://{host}:{port}/a2a/jsonrpc",
                protocol_binding="JSONRPC",
                protocol_version=A2A_PROTOCOL_VERSION,
            )
        ],
        capabilities=AgentCapabilities(
            streaming=False,
            push_notifications=False,
            state_transition_history=True,
        ),
        skills=[
            AgentSkill(
                id="approve-and-enforce",
                name="Policy Gate & HITL Firewall Enforcement",
                description=(
                    "Validate MitigationProposalPayload against whitelist.yaml and policies.yaml, "
                    "pause high-impact actions for HITL approval, and invoke FirewallMCPClient."
                ),
                tags=["policy-gate", "hitl", "whitelist", "mcp", "a2a"],
            )
        ],
    )


class PolicyApprovalAgent:
    """A2A 1.0 agent governing policy checks, HITL approvals, and MCP firewall execution."""

    def __init__(
        self,
        *,
        settings: AppSettings | None = None,
        whitelist: WhitelistConfig | None = None,
        policies: PoliciesConfig | None = None,
        policy_gate: PolicyGateProtocol | None = None,
        mcp_client: FirewallMCPClientProtocol | None = None,
        mcp_url: str | None = None,
        host: str | None = None,
        port: int | None = None,
    ) -> None:
        self.settings = settings or load_settings()
        self.host = host or self.settings.control_plane.bind_host
        self.port = port or self.settings.control_plane.approval_port

        self.policy_gate: PolicyGateProtocol = policy_gate or resolve_policy_gate(
            whitelist=whitelist,
            policies=policies,
        )
        self.mcp_client: FirewallMCPClientProtocol = mcp_client or resolve_mcp_client(
            settings=self.settings,
            mcp_url=mcp_url,
        )

        self.agent_card = build_approval_agent_card(self.host, self.port)
        self.server = A2AServer(
            self.agent_card,
            handler=self.handle_proposal,
            resume_handler=self.handle_hitl_decision,
        )

    @property
    def app(self) -> FastAPI:
        """Expose the underlying FastAPI ASGI application."""
        return self.server.app

    async def _invoke_mcp(self, proposal: MitigationProposalPayload) -> Any:
        if proposal.action == "block_ip":
            if not proposal.target_ip:
                raise ValueError("Cannot execute block_ip without target_ip.")
            return await self.mcp_client.block_ip(
                ip_address=proposal.target_ip,
                protocol=proposal.protocol,
                ttl_seconds=(
                    proposal.ttl_seconds or self.settings.firewall.default_block_ttl_seconds
                ),
                reason=proposal.reason,
            )

        if proposal.action == "unblock_ip":
            if not proposal.target_ip:
                raise ValueError("Cannot execute unblock_ip without target_ip.")
            return await self.mcp_client.unblock_ip(ip_address=proposal.target_ip)

        if proposal.action == "rate_limit_port":
            if proposal.port is None:
                raise ValueError("Cannot execute rate_limit_port without port.")
            return await self.mcp_client.rate_limit_port(
                port=proposal.port,
                protocol=proposal.protocol,
                rate=proposal.rate or "25/sec",
                burst=proposal.burst or 40,
                reason=proposal.reason,
            )

        if proposal.action == "remove_rate_limit":
            if proposal.port is None:
                raise ValueError("Cannot execute remove_rate_limit without port.")
            return await self.mcp_client.remove_rate_limit(
                port=proposal.port,
                protocol=proposal.protocol,
            )

        raise ValueError(f"Unsupported mitigation action: {proposal.action}")

    async def _execute_mitigation(
        self,
        proposal: MitigationProposalPayload,
        *,
        approved_by: str,
        reason: str,
    ) -> TaskOutcome:
        try:
            mcp_result = await self._invoke_mcp(proposal)
        except Exception as exc:
            logger.exception("MCP execution failed for proposal %s", proposal.proposal_id)
            err_msg = A2AMessage(
                role=MessageRole.AGENT,
                parts=[
                    TextPart(
                        text=(
                            f"Firewall MCP execution failed for proposal "
                            f"{proposal.proposal_id}: {exc}"
                        )
                    )
                ],
            )
            return TaskOutcome(
                state=TaskState.FAILED,
                message=err_msg,
                metadata={
                    "proposal_id": proposal.proposal_id,
                    "alert_id": proposal.alert_id,
                    "error": str(exc),
                },
            )

        rule_id, receipt_sha256, applied_at = _normalize_mcp_receipt(mcp_result)
        outcome = ApprovalOutcomePayload(
            proposal_id=proposal.proposal_id,
            alert_id=proposal.alert_id,
            decision="approved",
            approved_by=approved_by,
            reason=reason,
            action=proposal.action,
            rule_id=rule_id,
            receipt_sha256=receipt_sha256,
            applied_at=applied_at,
        )
        reply = A2AMessage.from_payload(
            outcome,
            message_type=MessageType.APPROVAL_OUTCOME.value,
            role=MessageRole.AGENT,
            summary=(
                f"Executed {proposal.action} (rule_id={rule_id}, "
                f"approved_by={approved_by})."
            ),
        )
        artifact = TaskArtifact(
            name="execution-receipt",
            parts=[DataPart(data=outcome.model_dump(mode="json"))],
            metadata={
                "rule_id": rule_id,
                "receipt_sha256": receipt_sha256,
                "approved_by": approved_by,
            },
        )
        return TaskOutcome(
            state=TaskState.COMPLETED,
            message=reply,
            artifacts=[artifact],
            metadata={
                "proposal_id": proposal.proposal_id,
                "alert_id": proposal.alert_id,
                "decision": "approved",
                "approved_by": approved_by,
                "rule_id": rule_id,
                "receipt_sha256": receipt_sha256,
            },
        )

    async def handle_proposal(self, task: A2ATask, message: A2AMessage) -> TaskOutcome:
        """Evaluate an incoming MitigationProposalPayload via PolicyGate."""
        try:
            proposal = message.extract_payload(MitigationProposalPayload)
        except (ValueError, ValidationError) as exc:
            err_reply = A2AMessage(
                role=MessageRole.AGENT,
                parts=[TextPart(text=f"Invalid MitigationProposalPayload: {exc}")],
            )
            return TaskOutcome(
                state=TaskState.REJECTED,
                message=err_reply,
                metadata={"error": "invalid_mitigation_proposal"},
            )

        decision = _normalize_policy_decision(self.policy_gate.evaluate(proposal))
        base_metadata: dict[str, Any] = {
            "proposal_id": proposal.proposal_id,
            "alert_id": proposal.alert_id,
            "policy_id": proposal.policy_id,
            "proposal": proposal.model_dump(mode="json"),
        }

        if not decision.allowed:
            logger.warning(
                "Rejected proposal %s (%s): %s",
                proposal.proposal_id,
                decision.violated_category,
                decision.reason,
            )
            outcome = ApprovalOutcomePayload(
                proposal_id=proposal.proposal_id,
                alert_id=proposal.alert_id,
                decision="rejected",
                approved_by="policy_gate",
                reason=decision.reason,
                violated_category=decision.violated_category,
                action=proposal.action,
            )
            reply = A2AMessage.from_payload(
                outcome,
                message_type=MessageType.APPROVAL_OUTCOME.value,
                role=MessageRole.AGENT,
                summary=decision.reason,
            )
            return TaskOutcome(
                state=TaskState.REJECTED,
                message=reply,
                metadata={
                    **base_metadata,
                    "decision": "rejected",
                    "violated_category": decision.violated_category,
                },
            )

        if decision.requires_hitl:
            logger.info(
                "Pausing task %s for HITL approval on %s (%s)",
                task.id,
                proposal.action,
                proposal.policy_id,
            )
            pending = ApprovalOutcomePayload(
                proposal_id=proposal.proposal_id,
                alert_id=proposal.alert_id,
                decision="pending_hitl",
                approved_by="policy_gate",
                reason=decision.reason,
                action=proposal.action,
            )
            reply = A2AMessage.from_payload(
                pending,
                message_type=MessageType.APPROVAL_OUTCOME.value,
                role=MessageRole.AGENT,
                summary=f"HITL approval required: {decision.reason}",
            )
            return TaskOutcome(
                state=TaskState.INPUT_REQUIRED,
                message=reply,
                metadata={
                    **base_metadata,
                    "decision": "pending_hitl",
                },
            )

        # Allowed and no HITL required (Beat 2 autonomous block_ip).
        outcome_result = await self._execute_mitigation(
            proposal,
            approved_by="policy_gate",
            reason=decision.reason,
        )
        outcome_result.metadata = {**base_metadata, **outcome_result.metadata}
        return outcome_result

    async def handle_hitl_decision(self, task: A2ATask, message: A2AMessage) -> TaskOutcome:
        """Resume a TASK_STATE_INPUT_REQUIRED task with an operator Approve/Reject decision."""
        raw_proposal = task.metadata.get("proposal")
        try:
            if isinstance(raw_proposal, dict):
                proposal = MitigationProposalPayload.model_validate(raw_proposal)
            else:
                proposal = task.history[0].extract_payload(MitigationProposalPayload)
        except (IndexError, ValueError, ValidationError) as exc:
            err_reply = A2AMessage(
                role=MessageRole.AGENT,
                parts=[TextPart(text=f"Stored proposal could not be recovered: {exc}")],
            )
            return TaskOutcome(state=TaskState.FAILED, message=err_reply)

        try:
            operator_decision = message.extract_payload(ApprovalOutcomePayload)
        except (ValueError, ValidationError) as exc:
            err_reply = A2AMessage(
                role=MessageRole.AGENT,
                parts=[TextPart(text=f"Invalid operator ApprovalOutcomePayload: {exc}")],
            )
            return TaskOutcome(
                state=TaskState.REJECTED,
                message=err_reply,
                metadata={"error": "invalid_hitl_decision"},
            )

        if operator_decision.decision == "rejected":
            outcome = operator_decision.model_copy(
                update={
                    "proposal_id": proposal.proposal_id,
                    "alert_id": proposal.alert_id,
                    "action": proposal.action,
                }
            )
            reply = A2AMessage.from_payload(
                outcome,
                message_type=MessageType.APPROVAL_OUTCOME.value,
                role=MessageRole.AGENT,
                summary=(
                    f"Mitigation {proposal.action} rejected by {outcome.approved_by}: "
                    f"{outcome.reason or 'operator declined'}"
                ),
            )
            return TaskOutcome(
                state=TaskState.REJECTED,
                message=reply,
                metadata={
                    "decision": "rejected",
                    "approved_by": outcome.approved_by,
                },
            )

        if operator_decision.decision != "approved":
            err_reply = A2AMessage(
                role=MessageRole.AGENT,
                parts=[
                    TextPart(
                        text=(
                            f"Unsupported HITL decision '{operator_decision.decision}'; "
                            "expected 'approved' or 'rejected'."
                        )
                    )
                ],
            )
            return TaskOutcome(state=TaskState.REJECTED, message=err_reply)

        # Defense-in-depth: re-evaluate PolicyGate right before calling MCP firewall tools.
        recheck = _normalize_policy_decision(self.policy_gate.evaluate(proposal))
        if not recheck.allowed:
            logger.warning(
                "Defense-in-depth PolicyGate blocked HITL approval for %s (%s)",
                proposal.proposal_id,
                recheck.violated_category,
            )
            rejected = ApprovalOutcomePayload(
                proposal_id=proposal.proposal_id,
                alert_id=proposal.alert_id,
                decision="rejected",
                approved_by="policy_gate",
                reason=recheck.reason,
                violated_category=recheck.violated_category,
                action=proposal.action,
            )
            reply = A2AMessage.from_payload(
                rejected,
                message_type=MessageType.APPROVAL_OUTCOME.value,
                role=MessageRole.AGENT,
                summary=recheck.reason,
            )
            return TaskOutcome(
                state=TaskState.REJECTED,
                message=reply,
                metadata={
                    "decision": "rejected",
                    "violated_category": recheck.violated_category,
                },
            )

        return await self._execute_mitigation(
            proposal,
            approved_by=operator_decision.approved_by,
            reason=operator_decision.reason or recheck.reason,
        )


def create_approval_agent(
    *,
    settings: AppSettings | None = None,
    whitelist: WhitelistConfig | None = None,
    policies: PoliciesConfig | None = None,
    policy_gate: PolicyGateProtocol | None = None,
    mcp_client: FirewallMCPClientProtocol | None = None,
    mcp_url: str | None = None,
    host: str | None = None,
    port: int | None = None,
) -> PolicyApprovalAgent:
    """Factory helper creating a configured PolicyApprovalAgent instance."""
    return PolicyApprovalAgent(
        settings=settings,
        whitelist=whitelist,
        policies=policies,
        policy_gate=policy_gate,
        mcp_client=mcp_client,
        mcp_url=mcp_url,
        host=host,
        port=port,
    )


def main(argv: list[str] | None = None) -> None:
    """CLI entrypoint to run PolicyApprovalAgent over Uvicorn."""
    settings = load_settings()
    parser = argparse.ArgumentParser(description="Run AIShield PolicyApprovalAgent (A2A 1.0)")
    parser.add_argument("--host", default=settings.control_plane.bind_host)
    parser.add_argument("--port", type=int, default=settings.control_plane.approval_port)
    parser.add_argument(
        "--mcp-url",
        default=(
            f"http://{settings.control_plane.bind_host}:"
            f"{settings.control_plane.mcp_port}/mcp"
        ),
    )
    args = parser.parse_args(argv)

    agent = create_approval_agent(
        settings=settings,
        mcp_url=args.mcp_url,
        host=args.host,
        port=args.port,
    )
    uvicorn.run(agent.app, host=args.host, port=args.port)


if __name__ == "__main__":
    main()
