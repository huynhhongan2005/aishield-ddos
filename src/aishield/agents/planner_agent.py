"""ResponsePlannerAgent (:9102) — maps A2A threat alerts into mitigation proposals."""

from __future__ import annotations

import argparse
from typing import Literal, cast

import uvicorn
from fastapi import FastAPI
from pydantic import ValidationError

from aishield.a2a import (
    A2A_PROTOCOL_VERSION,
    A2AClient,
    A2AClientError,
    A2AMessage,
    A2AServer,
    A2ATask,
    AgentCapabilities,
    AgentCard,
    AgentSkill,
    DataPart,
    MessageRole,
    MessageType,
    MitigationProposalPayload,
    SupportedInterface,
    TaskArtifact,
    TaskOutcome,
    TaskState,
    TextPart,
    ThreatAlertPayload,
)
from aishield.config import (
    AppSettings,
    PoliciesConfig,
    PolicyRule,
    load_policies,
    load_settings,
)
from aishield.logging_config import get_logger

logger = get_logger("aishield.agents.planner")

ProtocolType = Literal["tcp", "udp", "all"]
ActionType = Literal["block_ip", "unblock_ip", "rate_limit_port", "remove_rate_limit"]


def build_planner_agent_card(host: str = "127.0.0.1", port: int = 9102) -> AgentCard:
    """Create the A2A 1.0 AgentCard advertised by ResponsePlannerAgent."""
    return AgentCard(
        name="ResponsePlannerAgent",
        description=(
            "Translates confirmed DDoS ThreatAlertPayload events into proportional firewall "
            "MitigationProposalPayload requests using declarative policies.yaml rules."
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
                id="plan-mitigation",
                name="Plan DDoS Mitigation",
                description=(
                    "Select block_ip for concentrated HTTP floods or per-source rate_limit_port "
                    "for distributed/UDP floods and forward response.request to "
                    "PolicyApprovalAgent."
                ),
                tags=["ddos", "mitigation", "policy", "a2a"],
            )
        ],
    )


class ResponsePlannerAgent:
    """A2A 1.0 agent that maps `threat.alert` messages into `response.request` proposals."""

    def __init__(
        self,
        *,
        settings: AppSettings | None = None,
        policies: PoliciesConfig | None = None,
        approval_client: A2AClient | None = None,
        host: str | None = None,
        port: int | None = None,
    ) -> None:
        self.settings = settings or load_settings()
        self.policies = policies or load_policies()
        self.host = host or self.settings.control_plane.bind_host
        self.port = port or self.settings.control_plane.planner_port

        approval_url = (
            f"http://{self.settings.control_plane.bind_host}:"
            f"{self.settings.control_plane.approval_port}"
        )
        self.approval_client = approval_client or A2AClient(approval_url)
        self.agent_card = build_planner_agent_card(self.host, self.port)
        self.server = A2AServer(self.agent_card, handler=self.handle_message)

    @property
    def app(self) -> FastAPI:
        """Expose the underlying FastAPI ASGI application."""
        return self.server.app

    def _find_policy(
        self,
        *,
        attack_type: str,
        action: str,
    ) -> PolicyRule | None:
        for rule in self.policies.policies:
            if rule.attack_type == attack_type and rule.action == action:
                return rule
        return None

    def _build_proposal_from_rule(
        self,
        alert: ThreatAlertPayload,
        rule: PolicyRule,
        *,
        reason: str,
        force_hitl: bool = False,
    ) -> MitigationProposalPayload:
        defaults = self.policies.defaults
        action = cast(ActionType, rule.action)
        protocol = cast(ProtocolType, rule.protocol)

        target_ip: str | None = None
        ttl_seconds: int | None = None
        port: int | None = None
        rate: str | None = None
        burst: int | None = None
        hashlimit_mode: str | None = None

        if action == "block_ip":
            target_ip = alert.top_sources[0].ip if alert.top_sources else None
            ttl_seconds = rule.ttl_seconds or self.settings.firewall.default_block_ttl_seconds
            requires_hitl = (
                force_hitl
                or rule.requires_hitl
                or defaults.hitl_require_approval_for_block_ip
                or (protocol == "udp" and not defaults.udp_auto_block_enabled)
            )
        else:
            default_port = (
                self.settings.lab_network.victim_udp_port
                if protocol == "udp"
                else self.settings.lab_network.victim_http_port
            )
            port = rule.port or default_port
            rate = rule.rate or ("30/sec" if protocol == "udp" else "25/sec")
            burst = rule.burst or (50 if protocol == "udp" else 40)
            hashlimit_mode = rule.hashlimit_mode or "srcip"
            requires_hitl = (
                force_hitl
                or rule.requires_hitl
                or defaults.hitl_require_approval_for_rate_limit
            )

        return MitigationProposalPayload(
            alert_id=alert.alert_id,
            policy_id=rule.id,
            action=action,
            attack_type=alert.attack_type,
            severity=alert.severity,
            protocol=protocol,
            target_ip=target_ip,
            port=port,
            ttl_seconds=ttl_seconds,
            rate=rate,
            burst=burst,
            hashlimit_mode=hashlimit_mode,
            requires_hitl=requires_hitl,
            top_ip_share=alert.top_ip_share,
            sustained_windows=alert.sustained_windows,
            reason=reason,
        )

    def plan_mitigation(self, alert: ThreatAlertPayload) -> MitigationProposalPayload | None:
        """Select a proportional mitigation proposal for a threat alert using policies.yaml."""
        if alert.attack_type == "NORMAL":
            return None

        if alert.attack_type == "HTTP_FLOOD":
            block_rule = self._find_policy(attack_type="HTTP_FLOOD", action="block_ip")
            min_share = (
                block_rule.min_top_ip_share
                if block_rule and block_rule.min_top_ip_share is not None
                else 0.45
            )
            min_windows = (
                block_rule.min_sustained_windows
                if block_rule and block_rule.min_sustained_windows is not None
                else 1
            )
            if (
                block_rule is not None
                and alert.top_sources
                and alert.top_ip_share >= min_share
                and alert.sustained_windows >= min_windows
            ):
                top_ip = alert.top_sources[0].ip
                reason = (
                    f"Concentrated HTTP flood from {top_ip} "
                    f"(top_ip_share={alert.top_ip_share:.2f} >= {min_share:.2f}); "
                    f"matched {block_rule.id} ({block_rule.name})."
                )
                return self._build_proposal_from_rule(alert, block_rule, reason=reason)

            # Safe fallback for diffuse HTTP floods: avoid collateral IP blocking.
            fallback_rule = self._find_policy(
                attack_type="DISTRIBUTED_FLOOD",
                action="rate_limit_port",
            ) or PolicyRule(
                id="POL-002",
                name="Distributed HTTP Flood Per-Source Rate Limit",
                attack_type="DISTRIBUTED_FLOOD",
                action="rate_limit_port",
                protocol="tcp",
                port=self.settings.lab_network.victim_http_port,
                rate="25/sec",
                burst=40,
                hashlimit_mode="srcip",
                requires_hitl=True,
            )
            reason = (
                f"Diffuse HTTP flood (top_ip_share={alert.top_ip_share:.2f} < {min_share:.2f} "
                f"or no dominant source); falling back to {fallback_rule.id} per-source rate limit."
            )
            return self._build_proposal_from_rule(
                alert,
                fallback_rule,
                reason=reason,
                force_hitl=True,
            )

        if alert.attack_type == "DISTRIBUTED_FLOOD":
            dist_rule = self._find_policy(
                attack_type="DISTRIBUTED_FLOOD",
                action="rate_limit_port",
            ) or PolicyRule(
                id="POL-002",
                name="Distributed HTTP Flood Per-Source Rate Limit",
                attack_type="DISTRIBUTED_FLOOD",
                action="rate_limit_port",
                protocol="tcp",
                port=self.settings.lab_network.victim_http_port,
                rate="25/sec",
                burst=40,
                hashlimit_mode="srcip",
                requires_hitl=True,
            )
            reason = (
                f"Distributed flood detected (entropy={alert.src_ip_entropy_norm:.2f}, "
                f"sources={len(alert.top_sources)}); matched {dist_rule.id} ({dist_rule.name})."
            )
            return self._build_proposal_from_rule(alert, dist_rule, reason=reason)

        if alert.attack_type == "UDP_FLOOD":
            udp_block_rule = self._find_policy(attack_type="UDP_FLOOD", action="block_ip")
            if udp_block_rule is not None and alert.top_sources:
                min_share = (
                    udp_block_rule.min_top_ip_share
                    if udp_block_rule.min_top_ip_share is not None
                    else 0.80
                )
                min_windows = (
                    udp_block_rule.min_sustained_windows
                    if udp_block_rule.min_sustained_windows is not None
                    else 4
                )
                if (
                    alert.top_ip_share >= min_share
                    and alert.sustained_windows >= min_windows
                ):
                    top_ip = alert.top_sources[0].ip
                    reason = (
                        f"Sustained single-source UDP flood from {top_ip} "
                        f"(top_ip_share={alert.top_ip_share:.2f}, "
                        f"windows={alert.sustained_windows}); matched {udp_block_rule.id} "
                        f"(HITL required to guard against IP spoofing)."
                    )
                    return self._build_proposal_from_rule(
                        alert,
                        udp_block_rule,
                        reason=reason,
                        force_hitl=True,
                    )

            udp_rl_rule = self._find_policy(
                attack_type="UDP_FLOOD",
                action="rate_limit_port",
            ) or PolicyRule(
                id="POL-003",
                name="UDP Volumetric Flood Anti-Spoof Rate Limit",
                attack_type="UDP_FLOOD",
                action="rate_limit_port",
                protocol="udp",
                port=self.settings.lab_network.victim_udp_port,
                rate="30/sec",
                burst=50,
                hashlimit_mode="srcip",
                requires_hitl=True,
            )
            reason = (
                f"UDP volumetric flood detected (udp_pps={alert.udp_pps:.1f}); "
                f"matched {udp_rl_rule.id} anti-spoof per-source rate limit."
            )
            return self._build_proposal_from_rule(alert, udp_rl_rule, reason=reason)

        return None

    async def handle_message(self, task: A2ATask, message: A2AMessage) -> TaskOutcome:
        """Process an incoming A2A `threat.alert` and forward `response.request`."""
        try:
            alert = message.extract_payload(ThreatAlertPayload)
        except (ValueError, ValidationError) as exc:
            err_reply = A2AMessage(
                role=MessageRole.AGENT,
                parts=[TextPart(text=f"Invalid ThreatAlertPayload: {exc}")],
            )
            return TaskOutcome(
                state=TaskState.REJECTED,
                message=err_reply,
                metadata={"error": "invalid_threat_alert"},
            )

        proposal = self.plan_mitigation(alert)
        if proposal is None:
            info_reply = A2AMessage(
                role=MessageRole.AGENT,
                parts=[
                    TextPart(
                        text=(
                            f"Alert {alert.alert_id} classified as NORMAL; "
                            "no firewall mitigation required."
                        )
                    )
                ],
            )
            return TaskOutcome(
                state=TaskState.COMPLETED,
                message=info_reply,
                metadata={
                    "alert_id": alert.alert_id,
                    "mitigation_required": False,
                },
            )

        logger.info(
            "Planned mitigation %s (%s) for alert %s; forwarding to PolicyApprovalAgent",
            proposal.action,
            proposal.policy_id,
            alert.alert_id,
        )

        try:
            approval_task = await self.approval_client.send_payload(
                proposal,
                message_type=MessageType.RESPONSE_REQUEST.value,
                role=MessageRole.AGENT,
                summary=proposal.reason,
                context_id=task.context_id,
            )
        except A2AClientError as exc:
            logger.error("Failed forwarding proposal %s to PolicyApprovalAgent: %s",
                         proposal.proposal_id, exc)
            fail_reply = A2AMessage(
                role=MessageRole.AGENT,
                parts=[
                    TextPart(
                        text=(
                            f"Failed to forward proposal {proposal.proposal_id} "
                            f"to PolicyApprovalAgent: {exc}"
                        )
                    )
                ],
            )
            return TaskOutcome(
                state=TaskState.FAILED,
                message=fail_reply,
                metadata={
                    "alert_id": alert.alert_id,
                    "proposal_id": proposal.proposal_id,
                    "policy_id": proposal.policy_id,
                    "error": str(exc),
                },
            )

        reply = A2AMessage.from_payload(
            proposal,
            message_type=MessageType.RESPONSE_REQUEST.value,
            role=MessageRole.AGENT,
            summary=(
                f"Planned {proposal.action} ({proposal.policy_id}); "
                f"PolicyApprovalAgent task {approval_task.id} -> "
                f"{approval_task.status.state.value}"
            ),
        )
        artifact = TaskArtifact(
            name="mitigation-proposal",
            parts=[DataPart(data=proposal.model_dump(mode="json"))],
            metadata={
                "approval_task_id": approval_task.id,
                "approval_state": approval_task.status.state.value,
            },
        )
        return TaskOutcome(
            state=TaskState.COMPLETED,
            message=reply,
            artifacts=[artifact],
            metadata={
                "alert_id": alert.alert_id,
                "proposal_id": proposal.proposal_id,
                "policy_id": proposal.policy_id,
                "mitigation_required": True,
                "approval_task_id": approval_task.id,
                "approval_state": approval_task.status.state.value,
            },
        )


def create_planner_agent(
    *,
    settings: AppSettings | None = None,
    policies: PoliciesConfig | None = None,
    approval_client: A2AClient | None = None,
    host: str | None = None,
    port: int | None = None,
) -> ResponsePlannerAgent:
    """Factory helper creating a configured ResponsePlannerAgent instance."""
    return ResponsePlannerAgent(
        settings=settings,
        policies=policies,
        approval_client=approval_client,
        host=host,
        port=port,
    )


def main(argv: list[str] | None = None) -> None:
    """CLI entrypoint to run ResponsePlannerAgent over Uvicorn."""
    settings = load_settings()
    parser = argparse.ArgumentParser(description="Run AIShield ResponsePlannerAgent (A2A 1.0)")
    parser.add_argument("--host", default=settings.control_plane.bind_host)
    parser.add_argument("--port", type=int, default=settings.control_plane.planner_port)
    parser.add_argument(
        "--approval-url",
        default=(
            f"http://{settings.control_plane.bind_host}:"
            f"{settings.control_plane.approval_port}"
        ),
    )
    args = parser.parse_args(argv)

    agent = create_planner_agent(
        settings=settings,
        approval_client=A2AClient(args.approval_url),
        host=args.host,
        port=args.port,
    )
    uvicorn.run(agent.app, host=args.host, port=args.port)


if __name__ == "__main__":
    main()
