"""Unit and integration tests for Track C PR 1 A2A 1.0 protocol layer."""

from __future__ import annotations

import asyncio

import httpx
import pytest
from pydantic import ValidationError

from aishield.a2a import (
    A2A_INVALID_TASK_STATE,
    A2A_PROTOCOL_VERSION,
    A2A_TASK_NOT_FOUND,
    A2A_VERSION_HEADER,
    JSONRPC_INVALID_PARAMS,
    JSONRPC_INVALID_REQUEST,
    JSONRPC_METHOD_NOT_FOUND,
    JSONRPC_PARSE_ERROR,
    A2AClient,
    A2AMessage,
    A2AProtocolError,
    A2ARpcError,
    A2AServer,
    A2ATask,
    AgentCapabilities,
    AgentCard,
    AgentSkill,
    ApprovalOutcomePayload,
    DataPart,
    JsonRpcError,
    JsonRpcResponse,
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
from aishield.telemetry.schemas import SourceStat


def _sample_agent_card(name: str = "ResponsePlannerAgent", port: int = 9102) -> AgentCard:
    return AgentCard(
        name=name,
        description="Maps DDoS threat alerts into proportional firewall mitigation proposals.",
        version="0.1.0",
        supported_interfaces=[
            SupportedInterface(
                url=f"http://127.0.0.1:{port}/a2a/jsonrpc",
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
                description="Select block_ip or rate_limit_port based on policies.yaml",
                tags=["ddos", "mitigation", "a2a"],
            )
        ],
    )


def _sample_threat_alert() -> ThreatAlertPayload:
    return ThreatAlertPayload(
        attack_type="HTTP_FLOOD",
        severity="CRITICAL",
        anomaly_score=-0.42,
        deviations={"http_rps": 14.2, "top_ip_share": 6.8},
        top_sources=[SourceStat(ip="10.200.0.50", packets=420, share=0.92)],
        http_rps=450.0,
        udp_pps=0.0,
        top_ip_share=0.92,
        src_ip_entropy_norm=0.12,
        sustained_windows=2,
        summary="Sustained single-source HTTP flood from 10.200.0.50",
    )


def _sample_proposal(alert_id: str = "alert-1") -> MitigationProposalPayload:
    return MitigationProposalPayload(
        alert_id=alert_id,
        policy_id="POL-002",
        action="rate_limit_port",
        attack_type="DISTRIBUTED_FLOOD",
        severity="HIGH",
        protocol="tcp",
        port=8080,
        rate="25/sec",
        burst=40,
        hashlimit_mode="srcip",
        requires_hitl=True,
        top_ip_share=0.22,
        sustained_windows=2,
        reason="Distributed HTTP flood across 5 attacker IPs",
    )


def test_agent_card_camel_case_serialization_and_url_lookup() -> None:
    card = _sample_agent_card()
    dumped = card.model_dump(by_alias=True, mode="json")

    assert dumped["name"] == "ResponsePlannerAgent"
    assert dumped["supportedInterfaces"][0]["protocolBinding"] == "JSONRPC"
    assert dumped["supportedInterfaces"][0]["protocolVersion"] == "1.0"
    assert dumped["capabilities"]["stateTransitionHistory"] is True
    assert dumped["skills"][0]["inputModes"] == ["application/json"]
    assert card.get_jsonrpc_url() == "http://127.0.0.1:9102/a2a/jsonrpc"

    no_rpc_card = AgentCard(
        name="NoRpcAgent",
        supported_interfaces=[
            SupportedInterface(
                url="http://127.0.0.1:9999/rest",
                protocol_binding="HTTP+JSON",
                protocol_version="1.0",
            )
        ],
    )
    assert no_rpc_card.get_jsonrpc_url() is None


def test_message_payload_roundtrip_and_auto_message_type() -> None:
    alert = _sample_threat_alert()
    msg = A2AMessage.from_payload(alert, summary="HTTP flood detected")

    assert msg.message_type == MessageType.THREAT_ALERT.value
    assert msg.extract_text() == "HTTP flood detected"
    assert msg.extract_payload(ThreatAlertPayload) == alert

    proposal = _sample_proposal(alert.alert_id)
    prop_msg = A2AMessage.from_payload(proposal)
    assert prop_msg.message_type == MessageType.RESPONSE_REQUEST.value
    assert prop_msg.extract_payload(MitigationProposalPayload) == proposal

    outcome = ApprovalOutcomePayload(
        proposal_id=proposal.proposal_id,
        decision="approved",
        approved_by="soc-operator",
        rule_id="rl-8080-tcp",
        receipt_sha256="a" * 64,
    )
    outcome_msg = A2AMessage.from_payload(outcome)
    assert outcome_msg.message_type == MessageType.APPROVAL_OUTCOME.value
    assert outcome_msg.extract_payload(ApprovalOutcomePayload) == outcome

    text_only = A2AMessage(role=MessageRole.USER, parts=[TextPart(text="hello")])
    with pytest.raises(ValueError, match="does not contain a DataPart"):
        text_only.extract_payload(ThreatAlertPayload)


def test_model_validation_guardrails() -> None:
    with pytest.raises(ValidationError):
        JsonRpcResponse(id="1", result={"ok": True}, error=JsonRpcError(code=-1, message="err"))

    with pytest.raises(ValidationError):
        ThreatAlertPayload(
            attack_type="HTTP_FLOOD",
            severity="HIGH",
            anomaly_score=-0.2,
            top_ip_share=1.5,
        )

    with pytest.raises(ValidationError):
        MitigationProposalPayload(
            alert_id="a1",
            policy_id="POL-002",
            action="rate_limit_port",
            attack_type="DISTRIBUTED_FLOOD",
            port=70000,
        )


async def test_agent_card_discovery_and_health() -> None:
    card = _sample_agent_card("PolicyApprovalAgent", port=9103)
    card.supported_interfaces[0].url = "http://test/a2a/jsonrpc"
    server = A2AServer(card)

    transport = httpx.ASGITransport(app=server.app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as http_client:
        health = await http_client.get("/health")
        assert health.status_code == 200
        assert health.json()["agent"] == "PolicyApprovalAgent"

        raw_card = await http_client.get("/.well-known/agent-card.json")
        assert raw_card.status_code == 200
        assert raw_card.headers[A2A_VERSION_HEADER] == A2A_PROTOCOL_VERSION

        client = A2AClient("http://test", http_client=http_client)
        discovered = await client.discover()
        assert discovered.name == "PolicyApprovalAgent"
        assert discovered.get_jsonrpc_url() == "http://test/a2a/jsonrpc"

        # Second call returns cached AgentCard.
        assert await client.discover() is discovered


async def test_strict_a2a_version_header_and_jsonrpc_errors() -> None:
    server = A2AServer(_sample_agent_card())
    transport = httpx.ASGITransport(app=server.app)

    async with httpx.AsyncClient(transport=transport, base_url="http://test") as http_client:
        # Missing A2A-Version header -> HTTP 400 + JSON-RPC -32600
        missing_hdr = await http_client.post(
            "/a2a/jsonrpc",
            json={"jsonrpc": "2.0", "id": "req-1", "method": "tasks/list", "params": {}},
        )
        assert missing_hdr.status_code == 400
        assert missing_hdr.headers[A2A_VERSION_HEADER] == A2A_PROTOCOL_VERSION
        assert missing_hdr.json()["id"] == "req-1"
        assert missing_hdr.json()["error"]["code"] == JSONRPC_INVALID_REQUEST

        # Wrong A2A-Version header -> HTTP 400 + JSON-RPC -32600
        wrong_hdr = await http_client.post(
            "/a2a/jsonrpc",
            headers={A2A_VERSION_HEADER: "0.9"},
            json={"jsonrpc": "2.0", "id": "req-2", "method": "tasks/list", "params": {}},
        )
        assert wrong_hdr.status_code == 400
        assert wrong_hdr.json()["error"]["code"] == JSONRPC_INVALID_REQUEST

        # Malformed JSON -> HTTP 400 + JSON-RPC -32700
        bad_json = await http_client.post(
            "/a2a/jsonrpc",
            headers={A2A_VERSION_HEADER: A2A_PROTOCOL_VERSION},
            content=b"{not-json",
        )
        assert bad_json.status_code == 400
        assert bad_json.json()["error"]["code"] == JSONRPC_PARSE_ERROR

        # Invalid JSON-RPC envelope -> HTTP 400 + JSON-RPC -32600
        bad_envelope = await http_client.post(
            "/a2a/jsonrpc",
            headers={A2A_VERSION_HEADER: A2A_PROTOCOL_VERSION},
            json={"jsonrpc": "1.0", "id": "req-3", "method": "tasks/list"},
        )
        assert bad_envelope.status_code == 400
        assert bad_envelope.json()["error"]["code"] == JSONRPC_INVALID_REQUEST

        # Unknown method -> JSON-RPC -32601
        unknown_method = await http_client.post(
            "/a2a/jsonrpc",
            headers={A2A_VERSION_HEADER: A2A_PROTOCOL_VERSION},
            json={"jsonrpc": "2.0", "id": "req-4", "method": "tasks/unknown", "params": {}},
        )
        assert unknown_method.status_code == 200
        assert unknown_method.json()["error"]["code"] == JSONRPC_METHOD_NOT_FOUND

        # Invalid params -> JSON-RPC -32602
        bad_params = await http_client.post(
            "/a2a/jsonrpc",
            headers={A2A_VERSION_HEADER: A2A_PROTOCOL_VERSION},
            json={"jsonrpc": "2.0", "id": "req-5", "method": "tasks/get", "params": {}},
        )
        assert bad_params.status_code == 200
        assert bad_params.json()["error"]["code"] == JSONRPC_INVALID_PARAMS


async def test_message_send_completed_lifecycle_and_tasks_get() -> None:
    card = _sample_agent_card("ResponsePlannerAgent")
    card.supported_interfaces[0].url = "http://test/a2a/jsonrpc"
    server = A2AServer(card)

    @server.on_message
    async def handle_alert(task: A2ATask, message: A2AMessage) -> TaskOutcome:
        alert = message.extract_payload(ThreatAlertPayload)
        proposal = MitigationProposalPayload(
            alert_id=alert.alert_id,
            policy_id="POL-001",
            action="block_ip",
            attack_type=alert.attack_type,
            severity=alert.severity,
            protocol="tcp",
            target_ip=alert.top_sources[0].ip,
            ttl_seconds=300,
            requires_hitl=False,
            reason="Concentrated HTTP flood",
        )
        reply = A2AMessage.from_payload(proposal, summary="Proposed block_ip")
        artifact = TaskArtifact(
            name="mitigation-proposal",
            parts=[DataPart(data=proposal.model_dump(mode="json"))],
        )
        return TaskOutcome(
            state=TaskState.COMPLETED,
            message=reply,
            artifacts=[artifact],
            metadata={"policy_id": "POL-001"},
        )

    transport = httpx.ASGITransport(app=server.app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as http_client:
        client = A2AClient("http://test", http_client=http_client)
        alert = _sample_threat_alert()
        task = await client.send_payload(
            alert,
            summary="Detected concentrated HTTP flood",
            use_discovery=True,
        )

        assert task.status.state == TaskState.COMPLETED
        assert [s.state for s in task.status_history] == [
            TaskState.SUBMITTED,
            TaskState.WORKING,
            TaskState.COMPLETED,
        ]
        assert len(task.history) == 2
        assert task.history[0].extract_payload(ThreatAlertPayload).alert_id == alert.alert_id
        assert task.status.message is not None
        proposal = task.status.message.extract_payload(MitigationProposalPayload)
        assert proposal.action == "block_ip"
        assert proposal.target_ip == "10.200.0.50"
        assert len(task.artifacts) == 1
        assert task.metadata["policy_id"] == "POL-001"

        fetched = await client.get_task(task.id)
        assert fetched.id == task.id
        assert fetched.status.state == TaskState.COMPLETED


async def test_hitl_input_required_pause_and_resume_lifecycle() -> None:
    card = _sample_agent_card("PolicyApprovalAgent", port=9103)
    card.supported_interfaces[0].url = "http://test/a2a/jsonrpc"
    server = A2AServer(card)

    @server.on_message
    async def handle_proposal(task: A2ATask, message: A2AMessage) -> TaskOutcome:
        proposal = message.extract_payload(MitigationProposalPayload)
        pending = ApprovalOutcomePayload(
            proposal_id=proposal.proposal_id,
            alert_id=proposal.alert_id,
            decision="pending_hitl",
            reason="Per-source rate_limit_port requires operator approval",
            action=proposal.action,
        )
        return TaskOutcome(
            state=TaskState.INPUT_REQUIRED,
            message=A2AMessage.from_payload(pending, summary="Awaiting HITL approval"),
            metadata={"proposal_id": proposal.proposal_id},
        )

    @server.on_resume
    async def handle_hitl_decision(task: A2ATask, message: A2AMessage) -> TaskOutcome:
        decision = message.extract_payload(ApprovalOutcomePayload)
        if decision.decision == "approved":
            executed = decision.model_copy(
                update={
                    "rule_id": "rl-8080-tcp",
                    "receipt_sha256": "f" * 64,
                }
            )
            return TaskOutcome(
                state=TaskState.COMPLETED,
                message=A2AMessage.from_payload(executed, summary="Mitigation applied"),
            )
        return TaskOutcome(
            state=TaskState.REJECTED,
            message=A2AMessage.from_payload(decision, summary="Mitigation rejected by operator"),
        )

    transport = httpx.ASGITransport(app=server.app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as http_client:
        client = A2AClient("http://test", http_client=http_client)
        proposal = _sample_proposal()

        # Initial submission pauses in TASK_STATE_INPUT_REQUIRED.
        paused = await client.send_payload(proposal, summary="Request HITL for rate_limit_port")
        assert paused.status.state == TaskState.INPUT_REQUIRED
        assert [s.state for s in paused.status_history] == [
            TaskState.SUBMITTED,
            TaskState.WORKING,
            TaskState.INPUT_REQUIRED,
        ]

        # Operator resumes task via message/send with task_id.
        approval = ApprovalOutcomePayload(
            proposal_id=proposal.proposal_id,
            alert_id=proposal.alert_id,
            decision="approved",
            approved_by="soc-analyst",
            reason="Confirmed distributed flood",
        )
        completed = await client.send_payload(
            approval,
            message_type=MessageType.APPROVAL_DECISION.value,
            role=MessageRole.USER,
            task_id=paused.id,
        )
        assert completed.id == paused.id
        assert completed.status.state == TaskState.COMPLETED
        assert [s.state for s in completed.status_history] == [
            TaskState.SUBMITTED,
            TaskState.WORKING,
            TaskState.INPUT_REQUIRED,
            TaskState.WORKING,
            TaskState.COMPLETED,
        ]
        assert completed.status.message is not None
        outcome = completed.status.message.extract_payload(ApprovalOutcomePayload)
        assert outcome.receipt_sha256 == "f" * 64

        # Resuming an already completed task must fail with A2A_INVALID_TASK_STATE.
        with pytest.raises(A2ARpcError) as exc_info:
            await client.send_payload(
                approval,
                message_type=MessageType.APPROVAL_DECISION.value,
                role=MessageRole.USER,
                task_id=paused.id,
            )
        assert exc_info.value.code == A2A_INVALID_TASK_STATE

        # Resuming a non-existent task must fail with A2A_TASK_NOT_FOUND.
        with pytest.raises(A2ARpcError) as missing_info:
            await client.send_payload(
                approval,
                message_type=MessageType.APPROVAL_DECISION.value,
                role=MessageRole.USER,
                task_id="does-not-exist",
            )
        assert missing_info.value.code == A2A_TASK_NOT_FOUND


async def test_concurrent_hitl_resume_allows_only_one_winner() -> None:
    server = A2AServer(_sample_agent_card("PolicyApprovalAgent", port=9103))

    @server.on_message
    async def pause_task(task: A2ATask, message: A2AMessage) -> TaskOutcome:
        return TaskOutcome(state=TaskState.INPUT_REQUIRED)

    @server.on_resume
    async def slow_resume(task: A2ATask, message: A2AMessage) -> TaskOutcome:
        await asyncio.sleep(0.05)
        return TaskOutcome(state=TaskState.COMPLETED)

    transport = httpx.ASGITransport(app=server.app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as http_client:
        client = A2AClient("http://test", http_client=http_client)
        paused = await client.send_payload(_sample_proposal())

        decision = ApprovalOutcomePayload(
            proposal_id="p-race",
            decision="approved",
            approved_by="operator",
        )
        results = await asyncio.gather(
            client.send_payload(decision, task_id=paused.id),
            client.send_payload(decision, task_id=paused.id),
            return_exceptions=True,
        )

        successes = [r for r in results if isinstance(r, A2ATask)]
        failures = [r for r in results if isinstance(r, A2ARpcError)]
        assert len(successes) == 1
        assert successes[0].status.state == TaskState.COMPLETED
        assert len(failures) == 1
        assert failures[0].code == A2A_INVALID_TASK_STATE


async def test_tasks_list_filtering_pagination_and_handler_failure() -> None:
    server = A2AServer(_sample_agent_card("PolicyApprovalAgent", port=9103))

    @server.on_message
    async def dispatch(task: A2ATask, message: A2AMessage) -> TaskOutcome:
        mode = message.metadata.get("mode", "ok")
        if mode == "pause":
            return TaskOutcome(state=TaskState.INPUT_REQUIRED)
        if mode == "reject":
            return TaskOutcome(state=TaskState.REJECTED)
        if mode == "crash":
            raise RuntimeError("Simulated downstream MCP timeout")
        return TaskOutcome(state=TaskState.COMPLETED)

    transport = httpx.ASGITransport(app=server.app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as http_client:
        client = A2AClient("http://test", http_client=http_client)

        t1 = await client.send_message(
            A2AMessage(parts=[TextPart(text="1")], metadata={"mode": "ok"})
        )
        t2 = await client.send_message(
            A2AMessage(parts=[TextPart(text="2")], metadata={"mode": "pause"})
        )
        t3 = await client.send_message(
            A2AMessage(parts=[TextPart(text="3")], metadata={"mode": "reject"})
        )
        t4 = await client.send_message(
            A2AMessage(parts=[TextPart(text="4")], metadata={"mode": "crash"})
        )

        assert t1.status.state == TaskState.COMPLETED
        assert t2.status.state == TaskState.INPUT_REQUIRED
        assert t3.status.state == TaskState.REJECTED
        assert t4.status.state == TaskState.FAILED
        assert t4.status.message is not None
        assert "Simulated downstream MCP timeout" in t4.status.message.extract_text()

        all_tasks = await client.list_tasks()
        assert all_tasks.total == 4
        assert len(all_tasks.tasks) == 4
        # Newest-first ordering
        assert all_tasks.tasks[0].id == t4.id

        paused_only = await client.list_tasks(state=TaskState.INPUT_REQUIRED)
        assert paused_only.total == 1
        assert paused_only.tasks[0].id == t2.id

        paged = await client.list_tasks(limit=2, offset=1)
        assert paged.total == 4
        assert len(paged.tasks) == 2

        with pytest.raises(A2ARpcError) as missing:
            await client.get_task("unknown-task-id")
        assert missing.value.code == A2A_TASK_NOT_FOUND


async def test_client_protocol_error_on_unreachable_discovery() -> None:
    def _error_handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(status_code=503, text="service unavailable")

    transport = httpx.MockTransport(_error_handler)
    async with httpx.AsyncClient(transport=transport) as http_client:
        async with A2AClient("http://offline-agent", http_client=http_client) as client:
            with pytest.raises(A2AProtocolError):
                await client.discover()
