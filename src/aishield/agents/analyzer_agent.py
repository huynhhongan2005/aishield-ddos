"""AnalyzerAgent (:9101) — monitors telemetry via Local ML and emits A2A threat.alert."""

from __future__ import annotations

import argparse
import asyncio
import time
from collections.abc import Callable
from typing import Any

import httpx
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
    SupportedInterface,
    TaskOutcome,
    TaskState,
    TextPart,
    ThreatAlertPayload,
)
from aishield.a2a.models import AttackType
from aishield.config import PROJECT_ROOT, AppSettings, load_policies, load_settings
from aishield.logging_config import get_logger
from aishield.ml.classifier import DEFAULT_MIN_TOP_IP_SHARE
from aishield.ml.detector import DetectionResult, LocalDDoSDetector
from aishield.ml.features import validate_finite_float
from aishield.ml.trainer import train_in_memory
from aishield.telemetry.schemas import TelemetrySnapshot

logger = get_logger("aishield.agents.analyzer")


def build_analyzer_agent_card(host: str = "127.0.0.1", port: int = 9101) -> AgentCard:
    """Create the A2A 1.0 AgentCard advertised by AnalyzerAgent."""
    return AgentCard(
        name="AnalyzerAgent",
        description=(
            "Monitors real-time HTTP/UDP telemetry using a local IsolationForest detector "
            "and frozen-baseline Z-score indicators, emitting A2A 1.0 threat.alert events."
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
                id="analyze-telemetry",
                name="Analyze Real-Time Traffic Telemetry",
                description=(
                    "Score TelemetrySnapshot windows for DDoS anomalies, classify attack type, "
                    "and alert ResponsePlannerAgent after sustained anomaly windows."
                ),
                tags=["ml", "isolation-forest", "ddos", "telemetry", "a2a"],
            )
        ],
    )


def _resolve_detector(settings: AppSettings) -> LocalDDoSDetector:
    policies = load_policies()
    min_share = DEFAULT_MIN_TOP_IP_SHARE
    for rule in policies.policies:
        if rule.attack_type == "HTTP_FLOOD" and rule.min_top_ip_share is not None:
            min_share = rule.min_top_ip_share
            break

    model_path = PROJECT_ROOT / settings.ml.model_path
    stats_path = PROJECT_ROOT / settings.ml.baseline_stats_path
    if model_path.is_file() and stats_path.is_file():
        try:
            return LocalDDoSDetector.load(
                model_path,
                stats_path,
                anomaly_score_threshold=settings.ml.anomaly_score_threshold,
                min_top_ip_share=min_share,
            )
        except Exception as exc:
            logger.warning(
                "Could not load ML artifacts (%s); falling back to in-memory training.",
                exc,
            )

    logger.info("ML artifacts not found at %s; training in-memory fallback.", model_path)
    detector, _metrics = train_in_memory(
        anomaly_score_threshold=settings.ml.anomaly_score_threshold,
        min_top_ip_share=min_share,
    )
    return detector


class AnalyzerAgent:
    """A2A 1.0 traffic analysis agent running local ML detection with anti-flap guardrails."""

    def __init__(
        self,
        *,
        settings: AppSettings | None = None,
        detector: LocalDDoSDetector | None = None,
        planner_client: A2AClient | None = None,
        host: str | None = None,
        port: int | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.settings = settings or load_settings()
        self.detector = detector or _resolve_detector(self.settings)
        self.host = host or self.settings.control_plane.bind_host
        self.port = port or self.settings.control_plane.analyzer_port
        self._clock = clock

        planner_url = (
            f"http://{self.settings.control_plane.bind_host}:"
            f"{self.settings.control_plane.planner_port}"
        )
        self.planner_client = planner_client or A2AClient(planner_url)
        self.agent_card = build_analyzer_agent_card(self.host, self.port)
        self.server = A2AServer(self.agent_card, handler=self.handle_message)

        self._state_lock = asyncio.Lock()
        self._consecutive_anomalies = 0
        self._same_attack_windows = 0
        self._last_attack_type: AttackType | None = None
        self._last_alert_ts: float | None = None
        self._alert_in_flight = False
        self.last_detection: DetectionResult | None = None

    @property
    def app(self) -> FastAPI:
        """Expose the underlying FastAPI ASGI application."""
        return self.server.app

    async def aclose(self) -> None:
        """Close the outbound planner A2AClient if it defines ``aclose``."""
        close_fn = getattr(self.planner_client, "aclose", None)
        if callable(close_fn):
            await close_fn()

    async def analyze_snapshot(
        self,
        snapshot: TelemetrySnapshot | dict[str, Any],
    ) -> DetectionResult:
        """Score a TelemetrySnapshot and emit A2A threat.alert when guardrails pass.

        Raises:
            ValidationError: If a dict ``snapshot`` does not match ``TelemetrySnapshot``.
            ValueError: If telemetry metrics or ``clock()`` contain non-finite values.
        """
        snap = (
            snapshot
            if isinstance(snapshot, TelemetrySnapshot)
            else TelemetrySnapshot.model_validate(snapshot)
        )
        result = self.detector.analyze(snap)

        alert: ThreatAlertPayload | None = None
        dispatch_ts = 0.0

        async with self._state_lock:
            self.last_detection = result
            if not result.is_anomaly:
                self._consecutive_anomalies = 0
                self._same_attack_windows = 0
                self._last_attack_type = None
                return result

            self._consecutive_anomalies += 1
            if result.attack_type == self._last_attack_type:
                self._same_attack_windows += 1
            else:
                self._last_attack_type = result.attack_type
                self._same_attack_windows = 1

            required = max(1, self.settings.ml.sustained_windows_required)
            if self._consecutive_anomalies < required or self._alert_in_flight:
                return result

            now = validate_finite_float("clock()", self._clock())
            cooldown = validate_finite_float(
                "alert_cooldown_seconds", self.settings.ml.alert_cooldown_seconds
            )
            if self._last_alert_ts is not None:
                if now < self._last_alert_ts:
                    # Handle backward clock jumps by clearing stale cooldown state.
                    self._last_alert_ts = None
                elif (now - self._last_alert_ts) < cooldown:
                    return result

            self._alert_in_flight = True
            dispatch_ts = now
            alert = ThreatAlertPayload(
                attack_type=result.attack_type,
                severity=result.severity,
                anomaly_score=result.anomaly_score,
                deviations=result.deviations,
                top_sources=result.top_sources,
                http_rps=snap.network.http_rps,
                udp_pps=snap.network.udp_pps,
                top_ip_share=snap.network.top_ip_share,
                src_ip_entropy_norm=snap.network.src_ip_entropy_norm,
                sustained_windows=self._same_attack_windows,
                summary=(
                    f"{result.attack_type} ({result.severity}) "
                    f"score={result.anomaly_score:.4f} "
                    f"http_rps={snap.network.http_rps:.1f} "
                    f"udp_pps={snap.network.udp_pps:.1f}"
                ),
            )

        try:
            await self.planner_client.send_payload(
                alert,
                message_type=MessageType.THREAT_ALERT.value,
                role=MessageRole.AGENT,
                summary=alert.summary,
            )
            async with self._state_lock:
                self._last_alert_ts = dispatch_ts
            logger.warning("Dispatched A2A threat.alert: %s", alert.summary)
        except A2AClientError as exc:
            logger.error("Failed to dispatch threat.alert to ResponsePlannerAgent: %s", exc)
        finally:
            self._alert_in_flight = False

        return result

    async def handle_message(self, task: A2ATask, message: A2AMessage) -> TaskOutcome:
        """Allow on-demand A2A inspection by passing a TelemetrySnapshot DataPart."""
        try:
            snap = message.extract_payload(TelemetrySnapshot)
            result = await self.analyze_snapshot(snap)
        except (ValueError, ValidationError) as exc:
            return TaskOutcome(
                state=TaskState.REJECTED,
                message=A2AMessage(
                    role=MessageRole.AGENT,
                    parts=[TextPart(text=f"Invalid TelemetrySnapshot payload: {exc}")],
                ),
                metadata={"error": "invalid_telemetry_snapshot"},
            )

        reply = A2AMessage(
            role=MessageRole.AGENT,
            parts=[
                TextPart(
                    text=(
                        f"Analyzed telemetry: attack_type={result.attack_type} "
                        f"severity={result.severity} score={result.anomaly_score:.4f}"
                    )
                ),
                DataPart(data=result.model_dump(mode="json")),
            ],
        )
        return TaskOutcome(
            state=TaskState.COMPLETED,
            message=reply,
            metadata={"attack_type": result.attack_type, "is_anomaly": result.is_anomaly},
        )


def create_analyzer_agent(
    *,
    settings: AppSettings | None = None,
    detector: LocalDDoSDetector | None = None,
    planner_client: A2AClient | None = None,
    host: str | None = None,
    port: int | None = None,
    clock: Callable[[], float] = time.monotonic,
) -> AnalyzerAgent:
    """Factory helper matching src/aishield/runtime.py's dynamic hook."""
    return AnalyzerAgent(
        settings=settings,
        detector=detector,
        planner_client=planner_client,
        host=host,
        port=port,
        clock=clock,
    )


async def _run_standalone(
    agent: AnalyzerAgent,
    telemetry_url: str | None,
    poll_interval: float,
) -> None:
    config = uvicorn.Config(app=agent.app, host=agent.host, port=agent.port, log_level="warning")
    server = uvicorn.Server(config)
    srv_task = asyncio.create_task(server.serve())
    try:
        async with httpx.AsyncClient(timeout=2.0) as http_cli:
            while not server.should_exit and not srv_task.done():
                await asyncio.sleep(poll_interval)
                if telemetry_url is None:
                    continue
                try:
                    resp = await http_cli.get(telemetry_url)
                    if resp.status_code == 200:
                        await agent.analyze_snapshot(resp.json())
                except (httpx.HTTPError, ValueError) as exc:
                    logger.debug("Telemetry poll skipped: %s", exc)
    finally:
        server.should_exit = True
        await asyncio.gather(srv_task, return_exceptions=True)
        await agent.aclose()


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint to run AnalyzerAgent over Uvicorn."""
    settings = load_settings()
    parser = argparse.ArgumentParser(description="Run AIShield AnalyzerAgent (A2A 1.0)")
    parser.add_argument("--host", default=settings.control_plane.bind_host)
    parser.add_argument("--port", type=int, default=settings.control_plane.analyzer_port)
    parser.add_argument(
        "--planner-url",
        default=(
            f"http://{settings.control_plane.bind_host}:"
            f"{settings.control_plane.planner_port}"
        ),
    )
    parser.add_argument(
        "--telemetry-url",
        default=(
            f"http://{settings.lab_network.victim_ip}:"
            f"{settings.lab_network.victim_http_port}/internal/telemetry"
        ),
    )
    args = parser.parse_args(argv)

    agent = create_analyzer_agent(
        settings=settings,
        planner_client=A2AClient(args.planner_url),
        host=args.host,
        port=args.port,
    )
    try:
        asyncio.run(
            _run_standalone(
                agent,
                args.telemetry_url,
                settings.telemetry.poll_interval_seconds,
            )
        )
    except KeyboardInterrupt:
        logger.info("AnalyzerAgent stopped by operator")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
