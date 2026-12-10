"""Typed configuration loaders for AIShield DDoS."""

from __future__ import annotations

import secrets
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, Field
from pydantic_settings import BaseSettings, SettingsConfigDict

PROJECT_ROOT = Path(__file__).resolve().parents[2]


class LabNetworkConfig(BaseModel):
    bridge_name: str = "br-cloud"
    subnet_cidr: str = "10.200.0.0/24"
    gateway_ip: str = "10.200.0.1"
    victim_ns: str = "ns-victim"
    victim_ip: str = "10.200.0.10"
    victim_http_port: int = 8080
    victim_udp_port: int = 9090
    client_ns: str = "ns-client"
    client_ip: str = "10.200.0.20"
    attacker_ns: str = "ns-attacker"
    attacker_ips: list[str] = Field(
        default_factory=lambda: [
            "10.200.0.50",
            "10.200.0.51",
            "10.200.0.52",
            "10.200.0.53",
            "10.200.0.54",
        ]
    )


class ControlPlaneConfig(BaseModel):
    bind_host: str = "127.0.0.1"
    dashboard_port: int = 8000
    mcp_port: int = 8100
    analyzer_port: int = 9101
    planner_port: int = 9102
    approval_port: int = 9103
    helper_socket: str = "/run/aishield/fw-helper.sock"


class TelemetryConfig(BaseModel):
    window_seconds: float = 1.0
    sub_window_ms: int = 100
    top_sources_limit: int = 10
    poll_interval_seconds: float = 1.0


class MLConfig(BaseModel):
    model_path: str = "models/ddos_iforest.joblib"
    baseline_stats_path: str = "models/baseline_stats.json"
    eval_metrics_path: str = "models/eval_metrics.json"
    anomaly_score_threshold: float = -0.05
    sustained_windows_required: int = 2
    alert_cooldown_seconds: float = 15.0
    freeze_baseline_during_attack: bool = True


class FirewallConfig(BaseModel):
    binary: str = "/usr/sbin/iptables-nft"
    chain_name: str = "AISHIELD_DDOS"
    comment_prefix: str = "aishield:"
    default_block_ttl_seconds: int = 300
    state_store_path: str = "runtime_state/firewall_rules.json"


class WhitelistConfig(BaseModel):
    """5-category action-aware safety whitelist."""

    protected_sources: list[str] = Field(default_factory=list)
    protected_destinations: list[str] = Field(default_factory=list)
    management_cidrs: list[str] = Field(default_factory=list)
    legitimate_client_exemptions: list[str] = Field(default_factory=list)
    protected_service_ports: list[int] = Field(default_factory=list)


class PolicyRule(BaseModel):
    id: str
    name: str
    attack_type: str
    action: str
    protocol: str = "tcp"
    min_top_ip_share: float | None = None
    min_sustained_windows: int | None = None
    ttl_seconds: int | None = None
    port: int | None = None
    rate: str | None = None
    burst: int | None = None
    hashlimit_mode: str | None = None
    requires_hitl: bool = False


class PolicyDefaults(BaseModel):
    hitl_require_approval_for_rate_limit: bool = True
    hitl_require_approval_for_block_ip: bool = False
    min_sustained_windows: int = 2
    udp_auto_block_enabled: bool = False


class PoliciesConfig(BaseModel):
    defaults: PolicyDefaults = Field(default_factory=PolicyDefaults)
    policies: list[PolicyRule] = Field(default_factory=list)


class AppSettings(BaseSettings):
    """Runtime settings combining YAML defaults with AISHIELD_* environment overrides."""

    model_config = SettingsConfigDict(
        env_prefix="AISHIELD_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    firewall_mode: str = "live"
    mcp_auth_token: str = Field(default_factory=lambda: secrets.token_urlsafe(32))
    admin_token: str = Field(default_factory=lambda: secrets.token_urlsafe(32))
    log_level: str = "INFO"

    lab_network: LabNetworkConfig = Field(default_factory=LabNetworkConfig)
    control_plane: ControlPlaneConfig = Field(default_factory=ControlPlaneConfig)
    telemetry: TelemetryConfig = Field(default_factory=TelemetryConfig)
    ml: MLConfig = Field(default_factory=MLConfig)
    firewall: FirewallConfig = Field(default_factory=FirewallConfig)


def _load_yaml(path: Path) -> dict[str, Any]:
    if not path.exists():
        return {}
    with path.open("r", encoding="utf-8") as fh:
        data = yaml.safe_load(fh)
    return data if isinstance(data, dict) else {}


def load_settings(config_dir: Path | None = None) -> AppSettings:
    """Load AppSettings from config/settings.yaml with env overrides."""
    base = config_dir or (PROJECT_ROOT / "config")
    raw = _load_yaml(base / "settings.yaml")
    kwargs: dict[str, Any] = {}
    for section in ("lab_network", "control_plane", "telemetry", "ml", "firewall"):
        if section in raw:
            kwargs[section] = raw[section]
    if "system" in raw and "log_level" in raw["system"]:
        kwargs["log_level"] = raw["system"]["log_level"]
    return AppSettings(**kwargs)


def load_whitelist(config_dir: Path | None = None) -> WhitelistConfig:
    """Load the 5-category action-aware safety whitelist."""
    base = config_dir or (PROJECT_ROOT / "config")
    raw = _load_yaml(base / "whitelist.yaml")
    return WhitelistConfig(**raw)


def load_policies(config_dir: Path | None = None) -> PoliciesConfig:
    """Load declarative mitigation and HITL approval policies."""
    base = config_dir or (PROJECT_ROOT / "config")
    raw = _load_yaml(base / "policies.yaml")
    return PoliciesConfig(**raw)
