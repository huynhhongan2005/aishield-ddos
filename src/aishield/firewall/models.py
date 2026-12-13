"""Strongly-typed firewall models and strict input validators (zero shell interpolation)."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from datetime import UTC, datetime
from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator

RATE_PATTERN = re.compile(r"^[1-9]\d{0,5}/(sec|min|hour)$")


def utc_iso_now() -> str:
    """Return current UTC timestamp formatted as ISO-8601."""
    return datetime.now(UTC).isoformat()


def compute_receipt_sha256(payload: dict[str, Any]) -> str:
    """Compute a deterministic 64-char SHA-256 receipt digest for audit trails."""
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def validate_ipv4_address(value: str) -> str:
    """Validate and normalize a strict IPv4 address."""
    try:
        return str(ipaddress.IPv4Address(value.strip()))
    except ValueError as exc:
        raise ValueError(f"Invalid IPv4 address: {value!r}") from exc


def validate_rate_spec(value: str) -> str:
    """Validate iptables rate string such as '25/sec' or '120/min'."""
    cleaned = value.strip()
    if not RATE_PATTERN.match(cleaned):
        raise ValueError(f"Invalid rate specification {value!r}; expected e.g. '25/sec'")
    return cleaned


class BlockIPRequest(BaseModel):
    ip_address: str
    protocol: Literal["all", "tcp", "udp"] = "all"
    ttl_seconds: int = Field(default=300, ge=10, le=86400)
    reason: str = Field(default="Autonomous DDoS mitigation", max_length=200)

    @field_validator("ip_address")
    @classmethod
    def _check_ip(cls, value: str) -> str:
        return validate_ipv4_address(value)


class UnblockIPRequest(BaseModel):
    ip_address: str

    @field_validator("ip_address")
    @classmethod
    def _check_ip(cls, value: str) -> str:
        return validate_ipv4_address(value)


class RateLimitPortRequest(BaseModel):
    port: int = Field(ge=1, le=65535)
    protocol: Literal["tcp", "udp"] = "tcp"
    rate: str = "25/sec"
    burst: int = Field(default=40, ge=1, le=10000)
    exempt_ips: list[str] = Field(default_factory=list)
    reason: str = Field(default="Per-source flood rate limiting", max_length=200)

    @field_validator("rate")
    @classmethod
    def _check_rate(cls, value: str) -> str:
        return validate_rate_spec(value)

    @field_validator("exempt_ips")
    @classmethod
    def _check_exempt_ips(cls, values: list[str]) -> list[str]:
        return [validate_ipv4_address(ip) for ip in values]


class RemoveRateLimitRequest(BaseModel):
    port: int = Field(ge=1, le=65535)
    protocol: Literal["tcp", "udp"] = "tcp"


class ActiveRule(BaseModel):
    """Canonical representation of an active AIShield-owned firewall rule."""

    rule_id: str
    action: Literal["DROP_IP", "RATE_LIMIT_PORT"]
    target: str
    protocol: str
    port: int | None = None
    rate: str | None = None
    burst: int | None = None
    created_at: float
    expires_at: float | None = None
    ttl_remaining_seconds: int | None = None
    packets_dropped: int = 0
    bytes_dropped: int = 0
    packets: int = 0
    bytes: int = 0
    reason: str = ""
    comment: str = ""
    mode: Literal["LIVE_IPTABLES_NFT", "DRY_RUN"] = "LIVE_IPTABLES_NFT"


class FirewallResult(BaseModel):
    """Standardized response returned by adapters and the Tier 3 firewall helper."""

    status: Literal["SUCCESS", "NOOP", "NOT_FOUND", "ERROR"]
    action: str
    rule_id: str | None = None
    message: str = ""
    mode: Literal["LIVE_IPTABLES_NFT", "DRY_RUN"] = "LIVE_IPTABLES_NFT"
    applied_at: str = Field(default_factory=utc_iso_now)
    receipt_sha256: str = ""
    rules: list[ActiveRule] = Field(default_factory=list)
    details: dict[str, Any] = Field(default_factory=dict)


class HelperRequest(BaseModel):
    """Strict allowlist RPC envelope accepted by aishield-fw-helper over Unix socket."""

    operation: Literal[
        "block_ip",
        "unblock_ip",
        "rate_limit_port",
        "remove_rate_limit",
        "get_firewall_rules",
        "prune_expired",
        "admin_flush_chain",
    ]
    payload: dict[str, Any] = Field(default_factory=dict)
