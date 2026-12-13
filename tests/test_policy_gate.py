"""Unit and integration tests for Track A's 5-category PolicyGate."""

from __future__ import annotations

import pytest

from aishield.a2a import MitigationProposalPayload
from aishield.agents.approval_agent import resolve_policy_gate
from aishield.config import load_policies, load_whitelist
from aishield.firewall import PolicyGate


@pytest.mark.parametrize(
    ("target_ip", "expected_category"),
    [
        ("10.200.0.1", "protected_sources"),
        ("127.0.0.1", "protected_sources"),
        ("169.254.169.254", "protected_sources"),
        ("10.200.0.10", "protected_destinations"),
        ("10.200.0.20", "legitimate_client_exemptions"),
        ("169.254.10.5", "management_cidrs"),
    ],
)
def test_policy_gate_rejects_all_protected_ip_categories(
    target_ip: str, expected_category: str
) -> None:
    gate = PolicyGate(whitelist=load_whitelist(), policies=load_policies())
    proposal = MitigationProposalPayload(
        alert_id="a-wl",
        policy_id="POL-001",
        action="block_ip",
        attack_type="HTTP_FLOOD",
        protocol="tcp",
        target_ip=target_ip,
        sustained_windows=3,
    )
    decision = gate.evaluate(proposal)
    assert decision.allowed is False
    assert decision.requires_hitl is False
    assert decision.violated_category == expected_category


def test_policy_gate_permits_public_or_lab_attacker_ip() -> None:
    gate = PolicyGate()
    proposal = MitigationProposalPayload(
        alert_id="a-ok",
        policy_id="POL-001",
        action="block_ip",
        attack_type="HTTP_FLOOD",
        protocol="tcp",
        target_ip="10.200.0.50",
        sustained_windows=2,
    )
    decision = gate.evaluate(proposal)
    assert decision.allowed is True
    assert decision.requires_hitl is False
    assert decision.violated_category is None


def test_policy_gate_udp_anti_spoofing_guardrails() -> None:
    gate = PolicyGate()

    # Single-window UDP block_ip is rejected to mitigate UDP IP spoofing risk
    single_win = MitigationProposalPayload(
        alert_id="a-udp-1",
        policy_id="POL-004",
        action="block_ip",
        attack_type="UDP_FLOOD",
        protocol="udp",
        target_ip="10.200.0.50",
        sustained_windows=1,
    )
    dec1 = gate.evaluate(single_win)
    assert dec1.allowed is False
    assert dec1.violated_category == "udp_anti_spoof"

    # Sustained single-source UDP block_ip is permitted but requires HITL
    # when udp_auto_block_enabled is false.
    sustained = MitigationProposalPayload(
        alert_id="a-udp-4",
        policy_id="POL-004",
        action="block_ip",
        attack_type="UDP_FLOOD",
        protocol="udp",
        target_ip="10.200.0.50",
        sustained_windows=4,
    )
    dec2 = gate.evaluate(sustained)
    assert dec2.allowed is True
    assert dec2.requires_hitl is True


def test_policy_gate_protects_service_ports_from_global_rate_limit() -> None:
    gate = PolicyGate()

    bad = MitigationProposalPayload(
        alert_id="a-rl-bad",
        policy_id="POL-002",
        action="rate_limit_port",
        attack_type="DISTRIBUTED_FLOOD",
        protocol="tcp",
        port=8080,
        rate="25/sec",
        burst=40,
        hashlimit_mode="global",
    )
    dec_bad = gate.evaluate(bad)
    assert dec_bad.allowed is False
    assert dec_bad.violated_category == "protected_service_ports"

    good = MitigationProposalPayload(
        alert_id="a-rl-good",
        policy_id="POL-002",
        action="rate_limit_port",
        attack_type="DISTRIBUTED_FLOOD",
        protocol="tcp",
        port=8080,
        rate="25/sec",
        burst=40,
        hashlimit_mode="srcip",
    )
    dec_good = gate.evaluate(good)
    assert dec_good.allowed is True
    assert dec_good.requires_hitl is True


def test_resolve_policy_gate_returns_track_a_policy_gate() -> None:
    resolved = resolve_policy_gate()
    assert isinstance(resolved, PolicyGate)
