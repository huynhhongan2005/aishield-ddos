"""Smoke tests verifying declarative YAML configs and typed Pydantic loaders."""

from __future__ import annotations

from aishield import __version__
from aishield.config import load_policies, load_settings, load_whitelist


def test_package_version() -> None:
    assert __version__ == "0.1.0"


def test_load_settings() -> None:
    settings = load_settings()
    assert settings.lab_network.victim_ip == "10.200.0.10"
    assert settings.lab_network.client_ip == "10.200.0.20"
    assert settings.control_plane.bind_host == "127.0.0.1"
    assert settings.firewall.binary == "/usr/sbin/iptables-nft"
    assert settings.firewall.chain_name == "AISHIELD_DDOS"


def test_load_five_category_whitelist() -> None:
    wl = load_whitelist()
    assert "10.200.0.1" in wl.protected_sources
    assert "10.200.0.10" in wl.protected_destinations
    assert "127.0.0.0/8" in wl.management_cidrs
    assert "10.200.0.20" in wl.legitimate_client_exemptions
    assert 8080 in wl.protected_service_ports
    assert 9090 in wl.protected_service_ports


def test_load_policies_defaults() -> None:
    pol = load_policies()
    assert pol.defaults.hitl_require_approval_for_rate_limit is True
    assert pol.defaults.udp_auto_block_enabled is False
    ids = {rule.id for rule in pol.policies}
    assert {"POL-001", "POL-002", "POL-003", "POL-004"}.issubset(ids)
