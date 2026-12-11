#!/usr/bin/env bash
# Cleanly tear down the isolated Linux Network Namespaces lab for AIShield DDoS.

set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
    echo "[ERROR] teardown_lab.sh must be run with sudo / root privileges." >&2
    exit 1
fi

BRIDGE="br-cloud"
IPTABLES_BIN="/usr/sbin/iptables-nft"
if [[ ! -x "${IPTABLES_BIN}" ]]; then
    IPTABLES_BIN="$(command -v iptables-nft || command -v iptables)"
fi

# Remove strictly scoped intra-bridge host FORWARD rule(s) if present
while "${IPTABLES_BIN}" -C FORWARD -i "${BRIDGE}" -o "${BRIDGE}" \
    -m comment --comment "aishield:lab-bridge" -j ACCEPT 2>/dev/null; do
    "${IPTABLES_BIN}" -D FORWARD -i "${BRIDGE}" -o "${BRIDGE}" \
        -m comment --comment "aishield:lab-bridge" -j ACCEPT || break
done

for ns in ns-victim ns-client ns-attacker; do
    if ip netns list | grep -qw "${ns}"; then
        ip netns delete "${ns}" || true
    fi
done

for veth in veth-victim-h veth-client-h veth-atk-h; do
    if ip link show "${veth}" >/dev/null 2>&1; then
        ip link delete "${veth}" || true
    fi
done

if ip link show "${BRIDGE}" >/dev/null 2>&1; then
    ip link set dev "${BRIDGE}" down || true
    ip link delete "${BRIDGE}" type bridge || true
fi

rm -rf /run/aishield

echo "[OK] Lab namespaces, bridge '${BRIDGE}', and runtime socket cleaned."
