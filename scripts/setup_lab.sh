#!/usr/bin/env bash
# Provision isolated Linux Network Namespaces lab for AIShield DDoS.
# Topology (10.200.0.0/24 on bridge br-cloud, ip_forward disabled for strict isolation):
#   - br-cloud (host): 10.200.0.1/24 (Management Gateway - whitelisted)
#   - ns-victim:       10.200.0.10/24 (Protected Cloud Service + iptables-nft AISHIELD_DDOS)
#   - ns-client:       10.200.0.20/24 (Legitimate HTTP/UDP User)
#   - ns-attacker:     10.200.0.50..54/24 (Single-IP & Distributed Flood Generator)

set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
    echo "[ERROR] setup_lab.sh must be run with sudo / root privileges." >&2
    exit 1
fi

BRIDGE="br-cloud"
GW_CIDR="10.200.0.1/24"
IPTABLES_BIN="/usr/sbin/iptables-nft"
CHAIN="AISHIELD_DDOS"

if [[ ! -x "${IPTABLES_BIN}" ]]; then
    IPTABLES_BIN="$(command -v iptables-nft || command -v iptables)"
fi

echo "[INFO] Cleaning any previous lab state..."
bash "$(dirname "${BASH_SOURCE[0]}")/teardown_lab.sh" >/dev/null 2>&1 || true

echo "[INFO] Creating isolated Linux bridge ${BRIDGE} (${GW_CIDR})..."
ip link add name "${BRIDGE}" type bridge
ip addr add "${GW_CIDR}" dev "${BRIDGE}"
ip link set dev "${BRIDGE}" up

# Explicitly disable IPv4 L3 forwarding on br-cloud so lab traffic never routes externally
sysctl -w "net.ipv4.conf.${BRIDGE}.forwarding=0" >/dev/null 2>&1 || true

# Allow strictly intra-bridge L2 switching (-i br-cloud -o br-cloud) when host FORWARD policy is DROP
# (e.g., when Docker sets bridge-nf-call-iptables=1 and FORWARD policy DROP).
# Never permits traffic between br-cloud and external host interfaces.
if ! "${IPTABLES_BIN}" -C FORWARD -i "${BRIDGE}" -o "${BRIDGE}" \
    -m comment --comment "aishield:lab-bridge" -j ACCEPT 2>/dev/null; then
    "${IPTABLES_BIN}" -I FORWARD 1 -i "${BRIDGE}" -o "${BRIDGE}" \
        -m comment --comment "aishield:lab-bridge" -j ACCEPT
fi

create_ns_node() {
    local ns="$1"
    local veth_host="$2"
    local veth_ns="$3"
    local ip_cidr="$4"

    ip netns add "${ns}"
    ip link add "${veth_host}" type veth peer name "${veth_ns}"
    ip link set "${veth_host}" master "${BRIDGE}"
    ip link set "${veth_host}" up

    ip link set "${veth_ns}" netns "${ns}"
    ip netns exec "${ns}" ip link set lo up
    ip netns exec "${ns}" ip addr add "${ip_cidr}" dev "${veth_ns}"
    ip netns exec "${ns}" ip link set "${veth_ns}" up
    # No default route added: namespaces can only communicate inside 10.200.0.0/24
}

echo "[INFO] Creating namespaces: ns-victim, ns-client, ns-attacker..."
create_ns_node "ns-victim"   "veth-victim-h"   "veth-victim"   "10.200.0.10/24"
create_ns_node "ns-client"   "veth-client-h"   "veth-client"   "10.200.0.20/24"
create_ns_node "ns-attacker" "veth-atk-h"      "veth-atk"      "10.200.0.50/24"

# Add secondary attacker IPs for distributed flood testing
for octet in 51 52 53 54; do
    ip netns exec ns-attacker ip addr add "10.200.0.${octet}/24" dev veth-atk
done

echo "[INFO] Initializing dedicated ${IPTABLES_BIN} chain '${CHAIN}' inside ns-victim..."
ip netns exec ns-victim "${IPTABLES_BIN}" -N "${CHAIN}" 2>/dev/null || true
ip netns exec ns-victim "${IPTABLES_BIN}" -F "${CHAIN}"
if ! ip netns exec ns-victim "${IPTABLES_BIN}" -C INPUT -j "${CHAIN}" 2>/dev/null; then
    ip netns exec ns-victim "${IPTABLES_BIN}" -I INPUT 1 -j "${CHAIN}"
fi

echo "[INFO] Verifying intra-lab connectivity..."
ip netns exec ns-client ping -c 1 -W 1 10.200.0.10 >/dev/null
ip netns exec ns-attacker ping -c 1 -W 1 10.200.0.10 >/dev/null
ip netns exec ns-attacker ping -I 10.200.0.54 -c 1 -W 1 10.200.0.10 >/dev/null
ping -c 1 -W 1 10.200.0.10 >/dev/null

echo "[OK] Isolated lab ready:"
echo "     Bridge:      ${BRIDGE} (10.200.0.1/24)"
echo "     ns-victim:   10.200.0.10/24 (iface: veth-victim, chain: ${CHAIN})"
echo "     ns-client:   10.200.0.20/24 (iface: veth-client)"
echo "     ns-attacker: 10.200.0.50..54/24 (iface: veth-atk)"
