#!/usr/bin/env bash
# Start the complete privilege-separated live WSL2 lab:
#   - Isolated namespaces (setup_lab.sh)
#   - Tier-3 privileged firewall helper daemon (CAP_NET_ADMIN over Unix socket)
#   - Target HTTP (:8080) + UDP (:9090) cloud service inside ns-victim
#   - Legitimate client health probe inside ns-client
#   - Unprivileged control plane (MCP v2 + A2A 1.0 agents + optional ML/Dashboard)
# Usage: sudo bash scripts/start_live_lab.sh

set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
    echo "[ERROR] Run with sudo so scripts/setup_lab.sh and Tier-3 helper can manage namespaces." >&2
    exit 1
fi

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PYTHON_BIN="${REPO_ROOT}/.venv/bin/python"
UNPRIV_USER="${SUDO_USER:-$(logname 2>/dev/null || id -un)}"
UNPRIV_GID="$(id -g "${UNPRIV_USER}")"

PIDS=()
cleanup() {
    echo ""
    echo "[INFO] Shutting down live lab processes..."
    for pid in "${PIDS[@]}"; do
        kill "${pid}" 2>/dev/null || true
    done
    bash "${REPO_ROOT}/scripts/teardown_lab.sh" || true
}
trap cleanup EXIT INT TERM

# 1. Provision isolated network namespaces
bash "${REPO_ROOT}/scripts/setup_lab.sh"

# 2. Start Tier-3 Privileged Firewall Helper (narrow CAP_NET_ADMIN Unix socket)
"${PYTHON_BIN}" -m aishield.firewall.helper_daemon --mode live --gid "${UNPRIV_GID}" &
PIDS+=($!)
sleep 0.6

# 3. Start Cloud Target Service inside ns-victim (10.200.0.10:8080 HTTP + :9090 UDP)
ip netns exec ns-victim "${PYTHON_BIN}" -m aishield.telemetry.target_server \
    --host 10.200.0.10 --interface veth-victim &
PIDS+=($!)
sleep 0.8

# 4. Start Legitimate Client Probe inside ns-client (10.200.0.20)
ip netns exec ns-client "${PYTHON_BIN}" "${REPO_ROOT}/scripts/run_legit_client.py" \
    --target-url http://10.200.0.10:8080 --client-ip 10.200.0.20 --interval 0.5 \
    >/tmp/aishield_client.log 2>&1 &
PIDS+=($!)

echo "[OK] Tier-3 Helper, ns-victim Target Service, and ns-client Probe are running."
echo "[INFO] Launching Unprivileged Control Plane as user '${UNPRIV_USER}'..."

# 5. Drop privileges to run Tier-1 + Tier-2 (MCP v2 + A2A 1.0 Agents + Dashboard)
sudo -u "${UNPRIV_USER}" env \
    AISHIELD_MCP_AUTH_TOKEN="${AISHIELD_MCP_AUTH_TOKEN:-$(openssl rand -hex 16)}" \
    AISHIELD_ADMIN_TOKEN="${AISHIELD_ADMIN_TOKEN:-$(openssl rand -hex 16)}" \
    "${PYTHON_BIN}" -m aishield.runtime --mode live
