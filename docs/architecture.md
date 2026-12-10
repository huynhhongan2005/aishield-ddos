# Technical Architecture Specification — AIShield DDoS (v2.0)

This document specifies the design, protocols, security boundaries, and failure modes of **AIShield DDoS**.

## 1. Design Goals & Non-Goals

### Goals
- Demonstrate real kernel-level DDoS packet filtering (`iptables-nft`) driven by autonomous AI agents without granting root access to AI or web components.
- Implement protocol-accurate **MCP SDK v2 (`MCPServer`)** over Streamable HTTP and **A2A 1.0** over HTTP/JSON-RPC 2.0 with AgentCard discovery and stateful Task lifecycle.
- Maintain scientific honesty in ML reporting: separate unsupervised anomaly scoring (`IsolationForest`), frozen-baseline Z-score deviation indicators, and rule-based attack classification.
- Visually prove legitimate client (`ns-client`) recovery alongside live kernel `iptables-nft` drop counters.

### Non-Goals
- Replacing commercial edge DDoS scrubbing appliances (Cloudflare Magic Transit / AWS Shield Advanced) in production internet-scale deployments.
- Running packet capture or `iptables` mutations directly on the host Windows/WSL2 external interface.

---

## 2. Lab Network Topology & Isolation Boundaries

| Entity | Namespace | IP Address | Role |
| :--- | :--- | :--- | :--- |
| Cloud Bridge / Gateway | Host WSL2 (`br-cloud`) | `10.200.0.1/24` | Protected management gateway (`ip_forward=0`, no default route out of lab). |
| Cloud Target Service | `ns-victim` | `10.200.0.10/24` | Runs HTTP (`:8080`), UDP (`:9090`), and dedicated `iptables-nft` chain `AISHIELD_DDOS`. |
| Legitimate Client | `ns-client` | `10.200.0.20/24` | Continuous HTTP/UDP health probe measuring status codes and latency. |
| Attacker Cluster | `ns-attacker` | `10.200.0.50–54/24` | Generates real single-IP and multi-IP HTTP & UDP floods. |

> **Isolation Note:** Because `br-cloud` resides in the host WSL2 network namespace, `setup_lab.sh` explicitly disables forwarding for the lab bridge and never installs external default routes inside namespaces, ensuring lab flood traffic cannot escape to external networks.

---

## 3. Protocol Specifications

### 3.1. A2A 1.0 Multi-Agent Plane
Each agent runs an independent HTTP server bound to `127.0.0.1`:
- `AnalyzerAgent` → `http://127.0.0.1:9101`
- `ResponsePlannerAgent` → `http://127.0.0.1:9102`
- `PolicyApprovalAgent` → `http://127.0.0.1:9103`

Every agent implements:
- `GET /.well-known/agent-card.json` — Returns A2A 1.0 `AgentCard` (`name`, `version`, `supportedInterfaces` with `protocolBinding: "JSONRPC"`, `protocolVersion: "1.0"`, `capabilities`, `skills`).
- `POST /a2a/jsonrpc` (header `A2A-Version: 1.0`) — Supports `message/send` and `tasks/get`.
- **Task States:** `TASK_STATE_SUBMITTED` → `TASK_STATE_WORKING` → `TASK_STATE_INPUT_REQUIRED` (HITL approval pause) → `TASK_STATE_COMPLETED` / `TASK_STATE_REJECTED`.

### 3.2. MCP Python SDK v2 Server
- Uses `from mcp.server import MCPServer` (`mcp>=2.0`) over **Streamable HTTP** (`http://127.0.0.1:8100/mcp`).
- Authenticated with Bearer token (`AISHIELD_MCP_AUTH_TOKEN`).
- Exposed agent-callable tools:
  1. `block_ip(ip_address, protocol, ttl_seconds, reason)`
  2. `unblock_ip(ip_address)`
  3. `rate_limit_port(port, protocol, rate, burst, reason)`
  4. `remove_rate_limit(port, protocol)`
  5. `get_firewall_rules()`
- Administrative `flush_chain` is intentionally **excluded** from MCP agent tools.

### 3.3. Tier 3 Privileged Firewall Helper (`aishield-fw-helper`)
- Communicates exclusively over Unix domain socket (`/run/aishield/fw-helper.sock`).
- Fixed JSON allowlist, strict `ipaddress.IPv4Address` & port validation, `shell=False` subprocess execution of `/usr/sbin/iptables-nft`.
- Every rule embeds `-m comment --comment "aishield:<rule_id>"`, ensuring deterministic deletion without relying on volatile rule line numbers.
- Maintains a persistent rule/TTL state store (`runtime_state/firewall_rules.json`) protected by a mutex/file lock.

---

## 4. Three-Stage Local ML Pipeline

1. **Stage 1 — Feature Extraction (1s sliding window):**
   - `http_rps`, `udp_pps`, `bytes_per_sec`, normalized Shannon entropy `src_ip_entropy_norm` ($\in [0, 1]$), `top_ip_share`, and zero-safe `burst_ratio`.
   - Accompanying source breakdown: `top_sources: [{ip, packets, share}]` plus network interface & kernel drop counters.
2. **Stage 2 — Unsupervised Anomaly Scoring (`IsolationForest`):**
   - `StandardScaler` + `IsolationForest` produces `anomaly_score` (`decision_function`) and mapped `severity` (`NORMAL`, `LOW`, `MEDIUM`, `HIGH`, `CRITICAL`).
   - Baseline statistics ($\mu_i, \sigma_i$) are frozen on clean traffic (never updated during attacks) to emit **Baseline Deviation Indicators** ($Z_i = (x_i - \mu_i) / \sigma_i$).
3. **Stage 3 — Attack Classification Layer:**
   - Dedicated rule/metric classifier maps confirmed anomalies + protocol/source concentration metrics to `HTTP_FLOOD`, `UDP_FLOOD`, or `DISTRIBUTED_FLOOD`.
