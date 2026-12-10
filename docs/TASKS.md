# Task Division & Interface Contracts

This document splits **AIShield DDoS** into **3 independent technical tracks** with clear file boundaries and shared interface contracts so contributors can develop in parallel and merge cleanly via Pull Requests.

---

## Track Overview

| Track | Scope | Owned Directories / Files |
| :---: | :--- | :--- |
| **Track A** | Linux Network Lab, Tier-3 Kernel Firewall Helper & Tier-2 MCP SDK v2 Server | `scripts/setup_lab.sh`, `scripts/teardown_lab.sh`, `scripts/start_live_lab.sh`, `src/aishield/firewall/**`, `src/aishield/mcp_server/**`, `tests/test_firewall_*.py`, `tests/test_mcp_server.py` |
| **Track B** | Cloud Target Service, Split Telemetry, Attack Generators & Local ML Engine | `src/aishield/telemetry/**`, `src/aishield/ml/**`, `scripts/run_legit_client.py`, `scripts/launch_attack.py`, `scripts/train_ml_model.py`, `tests/test_telemetry.py`, `tests/test_ml_pipeline.py` |
| **Track C** | A2A 1.0 Multi-Agent Plane, 5-Category Policy Gate, HITL & Dark SOC Dashboard | `src/aishield/a2a/**`, `src/aishield/agents/**`, `src/aishield/web/**`, `src/aishield/runtime.py`, `tests/test_a2a_protocol.py`, `tests/test_policy_gate.py`, `tests/test_e2e_closed_loop.py`, `tests/test_web_dashboard.py` |

---

## Track A — Infrastructure, Kernel Firewall & MCP v2

### PR 1: `feat/p1-network-namespaces-lab`
- [ ] `scripts/setup_lab.sh`: Create isolated bridge `br-cloud` (`10.200.0.1/24`, `ip_forward=0`), namespaces `ns-victim` (`10.200.0.10`), `ns-client` (`10.200.0.20`), `ns-attacker` (`10.200.0.50..54`), intra-bridge host `FORWARD` rule (`-i br-cloud -o br-cloud`), and `iptables-nft` chain `AISHIELD_DDOS` inside `ns-victim`.
- [ ] `scripts/teardown_lab.sh`: Cleanly remove all namespaces, veth links, bridge, and host intra-bridge rule.
- **Done when:** `ns-client` and `ns-attacker` ping `10.200.0.10`, no external default route exists, and teardown leaves zero leftover objects.

### PR 2: `feat/p4-iptables-helper-tier3`
- [ ] `src/aishield/firewall/models.py`: Strict Pydantic input validation (`IPv4Address`, port `1..65535`, rate regex, fixed `HelperRequest` allowlist).
- [ ] `src/aishield/firewall/store.py`: Thread-safe atomic JSON TTL & rule ownership store.
- [ ] `src/aishield/firewall/adapters/base.py`, `dry_run.py`, `iptables_nft.py`: Pinned `/usr/sbin/iptables-nft`, `shell=False`, `-m comment --comment "aishield:<rule_id>"`, deterministic `-S` deletion, per-source `-m hashlimit --hashlimit-mode srcip` + `ACCEPT` exemption for `10.200.0.20`, and `-L -v -n -x` counter parser.
- [ ] `src/aishield/firewall/helper_daemon.py`: Tier-3 Unix socket daemon (`/run/aishield/fw-helper.sock`) + `FirewallHelperClient`.
- [ ] `tests/test_firewall_adapter.py`, `tests/test_firewall_helper.py`.

### PR 3: `feat/p4-mcp-v2-server`
- [ ] `src/aishield/mcp_server/server.py`: Official **MCP Python SDK v2** (`from mcp.server import MCPServer`) over Streamable HTTP (`/mcp`) with constant-time Bearer Auth middleware. Expose **only** `block_ip`, `unblock_ip`, `rate_limit_port`, `remove_rate_limit`, `get_firewall_rules` (exclude `admin_flush_chain` from agent tools).
- [ ] `src/aishield/mcp_server/client.py`: Async `FirewallMCPClient` using `streamable_http_client`.
- [ ] `tests/test_mcp_server.py`.

---

## Track B — Telemetry, Traffic Generators & Local ML Engine

### PR 1: `feat/p2-target-service-telemetry`
- [ ] `src/aishield/telemetry/schemas.py`: `SourceStat`, `NetworkTelemetry` (including `top_sources`), `AppTelemetry`, `ClientProbeReport`, `TelemetrySnapshot`.
- [ ] `src/aishield/telemetry/collector.py`: Thread-safe 1s sliding-window collector with `/proc/net/dev` NIC reader and zero-safe `burst_ratio`.
- [ ] `src/aishield/telemetry/target_server.py`: Async HTTP (`:8080`) + UDP (`:9090`) service inside `ns-victim`, exposing `/api/data`, `/health`, `/internal/telemetry`, and `/internal/client-probe` (excluding `/internal/*` from user RPS).
- [ ] `tests/test_telemetry.py`.

### PR 2: `feat/p2-traffic-attack-scripts`
- [ ] `scripts/run_legit_client.py`: Runs inside `ns-client` (`10.200.0.20`), polls `/api/data`, logs HTTP status + latency (ms), and posts probe telemetry.
- [ ] `scripts/launch_attack.py`: Runs inside `ns-attacker`, supports `--mode http-flood`, `distributed-http` (across `10.200.0.50..54`), `udp-flood`, and `distributed-udp`.

### PR 3: `feat/p3-local-ml-detector`
- [ ] `src/aishield/ml/features.py`: 6-feature vector (`http_rps`, `udp_pps`, `bytes_per_sec`, normalized Shannon entropy `src_ip_entropy_norm`, `top_ip_share`, `burst_ratio`).
- [ ] `src/aishield/ml/classifier.py`: Dedicated Attack Classification Layer (`NORMAL`, `HTTP_FLOOD`, `UDP_FLOOD`, `DISTRIBUTED_FLOOD`).
- [ ] `src/aishield/ml/detector.py`: `IsolationForest` anomaly scoring + discrete `severity` + frozen clean-baseline Z-score **Baseline Deviation Indicators** (never updated during attacks).
- [ ] `src/aishield/ml/trainer.py` & `scripts/train_ml_model.py`: Scenario-split training & held-out evaluation exporting `models/ddos_iforest.joblib`, `models/baseline_stats.json`, `models/eval_metrics.json`.
- [ ] `tests/test_ml_pipeline.py`.

---

## Track C — A2A 1.0 Agents, Policy Gate & Real-Time SOC Dashboard

### PR 1: `feat/p5-a2a-protocol-layer`
- [ ] `src/aishield/a2a/models.py`: Genuine A2A 1.0 models (`AgentCard`, `SupportedInterface`, `AgentSkill`, `A2AMessage`, `A2ATask`, `TaskState`, JSON-RPC 2.0 request/response) + domain payloads (`ThreatAlertPayload`, `MitigationProposalPayload`, `ApprovalOutcomePayload`).
- [ ] `src/aishield/a2a/server.py`: Reusable FastAPI A2A 1.0 server (`GET /.well-known/agent-card.json`, `POST /a2a/jsonrpc` with `message/send`, `tasks/get`, `tasks/list`).
- [ ] `src/aishield/a2a/client.py`: Discovery & JSON-RPC 2.0 `A2AClient` (`A2A-Version: 1.0`).
- [ ] `tests/test_a2a_protocol.py`.

### PR 2: `feat/p5-security-agents-policy-gate`
- [ ] `src/aishield/agents/analyzer_agent.py` (`:9101`): Polls telemetry, runs Local ML detector, enforces sustained-window + cooldown guardrails, sends A2A 1.0 `threat.alert`.
- [ ] `src/aishield/agents/planner_agent.py` (`:9102`): Maps `HTTP_FLOOD` → `block_ip`, `DISTRIBUTED_FLOOD` / `UDP_FLOOD` → `rate_limit_port`, sends A2A 1.0 `response.request`.
- [ ] `src/aishield/agents/approval_agent.py` (`:9103`): Enforces 5-category action-aware `whitelist.yaml`, UDP anti-spoof guardrail, HITL (`TASK_STATE_INPUT_REQUIRED`), and invokes the Track A MCP v2 Client.
- [ ] `tests/test_policy_gate.py`, `tests/test_e2e_closed_loop.py`.

### PR 3: `feat/p6-soc-websocket-dashboard`
- [ ] `src/aishield/web/app.py` + `static/{index.html,styles.css,app.js}`: FastAPI + WebSocket + Chart.js Dark SOC Dashboard bound to `127.0.0.1:8000` with token-protected HITL Approve/Reject, live `iptables-nft` drop counters, client latency recovery chart, and Admin Flush.
- [ ] `src/aishield/runtime.py` & `scripts/start_live_lab.sh`: Full stack launcher.
- [ ] `tests/test_web_dashboard.py`.

---

## Final Integration & Documentation Milestone
After all 3 tracks are merged and verified end-to-end:
- Write the final root `README.md` with measured benchmarks and screenshots.
- Populate `docs/report/sections/*.tex` and build `docs/report/build/main.pdf`.
