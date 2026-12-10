# Live Demo Runbook (5-Beat Closed-Loop Presentation)

This runbook outlines the 5-minute live demonstration flow for presenting **AIShield DDoS** in WSL2 Ubuntu.

## Pre-Flight Checklist
1. Start the isolated Linux lab: `make lab-up`
2. Verify baseline connectivity: `sudo ip netns exec ns-client ping -c 2 10.200.0.10`
3. Start the Tier 3 privileged helper, Tier 2 MCP v2 server, 3 A2A 1.0 agents, Target Service, Legitimate Client probe, and SOC Dashboard (`http://localhost:8000`).

---

## The 5 Demo Beats

### Beat 1 — Clean Baseline Verification
- Show `http://localhost:8000`: `ns-client` (`10.200.0.20`) steady `HTTP 200 OK` (< 10 ms), flat RPS chart, `IsolationForest` status `NORMAL`.
- Show live terminal: `sudo ip netns exec ns-victim iptables-nft -L AISHIELD_DDOS -v -n` is empty (only exemption rule if preloaded).

### Beat 2 — Real Single-IP HTTP Flood & Autonomous `block_ip`
- Launch real HTTP Flood from `ns-attacker` (`10.200.0.50`).
- Observe:
  - Traffic chart spikes; `ns-client` latency climbs.
  - `AnalyzerAgent` detects anomaly + emits Baseline Deviation Indicators (`http_rps`, `top_ip_share`) → sends A2A 1.0 `message/send` to `ResponsePlannerAgent`.
  - `ResponsePlannerAgent` selects `block_ip(10.200.0.50)` → `PolicyApprovalAgent` verifies 5-category whitelist → calls MCP v2 `block_ip` → Helper injects `iptables-nft` DROP rule.
  - Live `iptables-nft -L AISHIELD_DDOS -v -n -x` drop counters increment every second; `ns-client` recovers immediately to `200 OK`.

### Beat 3 — Distributed Multi-IP Flood & HITL `rate_limit_port`
- Launch distributed flood from `10.200.0.50–54`.
- Observe `ResponsePlannerAgent` selecting per-source `hashlimit` (`rate_limit_port` on `8080/tcp`) and `PolicyApprovalAgent` pausing the A2A Task in `TASK_STATE_INPUT_REQUIRED`.
- Click **Approve** on the SOC Dashboard → verify attacker IPs are throttled while `ns-client` (`10.200.0.20`, exempted) maintains healthy response times.

### Beat 4 — Anti-Self-DoS Policy Gate Stress Test
- Trigger a simulated/spoofed alert targeting protected gateway `10.200.0.1`.
- Observe `PolicyApprovalAgent` transitioning the A2A Task to `TASK_STATE_REJECTED` (`Whitelist Violation: protected_sources`) with zero mutation to `iptables-nft`.

### Beat 5 — Clean Teardown & Audit Trail
- Inspect the A2A JSON-RPC Task history and SHA-256 execution receipts.
- Run `make lab-down` to prove zero leftover namespaces or host firewall modifications.
