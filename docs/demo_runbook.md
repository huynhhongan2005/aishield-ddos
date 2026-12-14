# Live Demo Runbook (5-Beat Closed-Loop Presentation)

This runbook outlines the 5-minute live demonstration flow for presenting **AIShield DDoS** in **WSL2 Ubuntu** (isolated Linux Network Namespaces + Tier-3 `iptables-nft` + MCP v2 + A2A 1.0 + Local ML + Real-Time SOC Dashboard with Light/Dark theme toggle).

---

## Pre-Flight Checklist (WSL2 Ubuntu)

1. **Sync Linux environment & build/verify ML artifacts (inside `~/projects/aishield-ddos`):**
   ```bash
   cd ~/projects/aishield-ddos
   uv sync --python 3.12
   make train   # Optional: only on a fresh setup with no trained model yet
   ```
   > **Note:** `make train` runs `uv run python scripts/train_ml_model.py` using **synthetic** data and will **overwrite** `models/ddos_iforest.joblib`, `models/baseline_stats.json`, and `models/eval_metrics.json`. If you have already trained on real WSL2 lab telemetry (`--train-jsonl` / `--eval-jsonl`), **skip `make train`** to keep your real-lab model (or re-run the Appendix command instead).

2. **WSL Terminal 1 — Start the full privilege-separated live stack:**
   ```bash
   cd ~/projects/aishield-ddos
   sudo AISHIELD_ADMIN_TOKEN="aishield-demo-token" bash scripts/start_live_lab.sh
   ```
   This starts:
   - Isolated namespaces (`setup_lab.sh`: `br-cloud`, `ns-victim`, `ns-client`, `ns-attacker`)
   - Tier-3 Firewall Helper daemon (`helper_daemon` over Unix socket)
   - Target Service in `ns-victim` (`10.200.0.10:8080` HTTP + `:9090` UDP)
   - Legitimate Client Probe in `ns-client` (`10.200.0.20`)
   - Unprivileged Control Plane (`MCP v2`, `AnalyzerAgent`, `ResponsePlannerAgent`, `PolicyApprovalAgent`, SOC Dashboard)

3. **WSL Terminal 2 — Verify baseline connectivity:**
   ```bash
   sudo ip netns exec ns-client ping -c 2 10.200.0.10
   ```

4. **Open the SOC Dashboard in your Windows browser:**
   - Default URL: `http://localhost:8000` (includes a built-in **5-Beat Demo Guide** button and **Dark Mode** toggle in the left sidebar)
   - **If port `8000` is occupied on Windows (e.g. Oracle XE/ORDS):** find the WSL2 IP and open `http://<WSL_IP>:8000`:
     ```bash
     hostname -I
     ```
   - Click **Operator Sign In** (top-right) and enter `aishield-demo-token` to unlock HITL approvals (**Approve**), **Beat 4: Test Whitelist**, and **Admin Flush**.

---

## The 5 Demo Beats

### Beat 1 — Clean Baseline Verification
- On the SOC Dashboard (`http://localhost:8000`):
  - `ns-client` (`10.200.0.20`) shows steady `HTTP 200 OK` (`< 10 ms`), flat RPS chart, `AnalyzerAgent` status `NORMAL`.
- In **WSL Terminal 2**, inspect raw telemetry and confirm the `iptables-nft` chain is clean:
  ```bash
  curl -s http://10.200.0.10:8080/internal/telemetry | python3 -m json.tool
  sudo ip netns exec ns-victim iptables-nft -L AISHIELD_DDOS -v -n
  ```

---

### Beat 2 — Real Single-IP HTTP Flood & Autonomous `block_ip`
- In **WSL Terminal 2**, launch a real single-IP HTTP flood from `ns-attacker` (`10.200.0.50`):
  ```bash
  sudo ip netns exec ns-attacker .venv/bin/python scripts/launch_attack.py \
    --mode http-flood \
    --target-host 10.200.0.10 \
    --http-port 8080 \
    --duration 15 \
    --concurrency 20
  ```
- Observe:
  - Traffic chart spikes; `AnalyzerAgent` detects `HTTP_FLOOD` after 2 consecutive anomalous windows (`sustained_windows=2`) and emits Baseline Deviation Indicators (`http_rps`, `top_ip_share`) via A2A `threat.alert`.
  - `ResponsePlannerAgent` matches `POL-001` (`block_ip` on `10.200.0.50`) → `PolicyApprovalAgent` verifies 5-category whitelist → calls MCP v2 `block_ip` → Helper injects a real `DROP` rule in `ns-victim`.
  - Watch live kernel drop counters increment every second while `ns-client` recovers to `200 OK`:
    ```bash
    sudo ip netns exec ns-victim iptables-nft -L AISHIELD_DDOS -v -n -x
    ```

---

### Beat 3 — Distributed Multi-IP Flood & HITL `rate_limit_port` (plus UDP Anti-Spoof)
- *(Optional before starting Beat 3)* Click **Admin Flush** on the SOC Dashboard to clear Beat 2's `10.200.0.50` block so all 5 attacker IPs (`10.200.0.50–54`) hit cleanly.
- Launch a distributed HTTP flood from all 5 attacker IPs (`10.200.0.50–54`):
  ```bash
  sudo ip netns exec ns-attacker .venv/bin/python scripts/launch_attack.py \
    --mode distributed-http \
    --target-host 10.200.0.10 \
    --http-port 8080 \
    --duration 20 \
    --concurrency 25
  ```
- Observe:
  - `AnalyzerAgent` classifies `DISTRIBUTED_FLOOD` (`src_ip_entropy_norm` high, `top_ip_share < 0.45`).
  - `ResponsePlannerAgent` matches `POL-002` (per-source `hashlimit` `25/sec`, burst `40` on `tcp/8080`, `requires_hitl=true`).
  - `PolicyApprovalAgent` pauses the A2A Task in `TASK_STATE_INPUT_REQUIRED`.
- On the **SOC Dashboard**, enter `aishield-demo-token` and click **Approve** → verify `iptables-nft` applies the `hashlimit` rule while `ns-client` (`10.200.0.20`, exempted via `whitelist.yaml`) maintains healthy `200 OK` latency.
- *(Optional UDP Anti-Spoofing Demo — `POL-003`)*:
  ```bash
  sudo ip netns exec ns-attacker .venv/bin/python scripts/launch_attack.py \
    --mode udp-flood \
    --target-host 10.200.0.10 \
    --udp-port 9090 \
    --duration 15 \
    --pps 600
  ```
  Verify `PolicyApprovalAgent` pauses in `TASK_STATE_INPUT_REQUIRED` rather than blindly auto-blocking spoofable UDP source IPs.

---

### Beat 4 — Anti-Self-DoS Policy Gate Stress Test
- Trigger a spoofed alert targeting protected gateway `10.200.0.1` via the **Beat 4: Test Whitelist** button on the SOC Dashboard or directly from **WSL Terminal 2**:
  ```bash
  curl -s -X POST http://127.0.0.1:8000/api/demo/simulate-whitelist-test \
    -H "Authorization: Bearer aishield-demo-token" \
    -H "Content-Type: application/json" \
    -d '{"target_ip": "10.200.0.1"}' | python3 -m json.tool
  ```
- Observe `PolicyApprovalAgent` transitioning the A2A Task to `TASK_STATE_REJECTED` (`violated_category: protected_sources`) with zero mutation to `ns-victim`'s `iptables-nft` rules:
  ```bash
  sudo ip netns exec ns-victim iptables-nft -L AISHIELD_DDOS -v -n
  ```

---

### Beat 5 — Clean Teardown & Audit Trail
1. Inspect the A2A 1.0 JSON-RPC task history and SHA-256 execution receipts:
   ```bash
   curl -s http://127.0.0.1:8000/api/tasks | python3 -m json.tool
   curl -s http://127.0.0.1:8000/api/rules | python3 -m json.tool
   ```
2. *(Optional emergency reset without shutting down the lab)* Flush managed rules:
   ```bash
   curl -s -X POST http://127.0.0.1:8000/api/admin/flush \
     -H "Authorization: Bearer aishield-demo-token" | python3 -m json.tool
   ```
3. Stop **WSL Terminal 1** with `Ctrl+C` (`start_live_lab.sh` automatically triggers `teardown_lab.sh`), or run manually:
   ```bash
   make lab-down
   ip netns list
   ```
   Confirm `ip netns list` outputs nothing and host firewall tables remain untouched.

---

## Appendix — Retraining & Benchmarking on Real WSL2 JSONL Data

If you capture raw JSONL telemetry snapshots without active firewall mitigation (`runtime_state/datasets/train_clean.jsonl` for normal windows and `eval_real.jsonl` with `{"scenario": ..., "is_attack": 0|1, "snapshot": ...}` records), retrain and inspect real-lab metrics via:

```bash
cd ~/projects/aishield-ddos
uv run python scripts/train_ml_model.py \
  --train-jsonl runtime_state/datasets/train_clean.jsonl \
  --eval-jsonl runtime_state/datasets/eval_real.jsonl

cat models/eval_metrics.json
```
