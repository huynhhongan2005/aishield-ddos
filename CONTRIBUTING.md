# Contributing to AIShield DDoS

This guide defines the Git branching model, commit conventions, and Pull Request workflow so multiple contributors can work in parallel across independent technical tracks without merge conflicts.

---

## 1. Environment Setup (WSL2 Ubuntu / Linux)

```bash
git clone <repository-url>
cd aishield-ddos

# Configure your local Git identity matching your GitHub account
git config user.name "<Your Name>"
git config user.email "<your-email@example.com>"

# Install locked Python 3.12 dependencies via uv
uv sync --python 3.12
```

---

## 2. Branching & Module Ownership

Never push feature work directly to `main`. Always branch from an up-to-date `main`:

```bash
git checkout main
git pull origin main
git checkout -b feat/<track>-<short-topic>
```

Suggested branch naming by technical track (see [`docs/TASKS.md`](docs/TASKS.md)):
* **Track A (Lab, Kernel Firewall & MCP v2):** `feat/p1-network-namespaces-lab`, `feat/p4-iptables-helper-tier3`, `feat/p4-mcp-v2-server`
* **Track B (Telemetry, Traffic Scripts & Local ML):** `feat/p2-target-service-telemetry`, `feat/p2-traffic-attack-scripts`, `feat/p3-local-ml-detector`
* **Track C (A2A 1.0, Policy Gate & SOC Dashboard):** `feat/p5-a2a-protocol-layer`, `feat/p5-security-agents-policy-gate`, `feat/p6-soc-websocket-dashboard`

Keep changes scoped to the active track unless coordinating shared schema updates in `config/` or `src/aishield/config.py`.

---

## 3. Conventional Commit Messages

* `feat(lab): add isolated br-cloud network namespaces setup script`
* `feat(ml): implement IsolationForest anomaly detector and attack classifier`
* `feat(a2a): add A2A 1.0 AgentCard discovery and JSON-RPC server`
* `test(policy): verify 5-category whitelist and HITL INPUT_REQUIRED state`
* `fix(firewall): handle duplicate hashlimit rules idempotently`
* `docs(report): populate experimental results section`

---

## 4. Pre-PR Verification Checklist

Run these checks locally before opening a Pull Request:

```bash
uv run ruff check src tests scripts
uv run pytest tests/ -m "not privileged" -v
```

Once CI passes green and at least one peer review is complete, merge the Pull Request into `main`. When all tracks are integrated and verified, finalize the root `README.md` and compile the academic report (`docs/report/`).
