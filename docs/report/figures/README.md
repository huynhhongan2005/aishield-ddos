# Report Figures Provenance

All four SOC Dashboard figures were captured live on **2026-12-15** from the privilege-separated WSL2 Ubuntu Linux Network Namespace lab (`br-cloud`, `10.200.0.0/24`) running the current runbook-aligned UI (`src/aishield/web/static/index.html`, `1440x900` Light Mode) with `models/ddos_iforest.joblib` (commit `97509db`):

- `logo.png`: Official Can Tho University emblem for the CTU academic cover page.
- `soc_beat1_baseline.png`: Beat 1 (`Baseline NORMAL`) — `2.0 req/s` baseline from `ns-client` (`10.200.0.20`), `1.7 ms` steady latency (`HTTP 200 OK`), `0` dropped packets, `AISHIELD_DDOS` empty.
- `soc_beat2_http_flood.png`: Beat 2 (`POL-001` Autonomous `block_ip`) — `10.200.0.50` blocked (`block_tcp_10_200_0_50`, `639` pkts / `64.6 KB` dropped in UI, `537` pkts CLI + `0/8` post-block probe), `10.200.0.20` healthy at `4.2 ms`.
- `soc_beat3_hitl_ratelimit.png`: Beat 3 (`POL-002` HITL `rate_limit_port`) — approved `rl_tcp_8080` (`tcp/8080`, `25/sec`, `burst 40`, `mode srcip`) drops `1,006` excess packets (`114.5 KB`) during the `~70 req/s` distributed burst while `exempt_10_200_0_20` passes `345` packets at `2.7 ms`.
- `soc_beat4_whitelist_reject.png`: Beat 4 (`Anti-Self-DoS PolicyGate` & `A2A 1.0 Audit Trail`) — `Beat 4: Test Whitelist` targeting `10.200.0.1` rejected (`TASK_STATE_REJECTED`, `protected_sources`) alongside SHA-256 execution receipt `9fab93398952...` (`rl_tcp_8080`).
