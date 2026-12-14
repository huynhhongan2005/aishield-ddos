# Report Screenshots Checklist (`docs/report/figures/`)

The LaTeX report uses `\includeScreenshotOrPlaceholder{...}` so `make report` always compiles cleanly even before screenshots are captured. Drop PNG files with the exact names below into this directory and re-run `make report` to embed them automatically:

| Filename | Recommended Capture Content | Referenced In |
| :--- | :--- | :--- |
| `logo.png` | Can Tho University (CICT) emblem *(already included)* | Cover page (`main.tex`) |
| `soc_beat1_baseline.png` | Cloud Protection Dashboard (`http://localhost:8000`) during Beat 1 clean baseline (`NORMAL`, client `200 OK`, flat latency) | Section 5.6 |
| `soc_beat2_http_flood.png` | Cloud Protection Dashboard during Beat 2 single-IP HTTP flood (`block_ip`, rising drop counter, client recovery) | Section 5.6 |
| `soc_beat3_hitl_ratelimit.png` | Cloud Protection Dashboard HITL pending queue (`TASK_STATE_INPUT_REQUIRED`) and post-approval per-source `hashlimit` counters | Section 5.6 |
| `soc_beat4_whitelist_reject.png` | Anti-Self-DoS Beat 4 rejection (`TASK_STATE_REJECTED`, `protected_sources`) with zero firewall mutation | Section 5.6 |
