(() => {
  "use strict";

  const TOKEN_STORAGE_KEY = "aishield_soc_admin_token";

  const dom = {
    wsStatus: document.getElementById("ws-status"),
    fwMode: document.getElementById("fw-mode"),
    compTelemetry: document.getElementById("comp-telemetry"),
    compFirewall: document.getElementById("comp-firewall"),
    compApproval: document.getElementById("comp-approval"),
    authState: document.getElementById("auth-state"),
    tokenInput: document.getElementById("admin-token-input"),
    tokenToggleBtn: document.getElementById("token-toggle-btn"),
    simulateBeat4Btn: document.getElementById("simulate-beat4-btn"),
    adminFlushBtn: document.getElementById("admin-flush-btn"),
    kpiHttpRps: document.getElementById("kpi-http-rps"),
    kpiBurst: document.getElementById("kpi-burst"),
    kpiUdpPps: document.getElementById("kpi-udp-pps"),
    kpiBps: document.getElementById("kpi-bps"),
    kpiClientLatency: document.getElementById("kpi-client-latency"),
    kpiClientHealth: document.getElementById("kpi-client-health"),
    kpiDroppedPkts: document.getElementById("kpi-dropped-pkts"),
    kpiDroppedBytes: document.getElementById("kpi-dropped-bytes"),
    kpiPendingHitl: document.getElementById("kpi-pending-hitl"),
    kpiHitlCard: document.getElementById("kpi-hitl-card"),
    kpiTopShare: document.getElementById("kpi-top-share"),
    kpiEntropy: document.getElementById("kpi-entropy"),
    hitlBadge: document.getElementById("hitl-badge"),
    hitlQueue: document.getElementById("hitl-queue"),
    rulesBadge: document.getElementById("rules-badge"),
    rulesTbody: document.getElementById("rules-tbody"),
    topSourcesList: document.getElementById("top-sources-list"),
    tasksBadge: document.getElementById("tasks-badge"),
    tasksTbody: document.getElementById("tasks-tbody"),
    trafficCanvas: document.getElementById("traffic-chart"),
    latencyCanvas: document.getElementById("latency-chart"),
    toastContainer: document.getElementById("toast-container"),
  };

  let trafficChart = null;
  let latencyChart = null;
  let ws = null;
  let reconnectDelayMs = 1000;

  function escapeHtml(raw) {
    return String(raw ?? "")
      .replaceAll("&", "&amp;")
      .replaceAll("<", "&lt;")
      .replaceAll(">", "&gt;")
      .replaceAll('"', "&quot;")
      .replaceAll("'", "&#39;");
  }

  function formatBytes(bytes) {
    const val = Number(bytes || 0);
    if (val >= 1_000_000) return `${(val / 1_000_000).toFixed(2)} MB`;
    if (val >= 1_000) return `${(val / 1_000).toFixed(1)} KB`;
    return `${val} B`;
  }

  function shortTime(iso) {
    if (!iso) return "--:--:--";
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return String(iso).slice(11, 19);
    return d.toISOString().slice(11, 19);
  }

  function showToast(message, variant = "ok") {
    const el = document.createElement("div");
    el.className = `toast toast-${variant}`;
    el.textContent = message;
    dom.toastContainer.appendChild(el);
    window.setTimeout(() => {
      el.remove();
    }, 4500);
  }

  function getAdminToken() {
    return sessionStorage.getItem(TOKEN_STORAGE_KEY) || "";
  }

  function refreshAuthUi() {
    const token = getAdminToken();
    const unlocked = token.length > 0;
    dom.authState.textContent = unlocked ? "UNLOCKED" : "LOCKED";
    dom.authState.className = unlocked
      ? "auth-indicator auth-unlocked"
      : "auth-indicator auth-locked";
    dom.tokenToggleBtn.textContent = unlocked ? "Lock" : "Unlock";
    dom.tokenInput.value = unlocked ? "••••••••••••••••" : "";
    dom.tokenInput.disabled = unlocked;
  }

  dom.tokenToggleBtn.addEventListener("click", () => {
    if (getAdminToken()) {
      sessionStorage.removeItem(TOKEN_STORAGE_KEY);
      refreshAuthUi();
      showToast("Operator controls locked.", "warn");
      return;
    }
    const candidate = dom.tokenInput.value.trim();
    if (!candidate) {
      showToast("Enter AISHIELD_ADMIN_TOKEN to unlock operator controls.", "warn");
      return;
    }
    sessionStorage.setItem(TOKEN_STORAGE_KEY, candidate);
    refreshAuthUi();
    showToast("Operator controls unlocked for this browser session.", "ok");
  });

  async function adminPost(url, body = {}) {
    const token = getAdminToken();
    if (!token) {
      showToast("Unlock with AISHIELD_ADMIN_TOKEN first.", "warn");
      return null;
    }
    const response = await fetch(url, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${token}`,
      },
      body: JSON.stringify(body),
    });
    const data = await response.json().catch(() => ({}));
    if (!response.ok) {
      const detail = data.detail || `HTTP ${response.status}`;
      showToast(`Action rejected: ${detail}`, "error");
      return null;
    }
    return data;
  }

  dom.simulateBeat4Btn.addEventListener("click", async () => {
    const res = await adminPost("/api/demo/simulate-whitelist-test", {});
    if (res) {
      showToast(
        `Beat 4 simulated (${res.target_ip}): ApprovalAgent -> ${res.approval_state || "PROCESSED"}`,
        res.approval_state === "TASK_STATE_REJECTED" ? "ok" : "warn"
      );
      await fetchRestSnapshot();
    }
  });

  dom.adminFlushBtn.addEventListener("click", async () => {
    if (!getAdminToken()) {
      showToast("Unlock with AISHIELD_ADMIN_TOKEN before flushing firewall chain.", "warn");
      return;
    }
    const confirmed = window.confirm(
      "Flush all AIShield rules from AISHIELD_DDOS via Tier-3 Firewall Helper?"
    );
    if (!confirmed) return;
    const res = await adminPost("/api/admin/flush", {});
    if (res && res.result) {
      showToast(
        `Admin Flush ${res.result.status} (receipt ${(res.result.receipt_sha256 || "").slice(0, 12)})`,
        "ok"
      );
      await fetchRestSnapshot();
    }
  });

  // Fallback Canvas 2D renderer styled for Apple Dark Tile 2 (#2a2a2c) when offline.
  function drawFallbackChart(canvas, labels, seriesList, ySuffix = "") {
    if (!canvas) return;
    const ctx = canvas.getContext("2d");
    if (!ctx) return;
    const rect = canvas.getBoundingClientRect();
    const width = Math.max(300, Math.floor(rect.width));
    const height = Math.max(180, Math.floor(rect.height));
    if (canvas.width !== width || canvas.height !== height) {
      canvas.width = width;
      canvas.height = height;
    }

    ctx.clearRect(0, 0, width, height);
    const pad = { top: 20, right: 16, bottom: 26, left: 48 };
    const plotW = width - pad.left - pad.right;
    const plotH = height - pad.top - pad.bottom;

    let maxVal = 1;
    for (const s of seriesList) {
      for (const v of s.data) {
        if (typeof v === "number" && Number.isFinite(v) && v > maxVal) {
          maxVal = v;
        }
      }
    }
    maxVal *= 1.15;

    ctx.strokeStyle = "rgba(255, 255, 255, 0.1)";
    ctx.lineWidth = 1;
    ctx.fillStyle = "#cccccc";
    ctx.font = '11px "SF Pro Text", system-ui, -apple-system, sans-serif';
    for (let i = 0; i <= 4; i++) {
      const y = pad.top + (plotH * i) / 4;
      ctx.beginPath();
      ctx.moveTo(pad.left, y);
      ctx.lineTo(width - pad.right, y);
      ctx.stroke();
      const val = ((maxVal * (4 - i)) / 4).toFixed(1);
      ctx.fillText(`${val}${ySuffix}`, 4, y + 4);
    }

    for (const s of seriesList) {
      const pts = s.data;
      if (!pts.length) continue;
      ctx.save();
      ctx.strokeStyle = s.color;
      ctx.lineWidth = 2;
      if (s.dashed) {
        ctx.setLineDash([5, 4]);
      }
      ctx.beginPath();
      let started = false;
      pts.forEach((v, idx) => {
        if (typeof v !== "number" || !Number.isFinite(v)) {
          started = false;
          return;
        }
        const x = pad.left + (pts.length > 1 ? (plotW * idx) / (pts.length - 1) : plotW / 2);
        const y = pad.top + plotH - (v / maxVal) * plotH;
        if (!started) {
          ctx.moveTo(x, y);
          started = true;
        } else {
          ctx.lineTo(x, y);
        }
      });
      ctx.stroke();
      ctx.restore();
    }

    if (labels.length > 0) {
      ctx.fillStyle = "#cccccc";
      ctx.fillText(labels[0], pad.left, height - 6);
      ctx.fillText(labels[labels.length - 1], width - pad.right - 56, height - 6);
    }
  }

  function initCharts() {
    if (typeof window.Chart === "undefined") {
      return;
    }
    const appleFont = {
      family: '"SF Pro Text", system-ui, -apple-system, BlinkMacSystemFont, "Inter", sans-serif',
      size: 11,
    };
    const commonOptions = {
      responsive: true,
      maintainAspectRatio: false,
      animation: false,
      plugins: {
        legend: {
          labels: {
            color: "#cccccc",
            font: appleFont,
            boxWidth: 16,
            boxHeight: 2,
            usePointStyle: true,
            pointStyle: "line",
          },
        },
      },
      scales: {
        x: {
          ticks: { color: "#cccccc", maxTicksLimit: 8, font: appleFont },
          grid: { color: "rgba(255, 255, 255, 0.08)" },
        },
        y: {
          beginAtZero: true,
          ticks: { color: "#cccccc", font: appleFont },
          grid: { color: "rgba(255, 255, 255, 0.08)" },
        },
      },
    };

    trafficChart = new window.Chart(dom.trafficCanvas, {
      type: "line",
      data: {
        labels: [],
        datasets: [
          {
            label: "HTTP RPS",
            data: [],
            borderColor: "#2997ff",
            backgroundColor: "rgba(41, 151, 255, 0.12)",
            borderWidth: 2,
            fill: true,
            tension: 0.25,
            pointRadius: 1.5,
          },
          {
            label: "UDP PPS",
            data: [],
            borderColor: "#cccccc",
            backgroundColor: "rgba(204, 204, 204, 0.06)",
            borderWidth: 1.75,
            borderDash: [5, 4],
            fill: false,
            tension: 0.25,
            pointRadius: 1.5,
          },
        ],
      },
      options: commonOptions,
    });

    latencyChart = new window.Chart(dom.latencyCanvas, {
      type: "line",
      data: {
        labels: [],
        datasets: [
          {
            label: "ns-client Latency (ms)",
            data: [],
            borderColor: "#2997ff",
            backgroundColor: "rgba(41, 151, 255, 0.12)",
            borderWidth: 2,
            fill: true,
            tension: 0.25,
            spanGaps: true,
            pointRadius: 2,
          },
        ],
      },
      options: commonOptions,
    });
  }

  function updateCharts(history) {
    const labels = history.map((p) => shortTime(p.timestamp));
    const httpData = history.map((p) => Number(p.http_rps || 0));
    const udpData = history.map((p) => Number(p.udp_pps || 0));
    const latData = history.map((p) =>
      p.client_latency_ms === null || p.client_latency_ms === undefined
        ? null
        : Number(p.client_latency_ms)
    );

    if (trafficChart && latencyChart) {
      trafficChart.data.labels = labels;
      trafficChart.data.datasets[0].data = httpData;
      trafficChart.data.datasets[1].data = udpData;
      trafficChart.update("none");

      latencyChart.data.labels = labels;
      latencyChart.data.datasets[0].data = latData;
      latencyChart.update("none");
    } else {
      drawFallbackChart(dom.trafficCanvas, labels, [
        { color: "#2997ff", data: httpData, dashed: false },
        { color: "#cccccc", data: udpData, dashed: true },
      ]);
      drawFallbackChart(
        dom.latencyCanvas,
        labels,
        [{ color: "#2997ff", data: latData, dashed: false }],
        "ms"
      );
    }
  }

  function darkStateBadgeClass(state) {
    if (state === "TASK_STATE_COMPLETED") return "badge badge-dark-ok";
    if (state === "TASK_STATE_INPUT_REQUIRED") return "badge badge-dark-warn";
    if (state === "TASK_STATE_REJECTED" || state === "TASK_STATE_FAILED") {
      return "badge badge-dark-danger";
    }
    return "badge badge-dark-neutral";
  }

  function renderHitlQueue(pendingTasks) {
    dom.hitlBadge.textContent = `${pendingTasks.length} pending`;
    dom.hitlBadge.className = pendingTasks.length > 0 ? "badge badge-warn" : "badge badge-neutral";
    dom.kpiHitlCard.classList.toggle("alert-highlight", pendingTasks.length > 0);

    if (!pendingTasks.length) {
      dom.hitlQueue.innerHTML =
        '<div class="empty-state">No mitigations awaiting operator approval.</div>';
      return;
    }

    dom.hitlQueue.innerHTML = pendingTasks
      .map((task) => {
        const p = task.proposal || {};
        const target =
          p.action === "block_ip"
            ? `${p.target_ip || "unknown"} (${p.protocol || "tcp"})`
            : `port ${p.port || "--"}/${p.protocol || "tcp"} @ ${p.rate || "--"} (burst ${p.burst || "--"})`;
        return `
          <div class="hitl-item" data-task-id="${escapeHtml(task.id)}">
            <div class="hitl-top">
              <span class="hitl-title">${escapeHtml(p.policy_id || "POLICY")} · ${escapeHtml(p.action || "mitigation")}</span>
              <span class="badge badge-warn">INPUT_REQUIRED</span>
            </div>
            <div class="hitl-reason">${escapeHtml(p.reason || task.summary || "HITL confirmation requested")}</div>
            <div class="hitl-meta">Target: ${escapeHtml(target)} · Task: ${escapeHtml(task.id.slice(0, 8))}</div>
            <div class="hitl-actions">
              <button class="btn btn-primary" data-hitl-action="approve" data-task-id="${escapeHtml(task.id)}">
                Approve &amp; Enforce
              </button>
              <button class="btn btn-pearl-capsule" data-hitl-action="reject" data-task-id="${escapeHtml(task.id)}">
                Reject
              </button>
            </div>
          </div>
        `;
      })
      .join("");
  }

  dom.hitlQueue.addEventListener("click", async (event) => {
    const btn = event.target.closest("button[data-hitl-action]");
    if (!btn) return;
    const action = btn.getAttribute("data-hitl-action");
    const taskId = btn.getAttribute("data-task-id");
    if (!action || !taskId) return;

    btn.disabled = true;
    const res = await adminPost(`/api/hitl/${encodeURIComponent(taskId)}/${action}`, {
      operator: "soc-operator",
      reason: `Operator ${action}d via SOC Dashboard`,
    });
    btn.disabled = false;

    if (res && res.task) {
      showToast(
        `Task ${taskId.slice(0, 8)} -> ${res.task.state}`,
        res.task.state === "TASK_STATE_COMPLETED" ? "ok" : "warn"
      );
      await fetchRestSnapshot();
    }
  });

  function renderRules(rules) {
    dom.rulesBadge.textContent = `${rules.length} active`;
    if (!rules.length) {
      dom.rulesTbody.innerHTML =
        '<tr><td colspan="7" class="empty-cell">No active AIShield firewall rules.</td></tr>';
      return;
    }

    dom.rulesTbody.innerHTML = rules
      .map((r) => {
        const ttl =
          r.ttl_remaining_seconds !== null && r.ttl_remaining_seconds !== undefined
            ? `${r.ttl_remaining_seconds}s`
            : "persistent";
        const target = r.port ? `${r.target} (${r.rate || ""})` : r.target;
        const badgeCls = r.action === "DROP_IP" ? "badge badge-danger" : "badge badge-warn";
        return `
          <tr>
            <td class="mono">${escapeHtml(r.rule_id)}</td>
            <td><span class="${badgeCls}">${escapeHtml(r.action)}</span></td>
            <td class="mono">${escapeHtml(target)}</td>
            <td class="counter-accent">${Number(r.packets_dropped || 0).toLocaleString()}</td>
            <td class="mono">${escapeHtml(formatBytes(r.bytes_dropped || 0))}</td>
            <td class="mono">${escapeHtml(ttl)}</td>
            <td class="mono">${escapeHtml(r.comment || `aishield:${r.rule_id}`)}</td>
          </tr>
        `;
      })
      .join("");
  }

  function renderTopSources(sources) {
    if (!sources || !sources.length) {
      dom.topSourcesList.innerHTML =
        '<div class="empty-state empty-state-dark">No active source IPs observed.</div>';
      return;
    }
    dom.topSourcesList.innerHTML = sources
      .slice(0, 8)
      .map((s) => {
        const pct = Math.min(100, Math.round(Number(s.share || 0) * 100));
        return `
          <div class="source-row">
            <div class="source-meta">
              <span class="mono">${escapeHtml(s.ip)}</span>
              <span class="source-meta-muted">${Number(s.packets || 0)} pkts (${pct}%)</span>
            </div>
            <div class="source-bar-bg">
              <div class="source-bar-fill" style="width: ${pct}%"></div>
            </div>
          </div>
        `;
      })
      .join("");
  }

  function renderTasks(tasks) {
    dom.tasksBadge.textContent = `${tasks.length} tasks`;
    if (!tasks.length) {
      dom.tasksTbody.innerHTML =
        '<tr><td colspan="5" class="empty-cell empty-cell-dark">No A2A tasks recorded yet.</td></tr>';
      return;
    }

    dom.tasksTbody.innerHTML = tasks
      .slice(0, 20)
      .map((t) => {
        const p = t.proposal || {};
        const policyLabel = p.policy_id
          ? `${p.policy_id} · ${p.action || ""}`
          : t.metadata?.policy_id || "--";
        const violation = t.violated_category
          ? `<span class="badge badge-dark-danger">${escapeHtml(t.violated_category)}</span> `
          : "";
        const receipt = t.receipt_sha256
          ? `<span class="receipt-link-dark" title="${escapeHtml(t.receipt_sha256)}">${escapeHtml(t.receipt_sha256.slice(0, 14))}…</span>`
          : '<span class="mono">--</span>';
        return `
          <tr>
            <td class="mono">${escapeHtml(shortTime(t.updatedAt))}</td>
            <td><span class="${darkStateBadgeClass(t.state)}">${escapeHtml(t.state.replace("TASK_STATE_", ""))}</span></td>
            <td class="mono">${escapeHtml(policyLabel)}</td>
            <td>${violation}${escapeHtml(t.summary || t.outcome?.reason || "")}</td>
            <td>${receipt}</td>
          </tr>
        `;
      })
      .join("");
  }

  function setDotStatus(el, statusStr) {
    el.classList.remove("online", "offline");
    if (statusStr === "online") el.classList.add("online");
    else if (statusStr === "offline") el.classList.add("offline");
  }

  function renderSnapshot(snapshot) {
    const net = snapshot.telemetry?.network || {};
    const probe = snapshot.telemetry?.client_probe;
    const totals = snapshot.totals || {};
    const comps = snapshot.components || {};

    dom.fwMode.textContent = `MODE: ${String(snapshot.firewall_mode || "live").toUpperCase()}`;
    setDotStatus(dom.compTelemetry, comps.telemetry);
    setDotStatus(dom.compFirewall, comps.firewall);
    setDotStatus(dom.compApproval, comps.approval_agent);

    dom.kpiHttpRps.innerHTML = `${Number(net.http_rps || 0).toFixed(1)} <small>req/s</small>`;
    dom.kpiBurst.textContent = `Burst ratio: ${Number(net.burst_ratio || 0).toFixed(2)}x`;
    dom.kpiUdpPps.innerHTML = `${Number(net.udp_pps || 0).toFixed(1)} <small>pkt/s</small>`;
    dom.kpiBps.textContent = `${(Number(net.bytes_per_sec || 0) / 1000).toFixed(1)} KB/s ingress`;

    if (probe) {
      dom.kpiClientLatency.innerHTML = `${Number(probe.latency_ms).toFixed(1)} <small>ms</small>`;
      dom.kpiClientHealth.textContent = probe.healthy
        ? `HTTP ${probe.status_code} · HEALTHY`
        : `HTTP ${probe.status_code} · DEGRADED`;
      dom.kpiClientHealth.className = probe.healthy
        ? "card-caption health-ok"
        : "card-caption health-degraded";
    } else {
      dom.kpiClientLatency.innerHTML = `-- <small>ms</small>`;
      dom.kpiClientHealth.textContent = "Awaiting client probe";
      dom.kpiClientHealth.className = "card-caption";
    }

    dom.kpiDroppedPkts.textContent = Number(totals.total_packets_dropped || 0).toLocaleString();
    dom.kpiDroppedBytes.textContent = `${formatBytes(totals.total_bytes_dropped || 0)} scrubbed in iptables-nft`;
    dom.kpiPendingHitl.textContent = String(totals.pending_hitl || 0);
    dom.kpiTopShare.textContent = `${Math.round(Number(net.top_ip_share || 0) * 100)}%`;
    dom.kpiEntropy.textContent = `Norm. entropy: ${Number(net.src_ip_entropy_norm || 0).toFixed(2)}`;

    updateCharts(snapshot.history || []);
    renderHitlQueue(snapshot.pending_hitl || []);
    renderRules(snapshot.rules || []);
    renderTopSources(net.top_sources || []);
    renderTasks(snapshot.tasks || []);
  }

  async function fetchRestSnapshot() {
    try {
      const resp = await fetch("/api/state");
      if (resp.ok) {
        renderSnapshot(await resp.json());
      }
    } catch {
      // WebSocket reconnection handles offline recovery.
    }
  }

  function connectWebSocket() {
    const scheme = window.location.protocol === "https:" ? "wss" : "ws";
    const wsUrl = `${scheme}://${window.location.host}/ws/telemetry`;
    ws = new WebSocket(wsUrl);

    ws.addEventListener("open", () => {
      reconnectDelayMs = 1000;
      dom.wsStatus.textContent = "WS: LIVE";
      dom.wsStatus.className = "status-chip status-chip-ok";
    });

    ws.addEventListener("message", (event) => {
      try {
        const snapshot = JSON.parse(event.data);
        renderSnapshot(snapshot);
      } catch {
        // Ignore malformed frame.
      }
    });

    ws.addEventListener("close", () => {
      dom.wsStatus.textContent = "WS: RECONNECTING";
      dom.wsStatus.className = "status-chip status-chip-warn";
      window.setTimeout(connectWebSocket, reconnectDelayMs);
      reconnectDelayMs = Math.min(reconnectDelayMs * 2, 10000);
    });

    ws.addEventListener("error", () => {
      ws.close();
    });
  }

  window.addEventListener("DOMContentLoaded", () => {
    refreshAuthUi();
    initCharts();
    fetchRestSnapshot();
    connectWebSocket();
  });
})();
