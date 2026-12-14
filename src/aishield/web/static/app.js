(() => {
  "use strict";

  const TOKEN_STORAGE_KEY = "aishield_soc_admin_token";
  const THEME_STORAGE_KEY = "aishield-color-scheme";

  const dom = {
    metaColorScheme: document.querySelector('meta[name="color-scheme"]'),
    themeToggleBtn: document.getElementById("theme-toggle-btn"),
    themeToggleIcon: document.getElementById("theme-toggle-icon"),
    themeToggleLabel: document.getElementById("theme-toggle-label"),
    posturePill: document.getElementById("posture-pill"),
    postureLabel: document.getElementById("posture-label"),
    wsStatus: document.getElementById("ws-status"),
    fwMode: document.getElementById("fw-mode"),
    streamPauseBtn: document.getElementById("stream-pause-btn"),
    compTelemetry: document.getElementById("comp-telemetry"),
    compFirewall: document.getElementById("comp-firewall"),
    compApproval: document.getElementById("comp-approval"),
    compPlanner: document.getElementById("comp-planner"),
    compAnalyzer: document.getElementById("comp-analyzer"),
    navRulesCount: document.getElementById("nav-rules-count"),
    navTasksCount: document.getElementById("nav-tasks-count"),
    operatorAccessBtn: document.getElementById("operator-access-btn"),
    authState: document.getElementById("auth-state"),
    authBtnLabel: document.getElementById("auth-btn-label"),
    authDialog: document.getElementById("operator-auth-dialog"),
    authDialogBadge: document.getElementById("auth-dialog-badge"),
    tokenInput: document.getElementById("admin-token-input"),
    authErrorMsg: document.getElementById("auth-error-msg"),
    tokenToggleBtn: document.getElementById("token-toggle-btn"),
    simulateBeat4Btn: document.getElementById("simulate-beat4-btn"),
    adminFlushBtn: document.getElementById("admin-flush-btn"),
    flowTrafficSub: document.getElementById("flow-traffic-sub"),
    flowNodeShield: document.getElementById("flow-node-shield"),
    flowShieldIcon: document.getElementById("flow-shield-icon"),
    flowShieldSub: document.getElementById("flow-shield-sub"),
    flowServiceSub: document.getElementById("flow-service-sub"),
    kpiHttpRps: document.getElementById("kpi-http-rps"),
    kpiBurst: document.getElementById("kpi-burst"),
    kpiUdpPps: document.getElementById("kpi-udp-pps"),
    kpiBps: document.getElementById("kpi-bps"),
    kpiClientLatency: document.getElementById("kpi-client-latency"),
    kpiClientHealth: document.getElementById("kpi-client-health"),
    latencySlaPill: document.getElementById("latency-sla-pill"),
    kpiDroppedPkts: document.getElementById("kpi-dropped-pkts"),
    kpiDroppedBytes: document.getElementById("kpi-dropped-bytes"),
    kpiPendingHitl: document.getElementById("kpi-pending-hitl"),
    kpiHitlCard: document.getElementById("kpi-hitl-card"),
    kpiHitlSub: document.getElementById("kpi-hitl-sub"),
    kpiTopShare: document.getElementById("kpi-top-share"),
    kpiEntropy: document.getElementById("kpi-entropy"),
    hitlPanel: document.getElementById("hitl-panel"),
    hitlBadge: document.getElementById("hitl-badge"),
    hitlQueue: document.getElementById("hitl-queue"),
    rulesBadge: document.getElementById("rules-badge"),
    rulesTbody: document.getElementById("rules-tbody"),
    mlAttackType: document.getElementById("ml-attack-type"),
    mlSeverity: document.getElementById("ml-severity"),
    mlScore: document.getElementById("ml-score"),
    mlVerdict: document.getElementById("ml-verdict"),
    aiFriendlyBanner: document.getElementById("ai-friendly-banner"),
    aiVerdictSub: document.getElementById("ai-verdict-sub"),
    mlTechDetails: document.getElementById("ml-tech-details"),
    mlDeviationsList: document.getElementById("ml-deviations-list"),
    topSourcesList: document.getElementById("top-sources-list"),
    tasksBadge: document.getElementById("tasks-badge"),
    tasksTbody: document.getElementById("tasks-tbody"),
    taskSearchInput: document.getElementById("task-search-input"),
    trafficCanvas: document.getElementById("traffic-chart"),
    latencyCanvas: document.getElementById("latency-chart"),
    toastContainer: document.getElementById("toast-container"),
    srAnnouncer: document.getElementById("sr-announcer"),
    flushDialog: document.getElementById("flush-confirm-dialog"),
    flushRuleCount: document.getElementById("flush-rule-count"),
    demoGuideBtn: document.getElementById("demo-guide-btn"),
    demoGuideDialog: document.getElementById("demo-guide-dialog"),
    inspectorDialog: document.getElementById("task-inspector-dialog"),
    inspectorStatePill: document.getElementById("inspector-state-pill"),
    inspTaskId: document.getElementById("insp-task-id"),
    inspUpdated: document.getElementById("insp-updated"),
    inspPolicy: document.getElementById("insp-policy"),
    inspCategory: document.getElementById("insp-category"),
    inspReceipt: document.getElementById("insp-receipt"),
    inspCopyReceipt: document.getElementById("insp-copy-receipt"),
    inspSummary: document.getElementById("insp-summary"),
    inspJson: document.getElementById("insp-json"),
  };

  let trafficChart = null;
  let latencyChart = null;
  let ws = null;
  let reconnectDelayMs = 1000;
  let streamPaused = false;
  let bufferedSnapshot = null;
  let latestSnapshot = null;
  let chartWindowSec = 60;
  let activeTaskFilter = "ALL";
  let activeTaskQuery = "";
  let currentTasksById = new Map();
  let lastInspectedTaskId = null;
  let lastTasksSignature = "";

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

  function formatDuration(sec) {
    if (sec === null || sec === undefined) return "Active";
    const s = Math.max(0, Math.round(Number(sec)));
    if (s >= 60) {
      const m = Math.floor(s / 60);
      const rem = s % 60;
      return `${m}m ${rem}s`;
    }
    return `${s}s`;
  }

  function shortTime(iso) {
    if (!iso) return "--:--:--";
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return String(iso).slice(11, 19);
    return d.toISOString().slice(11, 19);
  }

  function isDarkTheme() {
    return dom.metaColorScheme?.content === "dark";
  }

  function syncThemeButton() {
    const dark = isDarkTheme();
    dom.themeToggleIcon.innerHTML = dark ? "&#9728;" : "&#9790;";
    dom.themeToggleLabel.textContent = dark ? "Light Mode" : "Dark Mode";
  }

  function setColorScheme(scheme) {
    if (dom.metaColorScheme) {
      dom.metaColorScheme.content = scheme;
    }
    try {
      localStorage.setItem(THEME_STORAGE_KEY, scheme);
    } catch {
      // Ignore storage restrictions.
    }
    syncThemeButton();
    applyChartTheme();
  }

  dom.themeToggleBtn.addEventListener("click", () => {
    setColorScheme(isDarkTheme() ? "light" : "dark");
  });

  function announceForScreenReaders(message) {
    if (typeof document.ariaNotify === "function") {
      document.ariaNotify(message);
      return;
    }
    if (dom.srAnnouncer) {
      dom.srAnnouncer.textContent = "";
      window.requestAnimationFrame(() => {
        dom.srAnnouncer.textContent = message;
      });
    }
  }

  function syncToastPopover() {
    if (!dom.toastContainer || typeof dom.toastContainer.showPopover !== "function") return;
    if (dom.toastContainer.childElementCount > 0) {
      if (dom.toastContainer.matches(":popover-open")) {
        dom.toastContainer.hidePopover();
      }
      dom.toastContainer.showPopover();
    } else if (dom.toastContainer.matches(":popover-open")) {
      dom.toastContainer.hidePopover();
    }
  }

  function showToast(message, variant = "info") {
    const el = document.createElement("div");
    el.className = `toast toast-${variant}`;

    const textSpan = document.createElement("span");
    textSpan.textContent = message;

    const closeBtn = document.createElement("button");
    closeBtn.type = "button";
    closeBtn.className = "toast-close";
    closeBtn.setAttribute("aria-label", "Dismiss notification");
    closeBtn.innerHTML = "&times;";

    el.append(textSpan, closeBtn);
    dom.toastContainer.appendChild(el);
    syncToastPopover();

    const modalOpen = Boolean(document.querySelector("dialog[open]"));
    if (!modalOpen) {
      announceForScreenReaders(message);
    }

    let timerId = null;
    const removeToast = () => {
      el.remove();
      syncToastPopover();
    };
    const scheduleDismiss = () => {
      timerId = window.setTimeout(() => {
        if (!el.contains(document.activeElement)) removeToast();
      }, 4800);
    };
    const clearDismiss = () => {
      if (timerId !== null) {
        window.clearTimeout(timerId);
        timerId = null;
      }
    };

    closeBtn.addEventListener("click", () => {
      clearDismiss();
      removeToast();
    });
    el.addEventListener("mouseenter", clearDismiss);
    el.addEventListener("mouseleave", scheduleDismiss);
    el.addEventListener("focusin", clearDismiss);
    el.addEventListener("focusout", scheduleDismiss);
    scheduleDismiss();
  }

  async function copyToClipboard(text, label = "Value") {
    if (!text) return;
    try {
      await navigator.clipboard.writeText(text);
      showToast(`${label} copied.`, "ok");
    } catch {
      showToast(`Could not copy ${label}.`, "warn");
    }
  }

  function installDialogLightDismissFallback() {
    if ("closedBy" in HTMLDialogElement.prototype) return;
    const isOutside = (e, dialog) => {
      const r = dialog.getBoundingClientRect();
      return e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom;
    };
    for (const dialog of document.querySelectorAll('dialog[closedby="any"]')) {
      let pressedOutside = false;
      dialog.addEventListener("pointerdown", (e) => {
        pressedOutside = isOutside(e, dialog);
      });
      dialog.addEventListener("pointerup", (e) => {
        if (pressedOutside && isOutside(e, dialog)) dialog.close("");
      });
    }
  }

  function getAdminToken() {
    return sessionStorage.getItem(TOKEN_STORAGE_KEY) || "";
  }

  function setAuthError(msg) {
    if (!dom.authErrorMsg) return;
    if (!msg) {
      dom.authErrorMsg.textContent = "";
      dom.authErrorMsg.hidden = true;
      dom.tokenInput.removeAttribute("aria-invalid");
    } else {
      dom.authErrorMsg.textContent = msg;
      dom.authErrorMsg.hidden = false;
      dom.tokenInput.setAttribute("aria-invalid", "true");
    }
  }

  function refreshAuthUi() {
    const unlocked = getAdminToken().length > 0;
    dom.authState.className = unlocked ? "auth-dot auth-unlocked" : "auth-dot auth-locked";
    dom.operatorAccessBtn.className = unlocked ? "btn btn-pearl" : "btn btn-dark-utility";
    dom.authBtnLabel.textContent = unlocked ? "Operator Unlocked" : "Operator Sign In";
    dom.authDialogBadge.textContent = unlocked ? "UNLOCKED" : "LOCKED";
    dom.authDialogBadge.className = unlocked ? "pill pill-ok" : "pill pill-neutral";
    dom.tokenToggleBtn.textContent = unlocked ? "Lock Session" : "Unlock Session";
    dom.tokenInput.value = unlocked ? "••••••••••••••••" : "";
    dom.tokenInput.disabled = unlocked;
    setAuthError("");
  }

  dom.operatorAccessBtn.addEventListener("click", () => {
    refreshAuthUi();
    dom.authDialog.returnValue = "";
    dom.authDialog.showModal();
  });

  dom.tokenInput.addEventListener("input", () => {
    if (dom.tokenInput.value.trim()) setAuthError("");
  });

  dom.tokenToggleBtn.addEventListener("click", () => {
    if (getAdminToken()) {
      sessionStorage.removeItem(TOKEN_STORAGE_KEY);
      refreshAuthUi();
      dom.authDialog.close("");
      showToast("Operator session locked.", "warn");
      return;
    }
    const candidate = dom.tokenInput.value.trim();
    if (!candidate) {
      setAuthError("Please enter your operator access token before unlocking.");
      dom.tokenInput.focus();
      return;
    }
    setAuthError("");
    sessionStorage.setItem(TOKEN_STORAGE_KEY, candidate);
    refreshAuthUi();
    dom.authDialog.close("");
    showToast("Operator controls unlocked.", "ok");
  });

  dom.tokenInput.addEventListener("keydown", (event) => {
    if (event.key === "Enter") {
      event.preventDefault();
      dom.tokenToggleBtn.click();
    }
  });

  // Workspace view switcher
  for (const btn of document.querySelectorAll("[data-nav-view]")) {
    btn.addEventListener("click", () => {
      const targetView = btn.dataset.navView || "overview";
      document.body.dataset.view = targetView;
      for (const b of document.querySelectorAll("[data-nav-view]")) {
        const active = b === btn;
        b.classList.toggle("is-active", active);
        if (active) b.setAttribute("aria-current", "page");
        else b.removeAttribute("aria-current");
      }
      for (const sec of document.querySelectorAll(".view-section")) {
        const views = (sec.dataset.views || "").split(" ");
        sec.classList.toggle("is-hidden", !views.includes(targetView));
      }
      if (targetView === "ml" && dom.mlTechDetails) {
        dom.mlTechDetails.open = true;
      }
    });
  }

  dom.streamPauseBtn.addEventListener("click", () => {
    streamPaused = !streamPaused;
    dom.streamPauseBtn.setAttribute("aria-pressed", String(streamPaused));
    dom.streamPauseBtn.textContent = streamPaused ? "Resume" : "Pause";
    if (!streamPaused && bufferedSnapshot) {
      renderSnapshot(bufferedSnapshot);
      bufferedSnapshot = null;
    }
  });

  for (const btn of document.querySelectorAll("[data-window]")) {
    btn.addEventListener("click", () => {
      chartWindowSec = Number(btn.dataset.window || 0);
      for (const b of document.querySelectorAll("[data-window]")) {
        b.classList.toggle("is-active", b === btn);
      }
      if (latestSnapshot) updateCharts(latestSnapshot.history || []);
    });
  }

  for (const btn of document.querySelectorAll("[data-task-filter]")) {
    btn.addEventListener("click", () => {
      activeTaskFilter = btn.dataset.taskFilter || "ALL";
      for (const b of document.querySelectorAll("[data-task-filter]")) {
        b.classList.toggle("is-active", b === btn);
      }
      if (latestSnapshot) renderTasks(latestSnapshot.tasks || []);
    });
  }

  dom.taskSearchInput.addEventListener("input", () => {
    activeTaskQuery = dom.taskSearchInput.value.trim().toLowerCase();
    if (latestSnapshot) renderTasks(latestSnapshot.tasks || []);
  });

  async function adminPost(url, body = {}) {
    const token = getAdminToken();
    if (!token) {
      refreshAuthUi();
      dom.authDialog.showModal();
      showToast("Sign in with your operator token first.", "warn");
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

  dom.demoGuideBtn?.addEventListener("click", () => {
    dom.demoGuideDialog?.showModal();
  });

  document.querySelectorAll("[data-copy-cmd]").forEach((btn) => {
    btn.addEventListener("click", () => {
      copyToClipboard(btn.dataset.copyCmd, "Demo command");
    });
  });

  dom.simulateBeat4Btn.addEventListener("click", async () => {
    const res = await adminPost("/api/demo/simulate-whitelist-test", {});
    if (res) {
      showToast(
        `Beat 4 (${res.target_ip}): PolicyApprovalAgent -> ${res.approval_state || "TASK_STATE_REJECTED"}`,
        res.approval_state === "TASK_STATE_REJECTED" ? "ok" : "warn"
      );
      await fetchRestSnapshot();
    }
  });

  dom.adminFlushBtn.addEventListener("click", () => {
    if (!getAdminToken()) {
      refreshAuthUi();
      dom.authDialog.showModal();
      showToast("Sign in with your operator token first.", "warn");
      return;
    }
    dom.flushRuleCount.textContent = String(latestSnapshot?.totals?.active_rules ?? 0);
    dom.flushDialog.returnValue = "";
    dom.flushDialog.showModal();
  });

  dom.flushDialog.addEventListener("close", async () => {
    const choice = dom.flushDialog.returnValue;
    dom.flushDialog.returnValue = "";
    if (choice !== "confirm") return;
    const res = await adminPost("/api/admin/flush", {});
    if (res && res.result) {
      showToast("All active firewall protections cleared.", "ok");
      await fetchRestSnapshot();
    }
  });

  dom.inspCopyReceipt.addEventListener("click", () => {
    const hash = dom.inspReceipt.textContent || "";
    if (hash && hash !== "--") copyToClipboard(hash, "SHA-256 proof");
  });

  function friendlyState(state) {
    const short = String(state || "").replace("TASK_STATE_", "");
    if (short === "COMPLETED") return { label: "COMPLETED", cls: "pill pill-completed" };
    if (short === "INPUT_REQUIRED") return { label: "INPUT_REQUIRED", cls: "pill pill-input_required" };
    if (short === "REJECTED") return { label: "REJECTED", cls: "pill pill-rejected" };
    if (short === "FAILED") return { label: "FAILED", cls: "pill pill-failed" };
    return { label: short || "LOGGED", cls: "pill pill-neutral" };
  }

  function friendlyAction(action) {
    if (action === "block_ip" || action === "DROP_IP") return "block_ip";
    if (action === "rate_limit_port" || action === "RATE_LIMIT_PORT") return "rate_limit_port";
    return action || "mitigation";
  }

  function openTaskInspector(taskId) {
    const t = currentTasksById.get(taskId);
    if (!t) return;
    const p = t.proposal || {};
    const st = friendlyState(t.state);
    const policyLabel = p.policy_id
      ? `${p.policy_id} · ${p.action || ""}`
      : t.metadata?.policy_id || "--";

    dom.inspectorStatePill.textContent = st.label;
    dom.inspectorStatePill.className = st.cls;
    dom.inspTaskId.textContent = t.id || "--";
    dom.inspUpdated.textContent = t.updatedAt || "--";
    dom.inspPolicy.textContent = policyLabel;
    dom.inspCategory.textContent = t.violated_category || "Passed all safety checks";
    dom.inspReceipt.textContent = t.receipt_sha256 || "--";
    dom.inspCopyReceipt.disabled = !t.receipt_sha256;
    dom.inspSummary.textContent = t.summary || t.outcome?.reason || "No summary recorded.";
    dom.inspJson.textContent = JSON.stringify(t, null, 2);

    lastInspectedTaskId = taskId;
    dom.inspectorDialog.returnValue = "";
    dom.inspectorDialog.showModal();
  }

  dom.inspectorDialog?.addEventListener("close", () => {
    const id = lastInspectedTaskId;
    lastInspectedTaskId = null;
    if (latestSnapshot) {
      lastTasksSignature = "";
      renderTasks(latestSnapshot.tasks || []);
    }
    if (id) {
      const escaped = typeof CSS !== "undefined" && CSS.escape ? CSS.escape(id) : id.replaceAll('"', '\\"');
      const trigger = dom.tasksTbody?.querySelector(`[data-inspect-btn="${escaped}"]`);
      if (trigger) trigger.focus();
    }
  });

  // Fallback Canvas 2D renderer when Chart.js CDN is unreachable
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
    const pad = { top: 18, right: 16, bottom: 26, left: 46 };
    const plotW = width - pad.left - pad.right;
    const plotH = height - pad.top - pad.bottom;

    let maxVal = 1;
    for (const s of seriesList) {
      for (const v of s.data) {
        if (typeof v === "number" && Number.isFinite(v) && v > maxVal) maxVal = v;
      }
    }
    maxVal *= 1.15;

    ctx.strokeStyle = isDarkTheme() ? "rgba(255, 255, 255, 0.08)" : "#f0f0f0";
    ctx.lineWidth = 1;
    ctx.fillStyle = isDarkTheme() ? "#cccccc" : "#7a7a7a";
    ctx.font = "11px -apple-system, BlinkMacSystemFont, sans-serif";
    for (let i = 0; i <= 4; i++) {
      const y = pad.top + (plotH * i) / 4;
      ctx.beginPath();
      ctx.moveTo(pad.left, y);
      ctx.lineTo(width - pad.right, y);
      ctx.stroke();
      const val = (maxVal * (4 - i)) / 4;
      ctx.fillText(`${val.toFixed(0)}${ySuffix}`, 6, y + 4);
    }

    for (const s of seriesList) {
      const pts = s.data;
      if (!pts.length) continue;
      ctx.save();
      ctx.strokeStyle = s.color;
      ctx.lineWidth = 2;
      if (s.dashed) ctx.setLineDash([5, 4]);
      ctx.beginPath();
      let started = false;
      for (let i = 0; i < pts.length; i++) {
        const v = pts[i];
        if (typeof v !== "number" || !Number.isFinite(v)) {
          started = false;
          continue;
        }
        const x = pad.left + (pts.length === 1 ? plotW : (plotW * i) / (pts.length - 1));
        const y = pad.top + plotH - (v / maxVal) * plotH;
        if (!started) {
          ctx.moveTo(x, y);
          started = true;
        } else {
          ctx.lineTo(x, y);
        }
      }
      ctx.stroke();
      ctx.restore();
    }
  }

  function makeVerticalGradient(canvas, rgbaTop, rgbaBottom) {
    const ctx = canvas.getContext("2d");
    const grad = ctx.createLinearGradient(0, 0, 0, 210);
    grad.addColorStop(0, rgbaTop);
    grad.addColorStop(1, rgbaBottom);
    return grad;
  }

  function chartPalette() {
    const dark = isDarkTheme();
    return {
      text: dark ? "#cccccc" : "#5c5c61",
      legend: dark ? "#e5e5ea" : "#1d1d1f",
      grid: dark ? "rgba(255, 255, 255, 0.08)" : "#f0f0f0",
      tooltipBg: dark ? "#272729" : "#ffffff",
      tooltipBorder: dark ? "rgba(255, 255, 255, 0.16)" : "#c7c7cc",
      tooltipTitle: dark ? "#ffffff" : "#1d1d1f",
      tooltipBody: dark ? "#cccccc" : "#333333",
      httpLine: dark ? "#2997ff" : "#0066cc",
      httpTop: dark ? "rgba(41, 151, 255, 0.16)" : "rgba(0, 102, 204, 0.09)",
      httpBottom: dark ? "rgba(41, 151, 255, 0.0)" : "rgba(0, 102, 204, 0.0)",
      udpLine: dark ? "#cccccc" : "#5c5c61",
      udpTop: dark ? "rgba(204, 204, 204, 0.06)" : "rgba(92, 92, 97, 0.04)",
      udpBottom: dark ? "rgba(204, 204, 204, 0.0)" : "rgba(92, 92, 97, 0.0)",
      latLine: dark ? "#30d158" : "#1d8348",
      latTop: dark ? "rgba(48, 209, 88, 0.16)" : "rgba(29, 131, 72, 0.09)",
      latBottom: dark ? "rgba(48, 209, 88, 0.0)" : "rgba(29, 131, 72, 0.0)",
    };
  }

  function applyChartTheme() {
    if (!trafficChart || !latencyChart) return;
    const p = chartPalette();
    for (const ch of [trafficChart, latencyChart]) {
      ch.options.plugins.legend.labels.color = p.legend;
      ch.options.plugins.tooltip.backgroundColor = p.tooltipBg;
      ch.options.plugins.tooltip.borderColor = p.tooltipBorder;
      ch.options.plugins.tooltip.titleColor = p.tooltipTitle;
      ch.options.plugins.tooltip.bodyColor = p.tooltipBody;
      ch.options.scales.x.ticks.color = p.text;
      ch.options.scales.x.grid.color = p.grid;
      ch.options.scales.y.ticks.color = p.text;
      ch.options.scales.y.grid.color = p.grid;
    }
    trafficChart.data.datasets[0].borderColor = p.httpLine;
    trafficChart.data.datasets[0].backgroundColor = makeVerticalGradient(
      dom.trafficCanvas,
      p.httpTop,
      p.httpBottom
    );
    trafficChart.data.datasets[1].borderColor = p.udpLine;
    trafficChart.data.datasets[1].backgroundColor = makeVerticalGradient(
      dom.trafficCanvas,
      p.udpTop,
      p.udpBottom
    );
    latencyChart.data.datasets[0].borderColor = p.latLine;
    latencyChart.data.datasets[0].backgroundColor = makeVerticalGradient(
      dom.latencyCanvas,
      p.latTop,
      p.latBottom
    );
    trafficChart.update("none");
    latencyChart.update("none");
  }

  function initCharts() {
    if (typeof window.Chart !== "function") return;
    const p = chartPalette();

    const makeOpts = () => ({
      responsive: true,
      maintainAspectRatio: false,
      animation: false,
      interaction: { mode: "index", intersect: false },
      plugins: {
        legend: {
          labels: {
            color: p.legend,
            usePointStyle: false,
            boxWidth: 18,
            boxHeight: 3,
            font: { family: "-apple-system, BlinkMacSystemFont, 'SF Pro Text', 'Helvetica Neue', sans-serif", size: 11, weight: "600" },
          },
        },
        tooltip: {
          backgroundColor: p.tooltipBg,
          borderColor: p.tooltipBorder,
          borderWidth: 1,
          titleColor: p.tooltipTitle,
          bodyColor: p.tooltipBody,
          padding: 10,
        },
      },
      scales: {
        x: {
          ticks: { color: p.text, maxTicksLimit: 7, font: { size: 10 } },
          grid: { color: p.grid },
          border: { display: false },
        },
        y: {
          beginAtZero: true,
          ticks: { color: p.text, font: { size: 10 } },
          grid: { color: p.grid },
          border: { display: false },
        },
      },
    });

    trafficChart = new window.Chart(dom.trafficCanvas, {
      type: "line",
      data: {
        labels: [],
        datasets: [
          {
            label: "Web Requests/s",
            data: [],
            borderColor: p.httpLine,
            backgroundColor: makeVerticalGradient(dom.trafficCanvas, p.httpTop, p.httpBottom),
            fill: true,
            tension: 0.3,
            pointRadius: 0,
            borderWidth: 2.2,
          },
          {
            label: "UDP Packets/s",
            data: [],
            borderColor: p.udpLine,
            backgroundColor: makeVerticalGradient(dom.trafficCanvas, p.udpTop, p.udpBottom),
            fill: false,
            borderDash: [5, 4],
            tension: 0.3,
            pointRadius: 0,
            borderWidth: 1.8,
          },
        ],
      },
      options: makeOpts(),
    });

    latencyChart = new window.Chart(dom.latencyCanvas, {
      type: "line",
      data: {
        labels: [],
        datasets: [
          {
            label: "Response Time (ms)",
            data: [],
            borderColor: p.latLine,
            backgroundColor: makeVerticalGradient(dom.latencyCanvas, p.latTop, p.latBottom),
            fill: true,
            tension: 0.3,
            pointRadius: 0,
            borderWidth: 2.2,
            spanGaps: true,
          },
        ],
      },
      options: makeOpts(),
    });
  }

  function updateCharts(history) {
    const sliced = chartWindowSec > 0 ? history.slice(-chartWindowSec) : history;
    const labels = sliced.map((pt) => shortTime(pt.timestamp));
    const httpSeries = sliced.map((pt) => Number(pt.http_rps || 0));
    const udpSeries = sliced.map((pt) => Number(pt.udp_pps || 0));
    const latSeries = sliced.map((pt) =>
      pt.client_latency_ms === null || pt.client_latency_ms === undefined
        ? null
        : Number(pt.client_latency_ms)
    );

    if (trafficChart && latencyChart) {
      trafficChart.data.labels = labels;
      trafficChart.data.datasets[0].data = httpSeries;
      trafficChart.data.datasets[1].data = udpSeries;
      trafficChart.update("none");

      latencyChart.data.labels = labels;
      latencyChart.data.datasets[0].data = latSeries;
      latencyChart.update("none");
      return;
    }

    const p = chartPalette();
    drawFallbackChart(dom.trafficCanvas, labels, [
      { label: "Web", color: p.httpLine, data: httpSeries, dashed: false },
      { label: "UDP", color: p.udpLine, data: udpSeries, dashed: true },
    ]);
    drawFallbackChart(
      dom.latencyCanvas,
      labels,
      [{ label: "Latency", color: p.latLine, data: latSeries }],
      "ms"
    );
  }

  function updatePostureAndFlow(snapshot) {
    const totals = snapshot.totals || {};
    const net = snapshot.telemetry?.network || {};
    const probe = snapshot.telemetry?.client_probe;
    const ml = snapshot.ml_detection;
    const pendingHitl = Number(totals.pending_hitl || 0);
    const activeRules = Number(totals.active_rules || 0);
    const dropped = Number(totals.total_packets_dropped || 0);
    const rps = Number(net.http_rps || 0);

    // Visual Flow Strip Node 1: Incoming Traffic
    const trafficLabel = rps > 60 ? "Flood Spike" : "Baseline";
    dom.flowTrafficSub.textContent = `${rps.toFixed(1)} req/s · ${trafficLabel}`;

    // Visual Flow Strip Node 2: A2A -> MCP -> iptables-nft + Topbar Posture
    dom.flowNodeShield.classList.remove("is-mitigating", "is-review", "is-alert");
    if (pendingHitl > 0) {
      dom.posturePill.className = "posture-pill posture-hitl";
      dom.postureLabel.textContent = `HITL Pending (${pendingHitl})`;
      dom.flowNodeShield.classList.add("is-review");
      dom.flowShieldIcon.className = "flow-icon flow-icon-amber";
      dom.flowShieldSub.textContent = `TASK_STATE_INPUT_REQUIRED (${pendingHitl})`;
    } else if (ml && ml.is_anomaly) {
      dom.posturePill.className = "posture-pill posture-alert";
      dom.postureLabel.textContent = `Anomaly: ${String(ml.attack_type || "FLOOD")}`;
      dom.flowNodeShield.classList.add("is-alert");
      dom.flowShieldIcon.className = "flow-icon flow-icon-red";
      dom.flowShieldSub.textContent = `AnalyzerAgent flagged ${String(ml.attack_type || "anomaly")}`;
    } else if (activeRules > 0) {
      dom.posturePill.className = "posture-pill posture-mitigating";
      dom.postureLabel.textContent = `Mitigating (${activeRules} rule${activeRules > 1 ? "s" : ""})`;
      dom.flowNodeShield.classList.add("is-mitigating");
      dom.flowShieldIcon.className = "flow-icon flow-icon-blue";
      dom.flowShieldSub.textContent = `${dropped.toLocaleString()} pkts dropped · ${activeRules} active`;
    } else {
      dom.posturePill.className = "posture-pill posture-nominal";
      dom.postureLabel.textContent = "Baseline NORMAL";
      dom.flowShieldIcon.className = "flow-icon flow-icon-green";
      dom.flowShieldSub.textContent = "Analyzer NORMAL · 0 rules active";
    }

    // Visual Flow Strip Node 3: Legit Client (10.200.0.20)
    if (probe) {
      const ms = Number(probe.latency_ms).toFixed(1);
      const code = probe.status_code || 200;
      dom.flowServiceSub.textContent = probe.healthy
        ? `HTTP ${code} OK · ${ms} ms`
        : `HTTP ${code} Degraded (${ms} ms)`;
    } else {
      dom.flowServiceSub.textContent = "Awaiting ns-client probe\u2026";
    }
  }

  function renderMlPanel(ml) {
    if (!ml) {
      dom.mlAttackType.textContent = "NORMAL";
      dom.mlAttackType.className = "pill pill-neutral";
      dom.mlSeverity.textContent = "NORMAL";
      dom.mlSeverity.className = "pill pill-ok";
      dom.mlScore.textContent = "--";
      dom.mlVerdict.textContent = "Baseline NORMAL (IsolationForest)";
      dom.aiVerdictSub.textContent = "Sustained-window guard (2 windows) monitoring HTTP/UDP telemetry.";
      dom.aiFriendlyBanner.classList.remove("is-alert");
      return;
    }

    const sev = String(ml.severity || "NORMAL").toUpperCase();
    const atk = String(ml.attack_type || "NORMAL").toUpperCase();
    const score = Number(ml.anomaly_score ?? 0);
    const isAnom = Boolean(ml.is_anomaly);

    dom.mlAttackType.textContent = atk;
    dom.mlAttackType.className = isAnom ? "pill pill-danger" : "pill pill-neutral";
    dom.mlSeverity.textContent = sev;
    dom.mlSeverity.className = isAnom ? "pill pill-danger" : "pill pill-ok";
    dom.mlScore.textContent = score.toFixed(4);
    dom.aiFriendlyBanner.classList.toggle("is-alert", isAnom);

    if (isAnom) {
      dom.mlVerdict.textContent = `Detected ${atk} (score ${score.toFixed(4)})`;
      dom.aiVerdictSub.textContent = "Emitting A2A 1.0 threat.alert with Baseline Deviation Indicators to ResponsePlannerAgent.";
      if (dom.mlTechDetails) dom.mlTechDetails.open = true;
    } else {
      dom.mlVerdict.textContent = "Baseline NORMAL (IsolationForest)";
      dom.aiVerdictSub.textContent = "No flooding anomaly in current 1-second window.";
    }

    const devs = ml.deviations || {};
    const entries = Object.entries(devs);
    if (!entries.length) {
      dom.mlDeviationsList.innerHTML = '<div class="empty-state">No deviation signals yet.</div>';
      return;
    }

    dom.mlDeviationsList.innerHTML = entries
      .map(([name, val]) => {
        const z = Number(val || 0);
        const absZ = Math.abs(z);
        const widthPct = Math.min(100, Math.round((absZ / 10) * 100));
        const dark = isDarkTheme();
        const color =
          absZ >= 5
            ? dark ? "#ff453a" : "#b42318"
            : absZ >= 2.5
              ? dark ? "#ff9f0a" : "#92400e"
              : dark ? "#2997ff" : "#0066cc";
        const sign = z >= 0 ? "+" : "";
        return `
          <div class="dev-row">
            <div class="dev-meta">
              <span class="dev-name">${escapeHtml(name)}</span>
              <span class="dev-val" style="color:${color}">${sign}${z.toFixed(2)}&sigma;</span>
            </div>
            <div class="dev-bar-bg">
              <div class="dev-bar-fill" style="width:${Math.max(4, widthPct)}%; background:${color}"></div>
            </div>
          </div>
        `;
      })
      .join("");
  }

  function renderHitlQueue(pending) {
    dom.hitlBadge.textContent = `${pending.length} pending`;
    dom.hitlBadge.className = pending.length > 0 ? "pill pill-warn" : "pill pill-neutral";
    dom.kpiHitlCard.classList.toggle("has-pending", pending.length > 0);
    dom.hitlPanel.classList.toggle("is-attention", pending.length > 0);
    dom.kpiHitlSub.textContent = pending.length > 0 ? "TASK_STATE_INPUT_REQUIRED" : "All clear";

    if (!pending.length) {
      dom.hitlQueue.innerHTML =
        '<div class="empty-state">No A2A tasks paused in TASK_STATE_INPUT_REQUIRED.</div>';
      return;
    }

    dom.hitlQueue.innerHTML = pending
      .map((item) => {
        const p = item.proposal || {};
        const title = `${p.policy_id || "POLICY"} · ${friendlyAction(p.action)}`;
        const proto = p.protocol || "tcp";
        const port = p.port || p.target_port || 8080;
        const target = p.target_ip
          ? `${p.target_ip} (${proto})`
          : `${proto}/${port} · hashlimit ${p.rate || "25/sec"} burst ${p.burst || 40} (mode ${p.hashlimit_mode || "srcip"})`;
        return `
          <div class="hitl-item">
            <div class="hitl-item-top">
              <span class="hitl-title mono">${escapeHtml(title)}</span>
              <span class="pill pill-input_required">INPUT_REQUIRED</span>
            </div>
            <div class="hitl-meta">${escapeHtml(item.summary || "HITL confirmation required before kernel enforcement.")}</div>
            <div class="hitl-meta mono">Target: ${escapeHtml(target)}</div>
            <div class="hitl-actions">
              <button class="btn btn-approve" data-hitl-action="approve" data-task-id="${escapeHtml(item.id)}">Approve</button>
              <button class="btn btn-reject" data-hitl-action="reject" data-task-id="${escapeHtml(item.id)}">Reject</button>
            </div>
          </div>
        `;
      })
      .join("");

    dom.hitlQueue.querySelectorAll("button[data-hitl-action]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const taskId = btn.dataset.taskId;
        const action = btn.dataset.hitlAction;
        btn.disabled = true;
        const res = await adminPost(`/api/hitl/${encodeURIComponent(taskId)}/${action}`, {
          operator: "soc-operator",
          reason: `Operator ${action}d via SOC Dashboard`,
        });
        if (res) {
          showToast(
            action === "approve"
              ? "Approved: iptables-nft rule enforced in AISHIELD_DDOS."
              : "Rejected: mitigation proposal dismissed.",
            action === "approve" ? "ok" : "warn"
          );
          await fetchRestSnapshot();
        } else {
          btn.disabled = false;
        }
      });
    });
  }

  function renderRules(rules) {
    dom.rulesBadge.textContent = `${rules.length} active`;
    dom.rulesBadge.className = rules.length > 0 ? "pill pill-brand" : "pill pill-neutral";
    dom.navRulesCount.textContent = String(rules.length);

    if (!rules.length) {
      dom.rulesTbody.innerHTML =
        '<tr><td colspan="5" class="empty-cell">Chain AISHIELD_DDOS has no active blocks.</td></tr>';
      return;
    }

    dom.rulesTbody.innerHTML = rules
      .map((r) => {
        const isBlock = r.action === "DROP_IP";
        const typeLabel = isBlock ? "DROP_IP" : "RATE_LIMIT";
        const pillCls = isBlock ? "pill pill-danger" : "pill pill-warn";
        const target = r.port ? `${r.protocol || "tcp"}/${r.port} (${r.rate || ""})` : r.target;
        const pkts = Number(r.packets_dropped || 0).toLocaleString();
        const bytes = formatBytes(r.bytes_dropped || 0);
        const ttl = formatDuration(r.ttl_remaining_seconds);
        const comment = r.comment || `aishield:${r.rule_id}`;
        return `
          <tr>
            <td data-label="Action"><span class="${pillCls}">${escapeHtml(typeLabel)}</span></td>
            <td data-label="Target" class="mono">${escapeHtml(target)}</td>
            <td data-label="Dropped" class="num counter-hot">${pkts} <span style="color:var(--text-muted);font-weight:400">(${escapeHtml(bytes)})</span></td>
            <td data-label="TTL" class="num mono">${escapeHtml(ttl)}</td>
            <td data-label="Rule Tag">
              <button type="button" class="chip-copy" data-copy-text="${escapeHtml(comment)}" title="Copy ${escapeHtml(comment)}">
                ${escapeHtml(r.rule_id)}
              </button>
            </td>
          </tr>
        `;
      })
      .join("");

    dom.rulesTbody.querySelectorAll(".chip-copy").forEach((btn) => {
      btn.addEventListener("click", () => copyToClipboard(btn.dataset.copyText, "Firewall rule tag"));
    });
  }

  function renderTopSources(sources) {
    if (!sources || !sources.length) {
      dom.topSourcesList.innerHTML = '<div class="empty-state">No active source IPs observed.</div>';
      return;
    }
    dom.topSourcesList.innerHTML = sources
      .slice(0, 6)
      .map((s) => {
        const pct = Math.min(100, Math.round(Number(s.share || 0) * 100));
        const tag = s.ip === "10.200.0.20" ? " (ns-client · Exempted)" : "";
        return `
          <div class="source-row">
            <div class="source-meta">
              <span><strong class="mono">${escapeHtml(s.ip)}</strong><span style="color:var(--text-muted)">${tag}</span></span>
              <span class="mono">${Number(s.packets || 0)} pkts (${pct}%)</span>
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
    dom.navTasksCount.textContent = String(tasks.length);
    currentTasksById = new Map(tasks.map((t) => [t.id, t]));

    const filtered = tasks.filter((t) => {
      const shortState = String(t.state || "").replace("TASK_STATE_", "");
      if (activeTaskFilter !== "ALL" && shortState !== activeTaskFilter) return false;
      if (activeTaskQuery && !JSON.stringify(t).toLowerCase().includes(activeTaskQuery)) {
        return false;
      }
      return true;
    });

    dom.tasksBadge.textContent =
      filtered.length === tasks.length
        ? `${tasks.length} tasks`
        : `${filtered.length} / ${tasks.length}`;

    if (!filtered.length) {
      const emptyKey = `empty:${activeTaskFilter}:${activeTaskQuery}`;
      if (lastTasksSignature === emptyKey) return;
      lastTasksSignature = emptyKey;
      dom.tasksTbody.innerHTML =
        '<tr><td colspan="5" class="empty-cell">No matching A2A tasks.</td></tr>';
      return;
    }

    if (dom.inspectorDialog?.open) return;

    const topRows = filtered.slice(0, 25);
    const nextSig = topRows
      .map((t) => `${t.id}:${t.state}:${t.updatedAt}:${t.receipt_sha256 || ""}`)
      .join("|");
    if (nextSig === lastTasksSignature) return;
    lastTasksSignature = nextSig;

    dom.tasksTbody.innerHTML = topRows
      .map((t) => {
        const p = t.proposal || {};
        const st = friendlyState(t.state);
        const policyLabel = p.policy_id
          ? `${p.policy_id} · ${friendlyAction(p.action)}`
          : friendlyAction(p.action);
        const violation = t.violated_category
          ? `<span class="pill pill-danger violation-chip">${escapeHtml(t.violated_category)}</span>`
          : "";
        const receiptCell = t.receipt_sha256
          ? `<div class="proof-cell-group">
               <button type="button" class="chip-copy" data-copy-receipt="${escapeHtml(t.receipt_sha256)}" title="Copy full SHA-256 receipt">${escapeHtml(t.receipt_sha256.slice(0, 12))}&hellip;</button>
               <button type="button" class="btn btn-secondary btn-xs row-inspect-btn" data-inspect-btn="${escapeHtml(t.id)}">Details</button>
             </div>`
          : `<button type="button" class="btn btn-secondary btn-xs row-inspect-btn" data-inspect-btn="${escapeHtml(t.id)}">Details</button>`;
        return `
          <tr class="task-row" data-inspect-task="${escapeHtml(t.id)}">
            <td data-label="Time (UTC)" class="mono tabular">${escapeHtml(shortTime(t.updatedAt))}</td>
            <td data-label="A2A State"><span class="${st.cls}">${escapeHtml(st.label)}</span></td>
            <td data-label="Policy / Action" class="mono">${escapeHtml(policyLabel)}</td>
            <td data-label="Summary / Guardrail">${violation}${escapeHtml(t.summary || t.outcome?.reason || "")}</td>
            <td data-label="SHA-256 Receipt">${receiptCell}</td>
          </tr>
        `;
      })
      .join("");

    dom.tasksTbody.querySelectorAll("[data-copy-receipt]").forEach((btn) => {
      btn.addEventListener("click", (e) => {
        e.stopPropagation();
        copyToClipboard(btn.dataset.copyReceipt, "SHA-256 proof");
      });
    });

    dom.tasksTbody.querySelectorAll("[data-inspect-btn]").forEach((btn) => {
      btn.addEventListener("click", (e) => {
        e.stopPropagation();
        openTaskInspector(btn.dataset.inspectBtn);
      });
    });

    dom.tasksTbody.querySelectorAll("tr[data-inspect-task]").forEach((row) => {
      row.addEventListener("click", () => openTaskInspector(row.dataset.inspectTask));
    });
  }

  function setDotStatus(el, statusStr) {
    if (!el) return;
    el.classList.remove("online", "offline");
    if (statusStr === "online" || statusStr === "remote") el.classList.add("online");
    else if (statusStr === "offline") el.classList.add("offline");
  }

  function renderSnapshot(snapshot) {
    if (streamPaused) {
      bufferedSnapshot = snapshot;
      return;
    }
    latestSnapshot = snapshot;
    const net = snapshot.telemetry?.network || {};
    const probe = snapshot.telemetry?.client_probe;
    const totals = snapshot.totals || {};
    const comps = snapshot.components || {};

    const modeStr = String(snapshot.firewall_mode || "live").toLowerCase();
    dom.fwMode.textContent = modeStr === "live" ? "Live Mode" : "Simulation";
    setDotStatus(dom.compTelemetry, comps.telemetry);
    setDotStatus(dom.compFirewall, comps.firewall);
    setDotStatus(dom.compApproval, comps.approval_agent);
    setDotStatus(dom.compPlanner, comps.planner_agent);
    setDotStatus(dom.compAnalyzer, comps.analyzer_agent);

    const rps = Number(net.http_rps || 0);
    const burst = Number(net.burst_ratio || 0);
    dom.kpiHttpRps.innerHTML = `${rps.toFixed(1)} <small>req/s</small>`;
    dom.kpiBurst.textContent = burst >= 4 ? `Traffic spike (${burst.toFixed(1)}x)` : "Steady baseline";
    dom.kpiUdpPps.textContent = `${Number(net.udp_pps || 0).toFixed(1)} pkt/s`;
    dom.kpiBps.textContent = `${(Number(net.bytes_per_sec || 0) / 1000).toFixed(1)} KB/s`;

    if (probe) {
      const ms = Number(probe.latency_ms);
      const code = probe.status_code || 200;
      dom.kpiClientLatency.innerHTML = `${ms.toFixed(1)} <small>ms</small>`;
      dom.kpiClientHealth.textContent = probe.healthy ? `HTTP ${code} OK · Healthy` : `HTTP ${code} · Degraded`;
      dom.kpiClientHealth.style.color = probe.healthy ? "var(--green-ink)" : "var(--red-ink)";
      dom.latencySlaPill.textContent = probe.healthy ? `HTTP ${code} OK` : `HTTP ${code} Degraded`;
      dom.latencySlaPill.className = probe.healthy ? "pill pill-ok" : "pill pill-danger";
    } else {
      dom.kpiClientLatency.innerHTML = `-- <small>ms</small>`;
      dom.kpiClientHealth.textContent = "Awaiting ns-client probe\u2026";
      dom.kpiClientHealth.style.color = "";
    }

    dom.kpiDroppedPkts.textContent = Number(totals.total_packets_dropped || 0).toLocaleString();
    dom.kpiDroppedBytes.textContent = `${formatBytes(totals.total_bytes_dropped || 0)} dropped in AISHIELD_DDOS`;
    dom.kpiPendingHitl.textContent = String(totals.pending_hitl || 0);
    dom.kpiTopShare.textContent = `${Math.round(Number(net.top_ip_share || 0) * 100)}%`;
    dom.kpiEntropy.textContent = Number(net.src_ip_entropy_norm || 0).toFixed(2);

    updatePostureAndFlow(snapshot);
    updateCharts(snapshot.history || []);
    renderMlPanel(snapshot.ml_detection || null);
    renderHitlQueue(snapshot.pending_hitl || []);
    renderRules(snapshot.rules || []);
    renderTopSources(net.top_sources || []);
    renderTasks(snapshot.tasks || []);
  }

  async function fetchRestSnapshot() {
    try {
      const resp = await fetch("/api/state");
      if (resp.ok) {
        const snap = await resp.json();
        const wasPaused = streamPaused;
        streamPaused = false;
        renderSnapshot(snap);
        streamPaused = wasPaused;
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
      dom.wsStatus.textContent = "Live";
      dom.wsStatus.className = "pill pill-ok";
    });

    ws.addEventListener("message", (event) => {
      try {
        renderSnapshot(JSON.parse(event.data));
      } catch {
        // Ignore malformed frame.
      }
    });

    ws.addEventListener("close", () => {
      dom.wsStatus.textContent = "Reconnecting";
      dom.wsStatus.className = "pill pill-warn";
      window.setTimeout(connectWebSocket, reconnectDelayMs);
      reconnectDelayMs = Math.min(reconnectDelayMs * 2, 10000);
    });

    ws.addEventListener("error", () => {
      ws.close();
    });
  }

  window.addEventListener("DOMContentLoaded", () => {
    installDialogLightDismissFallback();
    syncThemeButton();
    refreshAuthUi();
    initCharts();
    fetchRestSnapshot();
    connectWebSocket();
  });
})();
