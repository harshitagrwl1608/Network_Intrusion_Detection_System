/* dashboard/static/dashboard.js
   NetGuard IDS Professional SOC Dashboard & Forensics Suite
   Full client-side controller supporting all 10 workspaces.
*/

"use strict";

// ── State variables ──
let activityChart = null;
let trafficOverviewChart = null;
let attackTypesDonut = null;
let _overviewDays = 7;
let _sseSource = null;
let _activeTab = "all";           // "all" | "live" | "history"
let _historyDays = 7;
let _serverClockOffsetMs = 0;
let _uptimeBaseSeconds = null;
let _uptimeSyncedAtMs = 0;
let _sidebarAlertCount = 0;
let _sidebarDbSummary = "";
let _alertsCache = [];
let _rulesMetadataCache = [];
let _currentTrafficPage = 1;
let _totalTrafficPages = 1;
let _currentModalAlert = null;
let _calYear = new Date().getFullYear();
let _calMonth = new Date().getMonth() + 1;
let _calSelectedDay = null;
let _calDayData = {};
let _calDayAbortController = null;
let _pollInFlight = false;
let _currentCaseId = null;
let _csrfToken = document.querySelector('meta[name="csrf-token"]')?.getAttribute('content') || "";

async function fetchWithTimeout(url, options = {}, timeoutMs = 8000) {
  const controller = new AbortController();
  const callerSignal = options.signal;
  if (callerSignal) {
    if (callerSignal.aborted) {
      controller.abort();
    } else {
      callerSignal.addEventListener("abort", () => controller.abort(), { once: true });
    }
  }
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    return await fetch(url, { ...options, signal: controller.signal });
  } finally {
    clearTimeout(timer);
  }
}

async function initCsrf() {
  if (_csrfToken) return;
  try {
    const res = await fetchWithTimeout("/api/csrf-token");
    const data = await res.json();
    _csrfToken = data.csrf_token || "";
  } catch (e) {
    console.warn("Could not load CSRF token:", e);
  }
}

function getAuthHeaders(extra = {}) {
  const h = { ...extra };
  if (_csrfToken) {
    h["X-CSRFToken"] = _csrfToken;
  }
  return h;
}

const CAL_MONTHS = [
  "January", "February", "March", "April", "May", "June",
  "July", "August", "September", "October", "November", "December"
];

// ── Utility: Escape HTML ──
function escapeHtml(str) {
  if (!str) return "";
  return String(str)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#039;");
}

// ── Sidebar & Topbar Helpers ──
function toggleSidebar() {
  const sb = document.getElementById("app-sidebar");
  if (sb) sb.classList.toggle("collapsed");
}

function handleGlobalSearch(rawQuery) {
  const q = (rawQuery || "").trim();
  if (!q) return;
  if (q.includes(":") || q.includes("/") || /^\d{1,3}\.\d{1,3}\./.test(q)) {
    const kql = q.includes(":") ? q : `src_ip : "${q}" or dst_ip : "${q}"`;
    switchWorkspace("traffic");
    const input = document.getElementById("traffic-kql-input");
    if (input) input.value = kql;
    if (typeof executeKqlSearch === "function") executeKqlSearch(1);
  } else {
    switchWorkspace("hunting");
    const hInput = document.getElementById("hunting-query-input");
    if (hInput) hInput.value = q;
    if (typeof runThreatHunt === "function") runThreatHunt();
  }
}

function setOverviewChartMode(mode) {
  const tlWrap = document.getElementById("timeline-chart-wrap");
  const ruleWrap = document.getElementById("rules-chart-wrap");
  const btnTl = document.getElementById("btn-chart-timeline");
  const btnRules = document.getElementById("btn-chart-rules");
  if (mode === "rules") {
    tlWrap?.classList.add("hidden");
    ruleWrap?.classList.remove("hidden");
    btnTl?.classList.remove("active");
    btnRules?.classList.add("active");
  } else {
    ruleWrap?.classList.add("hidden");
    tlWrap?.classList.remove("hidden");
    btnRules?.classList.remove("active");
    btnTl?.classList.add("active");
  }
}

function onOverviewRangeChange(days) {
  _overviewDays = parseInt(days, 10) || 7;
  loadOverviewTelemetry(_overviewDays);
}

function renderSparklineSvg(elId, values, strokeColor) {
  const el = document.getElementById(elId);
  if (!el) return;
  const pts = Array.isArray(values) && values.length >= 2 ? values : [0, 0, 0, 0];
  const w = 120, h = 26, pad = 2;
  const maxVal = Math.max(...pts, 1);
  const stepX = (w - pad * 2) / Math.max(1, pts.length - 1);
  const coords = pts.map((v, i) => {
    const x = (pad + i * stepX).toFixed(1);
    const y = (h - pad - ((v / maxVal) * (h - pad * 2))).toFixed(1);
    return `${x},${y}`;
  });
  const linePath = `M ${coords.join(" L ")}`;
  const areaPath = `${linePath} L ${(w - pad).toFixed(1)},${h} L ${pad},${h} Z`;
  const gradId = `spg-${elId}`;
  el.innerHTML = `
    <svg viewBox="0 0 ${w} ${h}" preserveAspectRatio="none" aria-hidden="true">
      <defs>
        <linearGradient id="${gradId}" x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stop-color="${strokeColor}" stop-opacity="0.32"/>
          <stop offset="100%" stop-color="${strokeColor}" stop-opacity="0"/>
        </linearGradient>
      </defs>
      <path d="${areaPath}" fill="url(#${gradId})"/>
      <path d="${linePath}" fill="none" stroke="${strokeColor}" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"/>
    </svg>
  `;
}

function initOverviewCharts() {
  const tlCanvas = document.getElementById("trafficOverviewChart");
  if (tlCanvas) {
    trafficOverviewChart = new Chart(tlCanvas.getContext("2d"), {
      type: "line",
      data: { labels: [], datasets: [] },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        interaction: { mode: "index", intersect: false },
        plugins: {
          legend: {
            labels: { color: "#94a3b8", font: { family: "'Inter', sans-serif", size: 11 }, usePointStyle: true, boxWidth: 8 },
          },
          tooltip: {
            backgroundColor: "rgba(15, 23, 42, 0.95)",
            borderColor: "rgba(99, 130, 255, 0.25)",
            borderWidth: 1,
            titleColor: "#e2e8f0",
            bodyColor: "#cbd5e1",
          },
        },
        scales: {
          x: {
            ticks: { color: "#64748b", font: { size: 10, family: "'JetBrains Mono', monospace" }, maxTicksLimit: 8 },
            grid: { color: "rgba(99, 130, 255, 0.05)" },
          },
          y: {
            beginAtZero: true,
            ticks: { color: "#64748b", font: { size: 10 } },
            grid: { color: "rgba(99, 130, 255, 0.07)" },
          },
        },
      },
    });
  }

  const dCanvas = document.getElementById("attackTypesDonut");
  if (dCanvas) {
    attackTypesDonut = new Chart(dCanvas.getContext("2d"), {
      type: "doughnut",
      data: { labels: [], datasets: [{ data: [], backgroundColor: [], borderWidth: 0 }] },
      options: {
        responsive: true,
        maintainAspectRatio: true,
        cutout: "70%",
        plugins: {
          legend: { display: false },
          tooltip: {
            backgroundColor: "rgba(15, 23, 42, 0.95)",
            borderColor: "rgba(99, 130, 255, 0.25)",
            borderWidth: 1,
          },
        },
      },
    });
  }
}

const DONUT_PALETTE = ["#3b82f6", "#ef4444", "#f59e0b", "#10b981", "#a855f7", "#64748b"];

async function loadOverviewTelemetry(days = _overviewDays) {
  try {
    const data = await fetchWithTimeout(`/api/overview/telemetry?days=${days}`).then(r => r.json());
    const winTag = document.getElementById("kpi-win-tag-1");
    if (winTag) winTag.textContent = days === 1 ? "24h" : `${days}d`;

    const totEl = document.getElementById("kpi-total-alerts");
    if (totEl) totEl.textContent = (data.total_alerts ?? 0).toLocaleString();
    const highEl = document.getElementById("kpi-high-alerts");
    if (highEl) highEl.textContent = (data.high_alerts ?? 0).toLocaleString();
    const bytesEl = document.getElementById("kpi-traffic-bytes");
    if (bytesEl) bytesEl.textContent = formatBytes(data.total_bytes || 0);
    const pktsSub = document.getElementById("kpi-packets-sub");
    if (pktsSub) pktsSub.textContent = `${(data.total_packets ?? 0).toLocaleString()} pkts`;
    const devEl = document.getElementById("device-count");
    if (devEl) devEl.textContent = (data.device_count ?? 0).toLocaleString();
    const flowSub = document.getElementById("kpi-flows-sub");
    if (flowSub) flowSub.textContent = `${(data.active_flows ?? 0).toLocaleString()} flows`;

    const setDelta = (id, val) => {
      const el = document.getElementById(id);
      if (!el) return;
      if (val === null || val === undefined) {
        el.textContent = "baseline";
        el.className = "kpi-delta";
      } else {
        const arrow = val >= 0 ? "↑" : "↓";
        el.textContent = `${arrow} ${Math.abs(val)}%`;
        el.className = `kpi-delta ${val > 0 ? "up" : "down"}`;
      }
    };
    setDelta("delta-alerts", data.deltas?.alerts_pct);
    setDelta("delta-high", data.deltas?.high_pct);

    const sp = data.sparklines || {};
    renderSparklineSvg("spark-alerts", sp.alerts, "#3b82f6");
    renderSparklineSvg("spark-high", sp.high, "#ef4444");
    renderSparklineSvg("spark-bytes", sp.bytes, "#38bdf8");
    renderSparklineSvg("spark-flows", sp.flows, "#a855f7");
    renderSparklineSvg("spark-scans", sp.scans, "#10b981");

    // Traffic & Threat Timeline
    const tl = data.traffic_timeline || {};
    if (trafficOverviewChart && Array.isArray(tl.labels)) {
      trafficOverviewChart.data.labels = tl.labels;
      trafficOverviewChart.data.datasets = [
        {
          label: "Traffic Packets",
          data: tl.packets || [],
          borderColor: "#3b82f6",
          backgroundColor: "rgba(59, 130, 246, 0.12)",
          fill: true,
          tension: 0.35,
          pointRadius: 2.5,
          borderWidth: 2,
        },
        {
          label: "Suspicious Alerts",
          data: tl.suspicious || [],
          borderColor: "#f59e0b",
          backgroundColor: "rgba(245, 158, 11, 0.08)",
          fill: false,
          tension: 0.35,
          pointRadius: 2.5,
          borderWidth: 2,
        },
        {
          label: "High / Critical",
          data: tl.malicious || [],
          borderColor: "#ef4444",
          backgroundColor: "rgba(239, 68, 68, 0.1)",
          fill: false,
          tension: 0.35,
          pointRadius: 2.5,
          borderWidth: 2,
        },
      ];
      trafficOverviewChart.update();
    }

    // Donut + Legend
    const types = data.top_attack_types || [];
    const donutTotal = document.getElementById("donut-total-count");
    if (donutTotal) donutTotal.textContent = (data.total_alerts ?? 0).toLocaleString();
    const legendEl = document.getElementById("attack-types-legend");

    if (attackTypesDonut) {
      if (types.length) {
        attackTypesDonut.data.labels = types.map(t => t.label);
        attackTypesDonut.data.datasets[0].data = types.map(t => t.count);
        attackTypesDonut.data.datasets[0].backgroundColor = types.map((_, i) => DONUT_PALETTE[i % DONUT_PALETTE.length]);
      } else {
        attackTypesDonut.data.labels = ["No Alerts"];
        attackTypesDonut.data.datasets[0].data = [1];
        attackTypesDonut.data.datasets[0].backgroundColor = ["rgba(148,163,184,0.2)"];
      }
      attackTypesDonut.update();
    }

    if (legendEl) {
      if (!types.length) {
        legendEl.innerHTML = `<div class="empty-state" style="padding:12px 0;">No alerts in selected window.</div>`;
      } else {
        legendEl.innerHTML = types.map((t, i) => `
          <div class="donut-legend-item">
            <div class="donut-legend-left">
              <span class="donut-swatch" style="background:${DONUT_PALETTE[i % DONUT_PALETTE.length]}"></span>
              <span class="donut-legend-name" title="${escapeHtml(t.rule_name)}">${escapeHtml(t.label)}</span>
            </div>
            <span class="donut-legend-val">${t.pct}% (${t.count})</span>
          </div>
        `).join("");
      }
    }
  } catch (e) {
    console.warn("Overview telemetry load failed:", e);
  }
}

function _formatDateTimeLocal(ms) {
  const d = new Date(ms);
  const p = n => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`;
}

function _formatDurationHMS(totalSeconds) {
  const s = Math.max(0, Math.floor(totalSeconds));
  const hrs = Math.floor(s / 3600);
  const mins = Math.floor((s % 3600) / 60);
  const secs = s % 60;
  const p = n => String(n).padStart(2, "0");
  return `${p(hrs)}:${p(mins)}:${p(secs)}`;
}

function startLiveClockTicker() {
  setInterval(() => {
    const st = document.getElementById("server-time");
    if (st) {
      st.textContent = _formatDateTimeLocal(Date.now() + _serverClockOffsetMs);
    }
    if (_uptimeBaseSeconds !== null) {
      const elapsed = Math.floor((Date.now() - _uptimeSyncedAtMs) / 1000);
      const upStr = _formatDurationHMS(_uptimeBaseSeconds + Math.max(0, elapsed));
      const sbSub = document.getElementById("sidebar-status-sub");
      if (sbSub) {
        sbSub.textContent = `Up ${upStr} · ${_sidebarAlertCount} alerts`;
      }
      const metaEl = document.getElementById("sys-status-meta");
      if (metaEl && _sidebarDbSummary) {
        metaEl.textContent = `Uptime: ${upStr} · ${_sidebarDbSummary}`;
      }
    }
  }, 1000);
}

let _sysMetricsInFlight = false;

function _formatBitrate(kbps) {
  const k = Number(kbps || 0);
  if (k >= 1000) return `${(k / 1000).toFixed(2)} Mbps`;
  return `${k.toFixed(1)} kbps`;
}

async function loadSystemStatusBars() {
  if (_sysMetricsInFlight) return;
  _sysMetricsInFlight = true;
  try {
    const sys = await fetchWithTimeout("/api/system/metrics").then(r => r.json());
    const ht = sys.host_telemetry || {};
    const cpu = Math.min(100, Math.max(0, Number(ht.cpu_percent || 0)));
    const mem = Math.min(100, Math.max(0, Number(ht.memory_percent || 0)));
    const disk = Math.min(100, Math.max(0, Number(ht.disk_percent || 0)));
    const pps = Number(ht.capture_pps || 0);
    const kbps = Number(ht.capture_kbps || 0);
    const ppsPct = Math.min(100, pps > 0 ? Math.max(8, Math.log10(pps + 1) * 28) : 0);

    const setBar = (pctId, barId, val, label) => {
      const pEl = document.getElementById(pctId);
      const bEl = document.getElementById(barId);
      if (pEl) pEl.textContent = label ?? `${val.toFixed(1)}%`;
      if (bEl) bEl.style.width = `${val}%`;
    };
    const setSub = (id, text) => {
      const el = document.getElementById(id);
      if (el) el.textContent = text;
    };

    const cpuHeadline = ht.cpu_cores
      ? `${cpu.toFixed(1)}% · ${ht.cpu_cores} cores`
      : `${cpu.toFixed(1)}%`;
    setBar("sys-cpu-pct", "sys-cpu-bar", cpu, cpuHeadline);
    setSub(
      "sys-cpu-sub",
      `Load 1m/5m/15m: ${Number(ht.load_avg_1m || 0).toFixed(2)} / ${Number(ht.load_avg_5m || 0).toFixed(2)} / ${Number(ht.load_avg_15m || 0).toFixed(2)}${ht.physical_cores ? ` · ${ht.physical_cores}C/${ht.cpu_cores || ht.physical_cores}T` : ""}`
    );

    const memHeadline = ht.mem_total_gb
      ? `${mem.toFixed(1)}% · ${Number(ht.mem_used_gb || 0).toFixed(2)} / ${Number(ht.mem_total_gb).toFixed(2)} GB`
      : `${mem.toFixed(1)}%`;
    setBar("sys-mem-pct", "sys-mem-bar", mem, memHeadline);
    setSub(
      "sys-mem-sub",
      `Free RAM: ${Number(ht.mem_avail_gb || 0).toFixed(2)} GB · NetGuard RSS: ${Number(ht.proc_rss_mb || 0).toFixed(1)} MB`
    );

    const diskHeadline = ht.disk_total_gb
      ? `${disk.toFixed(1)}% · ${Number(ht.disk_used_gb || 0).toFixed(1)} / ${Number(ht.disk_total_gb).toFixed(1)} GB`
      : `${disk.toFixed(1)}%`;
    setBar("sys-disk-pct", "sys-disk-bar", disk, diskHeadline);
    setSub(
      "sys-disk-sub",
      `Free: ${Number(ht.disk_free_gb || 0).toFixed(1)} GB · Active Flows (60s): ${Number(ht.active_flows_60s || 0).toLocaleString()}`
    );

    const ppsHeadline = kbps > 0
      ? `${pps.toFixed(1)} pps · ${_formatBitrate(kbps)}`
      : `${pps.toFixed(1)} pps`;
    setBar("sys-pps-val", "sys-pps-bar", ppsPct, ppsHeadline);
    const totalPkts = Number(ht.total_packets_captured || ht.db_total_packets || 0);
    const dropsTotal = Number(ht.queue_drops || 0) + Number(ht.kernel_drops || 0);
    const pipeTag = ht.capture_backend && ht.capture_backend !== "unknown"
      ? ` · ${ht.adaptive_mode || "HYBRID"} (${Number(ht.fast_parsed_pct || 0).toFixed(0)}% fast · drops ${dropsTotal})`
      : "";
    setSub(
      "sys-pps-sub",
      `Peak: ${Number(ht.peak_pps || 0).toFixed(1)} pps · Avg: ${Number(ht.avg_pps || 0).toFixed(1)} pps · Lat: ${Number(ht.avg_latency_us || 0).toFixed(0)} µs · ${totalPkts.toLocaleString()} pkts (${ht.interface || "auto"})${pipeTag}`
    );

    if (typeof sys.uptime_seconds === "number") {
      _uptimeBaseSeconds = sys.uptime_seconds;
      _uptimeSyncedAtMs = Date.now();
    }
    if (sys.storage) {
      _sidebarAlertCount = sys.storage.alert_count ?? _sidebarAlertCount;
      _sidebarDbSummary = `DB: ${sys.storage.db_size_mb} MB (${Number(sys.storage.flow_count || 0).toLocaleString()} flows · ${Number(ht.db_total_packets || 0).toLocaleString()} logged pkts)`;
    }

    const metaEl = document.getElementById("sys-status-meta");
    if (metaEl && sys.storage) {
      metaEl.textContent = `Uptime: ${sys.uptime_str || "—"} · ${_sidebarDbSummary}`;
    }
    const sbSub = document.getElementById("sidebar-status-sub");
    if (sbSub && sys.storage) {
      sbSub.textContent = `Up ${sys.uptime_str || "00:00:00"} · ${_sidebarAlertCount} alerts`;
    }
  } catch (e) {
    console.warn("System status bars failed:", e);
  } finally {
    _sysMetricsInFlight = false;
  }
}

// ── Toast Notifications ──
function showToast(message, type = "success") {
  const container = document.getElementById("toast-container");
  if (!container) return;
  const toast = document.createElement("div");
  toast.className = `toast ${type}`;
  toast.innerHTML = `<span>${type === 'success' ? '✓' : '⚠'}</span> <span>${escapeHtml(message)}</span>`;
  container.appendChild(toast);
  setTimeout(() => {
    toast.style.opacity = "0";
    toast.style.transform = "translateX(100%)";
    toast.style.transition = "all 0.3s";
    setTimeout(() => toast.remove(), 300);
  }, 4000);
}

// ── Workspace Switching (Phase 3) ──
function switchWorkspace(name) {
  document.querySelectorAll(".nav-tab").forEach(t => {
    t.classList.toggle("active", t.getAttribute("data-workspace") === name);
  });
  document.querySelectorAll(".workspace-pane").forEach(p => {
    p.classList.toggle("hidden", p.id !== `ws-${name}`);
  });

  if (name === "traffic") {
    loadTraffic(1);
  } else if (name === "pcap") {
    loadPcapJobs();
  } else if (name === "cases") {
    loadCases();
  } else if (name === "devices") {
    loadDevices();
  } else if (name === "health") {
    loadRuleHealth();
  } else if (name === "settings") {
    loadSettings();
    loadNotificationConfig();
  } else if (name === "alerts") {
    if (_activeTab === "all") loadAllAlerts();
    else if (_activeTab === "live") loadLiveAlerts();
    else loadHistory(_historyDays);
  } else if (name === "hunting") {
    const tbody = document.getElementById("hunting-results-tbody");
    if (tbody && tbody.querySelector(".empty-state") && !document.getElementById("hunting-query-input")?.value?.trim()) {
      applyHuntingPreset("all_alerted_flows");
    }
  } else if (name === "calendar") {
    renderCalendar(_calYear, _calMonth);
    if (_calSelectedDay) calSelectDay(_calSelectedDay);
    else calLoadTodaySummary();
  } else if (name === "overview") {
    loadRecentAlerts();
  }
}

// ── Rule Metadata Inventory & Dynamic Dropdown (Phase 3) ──
async function loadRuleMetadata() {
  try {
    const rules = await fetchWithTimeout("/api/rules").then(r => r.json());
    if (Array.isArray(rules)) {
      _rulesMetadataCache = rules;
      const select = document.getElementById("alert-rule-filter");
      if (select) {
        const cur = select.value;
        select.innerHTML = `<option value="ALL">All Rules (${rules.length})</option>` +
          rules.map(r => `<option value="${r.rule_name}">${r.rule_name}</option>`).join("");
        if (cur) select.value = cur;
      }
      const label = document.getElementById("rules-active-label");
      if (label) {
        label.textContent = `${rules.length} Rules Active`;
      }
    }
  } catch (e) {
    console.warn("Failed to load /api/rules:", e);
  }
}

// ── Initialise Activity Chart ──
function initChart() {
  const canvas = document.getElementById("activityChart");
  if (!canvas) return;
  const ctx = canvas.getContext("2d");
  activityChart = new Chart(ctx, {
    type: "bar",
    data: { labels: [], datasets: [] },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      plugins: {
        legend: {
          labels: {
            color: "#94a3b8",
            font: { family: "'Inter', sans-serif", size: 10 },
            boxWidth: 10,
            padding: 10,
          },
        },
        tooltip: {
          backgroundColor: "rgba(15, 23, 42, 0.95)",
          borderColor: "rgba(99, 130, 255, 0.2)",
          borderWidth: 1,
          titleColor: "#e2e8f0",
          bodyColor: "#94a3b8",
          cornerRadius: 6,
        },
      },
      scales: {
        x: {
          stacked: true,
          ticks: { color: "#475569", font: { size: 10, family: "'JetBrains Mono', monospace" }, maxTicksLimit: 12 },
          grid: { color: "rgba(99, 130, 255, 0.05)" },
        },
        y: {
          stacked: true,
          beginAtZero: true,
          ticks: { color: "#475569", font: { size: 10 }, stepSize: 1 },
          grid: { color: "rgba(99, 130, 255, 0.07)" },
        },
      },
    },
  });
}

// ── Refresh Activity Chart ──
async function loadChart() {
  try {
    const data = await fetchWithTimeout("/api/chart").then(r => r.json());
    if (activityChart && data.labels && data.datasets) {
      activityChart.data.labels = data.labels;
      activityChart.data.datasets = data.datasets;
      activityChart.update();
    }
  } catch (e) {
    console.warn("Chart load failed:", e);
  }
}

// ── Fetch & render status KPIs ──
async function loadStatus() {
  try {
    const data = await fetchWithTimeout("/api/status").then(r => r.json());
    const level = data.threat_level || "clear";
    const label = level.charAt(0).toUpperCase() + level.slice(1);
    const dot   = document.getElementById("status-dot");
    const badge = document.getElementById("status-label");
    if (dot) dot.className = "status-dot " + level;
    if (badge) badge.textContent = label + " Threat";
    const tv = document.getElementById("threat-level");
    if (tv) {
      tv.textContent = label;
      tv.className = "kpi-inline-threat " + level;
    }
    const ac = document.getElementById("alert-count");
    if (ac) ac.textContent = data.alert_count_1h ?? 0;
    const scans = (data.rule_breakdown || {})["PORT_SCAN"] ?? 0;
    const sc = document.getElementById("scan-count");
    if (sc) sc.textContent = scans;
    if (typeof data.server_epoch === "number") {
      _serverClockOffsetMs = (data.server_epoch * 1000) - Date.now();
    }
    const st = document.getElementById("server-time");
    if (st) st.textContent = data.server_time || _formatDateTimeLocal(Date.now() + _serverClockOffsetMs);
    if (data.active_rules_count) {
      const activeEl = document.getElementById("rules-active-label");
      if (activeEl) activeEl.textContent = `${data.active_rules_count} Rules Active`;
    }
  } catch (e) {
    console.error("Status fetch failed:", e);
  }
}

// ── Plain language observations ──
async function loadObservations() {
  try {
    const data = await fetchWithTimeout("/api/observations").then(r => r.json());
    const list = document.getElementById("observations-list");
    const count = document.getElementById("obs-count");
    if (count) count.textContent = data.length;
    if (!list) return;
    if (!data.length) {
      list.innerHTML = '<div class="loading-state">No observations yet — network quiet.</div>';
      return;
    }
    list.innerHTML = data.map(obs => `
      <div class="observation-item">
        ${escapeHtml(obs.message)}
        <div class="obs-time">${obs.time_str || ""}</div>
      </div>
    `).join("");
  } catch (e) {
    console.error("Observations fetch failed:", e);
  }
}

// ── Calendar Heatmap (Overview) ──
async function renderCalendar(year, month) {
  const label = document.getElementById("cal-month-label");
  if (label) label.textContent = CAL_MONTHS[month - 1] + "  " + year;
  const container = document.getElementById("cal-days-container");
  if (container) container.innerHTML = '<div class="cal-loading">Loading…</div>';
  try {
    const data = await fetchWithTimeout(`/api/alerts/calendar?year=${year}&month=${month}`).then(r => r.json());
    _calDayData = {};
    (data.days || []).forEach(d => { _calDayData[d.date_str] = d; });
    paintCalendarGrid(year, month);
  } catch (e) {
    console.error("Calendar fetch failed:", e);
    if (container) container.innerHTML = '<div class="cal-loading">Calendar unavailable.</div>';
  }
}

function paintCalendarGrid(year, month) {
  const container = document.getElementById("cal-days-container");
  if (!container) return;
  const today = new Date();
  const todayStr = `${today.getFullYear()}-${String(today.getMonth()+1).padStart(2,"0")}-${String(today.getDate()).padStart(2,"0")}`;
  const firstDate = new Date(year, month - 1, 1);
  const daysInMonth = new Date(year, month, 0).getDate();
  const startOffset = (firstDate.getDay() + 6) % 7;

  let html = "";
  for (let i = 0; i < startOffset; i++) {
    html += `<div class="cal-day cal-empty"></div>`;
  }
  for (let d = 1; d <= daysInMonth; d++) {
    const dateStr = `${year}-${String(month).padStart(2,"0")}-${String(d).padStart(2,"0")}`;
    const info = _calDayData[dateStr] || { count: 0, has_high: 0 };
    const count = info.count || 0;
    const isHigh = info.has_high === 1;
    const isToday = dateStr === todayStr;
    const isSel = dateStr === _calSelectedDay;

    let heatClass = "heat-none";
    if (count > 0) {
      if (isHigh || count >= 15) heatClass = "heat-high";
      else if (count >= 5) heatClass = "heat-mid";
      else heatClass = "heat-low";
    }
    const todayMark = isToday ? " cal-today" : "";
    const selMark = isSel ? " cal-selected" : "";

    html += `
      <div class="cal-day ${heatClass}${todayMark}${selMark}"
           onclick="calSelectDay('${dateStr}')"
           title="${dateStr}${count ? " — " + count + " alert" + (count > 1 ? "s" : "") : ""}">
        <span class="cal-day-num">${d}</span>
        ${count ? `<span class="cal-dot-ind"></span>` : ""}
      </div>`;
  }
  container.innerHTML = html;
}

async function calSelectDay(dateStr) {
  _calSelectedDay = dateStr;
  paintCalendarGrid(_calYear, _calMonth);
  const sumEl = document.getElementById("cal-summary");
  if (sumEl) sumEl.style.display = "none";
  const panel = document.getElementById("cal-day-view");
  if (panel) panel.classList.remove("hidden");

  const tbody = document.getElementById("cal-day-tbody");
  const title = document.getElementById("cal-day-title");
  const badge = document.getElementById("cal-day-badge");
  if (title) title.textContent = dateStr;
  if (badge) badge.textContent = "…";
  if (tbody) tbody.innerHTML = '<tr><td colspan="7" class="empty-state">Loading…</td></tr>';

  if (_calDayAbortController) {
    _calDayAbortController.abort();
  }
  _calDayAbortController = new AbortController();
  const signal = _calDayAbortController.signal;

  try {
    const data = await fetchWithTimeout(`/api/alerts/by-date?date=${dateStr}`, { signal }, 10000).then(r => r.json());
    const alerts = data.alerts || [];
    if (badge) badge.textContent = data.total ?? alerts.length;
    if (!tbody) return;
    if (!alerts.length) {
      tbody.innerHTML = `<tr><td colspan="7" class="empty-state">No alerts on ${dateStr}.</td></tr>`;
      return;
    }
    tbody.innerHTML = alerts.map(a => `
      <tr>
        <td><span class="mac">${escapeHtml(a.time_str || "—")}</span></td>
        <td><span class="rule-badge rule-${a.rule_name}">${escapeHtml(a.rule_name)}</span></td>
        <td><span class="ip-cell">${escapeHtml(a.src_ip || "—")}</span></td>
        <td><span class="mono-val">${a.dst_port || "—"}</span></td>
        <td><span class="severity-badge sev-${a.severity}">${escapeHtml(a.severity || "?")}</span></td>
        <td class="alert-detail-cell">${escapeHtml(a.detail || "")}</td>
        <td><button class="btn-secondary" style="padding:2px 6px;" onclick="openInvestigation(${a.id})">🔍</button></td>
      </tr>
    `).join("");
  } catch (e) {
    if (e && e.name === "AbortError" && _calSelectedDay !== dateStr) return;
    if (badge) badge.textContent = "!";
    if (tbody) tbody.innerHTML = '<tr><td colspan="7" class="empty-state">Timed out or failed to load.</td></tr>';
  }
}

function calCloseDayView() {
  _calSelectedDay = null;
  const view = document.getElementById("cal-day-view");
  if (view) view.classList.add("hidden");
  const sum = document.getElementById("cal-summary");
  if (sum) sum.style.display = "flex";
  paintCalendarGrid(_calYear, _calMonth);
  calLoadTodaySummary();
}

function calPrevMonth() {
  _calMonth--;
  if (_calMonth < 1) { _calMonth = 12; _calYear--; }
  calCloseDayView();
  renderCalendar(_calYear, _calMonth);
}

function calNextMonth() {
  _calMonth++;
  if (_calMonth > 12) { _calMonth = 1; _calYear++; }
  calCloseDayView();
  renderCalendar(_calYear, _calMonth);
}

async function calLoadTodaySummary() {
  const today = new Date();
  const ds = `${today.getFullYear()}-${String(today.getMonth()+1).padStart(2,'0')}-${String(today.getDate()).padStart(2,'0')}`;
  try {
    const dayData = await fetchWithTimeout(`/api/alerts/by-date?date=${ds}`).then(r => r.json());
    const alerts = dayData.alerts || [];
    const high = alerts.filter(a => a.severity === "high").length;
    const totEl = document.getElementById("cal-stat-total");
    const hiEl = document.getElementById("cal-stat-high");
    const ruleEl = document.getElementById("cal-stat-rule");
    if (totEl) totEl.textContent = alerts.length;
    if (hiEl) hiEl.textContent = high;
    const ruleCounts = {};
    alerts.forEach(a => { ruleCounts[a.rule_name] = (ruleCounts[a.rule_name] || 0) + 1; });
    const topRule = Object.entries(ruleCounts).sort((a,b) => b[1]-a[1])[0]?.[0] || "—";
    if (ruleEl) ruleEl.textContent = topRule.replace(/_/g, " ");
  } catch (e) {
    console.warn("Today summary load failed:", e);
  }
}

// ── Alerts Feed & Filtering (All + Live + History) ──
function switchAlertsTab(tab) {
  _activeTab = tab;
  document.getElementById("tab-all")?.classList.toggle("active", tab === "all");
  document.getElementById("tab-live")?.classList.toggle("active", tab === "live");
  document.getElementById("tab-history")?.classList.toggle("active", tab === "history");
  const rangeGroup = document.getElementById("history-range");
  if (rangeGroup) rangeGroup.style.display = tab === "history" ? "flex" : "none";
  if (tab === "all") loadAllAlerts();
  else if (tab === "live") loadLiveAlerts();
  else loadHistory(_historyDays);
}

function resetAlertFilters() {
  const sEl = document.getElementById("alert-search-input");
  const rEl = document.getElementById("alert-rule-filter");
  const vEl = document.getElementById("alert-sev-filter");
  if (sEl) sEl.value = "";
  if (rEl) rEl.value = "ALL";
  if (vEl) vEl.value = "ALL";
  renderFilteredAlerts();
}

async function loadAllAlerts() {
  try {
    const data = await fetchWithTimeout("/api/alerts/history?days=all").then(r => r.json());
    _alertsCache = Array.isArray(data.alerts) ? data.alerts : [];
    const badge = document.getElementById("alerts-badge");
    if (badge) badge.textContent = _alertsCache.length;
    const navBadge = document.getElementById("nav-alerts-badge");
    if (navBadge) navBadge.textContent = _alertsCache.length;
    renderFilteredAlerts();
  } catch (e) {
    console.error("All alerts load failed:", e);
  }
}

async function loadLiveAlerts() {
  try {
    const alerts = await fetchWithTimeout("/api/alerts?hours=1").then(r => r.json());
    _alertsCache = Array.isArray(alerts) ? alerts : [];
    const badge = document.getElementById("alerts-badge");
    if (badge) badge.textContent = _alertsCache.length;
    const navBadge = document.getElementById("nav-alerts-badge");
    if (navBadge) navBadge.textContent = _alertsCache.length;
    renderFilteredAlerts();
  } catch (e) {
    console.error("Live alerts load failed:", e);
  }
}

async function loadHistory(days) {
  _historyDays = days;
  document.querySelectorAll(".range-btn").forEach(b => b.classList.remove("active"));
  document.getElementById(`range-${days}`)?.classList.add("active");
  try {
    const data = await fetchWithTimeout(`/api/alerts/history?days=${days}`).then(r => r.json());
    _alertsCache = Array.isArray(data.alerts) ? data.alerts : [];
    const badge = document.getElementById("alerts-badge");
    if (badge) badge.textContent = _alertsCache.length;
    const navBadge = document.getElementById("nav-alerts-badge");
    if (navBadge) navBadge.textContent = _alertsCache.length;
    renderFilteredAlerts();
  } catch (e) {
    console.error("History load failed:", e);
  }
}

function matchesFilter(a, query, ruleFilter, sevFilter) {
  if (ruleFilter !== "ALL" && a.rule_name !== ruleFilter) return false;
  if (sevFilter !== "ALL" && (a.severity || "medium").toLowerCase() !== sevFilter.toLowerCase()) return false;
  if (query) {
    const q = query.toLowerCase();
    const str = [
      a.rule_name, a.src_ip, a.dst_ip, a.dst_port,
      a.country, a.city, a.detail, a.time_str, a.evidence_json
    ].filter(Boolean).join(" ").toLowerCase();
    if (!str.includes(q)) return false;
  }
  return true;
}

function onFilterChange() {
  renderFilteredAlerts();
}

function renderFilteredAlerts() {
  const query = (document.getElementById("alert-search-input")?.value || "").trim();
  const ruleFilter = document.getElementById("alert-rule-filter")?.value || "ALL";
  const sevFilter = document.getElementById("alert-sev-filter")?.value || "ALL";
  const filtered = _alertsCache.filter(a => matchesFilter(a, query, ruleFilter, sevFilter));

  const tbody = document.getElementById("alerts-tbody");
  if (!tbody) return;
  const metaText = document.getElementById("filter-meta-text");
  if (metaText) {
    metaText.textContent = `Showing ${filtered.length} of ${_alertsCache.length} alerts`;
  }

  if (!filtered.length) {
    tbody.innerHTML = `<tr><td colspan="9" class="empty-state">No alerts match filter criteria.</td></tr>`;
    return;
  }

  tbody.innerHTML = filtered.map(a => `
    <tr>
      <td><span class="mono-val">${escapeHtml(a.time_str || a.datetime_str || "—")}</span></td>
      <td><span class="rule-badge rule-${a.rule_name}">${escapeHtml(a.rule_name)}</span></td>
      <td><span class="ip-cell">${escapeHtml(a.src_ip || "—")}</span></td>
      <td><span class="ip-cell">${escapeHtml(a.dst_ip || "—")}</span></td>
      <td><span class="mono-val">${a.dst_port || "—"}</span></td>
      <td>${a.flag || "🌐"} <span style="font-size:0.72rem;color:var(--text-muted);">${escapeHtml(a.country_code || a.country || "")}</span></td>
      <td><span class="severity-badge sev-${a.severity}">${escapeHtml(a.severity || "?")}</span></td>
      <td class="alert-detail-cell">${escapeHtml(a.detail || "")}</td>
      <td>
        <button class="btn-secondary" style="padding:3px 8px;font-size:0.72rem;" onclick="openInvestigation(${a.id})">🔍 Investigate</button>
      </td>
    </tr>
  `).join("");
}

// ── Alert Investigation Modal & Correlated Flow Pivot ──
function _formatRdnsLabel(rdns) {
  if (!rdns) return "—";
  if (rdns.status === "resolved" && rdns.hostname) return escapeHtml(rdns.hostname);
  if (rdns.status === "pending") return '<span style="color:var(--text-muted);">Resolving…</span>';
  return "—";
}

async function openInvestigation(alertId) {
  try {
    const alert = await fetchWithTimeout(`/api/alerts/${alertId}`).then(r => r.json());
    _currentModalAlert = alert;

    const overlay = document.getElementById("modal-overlay");
    const modal = document.getElementById("investigation-modal");
    if (overlay) overlay.classList.add("active");
    if (modal) modal.classList.add("open");

    const geoParts = [alert.country, alert.city].filter(Boolean);
    const geoText = geoParts.length ? `${alert.flag || ""} ${escapeHtml(geoParts.join(", "))}` : "Pending / Unknown";

    const meta = document.getElementById("modal-meta");
    if (meta) {
      meta.innerHTML = `
        <div class="modal-meta-item"><span class="modal-meta-label">Time:</span> <span class="mono-val">${escapeHtml(alert.time_str || "")}</span></div>
        <div class="modal-meta-item"><span class="modal-meta-label">Rule:</span> <span class="rule-badge rule-${alert.rule_name}">${escapeHtml(alert.rule_name)}</span></div>
        <div class="modal-meta-item"><span class="modal-meta-label">Severity:</span> <span class="severity-badge sev-${alert.severity}">${escapeHtml(alert.severity)}</span></div>
        <div class="modal-meta-item"><span class="modal-meta-label">Src IP:</span> <span class="ip-cell">${escapeHtml(alert.src_ip)}</span></div>
        <div class="modal-meta-item"><span class="modal-meta-label">Dst IP:</span> <span class="ip-cell">${escapeHtml(alert.dst_ip)}:${alert.dst_port || ""}</span></div>
        <div class="modal-meta-item"><span class="modal-meta-label">Origin:</span> <span id="modal-geo-val">${geoText}</span></div>
        <div class="modal-meta-item"><span class="modal-meta-label">Src rDNS:</span> <span id="modal-src-rdns" class="mono-val">${_formatRdnsLabel(alert.src_rdns)}</span></div>
        <div class="modal-meta-item"><span class="modal-meta-label">Dst rDNS:</span> <span id="modal-dst-rdns" class="mono-val">${_formatRdnsLabel(alert.dst_rdns)}</span></div>
      `;
    }

    // Background rDNS enrichment while analyst reads / takes notes
    const pendingIps = [];
    if (alert.src_ip && alert.src_rdns?.status === "pending") pendingIps.push(alert.src_ip);
    if (alert.dst_ip && alert.dst_rdns?.status === "pending" && alert.dst_ip !== alert.src_ip) pendingIps.push(alert.dst_ip);
    if (pendingIps.length > 0) {
      Promise.allSettled(
        pendingIps.map(ip =>
          fetchWithTimeout(`/api/dns/reverse?ip=${encodeURIComponent(ip)}`, {}, 4000)
            .then(r => r.json())
            .then(data => [ip, data.hostname || "—"])
        )
      ).then(outcomes => {
        if (!_currentModalAlert || _currentModalAlert.id !== alertId) return;
        const resolved = {};
        outcomes.forEach(o => {
          if (o.status === "fulfilled" && Array.isArray(o.value)) {
            resolved[o.value[0]] = o.value[1];
          }
        });
        const srcEl = document.getElementById("modal-src-rdns");
        const dstEl = document.getElementById("modal-dst-rdns");
        if (srcEl && alert.src_ip && alert.src_rdns?.status === "pending") {
          srcEl.textContent = resolved[alert.src_ip] || "—";
        }
        if (dstEl && alert.dst_ip && alert.dst_rdns?.status === "pending") {
          dstEl.textContent = resolved[alert.dst_ip] || "—";
        }
      });
    }

    const exp = document.getElementById("modal-explanation");
    if (exp) exp.textContent = alert.explanation || "No explanation recorded.";
    const det = document.getElementById("modal-detail");
    if (det) det.textContent = alert.detail || "No raw detail.";

    const evSec = document.getElementById("modal-evidence-section");
    const evBox = document.getElementById("modal-evidence");
    if (evSec && evBox) {
      if (alert.evidence) {
        evBox.textContent = JSON.stringify(alert.evidence, null, 2);
        evSec.style.display = "block";
      } else {
        evSec.style.display = "none";
      }
    }

    const flowSec = document.getElementById("modal-flow-pivot-section");
    const flowIdEl = document.getElementById("modal-flow-id");
    if (flowSec && flowIdEl) {
      if (alert.flow_id) {
        flowIdEl.textContent = alert.flow_id;
        flowSec.style.display = "block";
      } else {
        flowSec.style.display = "none";
      }
    }

    const fbSec = document.getElementById("existing-feedback-section");
    const fbBox = document.getElementById("existing-feedback");
    if (fbSec && fbBox) {
      if (alert.feedback) {
        fbBox.innerHTML = `Classified as <strong>${escapeHtml(alert.feedback.classification)}</strong>: "${escapeHtml(alert.feedback.analyst_note || "No note")}"`;
        fbSec.style.display = "block";
      } else {
        fbSec.style.display = "none";
      }
    }

    const res = document.getElementById("modal-feedback-result");
    if (res) res.textContent = "";
  } catch (e) {
    showToast("Failed to load alert details", "error");
  }
}

function closeModal() {
  document.getElementById("modal-overlay")?.classList.remove("active");
  document.getElementById("investigation-modal")?.classList.remove("open");
  _currentModalAlert = null;
}

function pivotToFlowFromModal() {
  if (_currentModalAlert && _currentModalAlert.flow_id) {
    const flowId = _currentModalAlert.flow_id;
    closeModal();
    switchWorkspace("traffic");
    openFlowDrawer(flowId);
  }
}

async function submitFeedback(classification) {
  if (!_currentModalAlert) return;
  const note = document.getElementById("analyst-note")?.value || "";
  try {
    const res = await fetchWithTimeout("/api/feedback/reclassify", {
      method: "POST",
      headers: getAuthHeaders({ "Content-Type": "application/json" }),
      body: JSON.stringify({
        alert_id: _currentModalAlert.id,
        new_classification: classification,
        analyst_note: note,
      }),
    }).then(r => r.json());
    if (res.status === "ok") {
      showToast(`Alert #${_currentModalAlert.id} marked as ${classification}`, "success");
      closeModal();
      loadRuleHealth();
    } else {
      showToast(res.error || "Feedback failed", "error");
    }
  } catch (e) {
    showToast("Feedback error", "error");
  }
}

function openCaseFromAlert() {
  if (!_currentModalAlert) return;
  const aid = _currentModalAlert.id;
  const rule = _currentModalAlert.rule_name;
  closeModal();
  openNewCaseModal();
  const titleInput = document.getElementById("case-title-input");
  if (titleInput) titleInput.value = `Incident: ${rule} on ${_currentModalAlert.dst_ip}`;
  window._pendingCaseAlertIds = [aid];
}

function openCaseFromAlertId(alertId, ruleName, dstIp) {
  openNewCaseModal();
  const titleInput = document.getElementById("case-title-input");
  if (titleInput) titleInput.value = `Incident: ${ruleName} on ${dstIp}`;
  window._pendingCaseAlertIds = [alertId];
}

// ── Overview Live Alerts Feed (Phase 3) ──
async function loadRecentAlerts() {
  const tbody = document.getElementById("recent-alerts-tbody");
  if (!tbody) return;
  try {
    const alerts = await fetchWithTimeout("/api/alerts?hours=24").then(r => r.json());
    if (!Array.isArray(alerts)) return;

    let crit = 0, high = 0, med = 0, low = 0;
    alerts.forEach(a => {
      const s = (a.severity || "").toLowerCase();
      if (s === "critical") crit++;
      else if (s === "high") high++;
      else if (s === "medium") med++;
      else if (s === "low") low++;
    });
    const cCrit = document.getElementById("chip-crit");
    const cHigh = document.getElementById("chip-high");
    const cMed = document.getElementById("chip-med");
    const cLow = document.getElementById("chip-low");
    if (cCrit) cCrit.textContent = `Crit: ${crit}`;
    if (cHigh) cHigh.textContent = `High: ${high}`;
    if (cMed) cMed.textContent = `Med: ${med}`;
    if (cLow) cLow.textContent = `Low: ${low}`;

    const recent = alerts.slice(0, 15);
    if (!recent.length) {
      tbody.innerHTML = `<tr><td colspan="9" class="empty-state">No security alerts recorded in the past 24 hours.</td></tr>`;
      return;
    }

    tbody.innerHTML = recent.map(renderRecentAlertRow).join("");
  } catch (e) {
    console.warn("Failed to load recent alerts:", e);
    tbody.innerHTML = `<tr><td colspan="9" class="empty-state">Failed to load recent alerts feed.</td></tr>`;
  }
}

function renderRecentAlertRow(a) {
  const sev = (a.severity || "medium").toLowerCase();
  const rule = escapeHtml(a.rule_name || "Unknown");
  const timeStr = escapeHtml(a.time_str || "—");
  const src = escapeHtml(a.src_ip || "—");
  const dst = escapeHtml(a.dst_ip || "—");
  const proto = escapeHtml(a.protocol || "—");
  const port = a.dst_port ?? a.src_port ?? "—";
  const detail = escapeHtml(a.detail || "No details provided");
  return `
    <tr id="recent-alert-${a.id}">
      <td><span class="mono-val" style="font-size:0.75rem;">${timeStr}</span></td>
      <td><span class="severity-badge sev-${sev}">${sev.toUpperCase()}</span></td>
      <td><span class="rule-badge rule-${a.rule_name}">${rule}</span></td>
      <td><span class="ip-cell">${src}</span></td>
      <td><span class="ip-cell">${dst}</span></td>
      <td><span class="rule-badge" style="background:rgba(99,102,241,0.15);color:#818cf8;font-size:0.7rem;">${proto}</span></td>
      <td><span class="mono-val">${port}</span></td>
      <td class="alert-detail-cell" title="${detail}" style="max-width:240px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">${detail}</td>
      <td style="white-space:nowrap;">
        <button class="btn-secondary" style="padding:2px 8px;font-size:0.72rem;" onclick="openInvestigation(${a.id})" title="Investigate in modal">🔍 View</button>
        <button class="btn-secondary" style="padding:2px 8px;font-size:0.72rem;margin-left:4px;" onclick="openCaseFromAlertId(${a.id}, '${rule}', '${dst}')" title="Create incident case">📁 Case</button>
      </td>
    </tr>
  `;
}

function prependRecentAlert(a) {
  const tbody = document.getElementById("recent-alerts-tbody");
  if (!tbody) return;
  const emptyRow = tbody.querySelector(".empty-state");
  if (emptyRow) tbody.innerHTML = "";

  const s = (a.severity || "").toLowerCase();
  if (s === "critical") {
    const el = document.getElementById("chip-crit");
    if (el) el.textContent = `Crit: ${parseInt(el.textContent.replace(/\D/g, '') || 0) + 1}`;
  } else if (s === "high") {
    const el = document.getElementById("chip-high");
    if (el) el.textContent = `High: ${parseInt(el.textContent.replace(/\D/g, '') || 0) + 1}`;
  } else if (s === "medium") {
    const el = document.getElementById("chip-med");
    if (el) el.textContent = `Med: ${parseInt(el.textContent.replace(/\D/g, '') || 0) + 1}`;
  } else if (s === "low") {
    const el = document.getElementById("chip-low");
    if (el) el.textContent = `Low: ${parseInt(el.textContent.replace(/\D/g, '') || 0) + 1}`;
  }

  const temp = document.createElement("tbody");
  temp.innerHTML = renderRecentAlertRow(a);
  const newRow = temp.firstElementChild;
  tbody.insertBefore(newRow, tbody.firstChild);

  while (tbody.children.length > 20) {
    tbody.removeChild(tbody.lastChild);
  }
}

// ── Traffic Explorer with KQL & Reverse DNS (Phase 1 & Phase 7) ──
let _currentTrafficKql = "";
let _dnsCache = {};

function setKqlQuery(kql) {
  const input = document.getElementById("traffic-kql-input");
  if (input) input.value = kql;
  executeKqlSearch(1);
}

function setKqlQuickFilter(kql) {
  setKqlQuery(kql);
}

function executeKqlSearch(page = 1) {
  const input = document.getElementById("traffic-kql-input");
  _currentTrafficKql = input ? input.value.trim() : "";
  loadTraffic(page);
}

function clearKqlSearch() {
  const input = document.getElementById("traffic-kql-input");
  if (input) input.value = "";
  _currentTrafficKql = "";
  loadTraffic(1);
}

function resetTrafficFilters() {
  clearKqlSearch();
  const sInput = document.getElementById("traffic-search-input");
  if (sInput) sInput.value = "";
  const portF = document.getElementById("traffic-port-filter");
  if (portF) portF.value = "";
  const protoF = document.getElementById("traffic-proto-filter");
  if (protoF) protoF.value = "";
  const dirF = document.getElementById("traffic-dir-filter");
  if (dirF) dirF.value = "";
  const alertF = document.getElementById("traffic-alert-filter");
  if (alertF) alertF.value = "all";
  loadTraffic(1);
}

async function loadTraffic(page = 1) {
  _currentTrafficPage = page;
  const kql = document.getElementById("traffic-kql-input")?.value?.trim() || _currentTrafficKql || "";
  const search = document.getElementById("traffic-search-input")?.value || "";
  const port = document.getElementById("traffic-port-filter")?.value || "";
  const proto = document.getElementById("traffic-proto-filter")?.value || "";
  const dir = document.getElementById("traffic-dir-filter")?.value || "";
  const hasAlerts = document.getElementById("traffic-alert-filter")?.value || "all";

  const params = new URLSearchParams({
    page: page,
    page_size: 25,
  });

  if (kql) {
    params.set("kql", kql);
  } else {
    if (search) params.set("search", search);
    if (port) params.set("port", port);
    if (proto) params.set("protocol", proto);
    if (dir) params.set("direction", dir);
    if (hasAlerts && hasAlerts !== "all") params.set("has_alerts", hasAlerts);
  }

  const tbody = document.getElementById("traffic-tbody");
  if (tbody) tbody.innerHTML = `<tr><td colspan="10" class="empty-state">Loading network flow records…</td></tr>`;

  try {
    const data = await fetchWithTimeout(`/api/traffic?${params.toString()}`).then(r => r.json());
    if (data.error) {
      if (tbody) tbody.innerHTML = `<tr><td colspan="10" class="empty-state" style="color:#f87171;">Query error: ${escapeHtml(data.error)}</td></tr>`;
      showToast(`Traffic query error: ${data.error}`, "error");
      return;
    }
    const flows = data.flows || [];
    _totalTrafficPages = data.total_pages || 1;

    const meta = document.getElementById("traffic-meta-text");
    const durStr = data.duration_ms ? ` (${data.duration_ms}ms)` : "";
    if (meta) meta.textContent = `Showing ${flows.length} of ${data.total} recorded flows${durStr}`;
    const pagInfo = document.getElementById("traffic-pagination-info");
    if (pagInfo) pagInfo.textContent = `Page ${data.page} of ${_totalTrafficPages} (${data.total} flows)`;

    if (!tbody) return;
    if (!flows.length) {
      tbody.innerHTML = `<tr><td colspan="10" class="empty-state">No network flows match filter criteria.</td></tr>`;
      return;
    }

    renderFlowRows(tbody, flows);

    // Asynchronously resolve DNS in background without blocking rendering
    const unknownIps = new Set();
    flows.forEach(f => {
      if (f.src_ip && !_dnsCache[f.src_ip]) unknownIps.add(f.src_ip);
      if (f.dst_ip && !_dnsCache[f.dst_ip]) unknownIps.add(f.dst_ip);
    });

    if (unknownIps.size > 0) {
      fetchWithTimeout("/api/dns/reverse", {
        method: "POST",
        headers: getAuthHeaders({ "Content-Type": "application/json" }),
        body: JSON.stringify({ ips: Array.from(unknownIps) }),
      }).then(r => r.json()).then(res => {
        if (res.results) {
          Object.assign(_dnsCache, res.results);
          updateFlowDnsLabels();
        }
      }).catch(e => console.warn("DNS resolution error:", e));
    }
  } catch (e) {
    if (tbody) tbody.innerHTML = `<tr><td colspan="10" class="empty-state" style="color:#f87171;">Failed to query flows: ${escapeHtml(e.message)}</td></tr>`;
  }
}

function renderFlowRows(tbody, flows) {
  tbody.innerHTML = flows.map(f => {
    const alertBadge = f.alert_count > 0
      ? `<span class="severity-badge sev-high">${f.alert_count} Alerts</span>`
      : `<span style="font-size:0.7rem;color:var(--text-muted);">Clean</span>`;

    const srcEntry = _dnsCache[f.src_ip];
    const dstEntry = _dnsCache[f.dst_ip];
    const srcDns = typeof srcEntry === "object" ? srcEntry?.hostname : srcEntry;
    const dstDns = typeof dstEntry === "object" ? dstEntry?.hostname : dstEntry;
    const srcHost = srcDns && typeof srcDns === "string" && !srcDns.startsWith("[") ? `<div class="dns-host" style="font-size:0.68rem;color:#818cf8;">${escapeHtml(srcDns)}</div>` : "";
    const dstHost = dstDns && typeof dstDns === "string" && !dstDns.startsWith("[") ? `<div class="dns-host" style="font-size:0.68rem;color:#818cf8;">${escapeHtml(dstDns)}</div>` : "";

    return `
      <tr style="cursor:pointer;" onclick="openFlowDrawer('${f.flow_id}')">
        <td><span class="mono-val">${escapeHtml(f.last_time_str || "—")}</span></td>
        <td><span class="rule-badge" style="background:rgba(99,102,241,0.15);color:#818cf8;">${escapeHtml(f.protocol || "")}</span></td>
        <td>
          <span class="ip-cell" data-ip="${escapeHtml(f.src_ip)}">${escapeHtml(f.src_ip)}:${f.src_port || ""}</span>
          ${srcHost}
        </td>
        <td>
          <span class="ip-cell" data-ip="${escapeHtml(f.dst_ip)}">${escapeHtml(f.dst_ip)}:${f.dst_port || ""}</span>
          ${dstHost}
        </td>
        <td><span style="font-size:0.75rem;text-transform:capitalize;color:#cbd5e1;">${escapeHtml(f.direction || "")}</span></td>
        <td><span class="mono-val">${f.packets ?? f.packet_count ?? 0}</span></td>
        <td><span class="mono-val">${formatBytes(f.bytes ?? f.byte_count ?? 0)}</span></td>
        <td><span class="mono-val">${f.duration_str || "0.00s"}</span></td>
        <td>${alertBadge}</td>
        <td>
          <button class="btn-secondary" style="padding:2px 6px;font-size:0.72rem;" onclick="event.stopPropagation();openFlowDrawer('${f.flow_id}')">Inspect</button>
        </td>
      </tr>
    `;
  }).join("");
}

function updateFlowDnsLabels() {
  document.querySelectorAll("#traffic-tbody .ip-cell[data-ip]").forEach(el => {
    const ip = el.getAttribute("data-ip");
    const entry = _dnsCache[ip];
    const host = typeof entry === "object" ? entry?.hostname : entry;
    if (host && typeof host === "string" && !host.startsWith("[")) {
      let hostEl = el.parentElement.querySelector(".dns-host");
      if (!hostEl) {
        hostEl = document.createElement("div");
        hostEl.className = "dns-host";
        hostEl.style.cssText = "font-size:0.68rem;color:#818cf8;";
        el.parentElement.appendChild(hostEl);
      }
      hostEl.textContent = host;
    }
  });
}

function trafficPrevPage() {
  if (_currentTrafficPage > 1) loadTraffic(_currentTrafficPage - 1);
}
function trafficNextPage() {
  if (_currentTrafficPage < _totalTrafficPages) loadTraffic(_currentTrafficPage + 1);
}

function exportTrafficCsv() {
  const kql = document.getElementById("traffic-kql-input")?.value?.trim() || "";
  const search = document.getElementById("traffic-search-input")?.value || "";
  const proto = document.getElementById("traffic-proto-filter")?.value || "";
  const dir = document.getElementById("traffic-dir-filter")?.value || "";
  window.location.href = `/api/traffic/export?kql=${encodeURIComponent(kql)}&search=${encodeURIComponent(search)}&protocol=${encodeURIComponent(proto)}&direction=${encodeURIComponent(dir)}`;
}

// ── Visual Query Builder (Phase 1.3) ──
function openQueryBuilderModal() {
  const overlay = document.getElementById("query-builder-overlay");
  const modal = document.getElementById("query-builder-modal");
  if (overlay) overlay.classList.add("active");
  if (modal) modal.style.display = "block";
  updateQueryBuilderPreview();
}

function closeQueryBuilderModal() {
  document.getElementById("query-builder-overlay")?.classList.remove("active");
  const modal = document.getElementById("query-builder-modal");
  if (modal) modal.style.display = "none";
}

function addQueryBuilderRow(conj = "and") {
  const container = document.getElementById("qb-rows-container");
  if (!container) return;
  const row = document.createElement("div");
  row.className = "qb-row";
  row.style.cssText = "display:flex;gap:8px;align-items:center;margin-bottom:8px;";
  row.innerHTML = `
    <select class="filter-select qb-conj" style="width:70px;" onchange="updateQueryBuilderPreview()">
      <option value="and" ${conj === 'and' ? 'selected' : ''}>AND</option>
      <option value="or" ${conj === 'or' ? 'selected' : ''}>OR</option>
    </select>
    <select class="filter-select qb-field" style="width:130px;" onchange="updateQueryBuilderPreview()">
      <option value="src_ip">Source IP</option>
      <option value="dst_ip">Destination IP</option>
      <option value="dst_port">Dest Port</option>
      <option value="src_port">Source Port</option>
      <option value="protocol">Protocol</option>
      <option value="direction">Direction</option>
      <option value="is_alerted">Alerted</option>
      <option value="packet_count">Packet Count</option>
      <option value="byte_count">Byte Count</option>
      <option value="dns_query">DNS Query</option>
    </select>
    <select class="filter-select qb-op" style="width:110px;" onchange="updateQueryBuilderPreview()">
      <option value=":" selected>Equals (:)</option>
      <option value="!=">Not Equals (!=)</option>
      <option value=">">Greater Than (&gt;)</option>
      <option value="<">Less Than (&lt;)</option>
      <option value="contains">Contains</option>
      <option value="startswith">Starts With</option>
    </select>
    <input type="text" class="form-input qb-val" style="flex:1;" placeholder="Value" oninput="updateQueryBuilderPreview()" />
    <button class="btn-secondary" style="padding:4px 8px;font-size:0.75rem;color:#f87171;" onclick="removeQueryBuilderRow(this)">✕</button>
  `;
  container.appendChild(row);
  updateQueryBuilderPreview();
}

function removeQueryBuilderRow(btn) {
  const row = btn.closest(".qb-row");
  if (row) {
    row.remove();
    updateQueryBuilderPreview();
  }
}

function updateQueryBuilderPreview() {
  const container = document.getElementById("qb-rows-container");
  const preview = document.getElementById("qb-preview-box");
  if (!container || !preview) return;

  const rows = container.querySelectorAll(".qb-row");
  const parts = [];

  rows.forEach((r, idx) => {
    const conj = r.querySelector(".qb-conj")?.value || "and";
    const field = r.querySelector(".qb-field")?.value;
    const op = r.querySelector(".qb-op")?.value || ":";
    let val = r.querySelector(".qb-val")?.value?.trim();

    if (!field || val === undefined || val === "") return;

    if (["dst_port", "src_port", "packet_count", "byte_count"].includes(field)) {
      const num = parseInt(val, 10);
      val = isNaN(num) ? "0" : String(num);
    } else if (field === "is_alerted") {
      val = (val === "true" || val === "1") ? "true" : "false";
    } else {
      val = `"${val.replace(/"/g, '')}"`;
    }

    const expr = `${field} ${op} ${val}`;
    if (idx === 0) {
      parts.push(expr);
    } else {
      parts.push(`${conj} ${expr}`);
    }
  });

  preview.value = parts.join(" ");
}

function applyQueryBuilderToTraffic() {
  const preview = document.getElementById("qb-preview-box");
  const kql = preview ? preview.value.trim() : "";
  const input = document.getElementById("traffic-kql-input");
  if (input) input.value = kql;
  closeQueryBuilderModal();
  executeKqlSearch(1);
}

// ── Query Generation Assistant (Phase 1.4) ──
function openQueryAssistantModal() {
  const overlay = document.getElementById("query-assistant-overlay");
  const modal = document.getElementById("query-assistant-modal");
  if (overlay) overlay.classList.add("active");
  if (modal) modal.style.display = "block";
  document.getElementById("qa-intent-input")?.focus();
}

function closeQueryAssistantModal() {
  document.getElementById("query-assistant-overlay")?.classList.remove("active");
  const modal = document.getElementById("query-assistant-modal");
  if (modal) modal.style.display = "none";
}

function setAssistantExample(text) {
  const input = document.getElementById("qa-intent-input");
  if (input) {
    input.value = text;
    generateAssistantKql();
  }
}

async function generateAssistantKql() {
  const intent = document.getElementById("qa-intent-input")?.value?.trim();
  if (!intent) {
    showToast("Please enter a search description", "warning");
    return;
  }
  const resSec = document.getElementById("qa-result-section");
  const outBox = document.getElementById("qa-kql-output");

  try {
    const res = await fetchWithTimeout("/api/traffic/assistant", {
      method: "POST",
      headers: getAuthHeaders({ "Content-Type": "application/json" }),
      body: JSON.stringify({ intent }),
    }).then(r => r.json());

    if (res.kql) {
      if (outBox) outBox.textContent = res.kql;
      if (resSec) resSec.style.display = "block";
    } else {
      showToast(res.error || "Failed to generate KQL", "error");
    }
  } catch (e) {
    showToast(`Assistant error: ${e.message}`, "error");
  }
}

function copyAssistantKql() {
  const outBox = document.getElementById("qa-kql-output");
  if (outBox && outBox.textContent) {
    navigator.clipboard.writeText(outBox.textContent).then(() => {
      showToast("KQL copied to clipboard", "success");
    });
  }
}

function applyAssistantKql() {
  const outBox = document.getElementById("qa-kql-output");
  const kql = outBox ? outBox.textContent.trim() : "";
  if (kql) {
    const input = document.getElementById("traffic-kql-input");
    if (input) input.value = kql;
    closeQueryAssistantModal();
    executeKqlSearch(1);
  }
}

// ── Flow Detail Drawer & Forensic Analyzer (Phase 2) ──
let _drawerPacketCache = {};

function togglePacketHexDump(eventId) {
  const row = document.getElementById(`pkt-hex-row-${eventId}`);
  if (!row) return;
  row.style.display = row.style.display === "none" ? "table-row" : "none";
}

function pivotHuntIp(ip) {
  if (!ip) return;
  closeFlowDrawer();
  closeModal();
  switchWorkspace("hunting");
  const typeEl = document.getElementById("hunting-type-select");
  const qEl = document.getElementById("hunting-query-input");
  const hEl = document.getElementById("hunting-hours-select");
  if (typeEl) typeEl.value = "ip";
  if (qEl) qEl.value = ip;
  if (hEl) hEl.value = "0";
  executeCustomHunt();
}

function _renderFlowAlertForensicCard(a, isRelated = false) {
  const evText = a.evidence ? JSON.stringify(a.evidence, null, 2) : "";
  const winStr = (a.window_start_str && a.window_end_str) ? `${a.window_start_str} → ${a.window_end_str}` : "";
  return `
    <div style="background:rgba(15,23,42,0.75);border:1px solid var(--border);border-radius:8px;padding:10px 12px;margin-bottom:8px;">
      <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;margin-bottom:6px;">
        <div style="display:flex;align-items:center;gap:6px;">
          <span class="rule-badge rule-${a.rule_name}">${escapeHtml(a.rule_name)}</span>
          <span class="severity-badge sev-${a.severity}">${escapeHtml(a.severity || "medium")}</span>
          ${isRelated ? '<span style="font-size:0.66rem;color:#94a3b8;background:rgba(148,163,184,0.12);padding:1px 6px;border-radius:4px;">Endpoint Match</span>' : ""}
        </div>
        <span class="mono-val" style="font-size:0.7rem;color:var(--text-muted);">${escapeHtml(a.time_str || "")}</span>
      </div>
      <div style="font-size:0.76rem;color:#e2e8f0;margin-bottom:6px;">${escapeHtml(a.detail || "No alert detail recorded.")}</div>
      <div style="display:flex;gap:12px;flex-wrap:wrap;font-size:0.69rem;color:var(--text-secondary);font-family:var(--font-mono);margin-bottom:6px;">
        <span>Confidence: <strong>${escapeHtml(a.confidence || "heuristic")}</strong></span>
        ${a.rule_version ? `<span>Rule: <strong>v${escapeHtml(a.rule_version)}</strong></span>` : ""}
        ${winStr ? `<span>Window: <strong>${escapeHtml(winStr)}</strong></span>` : ""}
      </div>
      ${evText ? `<pre style="background:#090d16;border:1px solid rgba(99,130,255,0.16);border-radius:6px;padding:8px 10px;font-family:var(--font-mono);font-size:0.69rem;color:#93c5fd;max-height:140px;overflow:auto;white-space:pre-wrap;word-break:break-word;margin-bottom:6px;">${escapeHtml(evText)}</pre>` : ""}
      <div style="display:flex;gap:6px;">
        <button class="btn-secondary" style="padding:2px 8px;font-size:0.7rem;" onclick="openInvestigation(${a.id})">🔍 Full Alert Modal</button>
        <button class="btn-secondary" style="padding:2px 8px;font-size:0.7rem;" onclick="openCaseFromAlertId(${a.id}, '${escapeHtml(a.rule_name)}', '${escapeHtml(a.dst_ip || "")}')">📁 Create Case</button>
      </div>
    </div>
  `;
}

async function openFlowDrawer(flowId) {
  const overlay = document.getElementById("flow-drawer-overlay");
  const drawer = document.getElementById("flow-drawer");
  const body = document.getElementById("flow-drawer-body");
  if (overlay) overlay.classList.add("active");
  if (drawer) drawer.classList.add("open");
  if (body) body.innerHTML = '<div class="loading-state">Loading forensic session &amp; per-alert logs…</div>';

  try {
    const data = await fetchWithTimeout(`/api/traffic/${flowId}`).then(r => r.json());
    if (data.error) throw new Error(data.error);
    const f = data.flow || {};
    const alerts = data.alerts || [];
    const relatedAlerts = data.related_endpoint_alerts || [];
    const pkts = data.packet_events || [];

    const l7Badges = [
      f.app_protocol ? `App: ${f.app_protocol}` : "",
      f.hostname ? `Host: ${f.hostname}` : "",
      f.dns_query ? `DNS: ${f.dns_query}` : "",
      f.http_host ? `HTTP: ${f.http_method || "GET"} ${f.http_host}${f.http_uri || ""}` : "",
      f.tls_sni ? `TLS SNI: ${f.tls_sni}` : "",
    ].filter(Boolean);

    body.innerHTML = `
      <div style="background:rgba(30,41,59,0.5);border:1px solid var(--border);border-radius:var(--radius-sm);padding:14px;">
        <div style="font-size:0.7rem;color:var(--text-muted);margin-bottom:4px;">FLOW IDENTIFIER</div>
        <div class="mono-val" style="color:#818cf8;word-break:break-all;margin-bottom:10px;">${escapeHtml(f.flow_id)}</div>
        <div style="display:grid;grid-template-columns:1fr 1fr;gap:8px;font-size:0.77rem;">
          <div><span style="color:var(--text-muted)">Protocol:</span> <strong>${escapeHtml(f.protocol)}</strong></div>
          <div><span style="color:var(--text-muted)">Direction:</span> <strong>${escapeHtml(f.direction || "—")}</strong></div>
          <div><span style="color:var(--text-muted)">Source:</span> <span class="mono-val">${escapeHtml(f.src_ip)}:${f.src_port || ""}</span></div>
          <div><span style="color:var(--text-muted)">Destination:</span> <span class="mono-val">${escapeHtml(f.dst_ip)}:${f.dst_port || ""}</span></div>
          <div><span style="color:var(--text-muted)">Packets:</span> <span class="mono-val">${f.packet_count ?? f.packets ?? 0}</span></div>
          <div><span style="color:var(--text-muted)">Volume:</span> <span class="mono-val">${formatBytes(f.byte_count ?? f.bytes ?? 0)}</span></div>
          <div><span style="color:var(--text-muted)">Start:</span> <span class="mono-val">${escapeHtml(f.start_time_str)}</span></div>
          <div><span style="color:var(--text-muted)">Last Seen:</span> <span class="mono-val">${escapeHtml(f.last_time_str)}</span></div>
        </div>
        ${l7Badges.length ? `<div style="display:flex;gap:6px;flex-wrap:wrap;margin-top:10px;">${l7Badges.map(b => `<span class="mono-val" style="font-size:0.68rem;background:rgba(56,189,248,0.1);border:1px solid rgba(56,189,248,0.22);color:#7dd3fc;padding:2px 7px;border-radius:5px;">${escapeHtml(b)}</span>`).join("")}</div>` : ""}
        <div style="margin-top:12px;display:flex;gap:8px;flex-wrap:wrap;">
          <a class="btn-primary" href="/api/traffic/${encodeURIComponent(f.flow_id)}/pcap" download="flow_${escapeHtml(String(f.flow_id).slice(0,12))}.pcap" style="text-decoration:none;font-size:0.74rem;padding:6px 10px;">
            ⬇ PCAP Slice
          </a>
          <a class="btn-secondary" href="/api/traffic/${encodeURIComponent(f.flow_id)}/forensics.json" download="forensics_${escapeHtml(String(f.flow_id).slice(0,12))}.json" style="text-decoration:none;font-size:0.74rem;padding:6px 10px;">
            📄 Forensic Logs (JSON)
          </a>
          ${f.src_ip ? `<button class="btn-secondary" style="font-size:0.74rem;padding:6px 10px;" onclick="pivotHuntIp('${escapeHtml(f.src_ip)}')">🎯 Hunt Src IP</button>` : ""}
          ${f.dst_ip ? `<button class="btn-secondary" style="font-size:0.74rem;padding:6px 10px;" onclick="pivotHuntIp('${escapeHtml(f.dst_ip)}')">🎯 Hunt Dst IP</button>` : ""}
        </div>
      </div>

      <div>
        <h4 style="font-size:0.85rem;font-weight:600;color:#f1f5f9;margin-bottom:8px;">Per-Alert Forensic Logs &amp; Stored Evidence (${alerts.length})</h4>
        ${alerts.length === 0
          ? '<div style="font-size:0.75rem;color:var(--text-muted);padding:6px 0;">No alerts directly bound to this flow ID.</div>'
          : alerts.map(a => _renderFlowAlertForensicCard(a, false)).join("")}
      </div>

      ${relatedAlerts.length ? `
        <div>
          <h4 style="font-size:0.82rem;font-weight:600;color:#cbd5e1;margin-bottom:8px;">Correlated Endpoint Alerts (${relatedAlerts.length})</h4>
          ${relatedAlerts.map(a => _renderFlowAlertForensicCard(a, true)).join("")}
        </div>
      ` : ""}

      <div>
        <h4 style="font-size:0.85rem;font-weight:600;color:#f1f5f9;margin-bottom:8px;">Recorded Packet Events &amp; Wire Hex (${pkts.length})</h4>
        <div class="table-wrapper" style="max-height:280px;overflow-y:auto;">
          <table class="alerts-table" style="font-size:0.72rem;">
            <thead><tr><th>#</th><th>Time</th><th>Len</th><th>TCP Flags</th><th>Payload Preview</th><th>Wire</th></tr></thead>
            <tbody>
              ${!pkts.length
                ? '<tr><td colspan="6" class="empty-state">No packet snapshots retained for this flow (retained on alerted sessions).</td></tr>'
                : pkts.map(p => `
                  <tr>
                    <td>${p.packet_index ?? "—"}</td>
                    <td>${escapeHtml(p.time_str || "—")}</td>
                    <td>${p.packet_len}B</td>
                    <td><span class="mono-val" style="font-size:0.68rem;">${escapeHtml(p.tcp_flags_decoded || p.tcp_flags || "—")}</span></td>
                    <td class="mono-val" title="${escapeHtml(p.payload_preview || "")}" style="max-width:150px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">${escapeHtml(p.payload_preview || p.payload_sample || "—")}</td>
                    <td>${p.hex_dump ? `<button class="btn-secondary" style="padding:1px 6px;font-size:0.66rem;" onclick="togglePacketHexDump('${escapeHtml(p.event_id)}')">Hex</button>` : "—"}</td>
                  </tr>
                  ${p.hex_dump ? `
                    <tr id="pkt-hex-row-${escapeHtml(p.event_id)}" style="display:none;background:#090d16;">
                      <td colspan="6" style="padding:8px;">
                        <pre style="font-family:var(--font-mono);font-size:0.66rem;color:#7dd3fc;white-space:pre;overflow-x:auto;margin:0;">${escapeHtml(p.hex_dump)}</pre>
                      </td>
                    </tr>
                  ` : ""}
                `).join("")}
            </tbody>
          </table>
        </div>
      </div>
    `;
  } catch (e) {
    if (body) body.innerHTML = `<div class="empty-state">Failed to load session details: ${escapeHtml(e.message)}</div>`;
  }
}

function closeFlowDrawer() {
  document.getElementById("flow-drawer-overlay")?.classList.remove("active");
  document.getElementById("flow-drawer")?.classList.remove("open");
}

function openSaveSearchModal() {
  const name = prompt("Enter a name for this saved search query:");
  if (!name) return;
  const search = document.getElementById("traffic-search-input")?.value || "";
  const port = document.getElementById("traffic-port-filter")?.value || "";
  const proto = document.getElementById("traffic-proto-filter")?.value || "";
  fetchWithTimeout("/api/saved-searches", {
    method: "POST",
    headers: getAuthHeaders({ "Content-Type": "application/json" }),
    body: JSON.stringify({ name: name, query: { search, port, protocol: proto } }),
  }).then(r => r.json()).then(res => {
    if (res.status === "ok") showToast(`Saved search "${name}" created`, "success");
  });
}

// ── Threat Hunting Multi-Source Telemetry (Phase 2) ──
function applyHuntingPreset(preset) {
  const typeSelect = document.getElementById("hunting-type-select");
  const queryInput = document.getElementById("hunting-query-input");
  const hoursSelect = document.getElementById("hunting-hours-select");

  if (typeSelect) typeSelect.value = "preset";
  if (queryInput) queryInput.value = preset;
  if (hoursSelect && preset === "all_alerted_flows") {
    hoursSelect.value = "0";
  }

  executeCustomHunt();
}

async function executeCustomHunt() {
  const type = document.getElementById("hunting-type-select")?.value || "preset";
  const query = document.getElementById("hunting-query-input")?.value?.trim() || "";
  const hours = document.getElementById("hunting-hours-select")?.value ?? "168";
  const tbody = document.getElementById("hunting-results-tbody");
  const summaryBar = document.getElementById("hunting-summary-bar");

  if (!query && type !== "anomaly") {
    showToast("Please select a preset or enter a search term, IP, CIDR, or rule", "warning");
    return;
  }

  if (tbody) tbody.innerHTML = `<tr><td colspan="8" class="empty-state">Correlating alerts, flows, packet payloads &amp; anomalies for [${escapeHtml(query || "all")}]…</td></tr>`;

  try {
    const params = new URLSearchParams({ type, q: query, hours });
    if (type === "preset") params.set("preset", query);
    const data = await fetchWithTimeout(`/api/hunting/search?${params.toString()}`, {}, 10000).then(r => r.json());

    if (data.error) {
      if (tbody) tbody.innerHTML = `<tr><td colspan="8" class="empty-state" style="color:#f87171;">Hunt search error: ${escapeHtml(data.error)}</td></tr>`;
      showToast(`Search error: ${data.error}`, "error");
      return;
    }

    const results = data.results || [];
    const ss = data.sources_summary || {};
    if (summaryBar) {
      summaryBar.style.display = "flex";
      summaryBar.innerHTML = `
        <span><strong>${data.total ?? results.length}</strong> correlated matches (${data.duration_ms ?? 0}ms)</span>
        <span>🚨 Alerts: <strong>${ss.alerts ?? 0}</strong></span>
        <span>🌊 Flows: <strong>${ss.flows ?? 0}</strong></span>
        <span>📦 Packets: <strong>${ss.packets ?? 0}</strong></span>
        <span>📊 Anomalies: <strong>${ss.anomalies ?? 0}</strong></span>
        <span>🖥 Unique Sources: <strong>${ss.unique_sources ?? 0}</strong></span>
      `;
    }

    if (!tbody) return;
    if (!results.length) {
      const winLabel = hours === "0" ? "all recorded telemetry" : `the past ${hours}h`;
      tbody.innerHTML = `<tr><td colspan="8" class="empty-state">No telemetry matching [${escapeHtml(query)}] across alerts, flows, packets, or anomalies in ${winLabel}.</td></tr>`;
      return;
    }

    tbody.innerHTML = results.map(r => {
      let classBadge = `<span class="severity-badge sev-low">${escapeHtml(r.classification)}</span>`;
      if (r.classification === "Existing IDS alert") {
        classBadge = `<span class="severity-badge sev-high">IDS Alert</span>`;
      } else if (r.classification === "Suspicious traffic indicator") {
        classBadge = `<span class="severity-badge sev-medium">Traffic Indicator</span>`;
      } else if (r.classification === "Statistical anomaly") {
        classBadge = `<span class="severity-badge" style="background:rgba(245,158,11,0.2);color:#fbbf24;border:1px solid rgba(245,158,11,0.3);">Anomaly</span>`;
      }

      const srcLabel = r.src_ip ? `${escapeHtml(r.src_ip)}${r.src_port ? ":" + r.src_port : ""}` : "—";
      const dstLabel = r.dst_ip ? `${escapeHtml(r.dst_ip)}${r.dst_port ? ":" + r.dst_port : ""}` : "—";
      const evSummary = r.evidence ? ` · ${escapeHtml(JSON.stringify(r.evidence).slice(0, 90))}` : "";
      const detailText = `${r.detail || r.details || "—"}${evSummary}`;

      const btns = [];
      if (r.alert_id) btns.push(`<button class="btn-secondary" style="padding:2px 6px;font-size:0.7rem;" onclick="openInvestigation(${r.alert_id})" title="Inspect alert evidence">🔍 Alert</button>`);
      if (r.flow_id) btns.push(`<button class="btn-secondary" style="padding:2px 6px;font-size:0.7rem;" onclick="openFlowDrawer('${escapeHtml(r.flow_id)}')" title="Open Traffic Analyzer forensics">🌊 Flow</button>`);
      if (r.src_ip && r.src_ip !== "127.0.0.1") btns.push(`<button class="btn-secondary" style="padding:2px 6px;font-size:0.7rem;" onclick="pivotHuntIp('${escapeHtml(r.src_ip)}')" title="Pivot hunt on Source IP">🎯</button>`);

      return `
        <tr>
          <td><span class="mono-val" style="font-size:0.73rem;">${escapeHtml(r.time_str || "—")}</span></td>
          <td>${classBadge}</td>
          <td><span class="rule-badge rule-${r.context}">${escapeHtml(r.context || "—")}</span></td>
          <td><span class="ip-cell">${srcLabel}</span></td>
          <td><span class="ip-cell">${dstLabel}</span></td>
          <td><span class="mono-val">${escapeHtml(r.proto_port || "—")}</span></td>
          <td class="alert-detail-cell" title="${escapeHtml(detailText)}" style="max-width:260px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">${escapeHtml(r.detail || r.details || "—")}${r.evidence ? ` <span style="color:#818cf8;font-family:var(--font-mono);font-size:0.68rem;">[+evidence]</span>` : ""}</td>
          <td style="white-space:nowrap;display:flex;gap:4px;">${btns.length ? btns.join("") : "—"}</td>
        </tr>
      `;
    }).join("");
  } catch (e) {
    if (tbody) tbody.innerHTML = `<tr><td colspan="8" class="empty-state" style="color:#f87171;">Threat hunt failed: ${escapeHtml(e.message)}</td></tr>`;
  }
}

// ── PCAP File Upload & Background Analysis (Phase 4) ──
let _pcapPollInterval = null;

function handlePcapFileUpload(file) {
  if (!file) return;

  const MAX_SIZE = 100 * 1024 * 1024; // 100 MB
  if (file.size > MAX_SIZE) {
    showToast(`File exceeds maximum size limit (100 MB). Size: ${formatBytes(file.size)}`, "error");
    return;
  }

  const validExts = [".pcap", ".pcapng", ".cap"];
  const nameLower = file.name.toLowerCase();
  const hasValidExt = validExts.some(ext => nameLower.endsWith(ext));
  if (!hasValidExt) {
    showToast("Invalid file type. Please upload a .pcap, .pcapng, or .cap capture.", "error");
    return;
  }

  const progContainer = document.getElementById("upload-progress-container");
  const progBar = document.getElementById("upload-progress-bar");
  const fnLabel = document.getElementById("upload-filename");
  const pctLabel = document.getElementById("upload-percentage");

  if (progContainer) progContainer.style.display = "block";
  if (fnLabel) fnLabel.textContent = `Uploading ${file.name} (${formatBytes(file.size)})…`;
  if (progBar) progBar.style.width = "0%";
  if (pctLabel) pctLabel.textContent = "0%";

  const formData = new FormData();
  formData.append("file", file);
  if (_csrfToken) formData.append("csrf_token", _csrfToken);

  const xhr = new XMLHttpRequest();
  xhr.open("POST", "/api/pcap/upload", true);
  if (_csrfToken) xhr.setRequestHeader("X-CSRFToken", _csrfToken);

  xhr.upload.onprogress = function(e) {
    if (e.lengthComputable) {
      const pct = Math.round((e.loaded / e.total) * 100);
      if (progBar) progBar.style.width = `${pct}%`;
      if (pctLabel) pctLabel.textContent = `${pct}%`;
    }
  };

  xhr.onload = function() {
    if (xhr.status >= 200 && xhr.status < 300) {
      try {
        const res = JSON.parse(xhr.responseText);
        if (res.job_id) {
          if (progBar) progBar.style.width = "100%";
          if (pctLabel) pctLabel.textContent = "Queued";
          showToast(`Capture queued for isolated replay (Job: ${res.job_id})`, "success");
          loadPcapJobs();
          startPcapJobPolling(res.job_id);
          setTimeout(() => {
            if (progContainer) progContainer.style.display = "none";
          }, 800);
          return;
        }
      } catch (e) {}
    }

    let errMsg = "Upload failed";
    try {
      const errRes = JSON.parse(xhr.responseText);
      if (errRes.error) errMsg = errRes.error;
    } catch (e) {
      errMsg = `Upload failed (HTTP ${xhr.status})`;
    }
    showToast(errMsg, "error");
    if (progContainer) progContainer.style.display = "none";
  };

  xhr.onerror = function() {
    showToast("Network error during PCAP upload", "error");
    if (progContainer) progContainer.style.display = "none";
  };

  xhr.send(formData);
}

function startPcapJobPolling(jobId) {
  if (_pcapPollInterval) clearInterval(_pcapPollInterval);
  let pollCount = 0;
  const maxPolls = 150; // 5 minutes max at 2s interval

  _pcapPollInterval = setInterval(async () => {
    pollCount++;
    if (pollCount > maxPolls) {
      clearInterval(_pcapPollInterval);
      return;
    }

    try {
      const res = await fetchWithTimeout(`/api/pcap/jobs/${jobId}`).then(r => r.json());
      const job = res.job || res;
      if (job && job.status) {
        loadPcapJobs();
        if (job.status === "completed") {
          clearInterval(_pcapPollInterval);
          showToast(`PCAP Job ${jobId} completed! Found ${job.alert_count || 0} alerts across ${job.processed_packets || 0} packets.`, "success");
        } else if (job.status === "failed") {
          clearInterval(_pcapPollInterval);
          showToast(`PCAP Job ${jobId} failed: ${job.error_message || "Replay error"}`, "error");
        }
      }
    } catch (e) {
      console.warn("Polling error:", e);
    }
  }, 2000);
}

async function loadPcapJobs() {
  try {
    const jobs = await fetchWithTimeout("/api/pcap/jobs").then(r => r.json());
    const tbody = document.getElementById("pcap-jobs-tbody");
    if (!tbody) return;
    if (!jobs.length) {
      tbody.innerHTML = `<tr><td colspan="8" class="empty-state">No PCAP analysis jobs recorded yet.</td></tr>`;
      return;
    }
    tbody.innerHTML = jobs.map(j => {
      const statusColor = j.status === "completed" ? "var(--success)" : (j.status === "failed" ? "var(--danger)" : "var(--accent)");
      return `
        <tr>
          <td><span class="mono-val" style="color:#818cf8;">${escapeHtml(j.job_id)}</span></td>
          <td>${escapeHtml(j.filename)}</td>
          <td><span class="mono-val">${formatBytes(j.file_size)}</span></td>
          <td><strong style="color:${statusColor};text-transform:capitalize;">${escapeHtml(j.status)}</strong></td>
          <td><span class="mono-val">${j.processed_packets || 0}</span></td>
          <td><span class="mono-val" style="color:#f87171;font-weight:600;">${j.alert_count || 0}</span></td>
          <td><span class="mono-val">${(j.duration_s || 0).toFixed(2)}s</span></td>
          <td>
            <a class="btn-secondary" href="/api/pcap/jobs/${j.job_id}/export?format=json" download="${j.job_id}_alerts.json" style="padding:2px 6px;text-decoration:none;">Export JSON</a>
            <a class="btn-secondary" href="/api/pcap/jobs/${j.job_id}/export?format=csv" download="${j.job_id}_alerts.csv" style="padding:2px 6px;text-decoration:none;">Export CSV</a>
          </td>
        </tr>
      `;
    }).join("");
  } catch (e) {
    console.warn("Failed to load pcap jobs:", e);
  }
}

// ── Cases & Incident Management (Phase 7) ──
function openNewCaseModal() {
  const overlay = document.getElementById("case-modal-overlay");
  const modal = document.getElementById("case-modal");
  if (overlay) overlay.classList.add("active");
  if (modal) modal.style.display = "block";
}

function closeNewCaseModal() {
  document.getElementById("case-modal-overlay")?.classList.remove("active");
  const modal = document.getElementById("case-modal");
  if (modal) modal.style.display = "none";
}

async function submitNewCase() {
  const title = document.getElementById("case-title-input")?.value || "";
  const sev = document.getElementById("case-sev-input")?.value || "medium";
  const assignee = document.getElementById("case-assignee-input")?.value || "SOC Analyst";
  const desc = document.getElementById("case-desc-input")?.value || "";

  if (!title) {
    showToast("Title is required", "error");
    return;
  }

  const alertIds = window._pendingCaseAlertIds || [];
  window._pendingCaseAlertIds = [];

  try {
    const res = await fetchWithTimeout("/api/cases", {
      method: "POST",
      headers: getAuthHeaders({ "Content-Type": "application/json" }),
      body: JSON.stringify({
        title: title,
        severity: sev,
        assigned_to: assignee,
        description: desc,
        alert_ids: alertIds,
      }),
    }).then(r => r.json());

    if (res.status === "ok") {
      showToast(`Created case ${res.case_id}`, "success");
      closeNewCaseModal();
      loadCases();
    } else {
      showToast(res.error || "Case creation failed", "error");
    }
  } catch (e) {
    showToast("Case error", "error");
  }
}

async function loadCases() {
  try {
    const cases = await fetchWithTimeout("/api/cases").then(r => r.json());
    const cols = { open: [], investigating: [], resolved: [], closed: [] };
    cases.forEach(c => {
      const st = (c.status || "open").toLowerCase();
      if (cols[st]) cols[st].push(c);
      else cols.open.push(c);
    });

    ["open", "investigating", "resolved", "closed"].forEach(st => {
      const badge = document.getElementById(`badge-${st}`);
      if (badge) badge.textContent = cols[st].length;
      const container = document.getElementById(`items-${st}`);
      if (!container) return;
      if (!cols[st].length) {
        container.innerHTML = `<div style="font-size:0.72rem;color:var(--text-muted);text-align:center;padding:12px 0;">No cases</div>`;
        return;
      }
      container.innerHTML = cols[st].map(c => `
        <div class="case-card" onclick="viewCaseDetail('${c.case_id}')">
          <div class="case-card-header">
            <span class="case-id">${escapeHtml(c.case_id)}</span>
            <span class="severity-badge sev-${c.severity}">${escapeHtml(c.severity)}</span>
          </div>
          <div class="case-card-title">${escapeHtml(c.title)}</div>
          <div class="case-card-meta">
            <span>👤 ${escapeHtml(c.assigned_to || c.assignee || "Unassigned")}</span>
            <span>🚨 ${c.alert_count || 0} Alerts</span>
          </div>
        </div>
      `).join("");
    });
  } catch (e) {
    console.warn("Failed to load cases:", e);
  }
}

function viewCaseDetail(caseId) {
  _currentCaseId = caseId;
  const overlay = document.getElementById("case-detail-overlay");
  const modal = document.getElementById("case-detail-modal");
  if (overlay) overlay.classList.add("active");
  if (modal) modal.style.display = "block";

  const idEl = document.getElementById("cd-id");
  const titleEl = document.getElementById("cd-title");
  const descEl = document.getElementById("cd-desc");
  const statusSel = document.getElementById("cd-status-select");
  const sevSel = document.getElementById("cd-sev-select");
  const assigneeInput = document.getElementById("cd-assignee-input");
  const sevBadge = document.getElementById("cd-sev-badge");
  const statusBadge = document.getElementById("cd-status-badge");
  const alertCountEl = document.getElementById("cd-alert-count");
  const alertsTbody = document.getElementById("cd-alerts-tbody");
  const notesList = document.getElementById("cd-notes-list");

  if (idEl) idEl.textContent = caseId;
  if (alertsTbody) alertsTbody.innerHTML = `<tr><td colspan="6" class="empty-state">Loading linked alerts…</td></tr>`;
  if (notesList) notesList.innerHTML = `<div style="font-size:0.75rem;color:var(--text-muted);padding:8px 0;">Loading activity notes…</div>`;

  fetchWithTimeout(`/api/cases/${caseId}`).then(r => r.json()).then(data => {
    if (data.error) {
      showToast(data.error, "error");
      closeCaseDetailModal();
      return;
    }
    const c = data.case || {};
    const alerts = data.alerts || [];
    const notes = data.notes || [];

    if (titleEl) titleEl.textContent = c.title || caseId;
    if (descEl) descEl.textContent = c.description || "No description provided.";
    if (statusSel) statusSel.value = (c.status || "open").toLowerCase();
    if (sevSel) sevSel.value = (c.severity || "medium").toLowerCase();
    if (assigneeInput) assigneeInput.value = c.assigned_to || c.assignee || "SOC Analyst";

    if (sevBadge) {
      sevBadge.textContent = (c.severity || "medium").toUpperCase();
      sevBadge.className = `severity-badge sev-${c.severity || "medium"}`;
    }
    if (statusBadge) {
      statusBadge.textContent = (c.status || "open").toUpperCase();
    }
    if (alertCountEl) alertCountEl.textContent = alerts.length;

    if (alertsTbody) {
      if (!alerts.length) {
        alertsTbody.innerHTML = `<tr><td colspan="6" class="empty-state">No detection alerts linked to this case.</td></tr>`;
      } else {
        alertsTbody.innerHTML = alerts.map(a => `
          <tr>
            <td><span class="mono-val">#${a.id}</span></td>
            <td><span class="mono-val">${escapeHtml(a.time_str || '')}</span></td>
            <td><span class="rule-badge rule-${a.rule_name}">${escapeHtml(a.rule_name)}</span></td>
            <td><span class="ip-cell">${escapeHtml(a.src_ip)}</span></td>
            <td><span class="ip-cell">${escapeHtml(a.dst_ip)}:${a.dst_port || ''}</span></td>
            <td>
              <button class="btn-secondary" style="padding:2px 6px;font-size:0.7rem;" onclick="openInvestigation(${a.id})">🔍 Inspect</button>
            </td>
          </tr>
        `).join("");
      }
    }

    renderCaseNotes(notesList, notes);
  }).catch(e => {
    showToast(`Failed to load case details: ${e.message}`, "error");
  });
}

function renderCaseNotes(container, notes) {
  if (!container) return;
  if (!notes.length) {
    container.innerHTML = `<div style="font-size:0.72rem;color:var(--text-muted);padding:8px 0;">No notes recorded yet.</div>`;
    return;
  }
  container.innerHTML = notes.map(n => `
    <div style="background:rgba(15,23,42,0.6);border-left:3px solid #818cf8;border-radius:4px;padding:6px 10px;">
      <div style="display:flex;justify-content:space-between;font-size:0.68rem;color:var(--text-muted);margin-bottom:2px;">
        <span style="font-weight:600;color:#cbd5e1;">${escapeHtml(n.author || 'Analyst')}</span>
        <span>${escapeHtml(n.time_str || '')}</span>
      </div>
      <div style="font-size:0.75rem;color:#f1f5f9;white-space:pre-wrap;">${escapeHtml(n.note)}</div>
    </div>
  `).join("");
}

function closeCaseDetailModal() {
  document.getElementById("case-detail-overlay")?.classList.remove("active");
  const modal = document.getElementById("case-detail-modal");
  if (modal) modal.style.display = "none";
  loadCases();
}

async function updateCaseAssignee() {
  if (!_currentCaseId) return;
  const assignee = document.getElementById("cd-assignee-input")?.value?.trim() || "";
  try {
    const res = await fetchWithTimeout(`/api/cases/${_currentCaseId}`, {
      method: "PATCH",
      headers: getAuthHeaders({ "Content-Type": "application/json" }),
      body: JSON.stringify({ assigned_to: assignee }),
    }).then(r => r.json());
    if (res.status === "ok" || res.status === "no changes") {
      showToast("Assignee updated", "success");
      loadCases();
    } else {
      showToast(res.error || "Update failed", "error");
    }
  } catch (e) {
    showToast(`Error: ${e.message}`, "error");
  }
}

async function updateCaseStatus(newStatus) {
  if (!_currentCaseId || !newStatus) return;
  try {
    const res = await fetchWithTimeout(`/api/cases/${_currentCaseId}`, {
      method: "PATCH",
      headers: getAuthHeaders({ "Content-Type": "application/json" }),
      body: JSON.stringify({ status: newStatus }),
    }).then(r => r.json());
    if (res.status === "ok" || res.status === "no changes") {
      showToast(`Case status moved to ${newStatus}`, "success");
      const statusBadge = document.getElementById("cd-status-badge");
      if (statusBadge) statusBadge.textContent = newStatus.toUpperCase();
      loadCases();
    } else {
      showToast(res.error || "Status update failed", "error");
    }
  } catch (e) {
    showToast(`Error: ${e.message}`, "error");
  }
}

async function updateCaseSeverity(newSev) {
  if (!_currentCaseId || !newSev) return;
  try {
    const res = await fetchWithTimeout(`/api/cases/${_currentCaseId}`, {
      method: "PATCH",
      headers: getAuthHeaders({ "Content-Type": "application/json" }),
      body: JSON.stringify({ severity: newSev }),
    }).then(r => r.json());
    if (res.status === "ok" || res.status === "no changes") {
      showToast(`Case severity updated to ${newSev}`, "success");
      const sevBadge = document.getElementById("cd-sev-badge");
      if (sevBadge) {
        sevBadge.textContent = newSev.toUpperCase();
        sevBadge.className = `severity-badge sev-${newSev}`;
      }
      loadCases();
    } else {
      showToast(res.error || "Severity update failed", "error");
    }
  } catch (e) {
    showToast(`Error: ${e.message}`, "error");
  }
}

async function submitCaseNote() {
  if (!_currentCaseId) return;
  const input = document.getElementById("cd-new-note");
  const note = input ? input.value.trim() : "";
  if (!note) {
    showToast("Please enter an investigation note", "warning");
    return;
  }

  try {
    const res = await fetchWithTimeout(`/api/cases/${_currentCaseId}/notes`, {
      method: "POST",
      headers: getAuthHeaders({ "Content-Type": "application/json" }),
      body: JSON.stringify({ note, author: "SOC Analyst" }),
    }).then(r => r.json());

    if (res.status === "ok") {
      showToast("Note added to incident log", "success");
      if (input) input.value = "";
      const data = await fetchWithTimeout(`/api/cases/${_currentCaseId}`).then(r => r.json());
      const notesList = document.getElementById("cd-notes-list");
      renderCaseNotes(notesList, data.notes || []);
    } else {
      showToast(res.error || "Failed to add note", "error");
    }
  } catch (e) {
    showToast(`Failed to add note: ${e.message}`, "error");
  }
}

function exportCurrentCaseReport() {
  if (!_currentCaseId) return;
  fetchWithTimeout(`/api/cases/${_currentCaseId}`).then(r => r.json()).then(data => {
    const c = data.case || {};
    const alerts = data.alerts || [];
    const notes = data.notes || [];

    const html = `<!DOCTYPE html>
<html>
<head>
  <meta charset="utf-8">
  <title>Incident Report: ${escapeHtml(c.title || c.case_id)}</title>
  <style>
    body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; margin: 30px; color: #1e293b; line-height: 1.5; }
    h1 { color: #0f172a; margin-bottom: 4px; }
    .badge { display: inline-block; padding: 2px 8px; border-radius: 4px; font-size: 12px; font-weight: 600; text-transform: uppercase; }
    .meta-box { background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 8px; padding: 16px; margin: 16px 0; }
    table { width: 100%; border-collapse: collapse; margin-top: 12px; }
    th, td { border: 1px solid #cbd5e1; padding: 8px 10px; font-size: 13px; text-align: left; }
    th { background: #f1f5f9; }
    .note-item { border-left: 3px solid #6366f1; padding: 8px 12px; margin-bottom: 8px; background: #f8fafc; }
  </style>
</head>
<body>
  <h1>NetGuard IDS — Incident Investigation Report</h1>
  <div style="font-size:14px;color:#64748b;margin-bottom:16px;">Case Reference: <strong>${escapeHtml(c.case_id)}</strong> | Generated: ${new Date().toISOString()}</div>

  <div class="meta-box">
    <div><strong>Incident Title:</strong> ${escapeHtml(c.title)}</div>
    <div><strong>Status:</strong> ${escapeHtml(c.status)} | <strong>Severity:</strong> ${escapeHtml(c.severity)} | <strong>Assigned:</strong> ${escapeHtml(c.assigned_to || c.assignee || 'Unassigned')}</div>
    <div><strong>Created:</strong> ${escapeHtml(c.created_str || '—')} | <strong>Last Updated:</strong> ${escapeHtml(c.updated_str || '—')}</div>
    <div style="margin-top:10px;"><strong>Summary / Scope:</strong><br>${escapeHtml(c.description || 'No description.')}</div>
  </div>

  <h2>Associated Security Alerts (${alerts.length})</h2>
  <table>
    <thead><tr><th>ID</th><th>Timestamp</th><th>Rule</th><th>Severity</th><th>Source</th><th>Destination</th><th>Details</th></tr></thead>
    <tbody>
      ${alerts.map(a => `<tr><td>#${a.id}</td><td>${escapeHtml(a.time_str || '')}</td><td>${escapeHtml(a.rule_name)}</td><td>${escapeHtml(a.severity)}</td><td>${escapeHtml(a.src_ip)}</td><td>${escapeHtml(a.dst_ip)}:${a.dst_port||''}</td><td>${escapeHtml(a.detail||'')}</td></tr>`).join('')}
    </tbody>
  </table>

  <h2 style="margin-top:24px;">Analyst Notes &amp; Findings (${notes.length})</h2>
  ${notes.length === 0 ? '<p>No investigative notes recorded.</p>' : notes.map(n => `
    <div class="note-item">
      <div style="font-size:12px;color:#64748b;"><strong>${escapeHtml(n.author || 'Analyst')}</strong> — ${escapeHtml(n.time_str || '')}</div>
      <div style="margin-top:4px;">${escapeHtml(n.note)}</div>
    </div>
  `).join('')}
</body>
</html>`;

    const blob = new Blob([html], { type: "text/html" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `case_${c.case_id}_report.html`;
    a.click();
    URL.revokeObjectURL(url);
    showToast("Incident report downloaded", "success");
  });
}

function closeCurrentCase() {
  updateCaseStatus('closed');
  const sel = document.getElementById("cd-status-select");
  if (sel) sel.value = "closed";
}

// ── Reports Generation (Phase 8) ──
function triggerReportDownload() {
  const type = document.getElementById("report-type-select")?.value || "daily";
  const fmt = document.getElementById("report-fmt-select")?.value || "html";
  const hours = document.getElementById("report-hours-select")?.value || "24";
  showToast(`Generating ${type} report (${fmt.toUpperCase()})…`, "success");
  window.location.href = `/api/reports/generate?type=${encodeURIComponent(type)}&format=${encodeURIComponent(fmt)}&hours=${encodeURIComponent(hours)}`;
}

// ── Reports: Generate and email ──
async function triggerReportEmail() {
  const type = document.getElementById("report-type-select")?.value || "daily";
  const fmt = document.getElementById("report-fmt-select")?.value || "html";
  const hours = document.getElementById("report-hours-select")?.value || "24";
  const to = document.getElementById("report-email-to")?.value?.trim() || "";
  const cc = document.getElementById("report-email-cc")?.value?.trim() || "";
  const bcc = document.getElementById("report-email-bcc")?.value?.trim() || "";
  const statusEl = document.getElementById("report-email-status");
  const btn = document.getElementById("report-email-btn");

  if (!to) {
    showToast("Enter at least one recipient address for the report email", "error");
    if (statusEl) {
      statusEl.textContent = "A 'To' recipient is required.";
      statusEl.style.color = "var(--danger)";
    }
    return;
  }

  if (btn) btn.disabled = true;
  if (statusEl) {
    statusEl.textContent = `Generating ${type} report (${fmt.toUpperCase()}) and queueing delivery…`;
    statusEl.style.color = "var(--text-muted)";
  }

  try {
    const res = await fetch("/api/reports/email", {
      method: "POST",
      headers: getAuthHeaders({ "Content-Type": "application/json" }),
      body: JSON.stringify({ type, format: fmt, hours: parseInt(hours, 10), to, cc, bcc }),
    });
    const data = await res.json();

    if (res.ok) {
      showToast(`Report queued for ${data.recipients?.total || 0} recipient(s)`, "success");
      if (statusEl) {
        const sizeKb = Math.round((data.report?.size_bytes || 0) / 1024);
        statusEl.style.color = "var(--text-muted)";
        statusEl.innerHTML =
          `Queued &ldquo;${escapeHtml(data.report?.filename || "report")}&rdquo; (${sizeKb} KB) ` +
          `to ${data.recipients?.total || 0} recipient(s). ` +
          `Delivery runs in the background; track status under Notifications &rarr; Outbox.`;
      }
    } else {
      showToast(data.error || "Report email failed", "error");
      if (statusEl) {
        statusEl.textContent = data.error || "Report email failed";
        statusEl.style.color = "var(--danger)";
        if (Array.isArray(data.invalid) && data.invalid.length) {
          statusEl.textContent += " Invalid: " + data.invalid.map(i => i.value).join(", ");
        }
      }
    }
  } catch (e) {
    showToast(`Report email error: ${e.message}`, "error");
    if (statusEl) {
      statusEl.textContent = `Report email error: ${e.message}`;
      statusEl.style.color = "var(--danger)";
    }
  } finally {
    if (btn) btn.disabled = false;
  }
}

// ── Network Devices (Phase 3) ──
async function loadDevices() {
  try {
    const devices = await fetchWithTimeout("/api/devices").then(r => r.json());
    const tbody = document.getElementById("devices-tbody");
    const badge = document.getElementById("devices-badge");
    const dc = document.getElementById("device-count");
    if (badge) badge.textContent = devices.length;
    if (dc) dc.textContent = devices.length;
    if (!tbody) return;
    if (!devices.length) {
      tbody.innerHTML = `<tr><td colspan="5" class="empty-state">No network devices recorded.</td></tr>`;
      return;
    }
    tbody.innerHTML = devices.map(d => {
      const isRandomized = d.vendor === "Randomized / Private MAC";
      const vendorBadge = isRandomized
        ? `<span class="rule-badge" style="background:rgba(168,85,247,0.15);color:#c084fc;">Randomized / Private MAC</span>`
        : escapeHtml(d.vendor || "Unknown");
      return `
        <tr>
          <td><span class="mac">${escapeHtml(d.mac)}</span></td>
          <td><span class="ip-cell">${escapeHtml(d.ip || "—")}</span></td>
          <td>${vendorBadge}</td>
          <td><span class="mono-val">${escapeHtml(d.first_seen_str || "—")}</span></td>
          <td><span class="mono-val">${escapeHtml(d.last_seen_str || "—")}</span></td>
        </tr>
      `;
    }).join("");
  } catch (e) {
    console.warn("Devices load failed:", e);
  }
}

// ── Rule Health & Tuning Precision (Phase 6) ──
async function loadRuleHealth() {
  try {
    const [statsRes, rulesRes] = await Promise.all([
      fetchWithTimeout("/api/feedback/stats").then(r => r.json()),
      fetchWithTimeout("/api/rules").then(r => r.json()),
    ]);
    const stats = statsRes.stats || {};
    const rules = Array.isArray(rulesRes) ? rulesRes : [];
    const tbody = document.getElementById("rule-health-tbody");
    if (!tbody) return;
    if (!rules.length) {
      tbody.innerHTML = `<tr><td colspan="6" class="empty-state">No rules registered.</td></tr>`;
      return;
    }

    tbody.innerHTML = rules.map(r => {
      const s = stats[r.rule_name] || { true_positive: 0, false_positive: 0 };
      const tp = s.true_positive;
      const fp = s.false_positive;
      const total = tp + fp;
      const prec = total > 0 ? ((tp / total) * 100).toFixed(1) + "%" : "N/A (No reviews yet)";
      let rec = "Awaiting Analyst Reviews (Sample N=0)";
      if (total > 0) {
        rec = "Optimal Threshold";
        if (fp > 5 && fp > tp) rec = "Consider Raising Threshold or Port Scope";
        else if (tp > 10 && fp === 0) rec = "High-Fidelity Deterministic Signature";
      }

      return `
        <tr>
          <td><span class="rule-badge rule-${r.rule_name}">${escapeHtml(r.rule_name)}</span></td>
          <td><span style="font-size:0.75rem;color:var(--text-muted);text-transform:capitalize;">${escapeHtml(r.category || "Network")}</span></td>
          <td><span class="mono-val" style="color:#34d399;font-weight:600;">${tp}</span></td>
          <td><span class="mono-val" style="color:#f87171;font-weight:600;">${fp}</span></td>
          <td><span class="mono-val">${prec}</span></td>
          <td style="font-size:0.74rem;color:#94a3b8;">${rec}</td>
        </tr>
      `;
    }).join("");
  } catch (e) {
    console.warn("Rule health load failed:", e);
  }
}

// ── Settings & Notification Wizard (Phase 6 & 10) ──
function showNotifTab(name) {
  ["email", "telegram", "webhook", "sms"].forEach(t => {
    const btn = document.getElementById(`tab-btn-${t}`);
    const pane = document.getElementById(`notif-tab-${t}`);
    if (btn) {
      if (t === name) {
        btn.classList.add("btn-primary");
        btn.classList.remove("btn-secondary");
      } else {
        btn.classList.remove("btn-primary");
        btn.classList.add("btn-secondary");
      }
    }
    if (pane) {
      pane.style.display = (t === name) ? "block" : "none";
    }
  });
}

function applySmtpPreset(preset) {
  const host = document.getElementById("cfg-smtp-host");
  const port = document.getElementById("cfg-smtp-port");
  const from = document.getElementById("cfg-smtp-from");

  if (preset === "gmail") {
    if (host) host.value = "smtp.gmail.com";
    if (port) port.value = "587";
    if (from && !from.value) from.value = "netguard-alerts@example.com";
  } else if (preset === "office365") {
    if (host) host.value = "smtp.office365.com";
    if (port) port.value = "587";
    if (from && !from.value) from.value = "netguard-alerts@example.com";
  } else if (preset === "local") {
    if (host) host.value = "localhost";
    if (port) port.value = "25";
    if (from && !from.value) from.value = "ids@localhost";
  }
}

async function loadNotificationConfig() {
  try {
    const configs = await fetchWithTimeout("/api/notifications/config").then(r => r.json());
    if (configs.email) {
      const e = configs.email;
      if (e.host && document.getElementById("cfg-smtp-host")) document.getElementById("cfg-smtp-host").value = e.host;
      if (e.port && document.getElementById("cfg-smtp-port")) document.getElementById("cfg-smtp-port").value = e.port;
      if (e.user && document.getElementById("cfg-smtp-user")) document.getElementById("cfg-smtp-user").value = e.user;
      if (e.from_addr && document.getElementById("cfg-smtp-from")) document.getElementById("cfg-smtp-from").value = e.from_addr;
      if (e.from_name != null && document.getElementById("cfg-smtp-from-name")) document.getElementById("cfg-smtp-from-name").value = e.from_name;
      if (e.to_addr && document.getElementById("cfg-smtp-to")) document.getElementById("cfg-smtp-to").value = e.to_addr;
      if (e.cc_addr && document.getElementById("cfg-smtp-cc")) document.getElementById("cfg-smtp-cc").value = e.cc_addr;
      if (e.bcc_addr && document.getElementById("cfg-smtp-bcc")) document.getElementById("cfg-smtp-bcc").value = e.bcc_addr;
      if (e.tls_mode && document.getElementById("cfg-smtp-tls")) document.getElementById("cfg-smtp-tls").value = e.tls_mode;
      const warn = document.getElementById("smtp-auth-warning");
      if (warn) {
        if (e.auth_required_but_missing) {
          warn.textContent = "SMTP authentication required: a username is stored but no password. Outgoing alert and report email will fail until a password is saved.";
          warn.style.display = "block";
        } else {
          warn.textContent = "";
          warn.style.display = "none";
        }
      }
    }
    if (configs.telegram) {
      const t = configs.telegram;
      if (t.chat_id && document.getElementById("cfg-tg-chat")) document.getElementById("cfg-tg-chat").value = t.chat_id;
    }
    if (configs.webhook) {
      const w = configs.webhook;
      if (w.url && document.getElementById("cfg-wh-url")) document.getElementById("cfg-wh-url").value = w.url;
    }
    if (configs.sms) {
      const sm = configs.sms;
      if (sm.account_sid && document.getElementById("cfg-sms-sid")) document.getElementById("cfg-sms-sid").value = sm.account_sid;
      if (sm.from_number && document.getElementById("cfg-sms-from")) document.getElementById("cfg-sms-from").value = sm.from_number;
      if (sm.to_number && document.getElementById("cfg-sms-to")) document.getElementById("cfg-sms-to").value = sm.to_number;
    }
  } catch (e) {
    console.warn("Failed to load notification settings:", e);
  }
}

async function saveNotificationProvider(provider) {
  let cfg = {};
  if (provider === "email" || provider === "smtp") {
    provider = "email";
    const tlsMode = document.getElementById("cfg-smtp-tls")?.value || "starttls";
    cfg = {
      host: document.getElementById("cfg-smtp-host")?.value?.trim() || "",
      port: parseInt(document.getElementById("cfg-smtp-port")?.value || 587, 10),
      user: document.getElementById("cfg-smtp-user")?.value?.trim() || "",
      from_addr: document.getElementById("cfg-smtp-from")?.value?.trim() || "",
      from_name: document.getElementById("cfg-smtp-from-name")?.value?.trim() || "NetGuard IDS",
      to_addr: document.getElementById("cfg-smtp-to")?.value?.trim() || "",
      cc_addr: document.getElementById("cfg-smtp-cc")?.value?.trim() || "",
      bcc_addr: document.getElementById("cfg-smtp-bcc")?.value?.trim() || "",
      use_tls: tlsMode !== "none",
      tls_mode: tlsMode,
    };
    const pass = document.getElementById("cfg-smtp-pass")?.value?.trim();
    if (pass) cfg.password = pass;
  } else if (provider === "telegram") {
    cfg = {
      chat_id: document.getElementById("cfg-tg-chat")?.value?.trim() || "",
    };
    const token = document.getElementById("cfg-tg-token")?.value?.trim();
    if (token) cfg.bot_token = token;
  } else if (provider === "webhook") {
    cfg = {
      url: document.getElementById("cfg-wh-url")?.value?.trim() || "",
    };
    const secret = document.getElementById("cfg-wh-secret")?.value?.trim();
    if (secret) cfg.secret = secret;
  } else if (provider === "sms") {
    cfg = {
      account_sid: document.getElementById("cfg-sms-sid")?.value?.trim() || "",
      from_number: document.getElementById("cfg-sms-from")?.value?.trim() || "",
      to_number: document.getElementById("cfg-sms-to")?.value?.trim() || "",
    };
    const token = document.getElementById("cfg-sms-token")?.value?.trim();
    if (token) cfg.auth_token = token;
  }

  try {
    const res = await fetchWithTimeout("/api/notifications/config", {
      method: "POST",
      headers: getAuthHeaders({ "Content-Type": "application/json" }),
      body: JSON.stringify({ provider, config: cfg }),
    }).then(r => r.json());

    if (res.status === "ok") {
      showToast(`${provider.toUpperCase()} provider settings saved`, "success");
      loadSettings();
    } else {
      showToast(res.error || "Save failed", "error");
    }
  } catch (e) {
    showToast(`Error saving configuration: ${e.message}`, "error");
  }
}

async function testNotificationProvider(provider) {
  let customCfg = {};
  let recipient = null;

  if (provider === "email" || provider === "smtp") {
    provider = "email";
    recipient = document.getElementById("cfg-smtp-to")?.value?.trim() || undefined;
    const tlsModeTest = document.getElementById("cfg-smtp-tls")?.value || "starttls";
    customCfg = {
      host: document.getElementById("cfg-smtp-host")?.value?.trim() || "",
      port: parseInt(document.getElementById("cfg-smtp-port")?.value || 587, 10),
      user: document.getElementById("cfg-smtp-user")?.value?.trim() || "",
      from_addr: document.getElementById("cfg-smtp-from")?.value?.trim() || "",
      from_name: document.getElementById("cfg-smtp-from-name")?.value?.trim() || "NetGuard IDS",
      to_addr: recipient,
      cc_addr: document.getElementById("cfg-smtp-cc")?.value?.trim() || "",
      bcc_addr: document.getElementById("cfg-smtp-bcc")?.value?.trim() || "",
      use_tls: tlsModeTest !== "none",
      tls_mode: tlsModeTest,
    };
    const pass = document.getElementById("cfg-smtp-pass")?.value?.trim();
    if (pass) customCfg.password = pass;
  } else if (provider === "telegram") {
    recipient = document.getElementById("cfg-tg-chat")?.value?.trim() || undefined;
    const token = document.getElementById("cfg-tg-token")?.value?.trim();
    if (token) customCfg.bot_token = token;
    if (recipient) customCfg.chat_id = recipient;
  } else if (provider === "webhook") {
    recipient = document.getElementById("cfg-wh-url")?.value?.trim() || undefined;
    if (recipient) customCfg.url = recipient;
    const secret = document.getElementById("cfg-wh-secret")?.value?.trim();
    if (secret) customCfg.secret = secret;
  } else if (provider === "sms") {
    recipient = document.getElementById("cfg-sms-to")?.value?.trim() || undefined;
    customCfg = {
      account_sid: document.getElementById("cfg-sms-sid")?.value?.trim() || "",
      from_number: document.getElementById("cfg-sms-from")?.value?.trim() || "",
      to_number: recipient,
    };
    const token = document.getElementById("cfg-sms-token")?.value?.trim();
    if (token) customCfg.auth_token = token;
  }

  showToast(`Dispatching diagnostic test for ${provider.toUpperCase()}…`, "info");

  try {
    const res = await fetchWithTimeout("/api/notifications/test", {
      method: "POST",
      headers: getAuthHeaders({ "Content-Type": "application/json" }),
      body: JSON.stringify({ provider, custom_cfg: customCfg, recipient }),
    }).then(r => r.json());

    if (res.success || res.status === "ok") {
      showToast(res.message || `Test notification sent via ${provider}`, "success");
    } else {
      showToast(res.error || res.message || "Test dispatch failed", "error");
    }
  } catch (e) {
    showToast(`Test error: ${e.message}`, "error");
  }
}

async function loadSettings() {
  // 1. Providers
  try {
    const provs = await fetchWithTimeout("/api/notifications/providers").then(r => r.json());
    const grid = document.getElementById("providers-status-grid");
    if (grid) {
      grid.innerHTML = Object.entries(provs).map(([name, p]) => `
        <div style="background:rgba(30,41,59,0.5);border:1px solid var(--border);border-radius:6px;padding:10px 14px;">
          <div style="display:flex;justify-content:space-between;margin-bottom:4px;">
            <strong style="text-transform:capitalize;font-size:0.82rem;">${escapeHtml(name)}</strong>
            <span style="color:${p.configured ? 'var(--success)' : 'var(--text-muted)'};font-size:0.72rem;">${p.configured ? 'Active' : 'Unconfigured'}</span>
          </div>
          <div style="font-size:0.7rem;color:var(--text-muted);">${escapeHtml(p.adapter || "")}</div>
        </div>
      `).join("");
    }
  } catch (e) {}

  // 2. Telemetry
  try {
    const sys = await fetchWithTimeout("/api/system/metrics").then(r => r.json());
    const box = document.getElementById("system-telemetry-box");
    const ht = sys.host_telemetry || {};
    const cap = sys.capabilities || {};
    const prof = sys.performance_profile || {};
    if (box) {
      box.innerHTML = `
        <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(240px,1fr));gap:10px;">
          <div style="background:rgba(30,41,59,0.45);border:1px solid var(--border);border-radius:6px;padding:10px 12px;">
            <div style="color:#64748b;font-size:0.68rem;text-transform:uppercase;">Compute &amp; Memory</div>
            <div>CPU Utilization: <strong style="color:#e2e8f0;">${Number(ht.cpu_percent || 0).toFixed(1)}%</strong> (${ht.cpu_cores ?? cap.physical_cores ?? "—"} logical / ${cap.physical_cores ?? "—"} physical, quota ${cap.effective_cpu_quota ?? "—"})</div>
            <div>Load Avg (1m/5m/15m): <strong>${Number(ht.load_avg_1m ?? cap.load_avg_1m ?? 0).toFixed(2)} / ${Number(ht.load_avg_5m || 0).toFixed(2)} / ${Number(ht.load_avg_15m || 0).toFixed(2)}</strong></div>
            <div>RAM: <strong>${Number(ht.memory_percent || 0).toFixed(1)}%</strong> (${Number(ht.mem_used_gb || 0).toFixed(2)} / ${Number(ht.mem_total_gb || 0).toFixed(2)} GB · Free ${Number(ht.mem_avail_gb || 0).toFixed(2)} GB · RSS ${Number(ht.proc_rss_mb || 0).toFixed(1)} MB)</div>
            <div>Disk: <strong>${Number(ht.disk_percent || 0).toFixed(1)}%</strong> (${Number(ht.disk_used_gb || 0).toFixed(1)} / ${Number(ht.disk_total_gb || 0).toFixed(1)} GB · Free ${Number(ht.disk_free_gb || 0).toFixed(1)} GB)</div>
          </div>
          <div style="background:rgba(30,41,59,0.45);border:1px solid var(--border);border-radius:6px;padding:10px 12px;">
            <div style="color:#64748b;font-size:0.68rem;text-transform:uppercase;">Live Capture &amp; Pipeline Speed</div>
            <div>Packet Speed: <strong style="color:#34d399;">${Number(ht.capture_pps || 0).toFixed(1)} pps</strong> (${_formatBitrate(ht.capture_kbps || 0)}) on <strong>${escapeHtml(ht.interface || "auto")}</strong></div>
            <div>Peak / Avg / Engine: <strong>${Number(ht.peak_pps || 0).toFixed(1)} / ${Number(ht.avg_pps || 0).toFixed(1)} / ${Number(ht.engine_pps || 0).toFixed(1)} pps</strong></div>
            <div>Pipeline Latency: <strong>${Number(ht.avg_latency_us || 0).toFixed(1)} µs avg · ${Number(ht.p95_latency_us || 0).toFixed(1)} µs p95</strong> · Failed checks: <strong>${ht.failed_checks ?? 0}</strong></div>
            <div>Adaptive Parser: <strong>${escapeHtml(ht.capture_backend || "unknown")}</strong> · <strong>${escapeHtml(ht.adaptive_mode || "HYBRID_NORMAL")}</strong> (${Number(ht.fast_parsed_pct || 0).toFixed(1)}% binary fast-path, ${Number(ht.scapy_fallback_packets || 0)} Scapy fallback)</div>
            <div>Buffer &amp; Drops: Queue <strong>${Number(ht.queue_depth || 0)} / ${Number(ht.queue_capacity || 0)}</strong> · Ring Drops <strong>${Number(ht.queue_drops || 0)}</strong> · Kernel Drops <strong>${Number(ht.kernel_drops || 0)}</strong></div>
            <div>Captured / Logged Packets: <strong>${Number(ht.total_packets_captured || 0).toLocaleString()} live · ${Number(ht.db_total_packets || 0).toLocaleString()} DB (${Number(ht.active_flows_60s || 0)} flows/60s)</strong></div>
          </div>
          <div style="background:rgba(30,41,59,0.45);border:1px solid var(--border);border-radius:6px;padding:10px 12px;">
            <div style="color:#64748b;font-size:0.68rem;text-transform:uppercase;">Storage &amp; Engine Profile</div>
            <div>Uptime: <strong>${escapeHtml(sys.uptime_str || "—")}</strong></div>
            <div>Database: <strong>${sys.storage?.db_size_mb ?? 0} MB (${escapeHtml(sys.storage?.db_backend || "sqlite")})</strong> · <strong>${Number(sys.storage?.flow_count || 0).toLocaleString()}</strong> flows · <strong>${Number(sys.storage?.alert_count || 0).toLocaleString()}</strong> alerts</div>
            <div>Parallel Profile: <strong style="color:#818cf8;">${escapeHtml(prof.name || prof.profile || "auto")}</strong> (${prof.workers || prof.worker_count || 1} compute · ${prof.io_workers || "—"} I/O workers · mode <strong>${escapeHtml(prof.execution_mode || "thread")}</strong> · chunk ${prof.batch_size || prof.chunk_size || 32} · ring ${Number(prof.live_ring_capacity || 16384).toLocaleString()} · max batch ${prof.adaptive_max_batch || 64})</div>
          </div>
        </div>
      `;
    }
  } catch (e) {}

  // 3. Audit trail
  try {
    await loadDnsAllowlistSettings();
  } catch (e) {}
  try {
    const logs = await fetchWithTimeout("/api/audit-log?limit=20").then(r => r.json());
    const tbody = document.getElementById("audit-log-tbody");
    if (tbody) {
      if (!logs.length) tbody.innerHTML = `<tr><td colspan="5" class="empty-state">No audit entries.</td></tr>`;
      else {
        tbody.innerHTML = logs.map(l => `
          <tr>
            <td><span class="mono-val">${escapeHtml(l.time_str)}</span></td>
            <td><span class="mono-val">${escapeHtml(l.user_identity)}</span></td>
            <td><span class="rule-badge" style="background:rgba(99,102,241,0.15);color:#818cf8;">${escapeHtml(l.action)}</span></td>
            <td>${escapeHtml(l.resource_type)} ${l.resource_id ? '#' + escapeHtml(l.resource_id) : ''}</td>
            <td class="alert-detail-cell">${escapeHtml(JSON.stringify(l.details || {}))}</td>
          </tr>
        `).join("");
      }
    }
  } catch (e) {}
}

async function sendTestNotification() {
  try {
    const res = await fetchWithTimeout("/api/notifications/test", {
      method: "POST",
      headers: getAuthHeaders({ "Content-Type": "application/json" }),
      body: JSON.stringify({ provider: "webhook" }),
    }).then(r => r.json());
    showToast(res.message || "Test dispatched", "success");
    loadSettings();
  } catch (e) {
    showToast("Test notification failed", "error");
  }
}

async function toggleBaselineQuarantine() {
  try {
    const status = await fetchWithTimeout("/api/baselines").then(r => r.json());
    const target = !(status.quarantine_active ?? false);
    const res = await fetchWithTimeout("/api/baselines/quarantine", {
      method: "POST",
      headers: getAuthHeaders({ "Content-Type": "application/json" }),
      body: JSON.stringify({ quarantine: target }),
    }).then(r => r.json());
    showToast(`Quarantine mode: ${res.quarantined ? 'ENABLED (Frozen)' : 'DISABLED (Active)'}`, "success");
    const btn = document.getElementById("quarantine-toggle-btn");
    if (btn) btn.textContent = res.quarantined ? "Disable Quarantine" : "Enable Quarantine";
  } catch (e) {
    showToast("Quarantine toggle failed", "error");
  }
}

async function loadDnsAllowlistSettings() {
  try {
    const data = await fetchWithTimeout("/api/dns/allowlist").then(r => r.json());
    const sumEl = document.getElementById("dns-allowlist-summary");
    const srcEl = document.getElementById("dns-allowlist-sources");
    const custEl = document.getElementById("dns-custom-exceptions-list");
    if (sumEl) {
      const updStr = data.updated_at ? _formatDateTimeLocal(Number(data.updated_at) * 1000) : "Offline core baseline";
      sumEl.innerHTML = `Active Verified Domains: <strong style="color:#34d399;">${Number(data.total_active_domains || 0).toLocaleString()}</strong> · Cached Feed Entries: <strong>${Number(data.total_feed_domains || 0).toLocaleString()}</strong> · Built-in Core: <strong>${data.builtin_core_count || 0}</strong> · Last Sync: <strong>${escapeHtml(updStr)}</strong>`;
    }
    if (srcEl) {
      srcEl.innerHTML = (data.sources || []).map(s => {
        const ok = String(s.status || "").startsWith("verified");
        return `
          <div style="background:rgba(30,41,59,0.45);border:1px solid var(--border);border-radius:6px;padding:9px 11px;">
            <div style="display:flex;justify-content:space-between;gap:8px;align-items:center;">
              <strong style="font-size:0.77rem;color:#e2e8f0;">${escapeHtml(s.name)}</strong>
              <span style="font-size:0.66rem;padding:2px 6px;border-radius:4px;background:${ok ? 'rgba(16,185,129,0.16)' : 'rgba(245,158,11,0.16)'};color:${ok ? '#34d399' : '#fbbf24'};">${escapeHtml(s.status)}</span>
            </div>
            <div style="font-family:var(--font-mono);font-size:0.7rem;color:#94a3b8;margin-top:4px;">
              v${escapeHtml(s.version || "—")} · <strong>${Number(s.admitted_count || 0).toLocaleString()}</strong> admitted · <span title="Shared/multi-tenant hosts blocked for anti-evasion">${Number(s.rejected_shared_count || 0)} shared blocked</span>
            </div>
          </div>
        `;
      }).join("");
    }
    if (custEl) {
      const hostChips = (data.trusted_host_domains || []).map(d =>
        `<span style="font-family:var(--font-mono);font-size:0.72rem;background:rgba(99,102,241,0.16);border:1px solid rgba(99,102,241,0.35);color:#a5b4fc;padding:3px 8px;border-radius:4px;">🛡 ${escapeHtml(d)} (TRUSTED_HOSTS)</span>`
      );
      const customChips = (data.custom_exceptions || []).map(d =>
        `<span style="font-family:var(--font-mono);font-size:0.72rem;background:rgba(16,185,129,0.14);border:1px solid rgba(16,185,129,0.3);color:#6ee7b7;padding:3px 8px;border-radius:4px;display:inline-flex;align-items:center;gap:6px;">${escapeHtml(d)} <button type="button" data-domain="${escapeHtml(d)}" onclick="removeCustomDnsException(this.dataset.domain)" style="background:none;border:none;color:#f87171;cursor:pointer;font-size:0.75rem;padding:0;" title="Remove">✕</button></span>`
      );
      custEl.innerHTML = [...hostChips, ...customChips].join("") || `<span style="font-size:0.72rem;color:#64748b;">No custom exceptions added yet.</span>`;
    }
  } catch (e) {}
}

async function refreshDnsAllowlistFeeds() {
  const btn = document.getElementById("dns-allowlist-refresh-btn");
  if (btn) { btn.disabled = true; btn.textContent = "⏳ Syncing CISA & MISP…"; }
  try {
    const res = await fetchWithTimeout("/api/dns/allowlist/refresh", {
      method: "POST",
      headers: getAuthHeaders({ "Content-Type": "application/json" }),
    }, 30000).then(r => r.json());
    showToast(`DNS exception feeds synced: ${Number(res.total_active_domains || 0).toLocaleString()} verified domains`, "success");
    await loadDnsAllowlistSettings();
  } catch (e) {
    showToast(`Feed sync failed: ${e.message}`, "error");
  } finally {
    if (btn) { btn.disabled = false; btn.textContent = "↻ Sync Gov & MISP Feeds"; }
  }
}

async function addCustomDnsException() {
  const inp = document.getElementById("dns-allowlist-input");
  const domain = (inp ? inp.value : "").trim();
  if (!domain) return;
  try {
    const r = await fetchWithTimeout("/api/dns/allowlist/custom", {
      method: "POST",
      headers: getAuthHeaders({ "Content-Type": "application/json" }),
      body: JSON.stringify({ domain, remove: false }),
    });
    const res = await r.json();
    if (!r.ok) {
      showToast(res.error || "Rejected invalid/unsafe domain", "error");
      return;
    }
    if (inp) inp.value = "";
    showToast(res.message || "Added DNS exception", "success");
    await loadDnsAllowlistSettings();
  } catch (e) {
    showToast(`Failed: ${e.message}`, "error");
  }
}

async function removeCustomDnsException(domain) {
  try {
    const r = await fetchWithTimeout("/api/dns/allowlist/custom", {
      method: "POST",
      headers: getAuthHeaders({ "Content-Type": "application/json" }),
      body: JSON.stringify({ domain, remove: true }),
    });
    const res = await r.json();
    if (r.ok) {
      showToast(res.message || "Removed exception", "success");
      await loadDnsAllowlistSettings();
    }
  } catch (e) {}
}

// ── SSE Live Streaming ──
function initSse() {
  if (typeof EventSource === "undefined") {
    console.warn("EventSource not supported; falling back to 30s polling.");
    return;
  }
  _sseSource = new EventSource("/api/stream");
  _sseSource.onmessage = function (event) {
    try {
      const alert = JSON.parse(event.data);
      if (!alert || !alert.id) return;
      _alertsCache.unshift(alert);
      if (_alertsCache.length > 500) _alertsCache.pop();

      if (_activeTab === "all" || _activeTab === "live") {
        renderFilteredAlerts();
        const badge = document.getElementById("alerts-badge");
        if (badge) badge.textContent = _alertsCache.length;
        const navBadge = document.getElementById("nav-alerts-badge");
        if (navBadge) navBadge.textContent = _alertsCache.length;
      }
      _sidebarAlertCount += 1;
      prependRecentAlert(alert);
    } catch (e) {
      console.error("SSE parse error:", e);
    }
  };
  _sseSource.onerror = function () {
    console.warn("SSE connection error; reconnecting in 5s...");
  };
}

// ── Helper: Format Bytes ──
function formatBytes(bytes) {
  if (!bytes || bytes === 0) return "0 B";
  const k = 1024;
  const sizes = ["B", "KB", "MB", "GB", "TB"];
  const i = Math.min(sizes.length - 1, Math.floor(Math.log(bytes) / Math.log(k)));
  return parseFloat((bytes / Math.pow(k, i)).toFixed(1)) + " " + sizes[i];
}

// ── Full Refresh ──
function refreshAll() {
  loadRuleMetadata();
  loadStatus();
  loadOverviewTelemetry(_overviewDays);
  loadSystemStatusBars();
  loadObservations();
  loadChart();
  if (_activeTab === "all") loadAllAlerts();
  else if (_activeTab === "live") loadLiveAlerts();
  else loadHistory(_historyDays);
  calLoadTodaySummary();
}

// ── App Startup ──
document.addEventListener("DOMContentLoaded", () => {
  // Clear any browser-restored filter state so all alerts & flows display by default
  const resetIds = ["alert-search-input", "traffic-search-input", "traffic-port-filter", "traffic-kql-input", "global-search-input"];
  resetIds.forEach(id => { const el = document.getElementById(id); if (el) el.value = ""; });
  if (document.getElementById("alert-rule-filter")) document.getElementById("alert-rule-filter").value = "ALL";
  if (document.getElementById("alert-sev-filter")) document.getElementById("alert-sev-filter").value = "ALL";
  if (document.getElementById("traffic-alert-filter")) document.getElementById("traffic-alert-filter").value = "all";

  initCsrf();
  initChart();
  initOverviewCharts();
  startLiveClockTicker();
  loadRuleMetadata();
  loadStatus();
  loadOverviewTelemetry(_overviewDays);
  loadSystemStatusBars();
  loadObservations();
  loadChart();
  loadAllAlerts();
  loadRecentAlerts();
  renderCalendar(_calYear, _calMonth);
  calLoadTodaySummary();
  initSse();

  // Attach Drag-and-Drop to PCAP Drop Zone
  const dropZone = document.getElementById("pcap-drop-zone");
  if (dropZone) {
    ["dragenter", "dragover"].forEach(evt => {
      dropZone.addEventListener(evt, e => {
        e.preventDefault();
        e.stopPropagation();
        dropZone.style.borderColor = "var(--accent)";
      });
    });
    ["dragleave", "drop"].forEach(evt => {
      dropZone.addEventListener(evt, e => {
        e.preventDefault();
        e.stopPropagation();
        dropZone.style.borderColor = "var(--border)";
      });
    });
    dropZone.addEventListener("drop", e => {
      const dt = e.dataTransfer;
      const files = dt ? dt.files : null;
      if (files && files.length > 0) {
        handlePcapFileUpload(files[0]);
      }
    });
  }

  // Live 3-second PPS & host system status refresh
  setInterval(() => {
    const ov = document.getElementById("ws-overview");
    const st = document.getElementById("ws-settings");
    if ((ov && !ov.classList.contains("hidden")) || (st && !st.classList.contains("hidden"))) {
      loadSystemStatusBars();
    }
  }, 3000);

  // Periodic polling for non-SSE panels (guarded against overlapping slow requests)
  setInterval(async () => {
    if (_pollInFlight) return;
    _pollInFlight = true;
    try {
      await Promise.allSettled([
        loadStatus(),
        loadOverviewTelemetry(_overviewDays),
        loadSystemStatusBars(),
        loadObservations(),
        loadChart(),
      ]);
    } finally {
      _pollInFlight = false;
    }
  }, 30000);
});
