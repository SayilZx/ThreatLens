const state = {
  cves: [],
  charts: {},
};

const severityColors = {
  CRITICAL: "#FF4444",
  HIGH: "#FF9F43",
  MEDIUM: "#FFD166",
  LOW: "#00FF88",
  UNKNOWN: "#94A3B8",
};

document.addEventListener("DOMContentLoaded", () => {
  bindControls();
  if (document.getElementById("cveTableBody")) {
    bootstrapDashboard();
  }
  document.getElementById("themeToggle")?.addEventListener("click", () => {
    setTimeout(() => {
      if (Object.keys(state.charts).length) renderCharts(state.lastStats || {});
    }, 80);
  });
});

function bindControls() {
  const filters = ["searchInput", "severityFilter", "riskFilter", "kevFilter", "startDate", "endDate"];
  filters.forEach((id) => document.getElementById(id)?.addEventListener("input", debounce(loadCves, 250)));
  document.getElementById("refreshBtn")?.addEventListener("click", loadAll);
  document.getElementById("reputationForm")?.addEventListener("submit", submitReputation);
}

async function bootstrapDashboard() {
  await loadAll();
  setInterval(loadAlerts, 120000);
}

async function loadAll() {
  await loadCves();
  await loadAlerts();
}

function currentQuery() {
  const params = new URLSearchParams();
  const search = document.getElementById("searchInput")?.value.trim();
  const severity = document.getElementById("severityFilter")?.value;
  const risk = document.getElementById("riskFilter")?.value;
  const kev = document.getElementById("kevFilter")?.value;
  const start = document.getElementById("startDate")?.value;
  const end = document.getElementById("endDate")?.value;
  if (search) params.set("q", search);
  if (severity && severity !== "ALL") params.set("severity", severity);
  if (risk && risk !== "ALL") params.set("risk", risk);
  if (kev && kev !== "ALL") params.set("kev", kev);
  if (start) params.set("start", start);
  if (end) params.set("end", end);
  return params.toString();
}

async function loadCves() {
  const tbody = document.getElementById("cveTableBody");
  if (!tbody) return;
  try {
    const query = currentQuery();
    const response = await fetch(`/api/cves${query ? `?${query}` : ""}`);
    const data = await response.json();
    state.cves = data.cves || [];
    setText("totalCves", (data.total_results || state.cves.length).toLocaleString());
    renderCveTable(state.cves);
    updateKpisFromCves(state.cves);
    await loadStats();
  } catch (error) {
    tbody.innerHTML = `<tr><td colspan="9" class="loading-cell">Unable to load CVEs: ${escapeHtml(error.message)}</td></tr>`;
  }
}

async function loadStats() {
  const query = currentQuery();
  const response = await fetch(`/api/stats${query ? `?${query}` : ""}`);
  const stats = await response.json();
  state.lastStats = stats;
  renderCharts(stats);
  updateKpis(stats.severity_distribution || {});
  updateRiskMetrics(stats);
  renderPriorityQueue(stats.priority_queue || []);
}

async function loadAlerts() {
  if (!document.getElementById("alertsList")) return;
  const response = await fetch("/api/alerts");
  const data = await response.json();
  setText("alertCount", (data.count || 0).toLocaleString());
  renderAlerts(data.alerts || []);
}

function renderCveTable(cves) {
  const tbody = document.getElementById("cveTableBody");
  if (!cves.length) {
    tbody.innerHTML = `<tr><td colspan="9" class="loading-cell">No CVEs match the current filters.</td></tr>`;
    return;
  }

  tbody.innerHTML = cves.map((cve) => `
    <tr>
      <td><a class="cve-link" href="${cve.nvd_url}" target="_blank" rel="noreferrer">${escapeHtml(cve.id)}</a></td>
      <td class="description-cell">${escapeHtml(truncate(cve.description, 220))}</td>
      <td>${riskPill(cve.risk_tier, cve.risk_score)}</td>
      <td>${severityPill(cve.severity)}</td>
      <td>${cve.cvss_score ?? "N/A"}${cve.cvss_version ? `<div class="cve-meta">v${escapeHtml(cve.cvss_version)}</div>` : ""}</td>
      <td>${formatPercent(cve.epss)}${cve.epss_percentile ? `<div class="cve-meta">p${Math.round(cve.epss_percentile * 100)}</div>` : ""}</td>
      <td>${kevBadge(cve)}</td>
      <td class="products-cell">${escapeHtml((cve.affected_products || []).join(", "))}</td>
      <td>${formatDate(cve.published)}</td>
    </tr>
  `).join("");
}

function updateKpis(distribution) {
  setText("criticalCount", distribution.CRITICAL || 0);
  setText("highCount", distribution.HIGH || 0);
  setText("mediumCount", distribution.MEDIUM || 0);
  setText("lowCount", distribution.LOW || 0);
}

function updateKpisFromCves(cves) {
  const distribution = cves.reduce((acc, cve) => {
    acc[cve.severity] = (acc[cve.severity] || 0) + 1;
    return acc;
  }, {});
  updateKpis(distribution);
}

function updateRiskMetrics(stats) {
  const risk = stats.risk_distribution || {};
  setText("urgentRiskCount", risk.URGENT || 0);
  setText("highEpssCount", stats.high_epss_count || 0);
  setText("kevCount", stats.kev_count || 0);
}

function renderCharts(stats) {
  const distribution = stats.severity_distribution || {};
  const daily = stats.daily_counts || [];
  const vendors = stats.top_vendors || [];

  renderChart("severityChart", "doughnut", {
    labels: ["Critical", "High", "Medium", "Low", "Unknown"],
    datasets: [{
      data: ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"].map((key) => distribution[key] || 0),
      backgroundColor: [severityColors.CRITICAL, severityColors.HIGH, severityColors.MEDIUM, severityColors.LOW, severityColors.UNKNOWN],
      borderColor: "rgba(10, 14, 26, 0.92)",
      borderWidth: 4,
      hoverOffset: 8,
    }],
  }, {
    cutout: "68%",
    plugins: { legend: { position: "bottom", labels: { color: "#C9D7EB", boxWidth: 12 } } },
  });

  renderChart("timelineChart", "line", {
    labels: daily.map((item) => item.date.slice(5)),
    datasets: [{
      label: "CVEs",
      data: daily.map((item) => item.count),
      borderColor: severityColors.LOW,
      backgroundColor: "rgba(0, 255, 136, 0.14)",
      fill: true,
      tension: 0.36,
      pointRadius: 2,
      pointHoverRadius: 5,
    }],
  }, {
    scales: chartScales(),
    plugins: { legend: { display: false } },
  });

  renderChart("vendorChart", "bar", {
    labels: vendors.map((item) => item.vendor),
    datasets: [{
      label: "CVEs",
      data: vendors.map((item) => item.count),
      backgroundColor: "rgba(83, 216, 251, 0.72)",
      borderColor: "rgba(83, 216, 251, 1)",
      borderWidth: 1,
      borderRadius: 6,
    }],
  }, {
    indexAxis: "y",
    scales: chartScales(),
    plugins: { legend: { display: false } },
  });
}

function renderChart(id, type, data, options) {
  const canvas = document.getElementById(id);
  if (!canvas || !window.Chart) return;
  if (state.charts[id]) state.charts[id].destroy();

  state.charts[id] = new Chart(canvas, {
    type,
    data,
    options: {
      responsive: true,
      maintainAspectRatio: false,
      animation: { duration: 900, easing: "easeOutQuart" },
      plugins: {
        tooltip: {
          backgroundColor: "rgba(5, 8, 19, 0.92)",
          borderColor: "rgba(255, 255, 255, 0.14)",
          borderWidth: 1,
          titleColor: "#FFFFFF",
          bodyColor: "#C9D7EB",
        },
        ...(options.plugins || {}),
      },
      ...options,
    },
  });
}

function chartScales() {
  const styles = getComputedStyle(document.documentElement);
  const tickColor = styles.getPropertyValue("--muted").trim() || "#94A3B8";
  const gridColor = styles.getPropertyValue("--chart-grid").trim() || "rgba(255, 255, 255, 0.06)";
  return {
    x: {
      ticks: { color: tickColor, maxRotation: 0 },
      grid: { color: gridColor },
    },
    y: {
      ticks: { color: tickColor },
      grid: { color: gridColor },
    },
  };
}

function renderAlerts(alerts) {
  const list = document.getElementById("alertsList");
  if (!alerts.length) {
    list.innerHTML = `<div class="loading-cell">No critical or high alerts in the current feed.</div>`;
    return;
  }
  const visibleAlerts = alerts.slice(0, 3);
  list.innerHTML = visibleAlerts.map((alert) => `
    <article class="alert-card ${alert.severity === "CRITICAL" ? "critical" : ""}">
      <span class="alert-dot"></span>
      <div>
        <strong>${escapeHtml(alert.id)}</strong>
        <p>${escapeHtml(alert.risk_tier || alert.severity)} risk ${alert.risk_score ?? 0}/100 - ${escapeHtml(truncate(alert.description, 78))}</p>
      </div>
      ${riskPill(alert.risk_tier, alert.risk_score)}
    </article>
  `).join("") + (alerts.length > visibleAlerts.length
    ? `<a class="panel-link" href="#cves">View ${alerts.length - visibleAlerts.length} more in CVE feed</a>`
    : "");
}

function renderPriorityQueue(items) {
  const list = document.getElementById("priorityQueue");
  if (!list) return;
  if (!items.length) {
    list.innerHTML = `<div class="loading-cell">No prioritized CVEs available for the current filters.</div>`;
    return;
  }

  list.innerHTML = items.map((item) => `
    <article class="priority-item">
      <div>
        <a class="cve-link" href="${item.nvd_url}" target="_blank" rel="noreferrer">${escapeHtml(item.id)}</a>
        <p>${escapeHtml(truncate(item.description, 88))}</p>
        <div class="mini-badges">
          ${severityPill(item.severity)}
          ${kevBadge(item)}
          <span class="metric-chip">EPSS ${formatPercent(item.epss)}</span>
        </div>
      </div>
      <div class="risk-score">
        <strong>${item.risk_score}</strong>
        <span>risk</span>
      </div>
    </article>
  `).join("");
}

async function submitReputation(event) {
  event.preventDefault();
  const result = document.getElementById("reputationResult");
  const indicator = document.getElementById("indicatorInput").value.trim();
  result.className = "reputation-result";
  result.innerHTML = `<span class="loading-cell">Analyzing ${escapeHtml(indicator || "indicator")}...</span>`;

  try {
    const response = await fetch("/api/reputation", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ indicator }),
    });
    const data = await response.json();
    if (!response.ok) throw new Error(data.error || "Reputation lookup failed.");
    result.innerHTML = reputationTemplate(data);
  } catch (error) {
    result.innerHTML = `<strong>Lookup failed</strong><p>${escapeHtml(error.message)}</p>`;
  }
}

function reputationTemplate(data) {
  const verdictClass = `verdict-${data.verdict.toLowerCase()}`;
  return `
    <div class="panel-header">
      <div>
        <h2>${escapeHtml(data.normalized_indicator || data.indicator)}</h2>
        <p>${escapeHtml(data.type.toUpperCase())} reputation analysis${data.normalized_indicator !== data.indicator ? ` from ${escapeHtml(data.indicator)}` : ""}</p>
      </div>
      <span class="verdict-badge ${verdictClass}">${escapeHtml(data.verdict)}</span>
    </div>
    <div class="result-grid">
      <div><small>Threat Score</small><strong>${data.threat_score}/100</strong></div>
      <div><small>Malicious</small><strong>${data.malicious_detections}</strong></div>
      <div><small>Country</small><strong>${escapeHtml(data.country)}</strong></div>
      <div><small>ISP</small><strong>${escapeHtml(data.isp)}</strong></div>
    </div>
    ${sourceWarnings(data.sources)}
  `;
}

function sourceWarnings(sources) {
  const messages = [];
  Object.entries(sources || {}).forEach(([name, source]) => {
    if (source.message) messages.push(`${name}: ${source.message}`);
    if (source.error) messages.push(`${name}: ${source.error}`);
    if (source.skipped) messages.push(`${name}: ${source.skipped}`);
  });
  return messages.length ? `<p class="cve-meta">${messages.map(escapeHtml).join(" ")}</p>` : "";
}

function severityPill(severity) {
  return `<span class="severity-pill severity-${String(severity || "unknown").toLowerCase()}">${escapeHtml(severity || "UNKNOWN")}</span>`;
}

function riskPill(tier, score) {
  const safeTier = tier || "LOW";
  return `<span class="risk-pill risk-${safeTier.toLowerCase()}">${escapeHtml(safeTier)} <strong>${score ?? 0}</strong></span>`;
}

function kevBadge(cve) {
  if (!cve.kev) return `<span class="kev-badge neutral">No</span>`;
  return `<span class="kev-badge active" title="${escapeHtml(cve.kev_required_action || "Known exploited vulnerability")}">KEV</span>`;
}

function formatDate(value) {
  if (!value) return "Unknown";
  return new Intl.DateTimeFormat(undefined, { year: "numeric", month: "short", day: "2-digit" }).format(new Date(value));
}

function formatPercent(value) {
  if (value === null || value === undefined) return "N/A";
  return `${(Number(value) * 100).toFixed(Number(value) < 0.01 ? 2 : 1)}%`;
}

function truncate(value, limit) {
  if (!value || value.length <= limit) return value || "";
  return `${value.slice(0, limit - 1)}...`;
}

function escapeHtml(value) {
  return String(value ?? "").replace(/[&<>"']/g, (char) => ({
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    '"': "&quot;",
    "'": "&#039;",
  })[char]);
}

function debounce(fn, delay) {
  let timer;
  return (...args) => {
    clearTimeout(timer);
    timer = setTimeout(() => fn(...args), delay);
  };
}

function setText(id, value) {
  const element = document.getElementById(id);
  if (element) element.textContent = value;
}
