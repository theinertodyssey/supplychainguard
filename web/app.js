/* SupplyChainGuard Dashboard Controller (CSP-safe: zero inline handlers) */

const state = {
  scans: [],
  activeScan: null,
  samples: [],
  config: null,
};

const VIEW_LABELS = {
  overview: "WORKSPACE / OVERVIEW & TRIAGE",
  scanner: "WORKSPACE / NEW SCAN",
  findings: "WORKSPACE / DEPENDENCY GRAPH & CVES",
  attestation: "WORKSPACE / SBOM & IN-TOTO PROVENANCE",
  settings: "WORKSPACE / POLICY GATE & IBM CLOUD",
};

const CATEGORY_BADGE_MAP = {
  "Benign Baseline": "badge-PASS",
  "Vulnerable / Transitive CVEs": "badge-HIGH",
  "Deep Transitive + Copyleft License": "badge-purple",
  "Supply-Chain Attack Scenario": "badge-CRITICAL",
};

function escapeHtml(val) {
  return String(val ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function showToast(msg, isError = false) {
  const el = document.getElementById("toast-banner");
  el.textContent = msg;
  el.classList.toggle("error", isError);
  el.classList.remove("hidden");
  clearTimeout(showToast._timer);
  showToast._timer = setTimeout(() => el.classList.add("hidden"), 4500);
}

async function copyText(text, btn) {
  try {
    await navigator.clipboard.writeText(text);
    const orig = btn.textContent;
    btn.textContent = "Copied!";
    setTimeout(() => { btn.textContent = orig; }, 1400);
  } catch (_) {
    showToast("Clipboard unavailable in this browser context.", true);
  }
}

async function apiFetch(url, options = {}) {
  const res = await fetch(url, options);
  if (!res.ok) {
    let errText = `HTTP ${res.status}`;
    try {
      const body = await res.json();
      errText = body.detail || errText;
    } catch (_) {}
    throw new Error(errText);
  }
  return res.json();
}

function switchView(viewName) {
  document.querySelectorAll(".nav-btn").forEach((b) => {
    b.classList.toggle("active", b.dataset.view === viewName);
  });
  document.querySelectorAll(".view").forEach((v) => {
    v.classList.toggle("active", v.id === `view-${viewName}`);
  });
  document.getElementById("active-breadcrumb").textContent =
    VIEW_LABELS[viewName] || "WORKSPACE";

  if (viewName === "findings" && state.activeScan) {
    requestAnimationFrame(() => drawGraphConnectors());
  }
}

async function loadConfigAndSamples() {
  const [cfg, samples] = await Promise.all([
    apiFetch("/api/config/status"),
    apiFetch("/api/samples"),
  ]);
  state.config = cfg;
  state.samples = samples;

  document.getElementById("cloud-status-pill").textContent =
    `Cloud: ${cfg.ibm_cloud_target}`;
  document.getElementById("sidebar-key-fp").textContent =
    `Ed25519: ${cfg.public_key_fingerprint.slice(0, 20)}...`;

  document.getElementById("policy-max-critical").value = cfg.policy.max_critical;
  document.getElementById("policy-max-high").value = cfg.policy.max_high;
  document.getElementById("policy-max-risk").value = cfg.policy.max_risk_score;
  document.getElementById("policy-fail-copyleft").checked = Boolean(cfg.policy.fail_on_copyleft);

  renderCloudConfig(cfg);
  renderSamples(samples);
}

function renderCloudConfig(cfg) {
  const box = document.getElementById("cloud-config-details");
  box.innerHTML = `
    <div class="form-stack">
      <div class="detail-block">
        <h4>Active Cloud Persistence Target</h4>
        <div><strong>${escapeHtml(cfg.ibm_cloud_target)}</strong> — ${
          cfg.ibm_cloud_configured
            ? "Live IBM Cloud Integration Active"
            : "Offline-Safe Local Mirror (<code>data/cloud_archive/</code>)"
        }</div>
      </div>
      <div class="detail-block">
        <h4>in-toto Builder &amp; Key Fingerprint</h4>
        <div class="mono">${escapeHtml(cfg.builder_id)}</div>
        <div class="mono muted" style="margin-top:4px;">Key ID: ${escapeHtml(cfg.signer_key_id)}</div>
        <div class="mono muted">SHA-256: ${escapeHtml(cfg.public_key_fingerprint)}</div>
      </div>
      <div class="detail-block">
        <div class="copy-row">
          <h4 style="margin:0;">Ed25519 Public Verification Key (PEM)</h4>
          <button type="button" class="btn btn-secondary small-btn" id="btn-copy-pem">Copy PEM</button>
        </div>
        <pre class="code-viewer">${escapeHtml(cfg.public_key_pem)}</pre>
      </div>
    </div>
  `;
  document.getElementById("btn-copy-pem")?.addEventListener("click", (e) => {
    copyText(cfg.public_key_pem, e.currentTarget);
  });
}

function renderSamples(samples) {
  const wrap = document.getElementById("samples-list");
  wrap.innerHTML = samples
    .map((s) => {
      const badgeCls = CATEGORY_BADGE_MAP[s.category] || "badge-neutral";
      return `
      <div class="sample-card">
        <div class="sample-card-top">
          <div class="sample-card-title">${escapeHtml(s.title)}</div>
          <span class="badge ${badgeCls}">${escapeHtml(s.category)}</span>
        </div>
        <div class="sample-card-desc">${escapeHtml(s.description)}</div>
        <div class="sample-card-footer">
          <span class="file-chip">${escapeHtml(s.filename)}</span>
          <div class="sample-actions">
            <button type="button" class="btn btn-secondary small-btn" data-load-sample="${escapeHtml(s.filename)}">Edit</button>
            <button type="button" class="btn btn-primary small-btn" data-run-sample="${escapeHtml(s.filename)}">Scan Now</button>
          </div>
        </div>
      </div>`;
    })
    .join("");

  wrap.querySelectorAll("[data-load-sample]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const s = state.samples.find((x) => x.filename === btn.dataset.loadSample);
      if (!s) return;
      document.getElementById("input-project-name").value = s.project_name;
      document.getElementById("input-filename").value = s.filename;
      document.getElementById("input-content").value = s.content;
      showToast(`Loaded '${s.filename}' into the manifest editor.`);
    });
  });

  wrap.querySelectorAll("[data-run-sample]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      try {
        const res = await apiFetch(
          `/api/demo/simulate?scenario=${encodeURIComponent(btn.dataset.runSample)}`,
          { method: "POST" }
        );
        await refreshHistory(res.scans?.[0]?.scan_id);
        switchView("overview");
        showToast(`Completed scan for ${btn.dataset.runSample}.`);
      } catch (err) {
        showToast(`Scan failed: ${err.message}`, true);
      }
    });
  });
}

async function refreshHistory(selectScanId = null) {
  const scans = await apiFetch("/api/scans");
  state.scans = scans;
  document.getElementById("scan-count-pill").textContent = String(scans.length);
  renderHistoryList();

  const targetId = selectScanId || state.activeScan?.summary?.scan_id || scans[0]?.scan_id;
  if (targetId && scans.some((s) => s.scan_id === targetId)) {
    await selectScan(targetId);
  } else {
    state.activeScan = null;
    renderActiveScan();
  }
}

function renderHistoryList() {
  const list = document.getElementById("scan-history-list");
  if (!state.scans.length) {
    list.innerHTML = `<div class="muted small" style="padding:6px;">No scans recorded yet.</div>`;
    return;
  }
  const activeId = state.activeScan?.summary?.scan_id;
  list.innerHTML = state.scans
    .map(
      (s) => `
      <button type="button" class="history-item ${s.scan_id === activeId ? "active" : ""}" data-scan-id="${escapeHtml(s.scan_id)}">
        <div class="history-item-top">
          <span class="history-item-name">${escapeHtml(s.project_name)}</span>
          <span class="badge badge-${escapeHtml(s.policy_status)}">${escapeHtml(s.policy_status)}</span>
        </div>
        <div class="history-item-sub">
          <span>${escapeHtml(s.ecosystem)} &middot; ${s.severity_summary.total} CVEs</span>
          <span>Risk ${s.overall_risk_score}</span>
        </div>
      </button>`
    )
    .join("");

  list.querySelectorAll("[data-scan-id]").forEach((el) => {
    el.addEventListener("click", () => selectScan(el.dataset.scanId));
  });
}

async function selectScan(scanId) {
  try {
    state.activeScan = await apiFetch(`/api/scans/${encodeURIComponent(scanId)}`);
    renderHistoryList();
    renderActiveScan();
  } catch (err) {
    showToast(`Failed to load scan: ${err.message}`, true);
  }
}

function updateRiskGauge(score) {
  const arc = document.getElementById("gauge-arc");
  const radius = 48;
  const circumference = 2 * Math.PI * radius;
  const clamped = Math.max(0, Math.min(100, Number(score) || 0));
  arc.style.strokeDasharray = String(circumference);
  arc.style.strokeDashoffset = String(circumference * (1 - clamped / 100));

  if (clamped >= 70) arc.style.stroke = "var(--crit)";
  else if (clamped >= 40) arc.style.stroke = "var(--high)";
  else if (clamped > 0) arc.style.stroke = "var(--med)";
  else arc.style.stroke = "var(--low)";
}

function renderActiveScan() {
  const rec = state.activeScan;
  const hero = document.getElementById("empty-hero");
  const overviewContent = document.getElementById("overview-content");

  if (!rec) {
    hero.classList.remove("hidden");
    overviewContent.classList.add("hidden");
    document.getElementById("active-project-title").textContent = "Supply-Chain Security Command Center";
    document.getElementById("active-project-meta").textContent =
      "Upload a manifest or launch the 4-scenario simulator to inspect transitive CVEs, CycloneDX 1.5 SBOMs, and Ed25519 in-toto proofs.";
    document.getElementById("dependency-graph-canvas").innerHTML = `<p class="muted">No scan selected.</p>`;
    document.getElementById("findings-table-wrap").innerHTML = `<p class="muted">No scan selected.</p>`;
    document.getElementById("dependencies-table-wrap").innerHTML = `<p class="muted">No scan selected.</p>`;
    document.getElementById("provenance-pipeline").innerHTML = "";
    document.getElementById("intoto-statement-json").textContent = "{}";
    document.getElementById("dsse-envelope-json").textContent = "{}";
    return;
  }

  hero.classList.add("hidden");
  overviewContent.classList.remove("hidden");

  const s = rec.summary;
  document.getElementById("active-project-title").textContent = `${s.project_name} — ${s.filename}`;
  document.getElementById("active-project-meta").textContent =
    `ID: ${s.scan_id} · Format: ${s.manifest_format} · SBOM SHA-256: ${s.sbom_sha256.slice(0, 18)}...`;

  document.getElementById("kpi-risk").textContent = String(s.overall_risk_score);
  updateRiskGauge(s.overall_risk_score);
  document.getElementById("kpi-policy").innerHTML =
    `Gate: <span class="badge badge-${escapeHtml(s.policy_status)}">${escapeHtml(s.policy_status)}</span>`;

  document.getElementById("kpi-packages").textContent = `${s.total_packages} pkgs`;
  const totalP = Math.max(1, s.total_packages);
  const directPct = Math.round((s.direct_packages / totalP) * 100);
  document.getElementById("bar-direct").style.width = `${directPct}%`;
  document.getElementById("bar-trans").style.width = `${100 - directPct}%`;
  document.getElementById("kpi-ecosystem").textContent =
    `${s.direct_packages} direct · ${s.transitive_packages} transitive · ${s.typosquat_count} typosquat`;

  const ch = s.severity_summary.critical + s.severity_summary.high;
  document.getElementById("kpi-crit-high").textContent = String(ch);
  document.getElementById("kpi-total-vulns").textContent =
    `${s.severity_summary.critical} Crit · ${s.severity_summary.high} High · ${s.severity_summary.medium} Med`;

  document.getElementById("kpi-attestation").textContent = s.attestation_verified ? "VERIFIED" : "INVALID";
  document.getElementById("kpi-cloud-sync").textContent = `Archive: ${s.cloud_sync.provider}`;

  renderSeverityCharts(s.severity_summary);
  renderPolicyGate(s);
  renderDependencyGraph(rec);
  renderFindingsTables(rec.findings);
  renderDependenciesTable(rec.dependencies);
  renderAttestationView(rec);
}

function renderSeverityCharts(sev) {
  document.getElementById("severity-total-badge").textContent = `${sev.total} findings`;
  document.getElementById("donut-total").textContent = String(sev.total);

  const segments = [
    { label: "CRITICAL", count: sev.critical, color: "var(--crit)" },
    { label: "HIGH", count: sev.high, color: "var(--high)" },
    { label: "MEDIUM", count: sev.medium, color: "var(--med)" },
    { label: "LOW", count: sev.low, color: "var(--low)" },
  ];

  // SVG Donut ring
  const donut = document.getElementById("severity-donut");
  const radius = 44;
  const circ = 2 * Math.PI * radius;
  let offset = 0;
  let circlesHtml = `<circle cx="60" cy="60" r="${radius}" fill="none" stroke="rgba(148,163,184,0.12)" stroke-width="14" />`;
  if (sev.total > 0) {
    for (const seg of segments) {
      if (seg.count <= 0) continue;
      const len = (seg.count / sev.total) * circ;
      circlesHtml += `<circle cx="60" cy="60" r="${radius}" fill="none" stroke="${seg.color}" stroke-width="14" stroke-dasharray="${len} ${circ}" stroke-dashoffset="${-offset}" />`;
      offset += len;
    }
  } else {
    circlesHtml += `<circle cx="60" cy="60" r="${radius}" fill="none" stroke="var(--low)" stroke-width="14" stroke-opacity="0.55" />`;
  }
  donut.innerHTML = circlesHtml;

  // Bars
  const maxVal = Math.max(1, sev.critical, sev.high, sev.medium, sev.low);
  const wrap = document.getElementById("severity-bars");
  wrap.innerHTML = segments
    .map((r) => {
      const pct = Math.round((r.count / maxVal) * 100);
      return `
        <div class="sev-row" data-sev-filter="${r.label}" title="Filter ${r.label} findings">
          <span>${r.label}</span>
          <div class="sev-track"><div class="sev-fill" style="width:${pct}%;background:${r.color}"></div></div>
          <strong>${r.count}</strong>
        </div>`;
    })
    .join("");

  wrap.querySelectorAll("[data-sev-filter]").forEach((row) => {
    row.addEventListener("click", () => {
      document.getElementById("filter-severity").value = row.dataset.sevFilter;
      if (state.activeScan) renderFindingsTables(state.activeScan.findings);
      switchView("findings");
    });
  });
}

function renderPolicyGate(s) {
  const badge = document.getElementById("policy-gate-badge");
  badge.className = `badge badge-${s.policy_status}`;
  badge.textContent = s.policy_status;

  const banner = document.getElementById("policy-banner");
  banner.className = `policy-banner ${s.policy_status}`;

  document.getElementById("policy-reasons-list").innerHTML = s.policy_reasons
    .map((r) => `<li>${escapeHtml(r)}</li>`)
    .join("");
}

function renderDependencyGraph(rec) {
  const canvas = document.getElementById("dependency-graph-canvas");
  const deps = rec.dependencies || [];
  if (!deps.length) {
    canvas.innerHTML = `<p class="muted">No dependencies to visualize.</p>`;
    return;
  }

  const maxRiskClass = (node) => {
    if (node.typosquat_suspect || node.package_risk_score >= 80) return "risk-crit";
    if (node.package_risk_score >= 60) return "risk-high";
    if (node.package_risk_score >= 25) return "risk-med";
    return "risk-low";
  };

  const directNodes = deps.filter((d) => d.direct);
  const transNodes = deps.filter((d) => !d.direct);
  const nodeDomId = (name) => `gnode-${name.replace(/[^a-z0-9_-]/gi, "_")}`;

  const renderNodeCard = (n) => {
    const scoreBadge =
      n.package_risk_score >= 70
        ? "badge-CRITICAL"
        : n.package_risk_score >= 40
        ? "badge-HIGH"
        : n.package_risk_score > 0
        ? "badge-MEDIUM"
        : "badge-PASS";
    return `
      <div class="graph-node interactive ${maxRiskClass(n)}" id="${escapeHtml(nodeDomId(n.name))}" data-pkg-name="${escapeHtml(n.name)}" data-parents="${escapeHtml((n.parents || []).join(","))}">
        <div class="graph-node-head">
          <span>${escapeHtml(n.name)}@${escapeHtml(n.version)}</span>
          <span class="badge ${scoreBadge}">${n.package_risk_score}</span>
        </div>
        <div class="graph-node-sub">via: ${escapeHtml((n.parents || []).join(", "))} · ${escapeHtml(n.license_id)}</div>
      </div>`;
  };

  canvas.innerHTML = `
    <svg id="graph-svg-overlay" class="graph-svg-overlay"></svg>
    <div class="graph-layers">
      <div>
        <div class="graph-col-title">Root Application</div>
        <div class="graph-node" id="gnode-root">
          <div class="graph-node-head"><span>${escapeHtml(rec.summary.project_name)}</span><span class="badge badge-info">${escapeHtml(rec.summary.ecosystem)}</span></div>
          <div class="graph-node-sub">${escapeHtml(rec.summary.filename)}</div>
        </div>
      </div>
      <div>
        <div class="graph-col-title">Direct Dependencies (${directNodes.length})</div>
        <div class="graph-stack">${directNodes.map(renderNodeCard).join("") || '<div class="muted small">None</div>'}</div>
      </div>
      <div>
        <div class="graph-col-title">Transitive Dependencies (${transNodes.length})</div>
        <div class="graph-stack">${transNodes.map(renderNodeCard).join("") || '<div class="muted small">No nested transitive packages detected</div>'}</div>
      </div>
    </div>
  `;

  canvas.querySelectorAll(".graph-node.interactive").forEach((el) => {
    el.addEventListener("click", () => {
      const pkg = el.dataset.pkgName;
      const match = (rec.findings || []).find((f) => f.package_name === pkg);
      if (match) {
        openFindingDrawer(match);
      } else {
        document.getElementById("filter-search").value = pkg;
        renderFindingsTables(rec.findings);
        showToast(`Filtered findings for '${pkg}' (0 CVEs matched).`);
      }
    });
  });

  requestAnimationFrame(() => drawGraphConnectors());
}

function drawGraphConnectors() {
  const canvas = document.getElementById("dependency-graph-canvas");
  const svg = document.getElementById("graph-svg-overlay");
  if (!canvas || !svg) return;

  const baseRect = canvas.getBoundingClientRect();
  if (baseRect.width === 0 || baseRect.height === 0) return;

  svg.setAttribute("viewBox", `0 0 ${canvas.scrollWidth} ${canvas.scrollHeight}`);
  svg.style.width = `${canvas.scrollWidth}px`;
  svg.style.height = `${canvas.scrollHeight}px`;

  const paths = [];
  const scrollLeft = canvas.scrollLeft;
  const scrollTop = canvas.scrollTop;

  const edgeBetween = (fromEl, toEl, highRisk) => {
    if (!fromEl || !toEl) return;
    const r1 = fromEl.getBoundingClientRect();
    const r2 = toEl.getBoundingClientRect();
    const stroke = highRisk ? "rgba(249, 115, 22, 0.55)" : "rgba(56, 189, 248, 0.32)";

    // Same-column parent -> child (e.g. transitive depth 2 -> depth 3): route cleanly on the left side
    if (Math.abs(r1.left - r2.left) < 20) {
      const x = r1.left - baseRect.left + scrollLeft;
      const y1 = r1.top + r1.height / 2 - baseRect.top + scrollTop;
      const y2 = r2.top + r2.height / 2 - baseRect.top + scrollTop;
      paths.push(
        `<path d="M ${x} ${y1} C ${x - 22} ${y1}, ${x - 22} ${y2}, ${x} ${y2}" fill="none" stroke="${stroke}" stroke-width="1.6" />`
      );
      return;
    }

    const x1 = r1.right - baseRect.left + scrollLeft;
    const y1 = r1.top + r1.height / 2 - baseRect.top + scrollTop;
    const x2 = r2.left - baseRect.left + scrollLeft;
    const y2 = r2.top + r2.height / 2 - baseRect.top + scrollTop;
    const dx = Math.max(24, (x2 - x1) * 0.5);
    paths.push(
      `<path d="M ${x1} ${y1} C ${x1 + dx} ${y1}, ${x2 - dx} ${y2}, ${x2} ${y2}" fill="none" stroke="${stroke}" stroke-width="1.6" />`
    );
  };

  const rootEl = document.getElementById("gnode-root");
  canvas.querySelectorAll(".graph-node.interactive").forEach((nodeEl) => {
    const parents = (nodeEl.dataset.parents || "").split(",").filter(Boolean);
    const highRisk = nodeEl.classList.contains("risk-crit") || nodeEl.classList.contains("risk-high");
    for (const p of parents) {
      const parentEl =
        p === "root" ? rootEl : document.getElementById(`gnode-${p.replace(/[^a-z0-9_-]/gi, "_")}`);
      edgeBetween(parentEl, nodeEl, highRisk);
    }
  });
  svg.innerHTML = paths.join("");
}

function buildFindingsTableHtml(findings) {
  if (!findings.length) {
    return `<p class="muted" style="padding:14px;margin:0;">No CVE findings matched the current filters.</p>`;
  }
  return `
    <table>
      <thead>
        <tr>
          <th>Severity</th>
          <th>Advisory / CVE</th>
          <th>Package</th>
          <th>Exposure</th>
          <th>CVSS / Risk</th>
          <th>Lineage Path</th>
          <th>Fix Target</th>
        </tr>
      </thead>
      <tbody>
        ${findings
          .map(
            (f) => `
          <tr class="clickable" data-finding-id="${escapeHtml(f.finding_id)}">
            <td><span class="badge badge-${escapeHtml(f.severity)}">${escapeHtml(f.severity)}</span></td>
            <td class="mono">${escapeHtml(f.advisory_id)}<br/><span class="muted small">${escapeHtml((f.aliases || []).join(", "))}</span></td>
            <td><strong>${escapeHtml(f.package_name)}</strong> <span class="mono muted">@${escapeHtml(f.installed_version)}</span></td>
            <td>${f.direct_dependency ? "Direct" : `Transitive (d=${f.depth})`}</td>
            <td>${f.cvss_score} / <strong>${f.composite_risk_score}</strong></td>
            <td class="mono small">${escapeHtml((f.dependency_path || []).join(" → "))}</td>
            <td class="mono">${escapeHtml(f.fixed_version || "Review upstream")}</td>
          </tr>`
          )
          .join("")}
      </tbody>
    </table>`;
}

function renderFindingsTables(allFindings) {
  const overviewWrap = document.getElementById("overview-top-findings");
  overviewWrap.innerHTML = buildFindingsTableHtml(allFindings.slice(0, 5));
  attachFindingDrawerHandlers(overviewWrap, allFindings);

  const q = document.getElementById("filter-search").value.trim().toLowerCase();
  const sevFilter = document.getElementById("filter-severity").value;
  const expFilter = document.getElementById("filter-exposure").value;

  const filtered = allFindings.filter((f) => {
    if (sevFilter !== "ALL" && f.severity !== sevFilter) return false;
    if (expFilter === "DIRECT" && !f.direct_dependency) return false;
    if (expFilter === "TRANSITIVE" && f.direct_dependency) return false;
    if (q) {
      const hay = `${f.advisory_id} ${f.aliases.join(" ")} ${f.package_name} ${f.cwe_ids.join(" ")} ${f.dependency_path.join(" ")} ${f.summary}`.toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });

  const fullWrap = document.getElementById("findings-table-wrap");
  fullWrap.innerHTML = buildFindingsTableHtml(filtered);
  attachFindingDrawerHandlers(fullWrap, allFindings);
}

function attachFindingDrawerHandlers(container, allFindings) {
  container.querySelectorAll("[data-finding-id]").forEach((row) => {
    row.addEventListener("click", () => {
      const f = allFindings.find((x) => x.finding_id === row.dataset.findingId);
      if (f) openFindingDrawer(f);
    });
  });
}

function openFindingDrawer(f) {
  const badge = document.getElementById("drawer-sev-badge");
  badge.className = `badge badge-${f.severity}`;
  badge.textContent = `${f.severity} · CVSS ${f.cvss_score}`;
  document.getElementById("drawer-title").textContent = `${f.advisory_id} — ${f.package_name}@${f.installed_version}`;

  document.getElementById("drawer-body").innerHTML = `
    <div class="detail-block">
      <h4>Vulnerability Summary</h4>
      <div>${escapeHtml(f.summary)}</div>
      <p class="muted small" style="margin-bottom:0;">${escapeHtml(f.description)}</p>
    </div>
    <div class="detail-block">
      <h4>Dependency Lineage</h4>
      <div class="mono">${escapeHtml(f.dependency_path.join(" → "))}</div>
      <div class="muted small mono" style="margin-top:5px;">PURL: ${escapeHtml(f.purl)}</div>
    </div>
    <div class="detail-block">
      <h4>Security Framework Mapping</h4>
      <div><strong>CWE:</strong> ${escapeHtml(f.cwe_ids.join(", ") || "N/A")}</div>
      <div><strong>MITRE ATT&amp;CK:</strong> ${escapeHtml(f.mitre_technique)}</div>
      <div><strong>CISA KEV Listed:</strong> ${f.kev_listed ? '<span class="badge badge-CRITICAL">YES (Actively Exploited)</span>' : "No"}</div>
      <div class="mono small muted" style="margin-top:6px;">${escapeHtml(f.cvss_vector)}</div>
    </div>
    <div class="detail-block">
      <div class="copy-row">
        <h4 style="margin:0;">Recommended Remediation</h4>
        <button type="button" class="btn btn-secondary small-btn" id="btn-copy-fix">Copy Fix</button>
      </div>
      <pre class="code-viewer">${escapeHtml(f.remediation_command)}</pre>
    </div>
  `;
  document.getElementById("btn-copy-fix")?.addEventListener("click", (e) => {
    copyText(f.remediation_command, e.currentTarget);
  });
  document.getElementById("finding-drawer").classList.remove("hidden");
}

function renderDependenciesTable(deps) {
  const wrap = document.getElementById("dependencies-table-wrap");
  if (!deps.length) {
    wrap.innerHTML = `<p class="muted" style="padding:14px;margin:0;">No dependencies resolved.</p>`;
    return;
  }
  wrap.innerHTML = `
    <table>
      <thead>
        <tr>
          <th>Package</th>
          <th>Version</th>
          <th>Exposure</th>
          <th>SPDX License</th>
          <th>Typosquat Check</th>
          <th>Risk</th>
        </tr>
      </thead>
      <tbody>
        ${deps
          .map(
            (d) => `
          <tr>
            <td><strong>${escapeHtml(d.name)}</strong><br/><span class="mono muted small">${escapeHtml(d.purl)}</span></td>
            <td class="mono">${escapeHtml(d.version)}</td>
            <td>${d.direct ? "Direct (d=1)" : `Transitive (d=${d.depth})`}</td>
            <td>${escapeHtml(d.license_id)} <span class="badge badge-${d.license_risk === "HIGH" ? "CRITICAL" : d.license_risk === "MEDIUM" ? "MEDIUM" : "PASS"}">${escapeHtml(d.license_risk)}</span></td>
            <td>${d.typosquat_suspect ? `<span class="badge badge-CRITICAL">SUSPECT</span> <span class="small">${escapeHtml(d.typosquat_reason)}</span>` : `<span class="muted small">Clean</span>`}</td>
            <td><strong>${d.package_risk_score}</strong></td>
          </tr>`
          )
          .join("")}
      </tbody>
    </table>`;
}

function renderAttestationView(rec) {
  const s = rec.summary;
  document.getElementById("provenance-pipeline").innerHTML = `
    <div class="prov-step">
      <div class="prov-step-title">1. Input Material (${escapeHtml(s.filename)})</div>
      <div class="prov-step-val">sha256:${escapeHtml(s.manifest_sha256.slice(0, 28))}...</div>
    </div>
    <div class="prov-arrow">→</div>
    <div class="prov-step">
      <div class="prov-step-title">2. DSSEv1 Ed25519 Signer</div>
      <div class="prov-step-val">keyid: ${escapeHtml(rec.attestation_verification.key_id)}</div>
    </div>
    <div class="prov-arrow">→</div>
    <div class="prov-step">
      <div class="prov-step-title">3. CycloneDX 1.5 SBOM</div>
      <div class="prov-step-val">sha256:${escapeHtml(s.sbom_sha256.slice(0, 28))}...</div>
    </div>
  `;

  document.getElementById("intoto-statement-json").textContent = JSON.stringify(
    rec.attestation_statement,
    null,
    2
  );
  document.getElementById("dsse-envelope-json").textContent = JSON.stringify(
    rec.attestation_envelope,
    null,
    2
  );
  renderVerificationResult(rec.attestation_verification, false);
}

function renderVerificationResult(res, tamperedDemo) {
  const box = document.getElementById("verification-result-box");
  box.className = `verify-box ${res.valid ? "valid" : "invalid"}`;
  const subjHtml = (res.subjects_checked || [])
    .map(
      (subj) => `
      <div class="mono small" style="margin-top:4px;">
        <strong>${escapeHtml(subj.name)}:</strong>
        attested=${escapeHtml((subj.attested_sha256 || "").slice(0, 16))}...
        ${subj.computed_sha256 ? ` · computed=${escapeHtml(subj.computed_sha256.slice(0, 16))}...` : ""}
        · ${subj.matched ? "MATCH" : "MISMATCH"}
      </div>`
    )
    .join("");

  box.innerHTML = `
    <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px;">
      <strong>${res.valid ? "CRYPTOGRAPHICALLY VERIFIED — in-toto DSSEv1 + Ed25519" : "INTEGRITY BREACH DETECTED — VERIFICATION FAILED"}</strong>
      <span class="badge badge-${res.valid ? "PASS" : "FAIL"}">${res.valid ? "VALID" : "TAMPERED / INVALID"}</span>
    </div>
    <div class="small" style="margin-top:8px;">
      Ed25519 Signature: <strong>${res.signature_valid}</strong> &middot;
      Subject SHA-256 Match: <strong>${res.subject_digest_match}</strong> &middot;
      Key ID: <span class="mono">${escapeHtml(res.key_id)}</span>
    </div>
    ${subjHtml}
    ${tamperedDemo ? `<div class="small" style="margin-top:8px;"><em>Simulated attack mutated a component version inside the CycloneDX SBOM JSON before running cryptographic verification.</em></div>` : ""}
    ${res.errors.length ? `<ul class="reasons-list" style="margin-top:8px;margin-bottom:0;">${res.errors.map((e) => `<li>${escapeHtml(e)}</li>`).join("")}</ul>` : ""}
  `;
}

async function runAllDemoScenarios() {
  try {
    const res = await apiFetch("/api/demo/simulate?scenario=all", { method: "POST" });
    await refreshHistory(res.scans?.[1]?.scan_id || res.scans?.[0]?.scan_id);
    switchView("overview");
    showToast(`Simulated ${res.count} supply-chain scenarios successfully.`);
  } catch (err) {
    showToast(`Demo error: ${err.message}`, true);
  }
}

function bindEvents() {
  document.querySelectorAll(".nav-btn").forEach((btn) => {
    btn.addEventListener("click", () => switchView(btn.dataset.view));
  });
  document.querySelectorAll("[data-jump]").forEach((btn) => {
    btn.addEventListener("click", () => switchView(btn.dataset.jump));
  });

  document.getElementById("btn-go-scan").addEventListener("click", () => switchView("scanner"));
  document.getElementById("hero-new-scan").addEventListener("click", () => switchView("scanner"));
  document.getElementById("btn-run-demo").addEventListener("click", runAllDemoScenarios);
  document.getElementById("hero-run-demo").addEventListener("click", runAllDemoScenarios);

  document.getElementById("btn-reset-demo").addEventListener("click", async () => {
    try {
      await apiFetch("/api/scans", { method: "DELETE" });
      await refreshHistory();
      showToast("Cleared scan history.");
    } catch (err) {
      showToast(`Reset error: ${err.message}`, true);
    }
  });

  const dropzone = document.getElementById("dropzone");
  const fileInput = document.getElementById("input-file-upload");
  const handleFile = async (file) => {
    if (!file) return;
    document.getElementById("input-filename").value = file.name;
    document.getElementById("input-content").value = await file.text();
    showToast(`Loaded '${file.name}' into manifest editor.`);
  };
  fileInput.addEventListener("change", (e) => handleFile(e.target.files?.[0]));
  dropzone.addEventListener("dragover", (e) => { e.preventDefault(); dropzone.classList.add("dragover"); });
  dropzone.addEventListener("dragleave", () => dropzone.classList.remove("dragover"));
  dropzone.addEventListener("drop", (e) => {
    e.preventDefault();
    dropzone.classList.remove("dragover");
    handleFile(e.dataTransfer?.files?.[0]);
  });

  document.getElementById("scan-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      const rec = await apiFetch("/api/scans", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          project_name: document.getElementById("input-project-name").value,
          filename: document.getElementById("input-filename").value,
          content: document.getElementById("input-content").value,
          use_live_osv: document.getElementById("input-live-osv").checked,
        }),
      });
      await refreshHistory(rec.summary.scan_id);
      switchView("overview");
      showToast(`Scan ${rec.summary.scan_id} completed (${rec.summary.policy_status}).`);
    } catch (err) {
      showToast(`Scan error: ${err.message}`, true);
    }
  });

  ["filter-search", "filter-severity", "filter-exposure"].forEach((id) => {
    document.getElementById(id).addEventListener("input", () => {
      if (state.activeScan) renderFindingsTables(state.activeScan.findings);
    });
  });

  document.getElementById("btn-clear-filters").addEventListener("click", () => {
    document.getElementById("filter-search").value = "";
    document.getElementById("filter-severity").value = "ALL";
    document.getElementById("filter-exposure").value = "ALL";
    if (state.activeScan) renderFindingsTables(state.activeScan.findings);
  });

  document.getElementById("btn-verify-intact").addEventListener("click", async () => {
    if (!state.activeScan) return;
    const res = await apiFetch("/api/attestations/verify", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        envelope: state.activeScan.attestation_envelope,
        sbom: state.activeScan.sbom,
        manifest_sha256: state.activeScan.summary.manifest_sha256,
      }),
    });
    renderVerificationResult(res, false);
  });

  document.getElementById("btn-simulate-tamper").addEventListener("click", async () => {
    if (!state.activeScan) return;
    const tamperedSbom = JSON.parse(JSON.stringify(state.activeScan.sbom));
    if (tamperedSbom.components?.length) {
      tamperedSbom.components[0].version = "99.99.99-tampered";
    } else {
      tamperedSbom.version = 999;
    }
    const res = await apiFetch("/api/attestations/verify", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        envelope: state.activeScan.attestation_envelope,
        sbom: tamperedSbom,
        manifest_sha256: state.activeScan.summary.manifest_sha256,
      }),
    });
    renderVerificationResult(res, true);
  });

  document.getElementById("btn-download-sbom").addEventListener("click", () => {
    if (!state.activeScan) return;
    window.location.href = `/api/scans/${encodeURIComponent(state.activeScan.summary.scan_id)}/sbom`;
  });

  document.getElementById("btn-download-intoto").addEventListener("click", () => {
    if (!state.activeScan) return;
    window.location.href = `/api/scans/${encodeURIComponent(state.activeScan.summary.scan_id)}/attestation`;
  });

  document.getElementById("btn-copy-statement").addEventListener("click", (e) => {
    copyText(document.getElementById("intoto-statement-json").textContent, e.currentTarget);
  });
  document.getElementById("btn-copy-envelope").addEventListener("click", (e) => {
    copyText(document.getElementById("dsse-envelope-json").textContent, e.currentTarget);
  });

  document.getElementById("policy-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      const payload = {
        max_critical: Number(document.getElementById("policy-max-critical").value),
        max_high: Number(document.getElementById("policy-max-high").value),
        max_risk_score: Number(document.getElementById("policy-max-risk").value),
        fail_on_copyleft: document.getElementById("policy-fail-copyleft").checked,
      };
      const res = await apiFetch("/api/policy", {
        method: "PUT",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      showToast(res.note || "Policy gate thresholds updated for this session.");
    } catch (err) {
      showToast(`Policy update failed: ${err.message}`, true);
    }
  });

  document.getElementById("drawer-close").addEventListener("click", () => {
    document.getElementById("finding-drawer").classList.add("hidden");
  });
  document.getElementById("drawer-backdrop").addEventListener("click", () => {
    document.getElementById("finding-drawer").classList.add("hidden");
  });

  window.addEventListener("resize", () => {
    if (document.getElementById("view-findings").classList.contains("active")) {
      drawGraphConnectors();
    }
  });
}

(async function init() {
  bindEvents();
  try {
    await loadConfigAndSamples();
    await refreshHistory();

    const params = new URLSearchParams(window.location.search);
    const projectParam = params.get("project");
    if (projectParam && state.scans.length) {
      const match = state.scans.find((s) => s.project_name === projectParam);
      if (match) await selectScan(match.scan_id);
    }
    const viewParam = params.get("view");
    if (viewParam && VIEW_LABELS[viewParam]) {
      switchView(viewParam);
    }
    if (params.get("tamper") === "1" && state.activeScan) {
      document.getElementById("btn-simulate-tamper")?.click();
    }
  } catch (err) {
    showToast(`Initialization error: ${err.message}`, true);
  }
})();
