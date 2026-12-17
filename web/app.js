/* SupplyChainGuard Dashboard Logic */

const state = {
  scans: [],
  activeScan: null,
  samples: [],
  config: null,
};

function escapeHtml(val) {
  return String(val ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function showToast(msg) {
  const el = document.getElementById("toast-banner");
  el.textContent = msg;
  el.classList.remove("hidden");
  clearTimeout(showToast._timer);
  showToast._timer = setTimeout(() => el.classList.add("hidden"), 4500);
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
}

async function loadConfigAndSamples() {
  const [cfg, samples] = await Promise.all([
    apiFetch("/api/config/status"),
    apiFetch("/api/samples"),
  ]);
  state.config = cfg;
  state.samples = samples;

  document.getElementById("cloud-status-pill").textContent =
    `Cloud Target: ${cfg.ibm_cloud_target}`;
  document.getElementById("sidebar-key-fp").textContent =
    `Ed25519: ${cfg.public_key_fingerprint.slice(0, 18)}...`;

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
        <h4>Active Cloud Provider</h4>
        <div><strong>${escapeHtml(cfg.ibm_cloud_target)}</strong> (${cfg.ibm_cloud_configured ? "Live IBM Cloud Configured" : "Offline-Safe Local Mirror"})</div>
      </div>
      <div class="detail-block">
        <h4>in-toto Builder &amp; Key ID</h4>
        <div class="mono">${escapeHtml(cfg.builder_id)}</div>
        <div class="mono muted">Key ID: ${escapeHtml(cfg.signer_key_id)}</div>
        <div class="mono muted">SHA-256: ${escapeHtml(cfg.public_key_fingerprint)}</div>
      </div>
      <div class="detail-block">
        <h4>Ed25519 Public Verification Key (PEM)</h4>
        <pre class="code-viewer">${escapeHtml(cfg.public_key_pem)}</pre>
      </div>
    </div>
  `;
}

function renderSamples(samples) {
  const wrap = document.getElementById("samples-list");
  wrap.innerHTML = samples
    .map(
      (s) => `
      <div class="sample-card">
        <div>
          <div><strong>${escapeHtml(s.title)}</strong> <span class="badge badge-neutral">${escapeHtml(s.category)}</span></div>
          <div class="muted small">${escapeHtml(s.description)}</div>
        </div>
        <div class="btn-group">
          <button class="btn btn-secondary" data-load-sample="${escapeHtml(s.filename)}">Load</button>
          <button class="btn btn-primary" data-run-sample="${escapeHtml(s.filename)}">Scan</button>
        </div>
      </div>`
    )
    .join("");

  wrap.querySelectorAll("[data-load-sample]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const s = state.samples.find((x) => x.filename === btn.dataset.loadSample);
      if (!s) return;
      document.getElementById("input-project-name").value = s.project_name;
      document.getElementById("input-filename").value = s.filename;
      document.getElementById("input-content").value = s.content;
      showToast(`Loaded sample '${s.filename}' into editor.`);
    });
  });

  wrap.querySelectorAll("[data-run-sample]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      try {
        const res = await apiFetch(`/api/demo/simulate?scenario=${encodeURIComponent(btn.dataset.runSample)}`, {
          method: "POST",
        });
        await refreshHistory(res.scans?.[0]?.scan_id);
        switchView("overview");
        showToast(`Completed scan for ${btn.dataset.runSample}`);
      } catch (err) {
        showToast(`Scan failed: ${err.message}`);
      }
    });
  });
}

async function refreshHistory(selectScanId = null) {
  const scans = await apiFetch("/api/scans");
  state.scans = scans;
  renderHistoryList();

  const targetId = selectScanId || state.activeScan?.summary?.scan_id || scans[0]?.scan_id;
  if (targetId) {
    await selectScan(targetId);
  } else {
    state.activeScan = null;
    renderActiveScan();
  }
}

function renderHistoryList() {
  const list = document.getElementById("scan-history-list");
  if (!state.scans.length) {
    list.innerHTML = `<div class="muted small">No scans yet. Click "Run Demo Scenarios".</div>`;
    return;
  }
  const activeId = state.activeScan?.summary?.scan_id;
  list.innerHTML = state.scans
    .map(
      (s) => `
      <button class="history-item ${s.scan_id === activeId ? "active" : ""}" data-scan-id="${escapeHtml(s.scan_id)}">
        <div class="history-item-top">
          <span>${escapeHtml(s.project_name)}</span>
          <span class="badge badge-${escapeHtml(s.policy_status)}">${escapeHtml(s.policy_status)}</span>
        </div>
        <div class="history-item-sub">${escapeHtml(s.ecosystem)} &middot; Risk ${s.overall_risk_score} &middot; ${s.severity_summary.total} CVEs</div>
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
    showToast(`Failed to load scan: ${err.message}`);
  }
}

function renderActiveScan() {
  const rec = state.activeScan;
  if (!rec) {
    document.getElementById("active-project-title").textContent = "Supply-Chain Security Dashboard";
    document.getElementById("active-project-meta").textContent =
      "Run a scan or click 'Run Demo Scenarios' to inspect SBOM, CVEs, and in-toto DSSE attestations.";
    document.getElementById("kpi-risk").textContent = "—";
    document.getElementById("kpi-packages").textContent = "—";
    document.getElementById("kpi-crit-high").textContent = "—";
    document.getElementById("kpi-attestation").textContent = "—";
    document.getElementById("severity-bars").innerHTML = "";
    document.getElementById("overview-top-findings").innerHTML = `<p class="muted">No scan selected.</p>`;
    document.getElementById("findings-table-wrap").innerHTML = `<p class="muted">No scan selected.</p>`;
    document.getElementById("dependencies-table-wrap").innerHTML = `<p class="muted">No scan selected.</p>`;
    return;
  }

  const s = rec.summary;
  document.getElementById("active-project-title").textContent = `${s.project_name} (${s.filename})`;
  document.getElementById("active-project-meta").textContent =
    `Scan ${s.scan_id} | Format: ${s.manifest_format} | SBOM SHA-256: ${s.sbom_sha256.slice(0, 16)}...`;

  document.getElementById("kpi-risk").textContent = `${s.overall_risk_score} / 100`;
  document.getElementById("kpi-policy").innerHTML = `Policy Gate: <span class="badge badge-${escapeHtml(s.policy_status)}">${escapeHtml(s.policy_status)}</span>`;

  document.getElementById("kpi-packages").textContent = `${s.total_packages} (${s.direct_packages} / ${s.transitive_packages})`;
  document.getElementById("kpi-ecosystem").textContent = `Ecosystem: ${s.ecosystem} | Typosquats: ${s.typosquat_count}`;

  const ch = s.severity_summary.critical + s.severity_summary.high;
  document.getElementById("kpi-crit-high").textContent = `${ch}`;
  document.getElementById("kpi-total-vulns").textContent =
    `${s.severity_summary.critical} Crit, ${s.severity_summary.high} High, ${s.severity_summary.medium} Med`;

  document.getElementById("kpi-attestation").textContent = s.attestation_verified ? "VERIFIED" : "INVALID";
  document.getElementById("kpi-cloud-sync").textContent = `Sync: ${s.cloud_sync.provider}`;

  renderSeverityBars(s.severity_summary);
  renderPolicyGate(s);
  renderFindingsTables(rec.findings);
  renderDependenciesTable(rec.dependencies);
  renderAttestationView(rec);
}

function renderSeverityBars(sev) {
  document.getElementById("severity-total-badge").textContent = `${sev.total} findings`;
  const maxVal = Math.max(1, sev.critical, sev.high, sev.medium, sev.low);
  const rows = [
    { label: "CRITICAL", count: sev.critical, color: "var(--crit)" },
    { label: "HIGH", count: sev.high, color: "var(--high)" },
    { label: "MEDIUM", count: sev.medium, color: "var(--med)" },
    { label: "LOW", count: sev.low, color: "var(--low)" },
  ];
  document.getElementById("severity-bars").innerHTML = rows
    .map((r) => {
      const pct = Math.round((r.count / maxVal) * 100);
      return `
        <div class="sev-row">
          <span>${r.label}</span>
          <div class="sev-track"><div class="sev-fill" style="width:${pct}%;background:${r.color}"></div></div>
          <strong>${r.count}</strong>
        </div>`;
    })
    .join("");
}

function renderPolicyGate(s) {
  const badge = document.getElementById("policy-gate-badge");
  badge.className = `badge badge-${s.policy_status}`;
  badge.textContent = s.policy_status;
  document.getElementById("policy-reasons-list").innerHTML = s.policy_reasons
    .map((r) => `<li>${escapeHtml(r)}</li>`)
    .join("");
}

function buildFindingsTableHtml(findings) {
  if (!findings.length) {
    return `<p class="muted">No known CVE vulnerabilities matched for this manifest.</p>`;
  }
  return `
    <table>
      <thead>
        <tr>
          <th>Severity</th>
          <th>Advisory</th>
          <th>Package</th>
          <th>Exposure</th>
          <th>CVSS / Risk</th>
          <th>Lineage Path</th>
          <th>Fix Version</th>
        </tr>
      </thead>
      <tbody>
        ${findings
          .map(
            (f) => `
          <tr class="clickable" data-finding-id="${escapeHtml(f.finding_id)}">
            <td><span class="badge badge-${escapeHtml(f.severity)}">${escapeHtml(f.severity)}</span></td>
            <td class="mono">${escapeHtml(f.advisory_id)}<br/><span class="muted small">${escapeHtml((f.aliases || []).join(", "))}</span></td>
            <td><strong>${escapeHtml(f.package_name)}</strong> <span class="mono">@${escapeHtml(f.installed_version)}</span></td>
            <td>${f.direct_dependency ? "Direct" : `Transitive (d=${f.depth})`}</td>
            <td>${f.cvss_score} / <strong>${f.composite_risk_score}</strong></td>
            <td class="mono small">${escapeHtml((f.dependency_path || []).join(" → "))}</td>
            <td class="mono">${escapeHtml(f.fixed_version || "Check upstream")}</td>
          </tr>`
          )
          .join("")}
      </tbody>
    </table>`;
}

function renderFindingsTables(allFindings) {
  const overviewWrap = document.getElementById("overview-top-findings");
  overviewWrap.innerHTML = buildFindingsTableHtml(allFindings.slice(0, 6));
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
      <h4>Summary</h4>
      <div>${escapeHtml(f.summary)}</div>
      <p class="muted small">${escapeHtml(f.description)}</p>
    </div>
    <div class="detail-block">
      <h4>Dependency Lineage</h4>
      <div class="mono">${escapeHtml(f.dependency_path.join(" → "))}</div>
      <div class="muted small" style="margin-top:4px;">PURL: ${escapeHtml(f.purl)}</div>
    </div>
    <div class="detail-block">
      <h4>Security Framework Mapping</h4>
      <div><strong>CWE:</strong> ${escapeHtml(f.cwe_ids.join(", ") || "N/A")}</div>
      <div><strong>MITRE ATT&amp;CK:</strong> ${escapeHtml(f.mitre_technique)}</div>
      <div><strong>KEV Listed:</strong> ${f.kev_listed ? "YES (Actively Exploited)" : "No"}</div>
      <div class="mono small" style="margin-top:4px;">${escapeHtml(f.cvss_vector)}</div>
    </div>
    <div class="detail-block">
      <h4>Recommended Remediation</h4>
      <pre class="code-viewer">${escapeHtml(f.remediation_command)}</pre>
    </div>
  `;
  document.getElementById("finding-drawer").classList.remove("hidden");
}

function renderDependenciesTable(deps) {
  const wrap = document.getElementById("dependencies-table-wrap");
  if (!deps.length) {
    wrap.innerHTML = `<p class="muted">No dependencies resolved.</p>`;
    return;
  }
  wrap.innerHTML = `
    <table>
      <thead>
        <tr>
          <th>Package</th>
          <th>Version</th>
          <th>Type</th>
          <th>License</th>
          <th>Typosquat Check</th>
          <th>Risk Score</th>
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
  box.innerHTML = `
    <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px;">
      <strong>${res.valid ? "CRYPTOGRAPHICALLY VERIFIED (in-toto DSSEv1 + Ed25519)" : "VERIFICATION FAILED — INTEGRITY BREACH DETECTED"}</strong>
      <span class="badge badge-${res.valid ? "PASS" : "FAIL"}">${res.valid ? "VALID" : "TAMPERED / INVALID"}</span>
    </div>
    <div class="small" style="margin-top:8px;">
      Signature Valid: <strong>${res.signature_valid}</strong> &middot;
      Subject SHA-256 Match: <strong>${res.subject_digest_match}</strong> &middot;
      Key ID: <span class="mono">${escapeHtml(res.key_id)}</span>
    </div>
    ${tamperedDemo ? `<div class="small" style="margin-top:6px;"><em>Simulated attack modified a component version in the SBOM JSON before verification.</em></div>` : ""}
    ${res.errors.length ? `<ul class="reasons-list" style="margin-top:8px;">${res.errors.map((e) => `<li>${escapeHtml(e)}</li>`).join("")}</ul>` : ""}
  `;
}

function bindEvents() {
  document.querySelectorAll(".nav-btn").forEach((btn) => {
    btn.addEventListener("click", () => switchView(btn.dataset.view));
  });
  document.querySelectorAll("[data-jump]").forEach((btn) => {
    btn.addEventListener("click", () => switchView(btn.dataset.jump));
  });

  document.getElementById("btn-run-demo").addEventListener("click", async () => {
    try {
      const res = await apiFetch("/api/demo/simulate?scenario=all", { method: "POST" });
      await refreshHistory(res.scans?.[1]?.scan_id || res.scans?.[0]?.scan_id);
      switchView("overview");
      showToast(`Simulated ${res.count} supply-chain scenarios.`);
    } catch (err) {
      showToast(`Demo error: ${err.message}`);
    }
  });

  document.getElementById("btn-reset-demo").addEventListener("click", async () => {
    await apiFetch("/api/scans", { method: "DELETE" });
    await refreshHistory();
    showToast("Cleared scan database.");
  });

  document.getElementById("input-file-upload").addEventListener("change", async (e) => {
    const file = e.target.files?.[0];
    if (!file) return;
    document.getElementById("input-filename").value = file.name;
    document.getElementById("input-content").value = await file.text();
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
      showToast(`Scan error: ${err.message}`);
    }
  });

  ["filter-search", "filter-severity", "filter-exposure"].forEach((id) => {
    document.getElementById(id).addEventListener("input", () => {
      if (state.activeScan) renderFindingsTables(state.activeScan.findings);
    });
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

  document.getElementById("policy-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const payload = {
      max_critical: Number(document.getElementById("policy-max-critical").value),
      max_high: Number(document.getElementById("policy-max-high").value),
      max_risk_score: Number(document.getElementById("policy-max-risk").value),
      fail_on_copyleft: document.getElementById("policy-fail-copyleft").checked,
    };
    await apiFetch("/api/policy", {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    showToast("Policy gate thresholds updated for upcoming scans.");
  });

  document.getElementById("drawer-close").addEventListener("click", () => {
    document.getElementById("finding-drawer").classList.add("hidden");
  });
  document.getElementById("drawer-backdrop").addEventListener("click", () => {
    document.getElementById("finding-drawer").classList.add("hidden");
  });
}

(async function init() {
  bindEvents();
  try {
    await loadConfigAndSamples();
    await refreshHistory();
  } catch (err) {
    showToast(`Initialization error: ${err.message}`);
  }
})();
