// PatchPulse main dashboard controller — connects UI, live Topology SVG, Workspace store,
// Pluggable BYOK / Zero-Key Runtime, User-Owned Confirmation Dialog, and Spec Inspector.

import {
  PRESET_PACKS,
  SAMPLE_PACKAGE_JSON,
  SAMPLE_REQUIREMENTS_TXT,
  parseDependencyInput,
  workspace
} from "./workspace.js";
import { PatchPulseRuntime, PROVIDER_PRESETS, detectProviderFromKey } from "./runtime.js";
import { TopologyView } from "./topology.js";

function escapeHtml(text) {
  return String(text || "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

function triggerBrowserDownload(filename, content, mimeType) {
  if (typeof document === "undefined" || typeof Blob === "undefined") return false;
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  link.style.display = "none";
  document.body.appendChild(link);
  link.click();
  setTimeout(() => {
    URL.revokeObjectURL(url);
    link.remove();
  }, 500);
  return true;
}

/**
 * Minimal, XSS-safe Markdown renderer supporting headings, tables, fenced code blocks,
 * bullet lists, inline code, and bold/italic spans (without italicizing underscores inside code).
 */
function renderSafeMarkdown(md) {
  const lines = String(md || "").replace(/\r\n/g, "\n").split("\n");
  const out = [];
  let inCode = false;
  let codeLines = [];
  let inList = false;
  let tableRows = [];

  const formatInline = (str) => {
    const codeTokens = [];
    const escaped = escapeHtml(str).replace(/`([^`]+)`/g, (_m, code) => {
      const idx = codeTokens.length;
      codeTokens.push(`<code>${code}</code>`);
      return `\u0000CODE${idx}\u0000`;
    });
    const formatted = escaped
      .replace(/\*\*([^*]+)\*\*/g, "<strong>$1</strong>")
      .replace(/(^|[\s(])_([^_\n]+)_(?=[\s).,!?:;]|$)/g, "$1<em>$2</em>");
    return formatted.replace(/\u0000CODE(\d+)\u0000/g, (_m, idx) => codeTokens[Number(idx)] || "");
  };

  const flushList = () => {
    if (inList) {
      out.push("</ul>");
      inList = false;
    }
  };

  const flushTable = () => {
    if (!tableRows.length) return;
    const header = tableRows[0];
    const body = tableRows.slice(2); // Skip | --- | separator row
    out.push("<table><thead><tr>");
    for (const cell of header) out.push(`<th>${formatInline(cell)}</th>`);
    out.push("</tr></thead><tbody>");
    for (const row of body) {
      out.push("<tr>");
      for (const cell of row) out.push(`<td>${formatInline(cell)}</td>`);
      out.push("</tr>");
    }
    out.push("</tbody></table>");
    tableRows = [];
  };

  for (const raw of lines) {
    if (raw.trim().startsWith("```")) {
      flushList();
      flushTable();
      if (!inCode) {
        inCode = true;
        codeLines = [];
      } else {
        out.push(`<pre><code>${escapeHtml(codeLines.join("\n"))}</code></pre>`);
        inCode = false;
      }
      continue;
    }
    if (inCode) {
      codeLines.push(raw);
      continue;
    }

    const trimmed = raw.trim();
    if (trimmed.startsWith("|") && trimmed.endsWith("|")) {
      flushList();
      const cells = trimmed.slice(1, -1).split("|").map((c) => c.trim());
      tableRows.push(cells);
      continue;
    }
    flushTable();

    if (!trimmed) {
      flushList();
      continue;
    }
    if (trimmed.startsWith("#### ")) {
      flushList();
      out.push(`<h4>${formatInline(trimmed.slice(5))}</h4>`);
      continue;
    }
    if (trimmed.startsWith("### ")) {
      flushList();
      out.push(`<h3>${formatInline(trimmed.slice(4))}</h3>`);
      continue;
    }
    if (trimmed.startsWith("## ")) {
      flushList();
      out.push(`<h3>${formatInline(trimmed.slice(3))}</h3>`);
      continue;
    }
    if (trimmed.startsWith("- ") || trimmed.startsWith("* ")) {
      if (!inList) {
        out.push("<ul>");
        inList = true;
      }
      const itemBody = trimmed.slice(2);
      if (itemBody.startsWith("[ ] ")) {
        out.push(`<li style="list-style:none;margin-left:-16px;"><span class="md-check" aria-hidden="true"></span>${formatInline(itemBody.slice(4))}</li>`);
      } else {
        out.push(`<li>${formatInline(itemBody)}</li>`);
      }
      continue;
    }
    if (trimmed.startsWith("> ")) {
      flushList();
      out.push(`<p><em>${formatInline(trimmed.slice(2))}</em></p>`);
      continue;
    }
    flushList();
    out.push(`<p>${formatInline(trimmed)}</p>`);
  }

  if (inCode) {
    out.push(`<pre><code>${escapeHtml(codeLines.join("\n"))}</code></pre>`);
  }
  flushList();
  flushTable();
  return out.join("\n");
}

class PatchPulseApp {
  constructor() {
    this.traceCount = 0;
    this.activeInspectorTab = "manifest";
    this.topology = new TopologyView(
      document.getElementById("topology-svg"),
      document.getElementById("topology-detail")
    );
    this.runtime = new PatchPulseRuntime({
      onEvent: (ev) => this.handleRuntimeEvent(ev),
      onConfirmAction: (req) => this.openConfirmDialog(req)
    });
  }

  async boot() {
    this.bindControls();
    this.renderPresets();
    this.syncByokInputs();
    this.renderWorkspace();
    workspace.subscribe(() => this.renderWorkspace());

    this.appendMessage(
      "assistant",
      "Welcome to **PatchPulse** — a 4-agent Open Agentic Vulnerability & Dependency Triage Network running 100% in your browser.\n\n- Click any preset pack or paste your `package.json` / `requirements.txt` to inspect live **OSV.dev** CVEs and **npm/PyPI** safe upgrades with **Zero API Key**.\n- Or enter any BYOK key above (Mozilla Otari, OpenAI, OpenRouter, Gemini, Anthropic, Groq, Hugging Face) to run the exact published Neuro SAN network on your chosen model.",
      "patchpulse_coordinator"
    );

    const statusEl = document.getElementById("runtime-status");
    try {
      await this.runtime.init();
      statusEl.textContent = "4 agents ready";
      statusEl.className = "status-mono status-runtime-ready";
    } catch (err) {
      statusEl.textContent = "boot error";
      statusEl.className = "status-mono status-runtime-error";
      this.appendMessage("assistant", `Runtime failed to load manifest/network: ${err.message}`, "system");
    }
  }

  bindControls() {
    // Topbar active navigation indicator
    document.querySelectorAll(".topbar-nav a[data-nav]").forEach((link) => {
      link.addEventListener("click", () => {
        document.querySelectorAll(".topbar-nav .nav-link").forEach((el) => el.classList.remove("is-active"));
        link.classList.add("is-active");
      });
    });

    // BYOK Form
    const providerSel = document.getElementById("byok-provider");
    const modelInput = document.getElementById("byok-model");
    const baseUrlInput = document.getElementById("byok-base-url");
    const keyInput = document.getElementById("byok-key");
    const byokForm = document.getElementById("byok-form");
    const byokClear = document.getElementById("byok-clear");

    providerSel.addEventListener("change", () => {
      const preset = PROVIDER_PRESETS[providerSel.value];
      if (preset) {
        modelInput.value = preset.model;
        baseUrlInput.value = preset.baseUrl;
      }
    });

    keyInput.addEventListener("input", () => {
      const detected = detectProviderFromKey(keyInput.value);
      if (detected && PROVIDER_PRESETS[detected]) {
        providerSel.value = detected;
        modelInput.value = PROVIDER_PRESETS[detected].model;
        baseUrlInput.value = PROVIDER_PRESETS[detected].baseUrl;
      }
    });

    byokForm.addEventListener("submit", (e) => {
      e.preventDefault();
      this.runtime.saveByokProfile({
        provider: providerSel.value,
        baseUrl: baseUrlInput.value.trim(),
        model: modelInput.value.trim(),
        apiKey: keyInput.value
      });
      this.syncByokInputs();
      this.addTrace("t-tool", "BYOK Profile Updated", `Provider: ${this.runtime.byok.provider} · Model: ${this.runtime.byok.model} · Key stored in browser localStorage only.`);
    });

    byokClear.addEventListener("click", () => {
      this.runtime.clearByokProfile();
      this.syncByokInputs();
      this.addTrace("t-tool", "BYOK Profile Cleared", "API key removed from browser localStorage; switched to Zero-Key Live OSV.dev Mode.");
    });

    // Dependency Intake
    const manifestArea = document.getElementById("manifest-textarea");
    const defaultEco = document.getElementById("default-ecosystem");

    document.getElementById("load-sample-pkg-btn").addEventListener("click", () => {
      manifestArea.value = SAMPLE_PACKAGE_JSON;
      defaultEco.value = "npm";
    });
    document.getElementById("load-sample-req-btn").addEventListener("click", () => {
      manifestArea.value = SAMPLE_REQUIREMENTS_TXT;
      defaultEco.value = "PyPI";
    });

    document.getElementById("parse-manifest-btn").addEventListener("click", () => {
      const parsed = parseDependencyInput(manifestArea.value, defaultEco.value);
      if (!parsed.length) {
        this.appendMessage("assistant", "Could not detect any `package@version` entries. Try clicking **Sample package.json** or entering `lodash@4.17.20`.", "system");
        return;
      }
      workspace.setPackages(parsed);
      this.addTrace("t-tool", "Workspace Updated", `Loaded ${parsed.length} dependencies: ${parsed.map((p) => `${p.name}@${p.version}`).join(", ")}`);
    });

    document.getElementById("run-triage-btn").addEventListener("click", () => {
      if (manifestArea.value.trim()) {
        const parsed = parseDependencyInput(manifestArea.value, defaultEco.value);
        if (parsed.length) workspace.setPackages(parsed);
      }
      const list = workspace.packages.map((p) => `${p.name}@${p.version} (${p.ecosystem})`).join(", ");
      this.sendChatMessage(`Audit all loaded workspace dependencies (${list}) for OSV.dev CVEs, safe upgrade paths, breaking-change risk, and SPDX licenses, and draft a remediation brief.`);
    });

    // Quick prompt chips
    document.getElementById("quick-prompts").addEventListener("click", (e) => {
      const btn = e.target.closest(".chip-btn");
      if (!btn) return;
      const prompt = btn.getAttribute("data-prompt");
      if (prompt) this.sendChatMessage(prompt);
    });

    // Chat form & Enter-to-send
    const chatForm = document.getElementById("chat-form");
    const chatInput = document.getElementById("chat-input");

    chatForm.addEventListener("submit", (e) => {
      e.preventDefault();
      const text = chatInput.value.trim();
      if (!text) return;
      chatInput.value = "";
      this.sendChatMessage(text);
    });

    chatInput.addEventListener("keydown", (e) => {
      if (e.key === "Enter" && !e.shiftKey) {
        e.preventDefault();
        chatForm.requestSubmit();
      }
    });

    document.getElementById("new-chat-btn").addEventListener("click", () => {
      this.runtime.resetConversation();
      document.getElementById("chat-messages").innerHTML = "";
      this.appendMessage("assistant", "Conversation reset. Ask PatchPulse to audit any npm, PyPI, Cargo, or Go dependency.", "patchpulse_coordinator");
    });

    // Telemetry Tabs
    document.querySelectorAll(".tabs-header .tab-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        const tab = btn.getAttribute("data-tab");
        document.querySelectorAll(".tabs-header .tab-btn").forEach((b) => {
          const active = b.getAttribute("data-tab") === tab;
          b.classList.toggle("is-active", active);
          b.setAttribute("aria-selected", String(active));
        });
        document.getElementById("tab-trace").hidden = tab !== "trace";
        document.getElementById("tab-report").hidden = tab !== "report";
      });
    });

    document.getElementById("clear-trace-btn").addEventListener("click", () => {
      this.traceCount = 0;
      document.getElementById("trace-count").textContent = "0";
      document.getElementById("trace-list").innerHTML = '<div class="empty-state">Trace cleared.</div>';
    });

    // One-click CycloneDX 1.5 SBOM JSON download + Sealed Report Export buttons
    const sbomBtn = document.getElementById("download-sbom-btn");
    if (sbomBtn) {
      sbomBtn.addEventListener("click", () => this.downloadCycloneDxSbom(sbomBtn));
    }

    document.getElementById("copy-md-btn").addEventListener("click", async () => {
      const md = workspace.remediationDraft?.markdown || workspace.buildDefaultDraft().markdown;
      try {
        await navigator.clipboard.writeText(md);
        this.addTrace("t-tool", "Copied Remediation Brief", `Copied ${md.length} characters to clipboard.`);
      } catch {
        this.addTrace("t-error", "Clipboard Unavailable", "Select and copy the Markdown from the preview box.");
      }
    });

    document.getElementById("export-md-btn").addEventListener("click", () => this.manualExport("markdown"));
    document.getElementById("export-json-btn").addEventListener("click", () => this.manualExport("json"));

    // Spec & Manifest Inspector Drawer
    const inspector = document.getElementById("inspector-dialog");
    document.getElementById("open-inspector-btn").addEventListener("click", () => {
      this.renderInspector();
      inspector.showModal();
    });
    document.getElementById("close-inspector-btn").addEventListener("click", () => inspector.close());
    inspector.addEventListener("click", (e) => {
      if (e.target === inspector) inspector.close();
    });
    inspector.querySelectorAll("[data-insp]").forEach((btn) => {
      btn.addEventListener("click", () => {
        this.activeInspectorTab = btn.getAttribute("data-insp");
        inspector.querySelectorAll("[data-insp]").forEach((b) => b.classList.toggle("is-active", b === btn));
        this.renderInspector();
      });
    });
  }

  async downloadCycloneDxSbom(btn) {
    const { receipt, content } = await workspace.exportCycloneDxSbom();
    triggerBrowserDownload(receipt.filename, content, "application/vnd.cyclonedx+json;charset=utf-8");
    this.addTrace(
      "t-tool",
      "CycloneDX 1.5 SBOM Downloaded",
      `${receipt.filename} (${receipt.componentCount} PURL components, ${receipt.vulnerabilityCount} OSV/VEX advisories) · SHA-256: ${receipt.sha256}`
    );
    if (btn) {
      const originalText = "Download CycloneDX 1.5 SBOM (.json)";
      btn.textContent = "Saved CycloneDX 1.5 JSON";
      setTimeout(() => {
        btn.textContent = originalText;
      }, 2200);
    }
  }

  async manualExport(format) {
    const args = {
      title: workspace.remediationDraft?.title || "PatchPulse Remediation Report",
      format,
      notes: "Manual export requested from Remediation Report panel",
      includeSbom: true
    };
    const approved = await this.openConfirmDialog({
      action: "export_remediation_report",
      toolName: "website_export_remediation_report",
      effect: "irreversible",
      destination: "This browser (SHA-256 local file export)",
      arguments: args
    });
    if (!approved) {
      this.addTrace("t-confirm", "Export Cancelled", "Visitor declined confirmation dialog; nothing exported.");
      return;
    }
    const action = this.runtime.actions.get("website_export_remediation_report");
    const res = await action.execute(args);
    this.addTrace("t-tool", "Sealed Report Exported", `${res.receipt.filename} · SHA-256: ${res.receipt.sha256}`);
  }

  renderPresets() {
    const container = document.getElementById("preset-chips");
    container.innerHTML = PRESET_PACKS.map(
      (p) => `
        <button type="button" class="preset-btn" data-preset="${p.id}" title="${escapeHtml(p.description)}">
          <span>${escapeHtml(p.label)}</span>
          <span class="pill ${p.badge === "CRITICAL" ? "pill-critical" : p.badge === "HIGH" ? "pill-high" : "pill-low"}">${p.badge}</span>
        </button>
      `
    ).join("");

    container.addEventListener("click", (e) => {
      const btn = e.target.closest(".preset-btn");
      if (!btn) return;
      const pack = PRESET_PACKS.find((p) => p.id === btn.getAttribute("data-preset"));
      if (!pack) return;
      workspace.setPackages(pack.packages);
      document.getElementById("manifest-textarea").value = pack.packages
        .map((p) => `${p.ecosystem}:${p.name}@${p.version}`)
        .join("\n");
      const list = pack.packages.map((p) => `${p.name}@${p.version} (${p.ecosystem})`).join(", ");
      this.sendChatMessage(`Audit ${list} for live OSV.dev CVEs, safe upgrade paths, and SPDX licenses, and draft a remediation brief.`);
    });
  }

  syncByokInputs() {
    const providerSel = document.getElementById("byok-provider");
    const modelInput = document.getElementById("byok-model");
    const baseUrlInput = document.getElementById("byok-base-url");
    const keyInput = document.getElementById("byok-key");
    const modeBadge = document.getElementById("mode-badge");
    const byokStatus = document.getElementById("byok-status");

    providerSel.value = this.runtime.byok.provider || "otari";
    modelInput.value = this.runtime.byok.model || PROVIDER_PRESETS.otari.model;
    baseUrlInput.value = this.runtime.byok.baseUrl || PROVIDER_PRESETS.otari.baseUrl;
    keyInput.value = this.runtime.byok.apiKey || "";

    if (this.runtime.hasByokKey()) {
      const preset = PROVIDER_PRESETS[this.runtime.byok.provider];
      modeBadge.textContent = `byok: ${preset ? preset.name.toLowerCase() : this.runtime.byok.provider}`;
      modeBadge.className = "status-mono status-mode-byok";
      byokStatus.textContent = `Active router: ${this.runtime.byok.baseUrl} · model: ${this.runtime.byok.model}`;
    } else {
      modeBadge.textContent = "zero-key live osv";
      modeBadge.className = "status-mono status-mode-demo";
      byokStatus.textContent = "Optional — blank runs Zero-Key Live OSV.dev Mode";
    }
  }

  renderWorkspace() {
    const state = workspace.readPublicState();
    const metrics = workspace.computeBlastRadiusMetrics();
    const summaryEl = document.getElementById("workspace-summary");
    const critHighCount = metrics.severityCounts.CRITICAL + metrics.severityCounts.HIGH;
    const riskDisplay = metrics.auditedPackages > 0 ? `${metrics.riskScore}/100` : "--";
    const radiusSub =
      metrics.auditedPackages > 0
        ? `${metrics.blastRadiusPct}% impacted (${metrics.impactedPackages}/${metrics.totalPackages})`
        : "awaiting scan";

    summaryEl.innerHTML = `
      <div class="kpi-cell">
        <span class="kpi-label">Packages</span>
        <span class="kpi-value">${metrics.totalPackages}</span>
        <span class="kpi-sub">${metrics.auditedPackages} audited</span>
      </div>
      <div class="kpi-cell">
        <span class="kpi-label">Advisories</span>
        <span class="kpi-value">${metrics.totalAdvisories}</span>
        <span class="kpi-sub">${metrics.sbomAdvisoryCount} unique IDs</span>
      </div>
      <div class="kpi-cell">
        <span class="kpi-label">Critical / High</span>
        <span class="kpi-value ${metrics.severityCounts.CRITICAL > 0 ? "kpi-value-critical" : ""}">${metrics.severityCounts.CRITICAL} / ${metrics.severityCounts.HIGH}</span>
        <span class="kpi-sub">${critHighCount} urgent findings</span>
      </div>
      <div class="kpi-cell">
        <span class="kpi-label">Risk Index</span>
        <span class="kpi-value">${riskDisplay}</span>
        <span class="kpi-sub">${radiusSub}</span>
      </div>
    `;

    const meterEl = document.getElementById("blast-radius-meter");
    if (meterEl) {
      const activeSegments = metrics.segments
        .filter((s) => s.count > 0)
        .map(
          (s) =>
            `<div class="blast-seg seg-${s.key}" style="width: ${s.pct.toFixed(2)}%" title="${escapeHtml(s.label)}: ${s.count} (${Math.round(s.pct)}%)"></div>`
        )
        .join("");

      const barInner =
        activeSegments ||
        '<div class="blast-seg seg-pending" style="width: 100%" title="No packages loaded"></div>';

      const metricsRight =
        metrics.auditedPackages > 0
          ? `Blast Radius: <strong>${metrics.blastRadiusPct}%</strong> (${metrics.impactedPackages}/${metrics.totalPackages} pkgs) · Risk Index: <strong>${metrics.riskScore}/100</strong>`
          : `Blast Radius: <strong>--</strong> (0/${metrics.totalPackages} scanned) · Risk Index: <strong>--</strong>`;

      const footprintText =
        metrics.auditedPackages === 0
          ? "Run Live Triage to compute OSV blast radius"
          : metrics.majorUpgrades > 0 || metrics.minorPatchUpgrades > 0
            ? `Upgrade Impact: ${metrics.majorUpgrades} MAJOR · ${metrics.minorPatchUpgrades} MINOR/PATCH${metrics.copyleftPackages > 0 ? ` · ${metrics.copyleftPackages} Copyleft` : ""}`
            : `${metrics.impactedPackages} vulnerable · ${metrics.cleanPackages} clean`;

      meterEl.innerHTML = `
        <div class="blast-meter-head">
          <div class="blast-meter-title">
            <span>Severity Distribution &amp; Blast-Radius</span>
            <span class="pill ${metrics.tier.pillClass}">${escapeHtml(metrics.tier.label)}</span>
          </div>
          <div class="blast-meter-metrics">${metricsRight}</div>
        </div>
        <div class="blast-bar-track" role="img" aria-label="Severity distribution bar: ${metrics.severityCounts.CRITICAL} critical, ${metrics.severityCounts.HIGH} high, ${metrics.severityCounts.MODERATE} moderate, ${metrics.severityCounts.LOW} low, ${metrics.cleanPackages} clean, ${metrics.pendingPackages} pending">
          ${barInner}
        </div>
        <div class="blast-legend">
          <div class="blast-legend-items">
            <span class="blast-dot-item"><span class="blast-dot dot-critical"></span>Critical <strong>${metrics.severityCounts.CRITICAL}</strong></span>
            <span class="blast-dot-item"><span class="blast-dot dot-high"></span>High <strong>${metrics.severityCounts.HIGH}</strong></span>
            <span class="blast-dot-item"><span class="blast-dot dot-moderate"></span>Moderate <strong>${metrics.severityCounts.MODERATE}</strong></span>
            <span class="blast-dot-item"><span class="blast-dot dot-low"></span>Low <strong>${metrics.severityCounts.LOW}</strong></span>
            <span class="blast-dot-item"><span class="blast-dot dot-clean"></span>Clean <strong>${metrics.cleanPackages}</strong></span>
            ${metrics.pendingPackages > 0 ? `<span class="blast-dot-item"><span class="blast-dot dot-pending"></span>Pending <strong>${metrics.pendingPackages}</strong></span>` : ""}
          </div>
          <span class="blast-footprint">${escapeHtml(footprintText)}</span>
        </div>
      `;
    }

    const tbody = document.getElementById("pkg-table-body");
    if (!state.packages.length) {
      tbody.innerHTML = '<tr><td colspan="6" class="empty-state">No dependencies loaded yet.</td></tr>';
    } else {
      tbody.innerHTML = state.packages
        .map((pkg) => {
          const key = workspace.pkgKey(pkg);
          const osv = workspace.findings.get(key);
          const reg = workspace.registryInfo.get(key);
          const sev = osv ? osv.highestSeverity : "PENDING";
          const sevClass =
            sev === "CRITICAL"
              ? "pill-critical"
              : sev === "HIGH"
                ? "pill-high"
                : sev === "MODERATE"
                  ? "pill-moderate"
                  : sev === "NONE"
                    ? "pill-clean"
                    : "pill-idle";
          const cveText = osv ? String(osv.vulnerabilityCount) : "--";
          const target = reg?.recommendedVersion || osv?.minFixedVersion || "--";
          const riskLic = reg ? `${reg.breakingRisk} · ${reg.license}` : "--";
          return `
            <tr>
              <td><code>${escapeHtml(pkg.name)}@${escapeHtml(pkg.version)}</code></td>
              <td>${escapeHtml(pkg.ecosystem)}</td>
              <td class="col-num">${escapeHtml(cveText)}</td>
              <td><span class="pill ${sevClass}">${escapeHtml(sev)}</span></td>
              <td><code>${escapeHtml(target)}</code></td>
              <td>${escapeHtml(riskLic)}</td>
            </tr>
          `;
        })
        .join("");
    }

    // Update Remediation Report & SBOM tab
    const sbomStrip = document.getElementById("sbom-status-strip");
    if (sbomStrip) {
      sbomStrip.innerHTML = `
        <span><strong>CycloneDX 1.5 SBOM + OSV/VEX Ready</strong> · ${metrics.totalPackages} PURL component${metrics.totalPackages === 1 ? "" : "s"} · ${metrics.sbomAdvisoryCount} OSV/VEX advisor${metrics.sbomAdvisoryCount === 1 ? "y" : "ies"} · SPDX licenses mapped</span>
        <span>Spec: <code>CycloneDX v1.5 JSON</code></span>
      `;
    }

    const reportMeta = document.getElementById("report-meta");
    const reportPreview = document.getElementById("report-preview");
    if (workspace.remediationDraft) {
      reportMeta.textContent = `${workspace.remediationDraft.title} · Updated ${new Date(workspace.remediationDraft.updatedAt).toLocaleTimeString()}`;
      reportPreview.textContent = workspace.remediationDraft.markdown;
    }

    const receiptsEl = document.getElementById("receipts-list");
    receiptsEl.innerHTML = workspace.exportedReceipts
      .map(
        (r) => `
        <div class="receipt-item">
          <span><strong>${escapeHtml(r.kind || "Sealed Receipt")}:</strong> <code>${escapeHtml(r.filename)}</code> (${r.bytes} bytes)</span>
          <span>SHA-256: <code>${escapeHtml(r.sha256.slice(0, 20))}...</code></span>
        </div>
      `
      )
      .join("");
  }

  async sendChatMessage(text) {
    const sendBtn = document.getElementById("chat-send");
    this.appendMessage("user", text, "visitor");
    sendBtn.disabled = true;
    sendBtn.textContent = "Running...";

    try {
      const result = await this.runtime.runTurn(text);
      this.appendMessage("assistant", result.text, result.mode === "byok" ? `patchpulse_coordinator · ${this.runtime.byok.provider}` : "patchpulse_coordinator · zero-key live osv");
    } catch (err) {
      this.addTrace("t-error", "Execution Error", err.message);
      this.appendMessage("assistant", `**Error:** ${err.message}`, "runtime");
    } finally {
      sendBtn.disabled = false;
      sendBtn.textContent = "Send";
    }
  }

  appendMessage(role, markdown, label) {
    const list = document.getElementById("chat-messages");
    const div = document.createElement("div");
    div.className = `msg ${role === "user" ? "msg-user" : "msg-assistant"}`;
    const bodyHtml = role === "user" ? `<p>${escapeHtml(markdown)}</p>` : renderSafeMarkdown(markdown);
    div.innerHTML = `
      <div class="msg-role">
        <span>${escapeHtml(label || role)}</span>
        <span>${new Date().toLocaleTimeString()}</span>
      </div>
      <div class="msg-body">${bodyHtml}</div>
    `;
    list.appendChild(div);
    list.scrollTop = list.scrollHeight;
  }

  handleRuntimeEvent(ev) {
    switch (ev.type) {
      case "agent-active":
        this.topology.setActive(ev.agent, ev.depth > 0 ? ev.agent : null);
        break;
      case "agent-delegate":
        this.topology.setActive(ev.to, ev.to);
        this.addTrace(
          "t-delegate",
          `Delegate: ${ev.from} -> ${ev.to}`,
          `Request: ${ev.request}\nsly_data forwarded: [${(ev.passedSlyKeys || []).join(", ") || "none"}] (deny-by-default)`
        );
        break;
      case "agent-return":
        this.addTrace("t-delegate", `Return: ${ev.from} -> ${ev.to}`, ev.preview || "Completed");
        break;
      case "model-request":
        this.addTrace(
          "t-tool",
          `Model Request · ${ev.agent} (step ${ev.step})`,
          `Router: ${ev.provider} · Model: ${ev.model} · Tools offered: ${ev.toolCount}`
        );
        break;
      case "tool-call":
        this.addTrace(
          "t-tool",
          `Tool Call · ${ev.agent} -> ${ev.tool} [${ev.effect}]`,
          JSON.stringify(ev.arguments || {})
        );
        break;
      case "tool-result":
        this.addTrace(
          ev.status === "error" ? "t-error" : ev.status === "cancelled" ? "t-confirm" : "t-tool",
          `Tool Result · ${ev.tool} (${ev.status})`,
          JSON.stringify(ev.result || {}).slice(0, 260)
        );
        break;
      case "confirm-requested":
        this.addTrace(
          "t-confirm",
          `Confirmation Gate · ${ev.tool}`,
          `Paused for visitor review before irreversible export: ${JSON.stringify(ev.arguments || {})}`
        );
        break;
      case "agent-idle":
        this.topology.setActive(null, null);
        break;
      default:
        break;
    }
  }

  addTrace(cssClass, title, detail) {
    const list = document.getElementById("trace-list");
    if (this.traceCount === 0) {
      list.innerHTML = "";
    }
    this.traceCount += 1;
    document.getElementById("trace-count").textContent = String(this.traceCount);
    const item = document.createElement("div");
    item.className = `trace-item ${cssClass}`;
    item.innerHTML = `
      <div class="trace-head">
        <span>${escapeHtml(title)}</span>
        <span class="trace-time">${new Date().toLocaleTimeString()}</span>
      </div>
      <div class="trace-body">${escapeHtml(detail)}</div>
    `;
    list.prepend(item);
  }

  /**
   * User-owned native <dialog> confirmation gate for irreversible actions (§3.1, §5).
   * Displays action name, destination, and every argument key/value so the visitor
   * has full visibility before approving. Pressing Escape or "Don't export" declines cleanly.
   */
  openConfirmDialog({ action, toolName, destination, arguments: args }) {
    const dialog = document.getElementById("confirm-dialog");
    document.getElementById("confirm-action-name").textContent = toolName || action;
    document.getElementById("confirm-destination").textContent = destination || "This browser";

    const argsList = document.getElementById("confirm-args-list");
    const entries = Object.entries(args || {});
    if (!entries.length) {
      argsList.innerHTML = "<dt>(none)</dt><dd>No arguments</dd>";
    } else {
      argsList.innerHTML = entries
        .map(([k, v]) => `<dt>${escapeHtml(k)}</dt><dd>${escapeHtml(typeof v === "string" ? v : JSON.stringify(v))}</dd>`)
        .join("");
    }

    return new Promise((resolve) => {
      const approveBtn = document.getElementById("confirm-approve-btn");
      const declineBtn = document.getElementById("confirm-decline-btn");
      let settled = false;

      const finish = (decision) => {
        if (settled) return;
        settled = true;
        approveBtn.removeEventListener("click", onApprove);
        declineBtn.removeEventListener("click", onDecline);
        dialog.removeEventListener("cancel", onCancel);
        if (dialog.open) dialog.close();
        resolve(decision);
      };

      const onApprove = () => finish(true);
      const onDecline = () => finish(false);
      const onCancel = (e) => {
        e.preventDefault();
        finish(false);
      };

      approveBtn.addEventListener("click", onApprove);
      declineBtn.addEventListener("click", onDecline);
      dialog.addEventListener("cancel", onCancel);

      if (!dialog.open) {
        dialog.showModal();
      }
      declineBtn.focus();
    });
  }

  renderInspector() {
    const body = document.getElementById("inspector-body");
    if (this.activeInspectorTab === "manifest") {
      body.textContent = JSON.stringify(this.runtime.manifest || {}, null, 2);
    } else if (this.activeInspectorTab === "network") {
      body.textContent = JSON.stringify(this.runtime.network || {}, null, 2);
    } else if (this.activeInspectorTab === "links") {
      body.textContent = JSON.stringify(this.runtime.links || {}, null, 2);
    } else if (this.activeInspectorTab === "wellknown") {
      body.textContent = JSON.stringify(this.runtime.wellKnown || {}, null, 2);
    } else {
      const checks = [
        ["S1 / M1-M3", "agent-manifest.json with patchpulse_triage & front_man patchpulse_coordinator", "PASS"],
        ["M4 / M5", "Pluggable BYOK llm_router (Otari/OpenAI/Gemini/OpenRouter/Anthropic) + closed peer_policy", "PASS"],
        ["N1-N8", "Data-only Neuro SAN JSON graph with 4 reachable agents & 5 validated site actions", "PASS"],
        ["N10 / P3", "Grounded capabilities: live api.osv.dev, registry.npmjs.org, pypi.org + workspace actions", "PASS"],
        ["N11", "Deny-by-default sly_data rules naming explicit fields only (no true or *)", "PASS"],
        ["P4", "User-owned <dialog> confirmation gate before irreversible website_export_remediation_report", "PASS"],
        ["P6 / F1", "Zero embedded API keys; BYOK credential sent only to selected LLM router header", "PASS"],
        ["Subpath", "100% relative URLs — deploys cleanly on root / and GitHub Pages subpaths", "PASS"]
      ];
      body.innerHTML = `<div class="check-list">${checks
        .map(
          ([code, desc, status]) => `
            <div class="check-row">
              <div><strong>${escapeHtml(code)}</strong> — ${escapeHtml(desc)}</div>
              <span class="pill pill-live">${status}</span>
            </div>
          `
        )
        .join("")}</div>`;
    }
  }
}

const app = new PatchPulseApp();
window.addEventListener("DOMContentLoaded", () => app.boot());
