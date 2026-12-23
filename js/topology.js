// Interactive Architectural SVG Topology Visualizer for PatchPulse's 4-agent Neuro SAN graph.
// 1:1 optical-scale orthogonal elbow connectors, zero blur/glow filters, zero text clipping, max 2px corner radius.

const AGENT_META = {
  patchpulse_coordinator: {
    label: "patchpulse_coordinator",
    role: "Front Coordinator",
    badge: "FRONT MAN",
    tools: ["website_get_workspace_state", "osv_cve_inspector", "upgrade_path_planner", "remediation_brief_writer"],
    sly: "Allows only workspace_id & ecosystem_hint downstream (deny-by-default)",
    x: 460,
    y: 26,
    w: 310,
    h: 44
  },
  osv_cve_inspector: {
    label: "osv_cve_inspector",
    role: "CVE Intelligence",
    badge: "LIVE OSV.DEV",
    tools: ["website_query_osv_vulnerabilities"],
    sly: "Receives no private repo secrets; returns triage_digest upstream",
    x: 150,
    y: 104,
    w: 284,
    h: 46
  },
  upgrade_path_planner: {
    label: "upgrade_path_planner",
    role: "Upgrade & License",
    badge: "NPM / PYPI",
    tools: ["website_inspect_package_registry"],
    sly: "Evaluates semver risk & SPDX licenses; no private keys exposed",
    x: 460,
    y: 104,
    w: 284,
    h: 46
  },
  remediation_brief_writer: {
    label: "remediation_brief_writer",
    role: "Brief & Sealed Export",
    badge: "CONFIRM GATE",
    tools: ["website_save_remediation_draft", "website_export_remediation_report"],
    sly: "Irreversible export gated by user-owned confirmation dialog",
    x: 770,
    y: 104,
    w: 284,
    h: 46
  }
};

const EDGES = [
  { id: "edge-osv", from: "patchpulse_coordinator", to: "osv_cve_inspector" },
  { id: "edge-upgrade", from: "patchpulse_coordinator", to: "upgrade_path_planner" },
  { id: "edge-brief", from: "patchpulse_coordinator", to: "remediation_brief_writer" }
];

export class TopologyView {
  constructor(svgEl, detailEl) {
    this.svg = svgEl;
    this.detailEl = detailEl;
    this.activeAgent = null;
    this.activeEdge = null;
    this.selectedAgent = "patchpulse_coordinator";
    this.render();
    this.renderDetail();
  }

  render() {
    if (!this.svg) return;
    const busY = 64;

    const edgeMarkup = EDGES.map((e) => {
      const a = AGENT_META[e.from];
      const b = AGENT_META[e.to];
      const startY = a.y + a.h / 2;
      const endY = b.y - b.h / 2;
      const isHot = this.activeEdge === e.id;
      const d =
        a.x === b.x
          ? `M ${a.x} ${startY} L ${b.x} ${endY}`
          : `M ${a.x} ${startY} L ${a.x} ${busY} L ${b.x} ${busY} L ${b.x} ${endY}`;
      return `
        <g class="topo-edge ${isHot ? "is-active" : ""}" data-edge="${e.id}">
          <path d="${d}" />
        </g>
      `;
    }).join("");

    const nodeMarkup = Object.entries(AGENT_META).map(([id, m]) => {
      const isActive = this.activeAgent === id;
      const isSelected = this.selectedAgent === id;
      const rx = m.x - m.w / 2;
      const ry = m.y - m.h / 2;
      return `
        <g class="topo-node ${isActive ? "is-active" : ""} ${isSelected ? "is-selected" : ""}"
           data-agent="${id}" role="button" tabindex="0" aria-label="${m.label} (${m.role})">
          <rect class="topo-box" x="${rx}" y="${ry}" width="${m.w}" height="${m.h}" rx="2" />
          <rect class="topo-rail" x="${rx}" y="${ry}" width="3" height="${m.h}" rx="1" />
          <text x="${rx + 12}" y="${ry + 18}" class="topo-title" text-anchor="start">${m.label}</text>
          <text x="${rx + 12}" y="${ry + 35}" class="topo-sub" text-anchor="start">${m.role}</text>
          <text x="${rx + m.w - 10}" y="${ry + 35}" class="topo-badge-text" text-anchor="end">${m.badge}</text>
        </g>
      `;
    }).join("");

    this.svg.innerHTML = `${edgeMarkup}${nodeMarkup}`;

    this.svg.querySelectorAll(".topo-node").forEach((node) => {
      const select = () => {
        this.selectedAgent = node.getAttribute("data-agent");
        this.render();
        this.renderDetail();
      };
      node.addEventListener("click", select);
      node.addEventListener("keydown", (e) => {
        if (e.key === "Enter" || e.key === " ") {
          e.preventDefault();
          select();
        }
      });
    });
  }

  setActive(agentName, edgeTarget = null) {
    this.activeAgent = agentName;
    if (agentName) this.selectedAgent = agentName;
    if (edgeTarget) {
      const found = EDGES.find((e) => e.to === edgeTarget);
      this.activeEdge = found ? found.id : null;
    } else if (!agentName) {
      this.activeEdge = null;
    }
    this.render();
    this.renderDetail();
  }

  renderDetail() {
    if (!this.detailEl) return;
    const meta = AGENT_META[this.selectedAgent];
    if (!meta) return;
    const statusText = this.activeAgent === this.selectedAgent ? "EXECUTING" : "READY";
    const statusClass = this.activeAgent === this.selectedAgent ? "pill-low" : "pill-idle";
    this.detailEl.innerHTML = `
      <div class="topo-detail-head">
        <strong>${meta.label}</strong>
        <span class="pill ${statusClass}">${statusText}</span>
      </div>
      <div class="topo-detail-meta">
        <span><strong>Tools:</strong> ${meta.tools.map((t) => `<code>${t}</code>`).join(", ")}</span>
        <span><strong>sly_data:</strong> ${meta.sly}</span>
      </div>
    `;
  }
}
