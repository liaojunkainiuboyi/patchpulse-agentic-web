// Interactive SVG Agent Network Topology Visualizer for PatchPulse's 4-agent Neuro SAN graph.

const AGENT_META = {
  patchpulse_coordinator: {
    label: "patchpulse_coordinator",
    role: "Front Coordinator",
    badge: "FRONT MAN",
    tools: ["website_get_workspace_state", "osv_cve_inspector", "upgrade_path_planner", "remediation_brief_writer"],
    sly: "Allows only workspace_id & ecosystem_hint downstream (deny-by-default)",
    x: 240,
    y: 44
  },
  osv_cve_inspector: {
    label: "osv_cve_inspector",
    role: "CVE Intelligence",
    badge: "LIVE OSV.DEV",
    tools: ["website_query_osv_vulnerabilities"],
    sly: "Receives no private repo secrets; returns triage_digest upstream",
    x: 80,
    y: 158
  },
  upgrade_path_planner: {
    label: "upgrade_path_planner",
    role: "Upgrade & License",
    badge: "NPM / PYPI",
    tools: ["website_inspect_package_registry"],
    sly: "Evaluates semver risk & SPDX licenses; no private keys exposed",
    x: 240,
    y: 178
  },
  remediation_brief_writer: {
    label: "remediation_brief_writer",
    role: "Brief & Sealed Export",
    badge: "CONFIRM GATE",
    tools: ["website_save_remediation_draft", "website_export_remediation_report"],
    sly: "Irreversible export gated by user-owned confirmation dialog",
    x: 400,
    y: 158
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
    const edgeMarkup = EDGES.map((e) => {
      const a = AGENT_META[e.from];
      const b = AGENT_META[e.to];
      const isHot = this.activeEdge === e.id;
      return `
        <g class="topo-edge ${isHot ? "is-active" : ""}" data-edge="${e.id}">
          <line x1="${a.x}" y1="${a.y + 24}" x2="${b.x}" y2="${b.y - 24}" />
        </g>
      `;
    }).join("");

    const nodeMarkup = Object.entries(AGENT_META).map(([id, m]) => {
      const isActive = this.activeAgent === id;
      const isSelected = this.selectedAgent === id;
      const w = id === "patchpulse_coordinator" ? 194 : 144;
      const h = 50;
      const rx = m.x - w / 2;
      const ry = m.y - h / 2;
      return `
        <g class="topo-node ${isActive ? "is-active" : ""} ${isSelected ? "is-selected" : ""}"
           data-agent="${id}" role="button" tabindex="0" aria-label="${m.label} (${m.role})">
          <rect x="${rx}" y="${ry}" width="${w}" height="${h}" rx="10" />
          <text x="${m.x}" y="${m.y - 4}" class="topo-title" text-anchor="middle">${m.label}</text>
          <text x="${m.x}" y="${m.y + 13}" class="topo-sub" text-anchor="middle">${m.role} · ${m.badge}</text>
        </g>
      `;
    }).join("");

    this.svg.innerHTML = `
      <defs>
        <filter id="glow-emerald" x="-30%" y="-30%" width="160%" height="160%">
          <feGaussianBlur stdDeviation="4" result="blur" />
          <feMerge>
            <feMergeNode in="blur" />
            <feMergeNode in="SourceGraphic" />
          </feMerge>
        </filter>
      </defs>
      ${edgeMarkup}
      ${nodeMarkup}
    `;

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
    const statusClass = this.activeAgent === this.selectedAgent ? "pill-live" : "pill-idle";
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
