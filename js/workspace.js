// Browser-local dependency workspace, manifest parser, presets, sly_data vault, and SHA-256 attestation.

export const PRESET_PACKS = [
  {
    id: "lodash-cve",
    label: "lodash@4.17.20 (npm)",
    badge: "HIGH",
    ecosystem: "npm",
    description: "Classic prototype pollution & command injection advisories with clean patch upgrade to 4.17.21.",
    packages: [
      { name: "lodash", version: "4.17.20", ecosystem: "npm" }
    ]
  },
  {
    id: "axios-ssrf",
    label: "axios@0.21.1 (npm)",
    badge: "HIGH",
    ecosystem: "npm",
    description: "SSRF, ReDoS & CSRF advisories requiring major-version upgrade evaluation.",
    packages: [
      { name: "axios", version: "0.21.1", ecosystem: "npm" }
    ]
  },
  {
    id: "django-32",
    label: "django@3.2.0 (PyPI)",
    badge: "CRITICAL",
    ecosystem: "PyPI",
    description: "SQL injection, XSS & DoS advisories across Django 3.2 LTS requiring major LTS migration.",
    packages: [
      { name: "django", version: "3.2.0", ecosystem: "PyPI" }
    ]
  },
  {
    id: "node-stack",
    label: "Node.js App Stack (3 pkgs)",
    badge: "MULTI",
    ecosystem: "npm",
    description: "Realistic vulnerable package.json subset: lodash@4.17.20, axios@0.21.1, minimist@1.2.5.",
    packages: [
      { name: "lodash", version: "4.17.20", ecosystem: "npm" },
      { name: "axios", version: "0.21.1", ecosystem: "npm" },
      { name: "minimist", version: "1.2.5", ecosystem: "npm" }
    ]
  },
  {
    id: "python-stack",
    label: "Python Web Stack (2 pkgs)",
    badge: "MULTI",
    ecosystem: "PyPI",
    description: "Vulnerable requirements.txt subset: django@3.2.0, requests@2.25.1.",
    packages: [
      { name: "django", version: "3.2.0", ecosystem: "PyPI" },
      { name: "requests", version: "2.25.1", ecosystem: "PyPI" }
    ]
  }
];

export const SAMPLE_PACKAGE_JSON = JSON.stringify(
  {
    name: "acme-billing-service",
    version: "1.4.2",
    private: true,
    dependencies: {
      lodash: "4.17.20",
      axios: "0.21.1",
      minimist: "1.2.5"
    }
  },
  null,
  2
);

export const SAMPLE_REQUIREMENTS_TXT = [
  "# Production Python API dependencies",
  "django==3.2.0",
  "requests==2.25.1"
].join("\n");

const ALLOWED_ECOSYSTEMS = new Set(["npm", "PyPI", "crates.io", "Go"]);

export function normalizeEcosystem(raw) {
  if (!raw || typeof raw !== "string") return "npm";
  const lower = raw.trim().toLowerCase();
  if (lower === "npm" || lower === "node" || lower === "javascript" || lower === "js") return "npm";
  if (lower === "pypi" || lower === "python" || lower === "pip" || lower === "py") return "PyPI";
  if (lower === "crates.io" || lower === "cargo" || lower === "rust" || lower === "crates") return "crates.io";
  if (lower === "go" || lower === "golang" || lower === "gomod") return "Go";
  return ALLOWED_ECOSYSTEMS.has(raw.trim()) ? raw.trim() : "npm";
}

export function cleanVersion(raw) {
  if (typeof raw !== "string") return "";
  return raw.trim().replace(/^[~^>=<v\s]+/, "").split(/\s+/)[0].replace(/[,;]$/, "");
}

/**
 * Parse pasted package.json, requirements.txt, Cargo.toml, go.mod, or pkg@version lines.
 */
export function parseDependencyInput(text, defaultEcosystem = "npm") {
  const trimmed = String(text || "").trim();
  if (!trimmed) return [];

  // 1. Try package.json
  if (trimmed.startsWith("{")) {
    try {
      const parsed = JSON.parse(trimmed);
      const out = [];
      const sections = [parsed.dependencies, parsed.devDependencies, parsed.peerDependencies];
      for (const sec of sections) {
        if (sec && typeof sec === "object" && !Array.isArray(sec)) {
          for (const [name, ver] of Object.entries(sec)) {
            const cleaned = cleanVersion(String(ver));
            if (name && cleaned) {
              out.push({ name: name.trim(), version: cleaned, ecosystem: "npm" });
            }
          }
        }
      }
      if (out.length) return dedupePackages(out);
    } catch {
      // Fall through to line parsing.
    }
  }

  // 2. Try Cargo.toml [dependencies]
  if (/\[dependencies\]/i.test(trimmed)) {
    const out = [];
    let inDeps = false;
    for (const rawLine of trimmed.split(/\r?\n/)) {
      const line = rawLine.trim();
      if (!line || line.startsWith("#")) continue;
      if (line.startsWith("[")) {
        inDeps = /^\[(dev-)?dependencies\]$/i.test(line);
        continue;
      }
      if (!inDeps) continue;
      const simple = /^([A-Za-z0-9_.-]+)\s*=\s*"([^"]+)"/.exec(line);
      if (simple) {
        out.push({ name: simple[1], version: cleanVersion(simple[2]), ecosystem: "crates.io" });
        continue;
      }
      const inline = /^([A-Za-z0-9_.-]+)\s*=\s*\{[^}]*version\s*=\s*"([^"]+)"/.exec(line);
      if (inline) {
        out.push({ name: inline[1], version: cleanVersion(inline[2]), ecosystem: "crates.io" });
      }
    }
    if (out.length) return dedupePackages(out);
  }

  // 3. Try go.mod
  if (/^module\s+/m.test(trimmed) || /\brequire\s*\(/m.test(trimmed)) {
    const out = [];
    for (const rawLine of trimmed.split(/\r?\n/)) {
      const line = rawLine.replace(/\/\/.*$/, "").trim();
      const m = /^(?:require\s+)?([a-zA-Z0-9._-]+\/[a-zA-Z0-9._/-]+)\s+v?([0-9]+\.[0-9]+\.[0-9]+[^\s]*)$/.exec(line);
      if (m) {
        out.push({ name: m[1], version: cleanVersion(m[2]), ecosystem: "Go" });
      }
    }
    if (out.length) return dedupePackages(out);
  }

  // 4. Line-by-line: requirements.txt (pkg==1.2.3) or pkg@1.2.3 or "npm:pkg@1.2.3"
  const out = [];
  const ecoDefault = normalizeEcosystem(defaultEcosystem);
  for (const rawLine of trimmed.split(/\r?\n/)) {
    const line = rawLine.replace(/#.*$/, "").trim();
    if (!line) continue;

    // Optional explicit prefix like "PyPI:django@3.2.0"
    let eco = ecoDefault;
    let body = line;
    const prefixMatch = /^(npm|pypi|python|cargo|crates\.io|go)\s*:\s*(.+)$/i.exec(line);
    if (prefixMatch) {
      eco = normalizeEcosystem(prefixMatch[1]);
      body = prefixMatch[2].trim();
    }

    // requirements.txt format: django==3.2.0 or requests>=2.25.1
    const pyMatch = /^([A-Za-z0-9_.-]+)(?:\[[^\]]+\])?\s*(?:===|==|>=|~=)\s*([0-9][A-Za-z0-9._+-]*)$/.exec(body);
    if (pyMatch) {
      out.push({ name: pyMatch[1], version: cleanVersion(pyMatch[2]), ecosystem: prefixMatch ? eco : "PyPI" });
      continue;
    }

    // npm / scoped pkg@version: @scope/pkg@1.2.3 or lodash@4.17.20
    const atIndex = body.lastIndexOf("@");
    if (atIndex > 0) {
      const pkg = body.slice(0, atIndex).trim();
      const ver = cleanVersion(body.slice(atIndex + 1));
      if (pkg && ver && !/\s/.test(pkg)) {
        out.push({ name: pkg, version: ver, ecosystem: eco });
      }
    }
  }
  return dedupePackages(out);
}

/**
 * Extract inline package@version mentions from a free-text prompt.
 */
export function extractPackagesFromText(text) {
  const found = [];
  const str = String(text || "");
  const ecoHint = /\b(pypi|python|pip|django|flask|requests|urllib3|jinja2|pillow)\b/i.test(str)
    ? "PyPI"
    : /\b(cargo|rust|crates\.io)\b/i.test(str)
      ? "crates.io"
      : /\b(go\.mod|golang)\b/i.test(str)
        ? "Go"
        : "npm";

  const regex = /(?:@?[a-zA-Z0-9_.-]+(?:\/[a-zA-Z0-9_.-]+)?)@(?:v?[0-9]+\.[0-9]+(?:\.[0-9]+)?(?:[-+][a-zA-Z0-9._-]+)?)/g;
  let match;
  while ((match = regex.exec(str)) !== null) {
    const token = match[0];
    const at = token.lastIndexOf("@");
    const name = token.slice(0, at);
    const version = cleanVersion(token.slice(at + 1));
    if (name && version) {
      const pyKnown = /^(django|flask|requests|urllib3|jinja2|pillow|cryptography|werkzeug|pyyaml|aiohttp)$/i.test(name);
      found.push({
        name,
        version,
        ecosystem: pyKnown ? "PyPI" : ecoHint
      });
    }
  }

  // Also check requirements.txt style pkg==ver inside chat
  const eqRegex = /\b([a-zA-Z0-9_.-]+)==([0-9]+\.[0-9]+(?:\.[0-9]+)?)\b/g;
  while ((match = eqRegex.exec(str)) !== null) {
    found.push({ name: match[1], version: cleanVersion(match[2]), ecosystem: "PyPI" });
  }

  return dedupePackages(found);
}

function dedupePackages(list) {
  const seen = new Set();
  const res = [];
  for (const item of list) {
    const key = `${item.ecosystem}::${item.name}@${item.version}`;
    if (!seen.has(key)) {
      seen.add(key);
      res.push(item);
    }
  }
  return res;
}

export async function sha256Hex(text) {
  const bytes = new TextEncoder().encode(String(text));
  if (typeof crypto !== "undefined" && crypto.subtle) {
    const buf = await crypto.subtle.digest("SHA-256", bytes);
    return Array.from(new Uint8Array(buf))
      .map((b) => b.toString(16).padStart(2, "0"))
      .join("");
  }
  // Pure JS fallback hash if crypto.subtle is unavailable on non-secure non-localhost origins
  let h = 2166136261;
  for (let i = 0; i < bytes.length; i += 1) {
    h ^= bytes[i];
    h = Math.imul(h, 16777619);
  }
  return `fallback-${(h >>> 0).toString(16).padStart(8, "0")}`;
}

/**
 * Workspace state singleton shared by the dashboard UI and site-actions.js.
 */
class WorkspaceStore {
  constructor() {
    this.workspaceId = `pp-${Math.random().toString(36).slice(2, 8)}`;
    this.packages = PRESET_PACKS[3].packages.map((p) => ({ ...p }));
    this.findings = new Map(); // key -> osv result
    this.registryInfo = new Map(); // key -> registry upgrade result
    this.remediationDraft = null;
    this.exportedReceipts = [];
    // Private browser-local sly_data vault (deny-by-default across boundaries)
    this.slyData = {
      workspace_id: this.workspaceId,
      ecosystem_hint: "npm",
      internal_repo_codename: "private-monorepo-alpha (sealed in browser sly_data)",
      owner_team_email: "secops-internal@local.invalid (sealed in browser sly_data)"
    };
    this.listeners = new Set();
  }

  subscribe(fn) {
    this.listeners.add(fn);
    return () => this.listeners.delete(fn);
  }

  notify() {
    for (const fn of this.listeners) {
      try {
        fn(this);
      } catch (err) {
        console.error("Workspace listener error:", err);
      }
    }
  }

  pkgKey(pkg) {
    return `${normalizeEcosystem(pkg.ecosystem)}::${pkg.name}@${pkg.version}`;
  }

  setPackages(list) {
    this.packages = dedupePackages(
      list.map((p) => ({
        name: String(p.name).trim(),
        version: cleanVersion(String(p.version)),
        ecosystem: normalizeEcosystem(p.ecosystem)
      }))
    );
    if (this.packages.length) {
      this.slyData.ecosystem_hint = this.packages[0].ecosystem;
    }
    this.notify();
  }

  addPackages(list) {
    this.setPackages([...this.packages, ...list]);
  }

  recordOsvResult(result) {
    if (!result || !result.packageName) return;
    const key = `${normalizeEcosystem(result.ecosystem)}::${result.packageName}@${result.version}`;
    this.findings.set(key, result);
    // Ensure package is tracked in workspace list
    const exists = this.packages.some(
      (p) => this.pkgKey(p) === key
    );
    if (!exists) {
      this.packages.push({
        name: result.packageName,
        version: result.version,
        ecosystem: normalizeEcosystem(result.ecosystem)
      });
    }
    this.notify();
  }

  recordRegistryResult(result) {
    if (!result || !result.packageName) return;
    const key = `${normalizeEcosystem(result.ecosystem)}::${result.packageName}@${result.currentVersion || ""}`;
    this.registryInfo.set(key, result);
    this.notify();
  }

  saveDraft(draft) {
    this.remediationDraft = {
      title: String(draft.title || "PatchPulse Remediation Brief"),
      ecosystem: normalizeEcosystem(draft.ecosystem || this.slyData.ecosystem_hint),
      summary: String(draft.summary || ""),
      markdown: String(draft.markdown || ""),
      upgrades: Array.isArray(draft.upgrades) ? draft.upgrades : [],
      checklist: Array.isArray(draft.checklist) ? draft.checklist : [],
      updatedAt: new Date().toISOString()
    };
    this.notify();
    return this.remediationDraft;
  }

  async sealAndExport({ title, format = "markdown", notes = "", includeSbom = true }) {
    const draft = this.remediationDraft || this.buildDefaultDraft(title);
    const fmt = String(format || "markdown").toLowerCase() === "json" ? "json" : "markdown";
    const exportedAt = new Date().toISOString();
    const payloadObj = {
      schema: "patchpulse.remediation-report/v1",
      workspaceId: this.workspaceId,
      title: title || draft.title,
      exportedAt,
      notes,
      includeSbom: Boolean(includeSbom),
      packages: this.packages,
      findings: Array.from(this.findings.values()),
      registryAssessments: Array.from(this.registryInfo.values()),
      remediationBrief: draft
    };

    const content =
      fmt === "json"
        ? JSON.stringify(payloadObj, null, 2)
        : [
            `# ${payloadObj.title}`,
            "",
            `- **Generated:** ${exportedAt}`,
            `- **Workspace:** \`${this.workspaceId}\``,
            `- **Packages Audited:** ${this.packages.length}`,
            notes ? `- **Reviewer Notes:** ${notes}` : null,
            "",
            draft.markdown || "_No remediation narrative generated yet._",
            "",
            "---",
            "_Sealed locally in browser by PatchPulse Open Agentic Vulnerability Triage Network._"
          ]
            .filter((line) => line !== null)
            .join("\n");

    const sha256 = await sha256Hex(content);
    const receipt = {
      id: `rcpt-${sha256.slice(0, 12)}`,
      title: payloadObj.title,
      format: fmt,
      sha256,
      exportedAt,
      bytes: new TextEncoder().encode(content).length,
      filename: `patchpulse-remediation-${sha256.slice(0, 8)}.${fmt === "json" ? "json" : "md"}`
    };
    this.exportedReceipts.unshift(receipt);
    this.notify();
    return { receipt, content };
  }

  buildDefaultDraft(title) {
    const rows = this.packages.map((pkg) => {
      const k = this.pkgKey(pkg);
      const osv = this.findings.get(k);
      const reg = this.registryInfo.get(k);
      const cveCount = osv ? osv.vulnerabilityCount : 0;
      const sev = osv ? osv.highestSeverity : "UNSCANNED";
      const rec = reg ? reg.recommendedVersion : "TBD";
      const risk = reg ? reg.breakingRisk : "UNKNOWN";
      const lic = reg ? reg.license : "UNKNOWN";
      return `| \`${pkg.name}@${pkg.version}\` | ${pkg.ecosystem} | ${cveCount} | **${sev}** | \`${rec}\` | ${risk} | ${lic} |`;
    });
    const md = [
      "## Severity & Upgrade Matrix",
      "",
      "| Package | Ecosystem | CVEs | Highest Severity | Recommended Safe Version | Breaking Risk | License |",
      "| --- | --- | ---: | --- | --- | --- | --- |",
      ...rows,
      "",
      "## PR Verification Checklist",
      "- [ ] Lockfile regenerated (`package-lock.json` / `poetry.lock` / `Cargo.lock`)",
      "- [ ] Unit & integration tests pass after dependency bump",
      "- [ ] Re-run OSV.dev triage to verify zero remaining CRITICAL/HIGH advisories"
    ].join("\n");
    return {
      title: title || "PatchPulse Vulnerability Remediation Brief",
      ecosystem: this.slyData.ecosystem_hint,
      summary: `Audited ${this.packages.length} workspace dependencies.`,
      markdown: md,
      upgrades: [],
      checklist: []
    };
  }

  /**
   * Public workspace snapshot safe to return to LLM agents (excludes private sly_data secrets).
   */
  readPublicState() {
    const severityCounts = { CRITICAL: 0, HIGH: 0, MODERATE: 0, LOW: 0 };
    let totalVulns = 0;
    const findingSummaries = [];
    for (const f of this.findings.values()) {
      totalVulns += f.vulnerabilityCount || 0;
      for (const v of f.vulnerabilities || []) {
        if (severityCounts[v.severity] !== undefined) {
          severityCounts[v.severity] += 1;
        }
      }
      findingSummaries.push({
        packageName: f.packageName,
        version: f.version,
        ecosystem: f.ecosystem,
        vulnerabilityCount: f.vulnerabilityCount,
        highestSeverity: f.highestSeverity,
        minFixedVersion: f.minFixedVersion,
        source: f.source
      });
    }
    const registrySummaries = [];
    for (const r of this.registryInfo.values()) {
      registrySummaries.push({
        packageName: r.packageName,
        ecosystem: r.ecosystem,
        currentVersion: r.currentVersion,
        latestVersion: r.latestVersion,
        recommendedVersion: r.recommendedVersion,
        breakingRisk: r.breakingRisk,
        license: r.license,
        licenseRisk: r.licenseRisk
      });
    }
    return {
      ok: true,
      workspaceId: this.workspaceId,
      packages: this.packages.map((p) => ({ ...p })),
      auditedCount: this.findings.size,
      totalVulnerabilities: totalVulns,
      severityCounts,
      findingSummaries,
      registrySummaries,
      hasRemediationDraft: Boolean(this.remediationDraft),
      remediationDraftTitle: this.remediationDraft ? this.remediationDraft.title : null,
      exportedReceiptCount: this.exportedReceipts.length,
      privateContextBoundary: "Internal repo codename and team email remain sealed in browser-local sly_data (deny-by-default)."
    };
  }
}

export const workspace = new WorkspaceStore();
