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

export const MAX_LOCKFILE_PACKAGES = 25;

const KNOWN_SPDX_IDS = new Set([
  "MIT",
  "ISC",
  "Apache-2.0",
  "BSD-2-Clause",
  "BSD-3-Clause",
  "0BSD",
  "Unlicense",
  "CC0-1.0",
  "Zlib",
  "MPL-2.0",
  "LGPL-2.1-only",
  "LGPL-2.1-or-later",
  "LGPL-3.0-only",
  "LGPL-3.0-or-later",
  "GPL-2.0-only",
  "GPL-2.0-or-later",
  "GPL-3.0-only",
  "GPL-3.0-or-later",
  "AGPL-3.0-only",
  "AGPL-3.0-or-later",
  "EPL-2.0",
  "Python-2.0"
]);

function generateUuidV4() {
  if (typeof crypto !== "undefined" && typeof crypto.randomUUID === "function") {
    return crypto.randomUUID();
  }
  return "xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx".replace(/[xy]/g, (c) => {
    const r = (Math.random() * 16) | 0;
    const v = c === "x" ? r : (r & 0x3) | 0x8;
    return v.toString(16);
  });
}

function toCycloneDxSeverity(sev) {
  const up = String(sev || "").toUpperCase();
  if (up === "CRITICAL") return "critical";
  if (up === "HIGH") return "high";
  if (up === "MODERATE" || up === "MEDIUM") return "medium";
  if (up === "LOW") return "low";
  if (up === "NONE" || up === "CLEAN") return "none";
  return "unknown";
}

export function buildPackageUrl(pkg) {
  const eco = normalizeEcosystem(pkg?.ecosystem);
  const name = String(pkg?.name || "").trim();
  const ver = cleanVersion(String(pkg?.version || ""));
  if (eco === "npm") {
    if (name.startsWith("@") && name.includes("/")) {
      const [scope, sub] = name.split("/");
      return `pkg:npm/${encodeURIComponent(scope)}/${encodeURIComponent(sub)}@${encodeURIComponent(ver)}`;
    }
    return `pkg:npm/${encodeURIComponent(name)}@${encodeURIComponent(ver)}`;
  }
  if (eco === "PyPI") {
    const norm = name.toLowerCase().replace(/[_.]+/g, "-");
    return `pkg:pypi/${encodeURIComponent(norm)}@${encodeURIComponent(ver)}`;
  }
  if (eco === "crates.io") {
    return `pkg:cargo/${encodeURIComponent(name)}@${encodeURIComponent(ver)}`;
  }
  if (eco === "Go") {
    const goVer = ver ? `v${ver.replace(/^v/, "")}` : "v0.0.0";
    return `pkg:golang/${name}@${goVer}`;
  }
  return `pkg:generic/${encodeURIComponent(name)}@${encodeURIComponent(ver)}`;
}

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

function isObjectRecord(val) {
  return Boolean(val) && typeof val === "object" && !Array.isArray(val);
}

function resolveNpmLockNameAndVersion(fallbackName, rawVersion) {
  const verStr = String(rawVersion || "").trim();
  if (!verStr) return null;
  if (verStr.startsWith("npm:")) {
    const spec = verStr.slice(4).trim();
    const atIdx = spec.lastIndexOf("@");
    if (atIdx > 0) {
      const aliasedName = spec.slice(0, atIdx).trim();
      const aliasedVer = cleanVersion(spec.slice(atIdx + 1));
      if (aliasedName && aliasedVer && /^[0-9]/.test(aliasedVer)) {
        return { name: aliasedName, version: aliasedVer };
      }
    }
    return null;
  }
  if (/^(?:file|link|git(?:\+https?|\+ssh)?|https?|github|bitbucket|gitlab|workspace):/i.test(verStr)) {
    return null;
  }
  const cleaned = cleanVersion(verStr);
  if (!fallbackName || !cleaned || !/^[0-9]/.test(cleaned)) return null;
  return { name: fallbackName.trim(), version: cleaned };
}

/**
 * Parse Pipfile.lock JSON (default + develop + custom Pipenv category groups), capped at top 25 packages.
 */
function parsePipfileLockObject(parsed) {
  if (!isObjectRecord(parsed)) return [];
  const hasMeta = isObjectRecord(parsed._meta);
  const looksLikePipfileSection = (sec) =>
    isObjectRecord(sec) &&
    Object.values(sec).some((v) => isObjectRecord(v) && (typeof v.version === "string" || Array.isArray(v.hashes)));

  if (!hasMeta && !looksLikePipfileSection(parsed.default) && !looksLikePipfileSection(parsed.develop)) {
    return [];
  }
  if (
    hasMeta &&
    !parsed._meta["pipfile-spec"] &&
    !parsed._meta.requires &&
    !parsed._meta.sources &&
    !looksLikePipfileSection(parsed.default) &&
    !looksLikePipfileSection(parsed.develop)
  ) {
    return [];
  }

  const orderedSections = [];
  if (isObjectRecord(parsed.default)) orderedSections.push(parsed.default);
  if (isObjectRecord(parsed.develop)) orderedSections.push(parsed.develop);
  if (hasMeta) {
    for (const [secKey, secVal] of Object.entries(parsed)) {
      if (secKey !== "_meta" && secKey !== "default" && secKey !== "develop" && isObjectRecord(secVal)) {
        orderedSections.push(secVal);
      }
    }
  }

  const out = [];
  for (const sec of orderedSections) {
    for (const [rawName, info] of Object.entries(sec)) {
      if (!isObjectRecord(info) || typeof info.version !== "string") continue;
      const cleaned = cleanVersion(info.version);
      if (rawName && cleaned && /^[0-9]/.test(cleaned)) {
        out.push({ name: rawName.trim(), version: cleaned, ecosystem: "PyPI" });
      }
    }
  }
  return dedupePackages(out).slice(0, MAX_LOCKFILE_PACKAGES);
}

/**
 * Parse npm package-lock.json / npm-shrinkwrap.json (v1/v2/v3 packages & dependencies maps),
 * prioritizing direct dependencies before shallow and nested transitive dependencies, capped at top 25.
 */
function parseNpmPackageLockObject(parsed) {
  if (!isObjectRecord(parsed)) return [];
  const hasPackagesMap =
    isObjectRecord(parsed.packages) &&
    Object.entries(parsed.packages).some(
      ([k, v]) => isObjectRecord(v) && (k === "" || k.includes("node_modules/") || typeof v.version === "string")
    );
  const hasDepsLockMap =
    isObjectRecord(parsed.dependencies) &&
    Object.values(parsed.dependencies).some(
      (v) => isObjectRecord(v) && (typeof v.version === "string" || isObjectRecord(v.dependencies))
    );
  const isLockfile = typeof parsed.lockfileVersion === "number" || hasPackagesMap || hasDepsLockMap;
  if (!isLockfile) return [];

  const directNames = new Set();
  if (isObjectRecord(parsed.packages) && isObjectRecord(parsed.packages[""])) {
    const rootPkg = parsed.packages[""];
    for (const sec of [
      rootPkg.dependencies,
      rootPkg.devDependencies,
      rootPkg.peerDependencies,
      rootPkg.optionalDependencies
    ]) {
      if (isObjectRecord(sec)) {
        for (const depName of Object.keys(sec)) {
          if (depName.trim()) directNames.add(depName.trim());
        }
      }
    }
  }

  const directBucket = [];
  const shallowTransitiveBucket = [];
  const deepTransitiveBucket = [];

  // 1. npm lockfile v2 / v3 flat "packages" map ("node_modules/pkg", "node_modules/a/node_modules/b")
  if (isObjectRecord(parsed.packages)) {
    for (const [pkgPath, meta] of Object.entries(parsed.packages)) {
      if (pkgPath === "" || !isObjectRecord(meta) || meta.link === true) continue;
      const normPath = pkgPath.replace(/\\/g, "/").replace(/\/+$/, "");
      let candidateName = "";
      let nodeModulesDepth = 0;

      if (normPath.includes("node_modules/")) {
        nodeModulesDepth = normPath.split("node_modules/").length - 1;
        const pathPkgName = normPath.slice(normPath.lastIndexOf("node_modules/") + "node_modules/".length);
        candidateName = typeof meta.name === "string" && meta.name.trim() ? meta.name.trim() : pathPkgName;
      } else if (!normPath.includes("/") || /^@[^/]+\/[^/]+$/.test(normPath)) {
        nodeModulesDepth = 1;
        candidateName = typeof meta.name === "string" && meta.name.trim() ? meta.name.trim() : normPath;
      } else {
        // Local monorepo workspace package path (e.g. "packages/web") rather than external npm dependency
        continue;
      }

      const resolved = resolveNpmLockNameAndVersion(candidateName, meta.version);
      if (!resolved) continue;

      const entry = { name: resolved.name, version: resolved.version, ecosystem: "npm" };
      if (nodeModulesDepth === 1 && directNames.has(resolved.name)) {
        directBucket.push(entry);
      } else if (nodeModulesDepth <= 1) {
        shallowTransitiveBucket.push(entry);
      } else {
        deepTransitiveBucket.push(entry);
      }
    }
  }

  // 2. npm lockfile v1 / v2 recursive "dependencies" tree (breadth-first)
  if (hasDepsLockMap) {
    const queue = Object.entries(parsed.dependencies).map(([depName, meta]) => ({
      depName,
      meta,
      depth: 0
    }));
    while (queue.length > 0) {
      const { depName, meta, depth } = queue.shift();
      if (!isObjectRecord(meta)) continue;
      const resolved = resolveNpmLockNameAndVersion(depName, meta.version);
      if (resolved) {
        const entry = { name: resolved.name, version: resolved.version, ecosystem: "npm" };
        if (depth === 0 && (directNames.size === 0 || directNames.has(resolved.name))) {
          directBucket.push(entry);
        } else if (depth === 0) {
          shallowTransitiveBucket.push(entry);
        } else {
          deepTransitiveBucket.push(entry);
        }
      }
      if (isObjectRecord(meta.dependencies)) {
        for (const [childName, childMeta] of Object.entries(meta.dependencies)) {
          queue.push({ depName: childName, meta: childMeta, depth: depth + 1 });
        }
      }
    }
  }

  return dedupePackages([...directBucket, ...shallowTransitiveBucket, ...deepTransitiveBucket]).slice(
    0,
    MAX_LOCKFILE_PACKAGES
  );
}

/**
 * Parse poetry.lock (or Cargo.lock) [[package]] blocks, prioritizing main/runtime packages, capped at top 25.
 */
function parsePoetryOrTomlPackageLock(trimmed) {
  if (!/^\[\[package\]\]\s*$/m.test(trimmed)) return [];

  const isCargoLock =
    /registry\+https:\/\/github\.com\/rust-lang\/crates\.io-index/i.test(trimmed) &&
    !/\bpython-versions\b|\bcontent-hash\b|\[package\.dependencies\]|@generated by Poetry/i.test(trimmed);
  const ecosystem = isCargoLock ? "crates.io" : "PyPI";

  const mainPkgs = [];
  const devPkgs = [];
  let current = null;
  let inPackageFields = false;

  const flushCurrent = () => {
    if (!current || !current.name || !current.version || !/^[0-9]/.test(current.version)) return;
    const pkg = { name: current.name, version: current.version, ecosystem };
    if (current.isDev) {
      devPkgs.push(pkg);
    } else {
      mainPkgs.push(pkg);
    }
  };

  for (const rawLine of trimmed.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith("#")) continue;

    if (line === "[[package]]") {
      flushCurrent();
      current = { name: "", version: "", isDev: false };
      inPackageFields = true;
      continue;
    }

    if (line.startsWith("[")) {
      // Sub-table such as [package.dependencies], [package.extras], [package.source], or [metadata]
      inPackageFields = false;
      continue;
    }

    if (!inPackageFields || !current) continue;

    const kvMatch = /^([A-Za-z0-9_-]+)\s*=\s*(.+)$/.exec(line);
    if (!kvMatch) continue;
    const key = kvMatch[1].toLowerCase();
    const rawVal = kvMatch[2].trim();

    if (key === "name") {
      const m = /^["']([^"']+)["']/.exec(rawVal);
      if (m) current.name = m[1].trim();
    } else if (key === "version") {
      const m = /^["']([^"']+)["']/.exec(rawVal);
      if (m) current.version = cleanVersion(m[1]);
    } else if (key === "category") {
      const m = /^["']([^"']+)["']/.exec(rawVal);
      if (m && m[1].trim().toLowerCase() === "dev") {
        current.isDev = true;
      }
    } else if (key === "groups" && rawVal.startsWith("[")) {
      const hasMain = /["']main["']/i.test(rawVal);
      const hasDev = /["'](?:dev|test|docs|lint)["']/i.test(rawVal);
      if (!hasMain && hasDev) {
        current.isDev = true;
      }
    }
  }
  flushCurrent();

  return dedupePackages([...mainPkgs, ...devPkgs]).slice(0, MAX_LOCKFILE_PACKAGES);
}

/**
 * Parse pasted package.json, package-lock.json (v1/v2/v3, capped at top 25), Pipfile.lock, poetry.lock,
 * requirements.txt, Cargo.toml, go.mod, or pkg@version lines.
 */
export function parseDependencyInput(text, defaultEcosystem = "npm") {
  const trimmed = String(text || "").trim();
  if (!trimmed) return [];

  // 1. Try JSON manifests & lockfiles: Pipfile.lock, package-lock.json (v1/v2/v3), or package.json
  if (trimmed.startsWith("{")) {
    try {
      const parsed = JSON.parse(trimmed);

      const pipfileLockPkgs = parsePipfileLockObject(parsed);
      if (pipfileLockPkgs.length) return pipfileLockPkgs;

      const npmLockPkgs = parseNpmPackageLockObject(parsed);
      if (npmLockPkgs.length) return npmLockPkgs;

      const out = [];
      const sections = [
        parsed.dependencies,
        parsed.devDependencies,
        parsed.peerDependencies,
        parsed.optionalDependencies
      ];
      for (const sec of sections) {
        if (isObjectRecord(sec)) {
          for (const [name, ver] of Object.entries(sec)) {
            if (typeof ver !== "string") continue;
            const cleaned = cleanVersion(ver);
            if (name && cleaned) {
              out.push({ name: name.trim(), version: cleaned, ecosystem: "npm" });
            }
          }
        }
      }
      if (out.length) return dedupePackages(out);
    } catch {
      // Fall through to TOML / line parsing.
    }
  }

  // 2. Try poetry.lock (or Cargo.lock) [[package]] blocks
  const poetryLockPkgs = parsePoetryOrTomlPackageLock(trimmed);
  if (poetryLockPkgs.length) return poetryLockPkgs;

  // 3. Try Cargo.toml [dependencies]
  if (/^\[(?:dev-)?dependencies\]\s*$/im.test(trimmed)) {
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

  // 4. Try go.mod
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

  // 5. Line-by-line: requirements.txt (pkg==1.2.3) or pkg@1.2.3 or "npm:pkg@1.2.3"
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
   * Compute live Severity Distribution & Blast-Radius metrics scoped strictly to currently loaded workspace packages.
   */
  computeBlastRadiusMetrics() {
    const totalPackages = this.packages.length;
    let auditedPackages = 0;
    let impactedPackages = 0;
    let cleanPackages = 0;
    let pendingPackages = 0;
    let totalAdvisories = 0;
    let majorUpgrades = 0;
    let minorPatchUpgrades = 0;
    let copyleftPackages = 0;
    const uniqueAdvisoryIds = new Set();
    const severityCounts = { CRITICAL: 0, HIGH: 0, MODERATE: 0, LOW: 0 };

    for (const pkg of this.packages) {
      const key = this.pkgKey(pkg);
      const osv = this.findings.get(key);
      const reg = this.registryInfo.get(key);

      if (!osv) {
        pendingPackages += 1;
      } else {
        auditedPackages += 1;
        const vCount = Number(osv.vulnerabilityCount) || 0;
        totalAdvisories += vCount;
        if (vCount > 0) {
          impactedPackages += 1;
        } else {
          cleanPackages += 1;
        }
        for (const v of osv.vulnerabilities || []) {
          if (v?.id) uniqueAdvisoryIds.add(v.id);
          const sev = v.severity === "MEDIUM" ? "MODERATE" : v.severity;
          if (severityCounts[sev] !== undefined) {
            severityCounts[sev] += 1;
          }
        }
      }

      if (reg) {
        if (reg.breakingRisk === "MAJOR") {
          majorUpgrades += 1;
        } else if (reg.breakingRisk === "MINOR" || reg.breakingRisk === "PATCH") {
          minorPatchUpgrades += 1;
        }
        if (
          reg.licenseRisk === "HIGH_COPYLEFT" ||
          reg.licenseRisk === "STRONG_COPYLEFT" ||
          reg.licenseRisk === "WEAK_COPYLEFT"
        ) {
          copyleftPackages += 1;
        }
      }
    }

    const blastRadiusPct = totalPackages > 0 ? Math.round((impactedPackages / totalPackages) * 100) : 0;
    const riskScore =
      auditedPackages === 0
        ? 0
        : Math.min(
            100,
            severityCounts.CRITICAL * 34 +
              severityCounts.HIGH * 18 +
              severityCounts.MODERATE * 9 +
              severityCounts.LOW * 4 +
              majorUpgrades * 8 +
              copyleftPackages * 10
          );

    let tier = { label: "ZERO KNOWN CVES", pillClass: "pill-clean" };
    if (totalPackages === 0) {
      tier = { label: "EMPTY WORKSPACE", pillClass: "pill-idle" };
    } else if (auditedPackages === 0) {
      tier = { label: "AWAITING TRIAGE", pillClass: "pill-idle" };
    } else if (severityCounts.CRITICAL > 0 || riskScore >= 75) {
      tier = { label: "CRITICAL BLAST RADIUS", pillClass: "pill-critical" };
    } else if (severityCounts.HIGH > 0 || riskScore >= 40) {
      tier = { label: "HIGH EXPOSURE", pillClass: "pill-high" };
    } else if (impactedPackages > 0) {
      tier = { label: "MODERATE EXPOSURE", pillClass: "pill-moderate" };
    } else if (pendingPackages > 0) {
      tier = { label: "PARTIAL SCAN CLEAN", pillClass: "pill-live" };
    }

    const unitDenom =
      severityCounts.CRITICAL +
        severityCounts.HIGH +
        severityCounts.MODERATE +
        severityCounts.LOW +
        cleanPackages +
        pendingPackages || 1;

    const segments = [
      { key: "critical", label: "Critical", count: severityCounts.CRITICAL, pct: (severityCounts.CRITICAL / unitDenom) * 100 },
      { key: "high", label: "High", count: severityCounts.HIGH, pct: (severityCounts.HIGH / unitDenom) * 100 },
      { key: "moderate", label: "Moderate", count: severityCounts.MODERATE, pct: (severityCounts.MODERATE / unitDenom) * 100 },
      { key: "low", label: "Low", count: severityCounts.LOW, pct: (severityCounts.LOW / unitDenom) * 100 },
      { key: "clean", label: "Clean Pkgs", count: cleanPackages, pct: (cleanPackages / unitDenom) * 100 },
      { key: "pending", label: "Pending", count: pendingPackages, pct: (pendingPackages / unitDenom) * 100 }
    ];

    return {
      totalPackages,
      auditedPackages,
      impactedPackages,
      cleanPackages,
      pendingPackages,
      totalAdvisories,
      sbomAdvisoryCount: uniqueAdvisoryIds.size,
      majorUpgrades,
      minorPatchUpgrades,
      copyleftPackages,
      severityCounts,
      blastRadiusPct,
      riskScore,
      tier,
      segments
    };
  }

  /**
   * Build a standards-compliant CycloneDX 1.5 SBOM + OSV/VEX JSON object for the active workspace.
   * Preserves deny-by-default sly_data privacy (never exports internal_repo_codename or owner_team_email).
   */
  buildCycloneDxSbom(timestamp = new Date().toISOString()) {
    const rootRef = `workspace:${this.workspaceId}`;
    const metrics = this.computeBlastRadiusMetrics();
    const components = [];
    const vulnMap = new Map();

    for (const pkg of this.packages) {
      const purl = buildPackageUrl(pkg);
      const key = this.pkgKey(pkg);
      const osv = this.findings.get(key);
      const reg = this.registryInfo.get(key);
      const safeTarget = reg?.recommendedVersion || osv?.minFixedVersion || pkg.version;

      const comp = {
        type: "library",
        "bom-ref": purl,
        name: pkg.name,
        version: pkg.version,
        purl
      };
      if (reg?.description) {
        comp.description = reg.description;
      }
      if (reg?.license && reg.license !== "UNKNOWN") {
        comp.licenses = [
          KNOWN_SPDX_IDS.has(reg.license)
            ? { license: { id: reg.license } }
            : { license: { name: reg.license } }
        ];
      }
      if (reg?.homepage) {
        comp.externalReferences = [{ type: "website", url: reg.homepage }];
      }
      comp.properties = [
        { name: "patchpulse:ecosystem", value: pkg.ecosystem },
        { name: "patchpulse:triageStatus", value: osv ? "audited" : "pending" },
        { name: "patchpulse:highestSeverity", value: osv ? osv.highestSeverity : "PENDING" },
        { name: "patchpulse:recommendedSafeVersion", value: String(safeTarget) },
        { name: "patchpulse:breakingChangeRisk", value: String(reg?.breakingRisk || "UNKNOWN") },
        { name: "patchpulse:licenseRiskTier", value: String(reg?.licenseRisk || "REVIEW") }
      ];
      components.push(comp);

      if (osv && Array.isArray(osv.vulnerabilities)) {
        for (const v of osv.vulnerabilities) {
          const targetFix = reg?.recommendedVersion || v.fixedVersions?.[0] || null;
          if (!vulnMap.has(v.id)) {
            const vulnEntry = {
              "bom-ref": `vuln:${v.id}`,
              id: v.id,
              source: {
                name: "OSV",
                url: v.url || `https://osv.dev/vulnerability/${encodeURIComponent(v.id)}`
              },
              references: (v.aliases || []).map((alias) => ({
                id: alias,
                source: {
                  name: alias.startsWith("CVE-") ? "NVD" : "OSV",
                  url: alias.startsWith("CVE-")
                    ? `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(alias)}`
                    : `https://osv.dev/vulnerability/${encodeURIComponent(alias)}`
                }
              })),
              ratings: [
                {
                  source: { name: "OSV" },
                  severity: toCycloneDxSeverity(v.severity),
                  method: "other"
                }
              ],
              description: v.summary || "Security advisory reported by OSV.dev",
              recommendation: targetFix
                ? `Upgrade ${pkg.name} to ${targetFix} (${reg?.breakingRisk || "recommended"} semver impact).`
                : `Review upstream advisory ${v.id} for mitigation guidance.`,
              affects: []
            };
            if (v.published) {
              vulnEntry.published = v.published;
            }
            vulnMap.set(v.id, vulnEntry);
          }
          vulnMap.get(v.id).affects.push({
            ref: purl,
            versions: [{ version: pkg.version, status: "affected" }]
          });
        }
      }
    }

    return {
      $schema: "http://cyclonedx.org/schema/bom-1.5.schema.json",
      bomFormat: "CycloneDX",
      specVersion: "1.5",
      serialNumber: `urn:uuid:${generateUuidV4()}`,
      version: 1,
      metadata: {
        timestamp,
        tools: {
          components: [
            {
              type: "application",
              author: "PatchPulse",
              name: "patchpulse-open-agentic-triage",
              version: "0.3.0"
            }
          ]
        },
        component: {
          type: "application",
          "bom-ref": rootRef,
          name: "patchpulse-workspace-manifest",
          version: "1.0.0",
          properties: [
            { name: "patchpulse:workspaceId", value: this.workspaceId },
            { name: "patchpulse:totalPackages", value: String(metrics.totalPackages) },
            { name: "patchpulse:auditedPackages", value: String(metrics.auditedPackages) },
            { name: "patchpulse:blastRadiusPct", value: `${metrics.blastRadiusPct}%` },
            { name: "patchpulse:compositeRiskScore", value: String(metrics.riskScore) },
            { name: "patchpulse:privacyBoundary", value: "sly_data-sealed-local" }
          ]
        }
      },
      components,
      dependencies: [
        {
          ref: rootRef,
          dependsOn: components.map((c) => c["bom-ref"])
        },
        ...components.map((c) => ({
          ref: c["bom-ref"],
          dependsOn: []
        }))
      ],
      vulnerabilities: Array.from(vulnMap.values())
    };
  }

  /**
   * Generate CycloneDX 1.5 SBOM JSON and record a SHA-256 local download receipt.
   */
  async exportCycloneDxSbom() {
    const exportedAt = new Date().toISOString();
    const sbom = this.buildCycloneDxSbom(exportedAt);
    const content = JSON.stringify(sbom, null, 2);
    const sha256 = await sha256Hex(content);
    const receipt = {
      id: `sbom-${sha256.slice(0, 12)}`,
      kind: "CycloneDX 1.5 SBOM",
      title: `CycloneDX 1.5 SBOM (${sbom.components.length} components, ${sbom.vulnerabilities.length} advisories)`,
      format: "cyclonedx-json",
      sha256,
      exportedAt,
      bytes: new TextEncoder().encode(content).length,
      filename: `patchpulse-sbom-cyclonedx-1.5-${sha256.slice(0, 8)}.cdx.json`,
      componentCount: sbom.components.length,
      vulnerabilityCount: sbom.vulnerabilities.length
    };
    this.exportedReceipts.unshift(receipt);
    this.notify();
    return { receipt, content, sbom };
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
