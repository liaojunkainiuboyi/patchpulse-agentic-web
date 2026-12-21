# PatchPulse — Open Agentic Vulnerability & Dependency Triage Network

**PatchPulse** is a 100% browser-native **Open Agentic Website** conforming to the **Worldwide Agentic Web MVP Profile 0.3** specification.

## Problem Solved
Developers and open-source maintainers face noisy CVE alerts across npm, PyPI, Cargo, and Go dependencies. PatchPulse runs a portable, inspectable 4-agent Neuro SAN network directly inside the visitor's browser to:
1. Query live **OSV.dev** (`https://api.osv.dev/v1/query`) for real CVEs, GHSA IDs, severities, and fixed versions.
2. Query live **npm** (`https://registry.npmjs.org/<pkg>/latest`), **PyPI** (`https://pypi.org/pypi/<pkg>/json`), and **crates.io** registries to plan minimal safe upgrades, classify semver breaking-change risk (`PATCH` / `MINOR` / `MAJOR`), and audit SPDX license risks.
3. Synthesize developer-ready manifest upgrade snippets, severity matrices, PR verification checklists, and SHA-256 attested exports behind a user-owned confirmation dialog.

## Multi-Agent Network (`patchpulse_triage.network.json`)
- **`patchpulse_coordinator`** (Front Agent): Reads workspace state (`website_get_workspace_state`), delegates triage across specialists, enforces deny-by-default `sly_data` boundaries (`workspace_id`, `ecosystem_hint`), and presents the final report.
- **`osv_cve_inspector`**: Calls `website_query_osv_vulnerabilities` against live `api.osv.dev/v1/query`.
- **`upgrade_path_planner`**: Calls `website_inspect_package_registry` against live npm/PyPI/crates.io registries.
- **`remediation_brief_writer`**: Calls `website_save_remediation_draft` (`effect: "write"`) and `website_export_remediation_report` (`effect: "irreversible"`, gated by a browser `<dialog>` confirmation modal).

## Execution Modes
- **Zero-Key Live OSV.dev Mode**: Works immediately with no API key — click a preset (`lodash@4.17.20`, `axios@0.21.1`, `django@3.2.0`) or paste `package.json` / `requirements.txt` to run live OSV.dev + registry queries and watch the 4-agent topology & tool trace.
- **Pluggable BYOK LLM Mode**: Enter any API key for Mozilla Otari, OpenAI, OpenRouter, Google Gemini, Anthropic, Groq, Hugging Face, or a custom OpenAI-compatible router. Keys stay in browser `localStorage` and are sent only in the router's authorization header.

## Local Preview & Deployment
Because every URL is relative (`./...`), `app/` deploys directly to any static HTTPS host (GitHub Pages root or subpath like `/patchpulse-agentic-web/`, Cloudflare Pages, Netlify, or Vercel) with zero build step.


## Architecture

![PatchPulse Open Agentic Web Architecture](./architecture.svg)

## License

MIT License — see [LICENSE](./LICENSE).

