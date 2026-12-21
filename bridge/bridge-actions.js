// Public read-only security actions shared by PatchPulse with peer Open Agentic Websites via bridge/action-bridge.html.

import { queryOsvVulnerabilities, inspectPackageRegistry } from "../js/osv-client.js";
import { PRESET_PACKS } from "../js/workspace.js";

export class BridgeActions {
  static CALLERS = ["*"];

  static registerActions(actions) {
    actions.register({
      name: "get_workspace_state",
      description: "Read PatchPulse capabilities, supported ecosystems (npm, PyPI, crates.io, Go), and curated vulnerability presets.",
      effect: "read",
      availability: "bridge",
      callerOrigins: BridgeActions.CALLERS,
      inputSchema: {
        type: "object",
        properties: {},
        additionalProperties: false
      },
      execute: () => ({
        ok: true,
        service: "PatchPulse Open Agentic Vulnerability & Dependency Triage Network",
        ecosystems: ["npm", "PyPI", "crates.io", "Go"],
        presets: PRESET_PACKS.map((p) => ({ id: p.id, label: p.label, packages: p.packages }))
      })
    });

    actions.register({
      name: "query_osv_vulnerabilities",
      description: "Query live OSV.dev for known CVEs, severities, and fixed versions for any package and version.",
      effect: "read",
      availability: "bridge",
      callerOrigins: BridgeActions.CALLERS,
      inputSchema: {
        type: "object",
        required: ["packageName", "version", "ecosystem"],
        additionalProperties: false,
        properties: {
          packageName: { type: "string", minLength: 1, maxLength: 120 },
          version: { type: "string", minLength: 1, maxLength: 64 },
          ecosystem: { type: "string", enum: ["npm", "PyPI", "crates.io", "Go"] }
        }
      },
      execute: (args) => queryOsvVulnerabilities(args)
    });

    actions.register({
      name: "inspect_package_registry",
      description: "Query npm, PyPI, or crates.io for latest patched versions, semver breaking risk, and SPDX license risk.",
      effect: "read",
      availability: "bridge",
      callerOrigins: BridgeActions.CALLERS,
      inputSchema: {
        type: "object",
        required: ["packageName", "ecosystem"],
        additionalProperties: false,
        properties: {
          packageName: { type: "string", minLength: 1, maxLength: 120 },
          ecosystem: { type: "string", enum: ["npm", "PyPI", "crates.io", "Go"] },
          currentVersion: { type: "string", maxLength: 64 },
          minFixedVersion: { type: "string", maxLength: 64 }
        }
      },
      execute: (args) => inspectPackageRegistry(args)
    });
  }
}

export const registerActions = BridgeActions.registerActions;
