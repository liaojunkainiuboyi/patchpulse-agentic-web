// Registers PatchPulse's browser-local site actions with the agent runtime.
// Compatible with both PatchPulse's browser runtime and the nsDeploy reference runtime.

import { workspace } from "./js/workspace.js";
import { queryOsvVulnerabilities, inspectPackageRegistry } from "./js/osv-client.js";

function triggerDownload(filename, content, mimeType) {
  if (typeof document === "undefined" || typeof Blob === "undefined") return false;
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  a.style.display = "none";
  document.body.appendChild(a);
  a.click();
  setTimeout(() => {
    URL.revokeObjectURL(url);
    a.remove();
  }, 500);
  return true;
}

export class SiteActions {
  static registerActions(actions) {
    actions.register({
      name: "get_workspace_state",
      description:
        "Read the currently loaded dependencies, OSV.dev triage findings, registry upgrade assessments, severity counts, and draft remediation status in the visitor's PatchPulse workspace. Changes nothing.",
      effect: "read",
      inputSchema: {
        type: "object",
        properties: {},
        additionalProperties: false
      },
      execute: () => workspace.readPublicState()
    });

    actions.register({
      name: "query_osv_vulnerabilities",
      description:
        "Query live OSV.dev (api.osv.dev/v1/query) for known CVEs, GHSA advisories, severity ratings, and fixed versions for a specific package name, version, and ecosystem (npm, PyPI, crates.io, or Go).",
      effect: "read",
      inputSchema: {
        type: "object",
        required: ["packageName", "version", "ecosystem"],
        additionalProperties: false,
        properties: {
          packageName: {
            type: "string",
            minLength: 1,
            maxLength: 120,
            description: "Exact package name without spaces (e.g., lodash, axios, django, minimist)."
          },
          version: {
            type: "string",
            minLength: 1,
            maxLength: 64,
            description: "Exact package version string (e.g., 4.17.20, 0.21.1, 3.2.0)."
          },
          ecosystem: {
            type: "string",
            enum: ["npm", "PyPI", "crates.io", "Go"],
            description: "Package ecosystem."
          }
        }
      },
      execute: async (args) => {
        const res = await queryOsvVulnerabilities(args);
        if (res.ok) {
          workspace.recordOsvResult(res);
        }
        return res;
      }
    });

    actions.register({
      name: "inspect_package_registry",
      description:
        "Query the live npm, PyPI, or crates.io registry to inspect latest stable versions, recommend a minimal safe upgrade target, classify semver breaking-change risk (PATCH/MINOR/MAJOR), and evaluate SPDX license risk.",
      effect: "read",
      inputSchema: {
        type: "object",
        required: ["packageName", "ecosystem"],
        additionalProperties: false,
        properties: {
          packageName: {
            type: "string",
            minLength: 1,
            maxLength: 120,
            description: "Exact package name without spaces (e.g., lodash, django)."
          },
          ecosystem: {
            type: "string",
            enum: ["npm", "PyPI", "crates.io", "Go"],
            description: "Package ecosystem."
          },
          currentVersion: {
            type: "string",
            maxLength: 64,
            description: "Currently installed version to compare semver breaking-change risk."
          },
          minFixedVersion: {
            type: "string",
            maxLength: 64,
            description: "Optional minimum fixed version reported by OSV.dev."
          }
        }
      },
      execute: async (args) => {
        const res = await inspectPackageRegistry(args);
        if (res.ok) {
          workspace.recordRegistryResult(res);
        }
        return res;
      }
    });

    actions.register({
      name: "save_remediation_draft",
      description:
        "Save or update the working Markdown remediation brief (severity matrix, upgrade manifest diff, and PR verification checklist) inside the browser dashboard so the visitor can review or copy it. Reversible local state update.",
      effect: "write",
      inputSchema: {
        type: "object",
        required: ["title", "markdown"],
        additionalProperties: false,
        properties: {
          title: {
            type: "string",
            minLength: 1,
            maxLength: 140,
            description: "Short title for the remediation brief."
          },
          ecosystem: {
            type: "string",
            enum: ["npm", "PyPI", "crates.io", "Go"],
            description: "Primary package ecosystem."
          },
          summary: {
            type: "string",
            maxLength: 500,
            description: "One-paragraph executive summary of findings and upgrade priority."
          },
          markdown: {
            type: "string",
            minLength: 1,
            maxLength: 16000,
            description: "Full Markdown remediation brief including severity matrix, upgrade snippet, and PR checklist."
          }
        }
      },
      execute: (args) => {
        const saved = workspace.saveDraft(args);
        return {
          ok: true,
          status: "succeeded",
          title: saved.title,
          updatedAt: saved.updatedAt,
          characters: saved.markdown.length
        };
      }
    });

    actions.register({
      name: "export_remediation_report",
      description:
        "Seal a SHA-256 attested remediation report and download it to the visitor's device as Markdown or JSON. Marked irreversible: the browser runtime always shows a confirmation dialog with the exact export parameters before running.",
      effect: "irreversible",
      inputSchema: {
        type: "object",
        required: ["title", "format"],
        additionalProperties: false,
        properties: {
          title: {
            type: "string",
            minLength: 1,
            maxLength: 140,
            description: "Report title to stamp into the sealed remediation dossier."
          },
          format: {
            type: "string",
            enum: ["markdown", "json"],
            description: "Export file format: markdown or json."
          },
          notes: {
            type: "string",
            maxLength: 400,
            description: "Optional reviewer or release ticket note included in the report header."
          },
          includeSbom: {
            type: "boolean",
            description: "Include the audited package list and advisory records in the export."
          }
        }
      },
      execute: async (args) => {
        const { receipt, content } = await workspace.sealAndExport(args);
        const mime = receipt.format === "json" ? "application/json;charset=utf-8" : "text/markdown;charset=utf-8";
        triggerDownload(receipt.filename, content, mime);
        return {
          ok: true,
          status: "succeeded",
          receipt
        };
      }
    });
  }
}

export const registerActions = SiteActions.registerActions;
