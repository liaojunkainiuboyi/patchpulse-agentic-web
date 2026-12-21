// Browser-Native Open Agentic Web (MVP Profile 0.3) Multi-Agent Runtime for PatchPulse.
// Executes the published Neuro SAN network (patchpulse_triage.network.json) directly in the browser:
// - Full BYOK multi-provider inference (Otari, OpenAI, OpenRouter, Gemini, Anthropic, Hugging Face, Groq, Custom)
// - Built-in Zero-Key Live OSV.dev + npm/PyPI Guided Demo Mode when no API key is configured
// - Deny-by-default sly_data private-context boundary enforcement
// - User-owned confirmation gate before any "irreversible" site action

import { registerActions } from "../site-actions.js";
import { workspace, extractPackagesFromText } from "./workspace.js";

const STORAGE_KEY = "patchpulse_byok_profile_v1";

export const PROVIDER_PRESETS = {
  otari: {
    id: "otari",
    name: "Mozilla Otari",
    baseUrl: "https://api.otari.ai/api/v1",
    chatPath: "/chat/completions",
    model: "alibaba/qwen3.8-flash",
    wire: "openai"
  },
  otari_eu: {
    id: "otari_eu",
    name: "Mozilla Otari (EU)",
    baseUrl: "https://eu.api.otari.ai/api/v1",
    chatPath: "/chat/completions",
    model: "alibaba/qwen3.8-flash",
    wire: "openai"
  },
  openai: {
    id: "openai",
    name: "OpenAI",
    baseUrl: "https://api.openai.com/v1",
    chatPath: "/chat/completions",
    model: "gpt-5.5",
    wire: "openai"
  },
  openrouter: {
    id: "openrouter",
    name: "OpenRouter",
    baseUrl: "https://openrouter.ai/api/v1",
    chatPath: "/chat/completions",
    model: "google/gemma-4-31b-it:free",
    wire: "openai"
  },
  gemini: {
    id: "gemini",
    name: "Google Gemini (OpenAI-compat)",
    baseUrl: "https://generativelanguage.googleapis.com/v1beta/openai",
    chatPath: "/chat/completions",
    model: "models/gemini-3.8-flash",
    wire: "openai"
  },
  anthropic: {
    id: "anthropic",
    name: "Anthropic",
    baseUrl: "https://api.anthropic.com/v1",
    chatPath: "/messages",
    model: "claude-sonnet-4-6",
    wire: "anthropic"
  },
  huggingface: {
    id: "huggingface",
    name: "Hugging Face Router",
    baseUrl: "https://router.huggingface.co/v1",
    chatPath: "/chat/completions",
    model: "Qwen/Qwen2.5-72B-Instruct",
    wire: "openai"
  },
  groq: {
    id: "groq",
    name: "Groq",
    baseUrl: "https://api.groq.com/openai/v1",
    chatPath: "/chat/completions",
    model: "openai/gpt-oss-120b",
    wire: "openai"
  },
  custom: {
    id: "custom",
    name: "Custom OpenAI-Compatible",
    baseUrl: "https://api.otari.ai/api/v1",
    chatPath: "/chat/completions",
    model: "alibaba/qwen3.8-flash",
    wire: "openai"
  }
};

export function detectProviderFromKey(key) {
  const raw = String(key || "").trim();
  if (!raw) return null;
  if (raw.startsWith("otk_v1_eu_")) return "otari_eu";
  if (raw.startsWith("otk_")) return "otari";
  if (raw.startsWith("sk-or-v1-")) return "openrouter";
  if (raw.startsWith("sk-ant-")) return "anthropic";
  if (raw.startsWith("sk-")) return "openai";
  if (raw.startsWith("AIza")) return "gemini";
  if (raw.startsWith("hf_")) return "huggingface";
  if (raw.startsWith("gsk_")) return "groq";
  return null;
}

function expandTemplate(text, replacements) {
  if (typeof text !== "string" || !replacements) return String(text || "");
  return text.replace(/\{([A-Za-z0-9_]+)\}/g, (full, key) =>
    Object.prototype.hasOwnProperty.call(replacements, key) ? String(replacements[key]) : full
  );
}

function filterSlyData(source, rule) {
  // Deny-by-default (§2.1, §5): only explicitly named fields pass.
  if (!source || typeof source !== "object" || !rule) return {};
  const out = {};
  if (Array.isArray(rule)) {
    for (const field of rule) {
      if (typeof field === "string" && field !== "*" && Object.prototype.hasOwnProperty.call(source, field)) {
        out[field] = source[field];
      }
    }
    return out;
  }
  if (typeof rule === "object") {
    for (const [k, v] of Object.entries(rule)) {
      if (k === "*") continue;
      if (!Object.prototype.hasOwnProperty.call(source, k)) continue;
      if (v === true) out[k] = source[k];
      else if (typeof v === "string" && v) out[v] = source[k];
    }
  }
  return out;
}

function validateArgsAgainstSchema(args, schema) {
  if (!schema || typeof schema !== "object") return { ok: true, value: args || {} };
  const obj = args && typeof args === "object" && !Array.isArray(args) ? args : {};
  const required = Array.isArray(schema.required) ? schema.required : [];
  for (const req of required) {
    if (obj[req] === undefined || obj[req] === null || obj[req] === "") {
      return { ok: false, reason: `Validation failed: missing required field "${req}".` };
    }
  }
  const props = schema.properties || {};
  for (const [key, def] of Object.entries(props)) {
    if (obj[key] === undefined) continue;
    if (def.type === "string" && typeof obj[key] !== "string") {
      return { ok: false, reason: `Validation failed: "${key}" must be a string.` };
    }
    if (def.type === "boolean" && typeof obj[key] !== "boolean") {
      return { ok: false, reason: `Validation failed: "${key}" must be a boolean.` };
    }
    if (Array.isArray(def.enum) && !def.enum.includes(obj[key])) {
      return { ok: false, reason: `Validation failed: "${key}" must be one of ${def.enum.join(", ")}.` };
    }
  }
  return { ok: true, value: obj };
}

export class PatchPulseRuntime {
  constructor({ onEvent, onConfirmAction } = {}) {
    this.onEvent = typeof onEvent === "function" ? onEvent : () => {};
    this.onConfirmAction = typeof onConfirmAction === "function" ? onConfirmAction : async () => false;

    this.manifest = null;
    this.network = null;
    this.links = null;
    this.wellKnown = null;
    this.frontMan = "patchpulse_coordinator";
    this.agents = new Map();
    this.actions = new Map();
    this.conversation = []; // Front-agent chat history in BYOK mode

    this.byok = this.loadByokProfile();
    this.maxDepth = 4;
    this.maxTotalCalls = 18;
    this.busy = false;
  }

  emit(type, payload) {
    try {
      this.onEvent({ type, timestamp: new Date().toISOString(), ...payload });
    } catch (err) {
      console.error("Runtime event listener error:", err);
    }
  }

  loadByokProfile() {
    try {
      const raw = localStorage.getItem(STORAGE_KEY);
      if (raw) {
        const parsed = JSON.parse(raw);
        if (parsed && typeof parsed === "object") {
          return {
            provider: parsed.provider || "otari",
            baseUrl: parsed.baseUrl || PROVIDER_PRESETS.otari.baseUrl,
            model: parsed.model || PROVIDER_PRESETS.otari.model,
            apiKey: typeof parsed.apiKey === "string" ? parsed.apiKey : ""
          };
        }
      }
    } catch {
      // Ignore storage access failures
    }
    return {
      provider: "otari",
      baseUrl: PROVIDER_PRESETS.otari.baseUrl,
      model: PROVIDER_PRESETS.otari.model,
      apiKey: ""
    };
  }

  saveByokProfile({ provider, baseUrl, model, apiKey }) {
    const keyExact = typeof apiKey === "string" ? apiKey : "";
    const detected = detectProviderFromKey(keyExact);
    const chosenProvider = detected || provider || "otari";
    const preset = PROVIDER_PRESETS[chosenProvider] || PROVIDER_PRESETS.otari;

    // If the user switched provider by pasting a key with a recognized prefix, update URL & model to match that provider
    const usePresetDefaults = Boolean(detected && detected !== provider);
    this.byok = {
      provider: chosenProvider,
      baseUrl: (usePresetDefaults ? preset.baseUrl : (baseUrl || preset.baseUrl)).replace(/\/+$/, ""),
      model: usePresetDefaults ? preset.model : (model || preset.model),
      apiKey: keyExact
    };
    try {
      localStorage.setItem(STORAGE_KEY, JSON.stringify(this.byok));
    } catch {
      // Ignore storage failures
    }
    this.emit("byok-changed", {
      hasKey: this.hasByokKey(),
      provider: this.byok.provider,
      baseUrl: this.byok.baseUrl,
      model: this.byok.model
    });
    return this.byok;
  }

  clearByokProfile() {
    this.byok = {
      provider: "otari",
      baseUrl: PROVIDER_PRESETS.otari.baseUrl,
      model: PROVIDER_PRESETS.otari.model,
      apiKey: ""
    };
    try {
      localStorage.removeItem(STORAGE_KEY);
    } catch {
      // Ignore
    }
    this.emit("byok-changed", {
      hasKey: false,
      provider: this.byok.provider,
      baseUrl: this.byok.baseUrl,
      model: this.byok.model
    });
  }

  hasByokKey() {
    return typeof this.byok.apiKey === "string" && this.byok.apiKey.trim().length > 0;
  }

  resetConversation() {
    this.conversation = [];
  }

  /**
   * Load agent-manifest.json, resolved network JSON, links.json, .well-known metadata, and site actions.
   */
  async init() {
    const [manifestResp, linksResp, wkResp] = await Promise.all([
      fetch("./agent-manifest.json"),
      fetch("./links.json").catch(() => null),
      fetch("./.well-known/nsdeploy.json").catch(() => null)
    ]);

    if (!manifestResp.ok) {
      throw new Error(`Failed to load ./agent-manifest.json (HTTP ${manifestResp.status})`);
    }
    this.manifest = await manifestResp.json();
    this.links = linksResp && linksResp.ok ? await linksResp.json() : null;
    this.wellKnown = wkResp && wkResp.ok ? await wkResp.json() : null;

    const entry = Array.isArray(this.manifest.networks) ? this.manifest.networks[0] : null;
    if (!entry || !entry.hocon || !entry.front_man) {
      throw new Error("Invalid agent-manifest.json: missing networks[0] name/front_man/hocon.");
    }
    this.frontMan = entry.front_man;

    const netResp = await fetch(entry.hocon);
    if (!netResp.ok) {
      throw new Error(`Failed to load network definition ${entry.hocon} (HTTP ${netResp.status})`);
    }
    this.network = await netResp.json();
    this.indexNetwork(this.network);

    // Register grounded browser-local site actions
    this.actions.clear();
    registerActions({
      register: (def) => {
        if (!def || !def.name) return;
        this.actions.set(`website_${def.name}`, def);
      }
    });

    this.emit("ready", {
      networkName: entry.name,
      frontMan: this.frontMan,
      agentCount: this.agents.size,
      actionCount: this.actions.size
    });
  }

  indexNetwork(net) {
    this.agents.clear();
    const replacements = net?.commondefs?.replacement_strings || {};
    const toolsList = Array.isArray(net?.tools) ? net.tools : [];
    for (const item of toolsList) {
      if (!item || !item.name) continue;
      if (item.toolbox || item.class) continue;
      this.agents.set(item.name, {
        ...item,
        expandedInstructions: expandTemplate(item.instructions || "", replacements)
      });
    }
    if (!this.agents.has(this.frontMan)) {
      throw new Error(`Front agent "${this.frontMan}" not found in network.`);
    }
  }

  /**
   * Build OpenAI-format tool schemas for an agent's declared tools.
   */
  buildToolsForAgent(agent) {
    const out = [];
    for (const ref of agent.tools || []) {
      if (typeof ref !== "string") continue;
      if (this.agents.has(ref)) {
        const sub = this.agents.get(ref);
        out.push({
          type: "function",
          function: {
            name: sub.name,
            description: sub.function?.description || `Delegate task to specialist agent ${sub.name}.`,
            parameters: sub.function?.parameters || {
              type: "object",
              properties: {
                request: { type: "string", description: "Request for the specialist agent." }
              },
              required: ["request"]
            }
          }
        });
      } else if (this.actions.has(ref)) {
        const act = this.actions.get(ref);
        out.push({
          type: "function",
          function: {
            name: ref,
            description: act.description,
            parameters: act.inputSchema || { type: "object", properties: {} }
          }
        });
      }
    }
    return out;
  }

  /**
   * Execute one user turn:
   * - If a BYOK key is configured -> runs the real browser-native LLM multi-agent loop against the selected router.
   * - If no key is configured -> runs Zero-Key Live OSV.dev Guided Demo Mode.
   */
  async runTurn(userMessage) {
    if (this.busy) {
      return { ok: false, text: "An agent run is already in progress. Please wait for it to finish." };
    }
    this.busy = true;
    const budget = { calls: 0, maxCalls: this.maxTotalCalls };
    try {
      if (this.hasByokKey()) {
        return await this.runByokTurn(userMessage, budget);
      }
      return await this.runZeroKeyDemoTurn(userMessage);
    } finally {
      this.busy = false;
      this.emit("agent-idle", {});
    }
  }

  async runByokTurn(userMessage, budget) {
    this.emit("mode", { mode: "byok", provider: this.byok.provider, model: this.byok.model });
    const front = this.agents.get(this.frontMan);
    const messages = [
      { role: "system", content: front.expandedInstructions },
      ...this.conversation.slice(-10),
      { role: "user", content: userMessage }
    ];

    const reply = await this.executeAgentLoop(
      this.frontMan,
      messages,
      workspace.slyData,
      0,
      budget
    );

    this.conversation.push({ role: "user", content: userMessage });
    this.conversation.push({ role: "assistant", content: reply });
    return { ok: true, mode: "byok", text: reply };
  }

  async executeAgentLoop(agentName, messages, slyData, depth, budget) {
    if (depth > this.maxDepth) {
      return `Execution stopped: composition depth exceeded limit (${this.maxDepth}).`;
    }
    const agent = this.agents.get(agentName);
    if (!agent) {
      return `Error: unknown agent "${agentName}".`;
    }
    const maxSteps = Number(this.network?.max_steps) || 12;
    const tools = this.buildToolsForAgent(agent);

    this.emit("agent-active", { agent: agentName, depth });

    for (let step = 0; step < maxSteps; step += 1) {
      if (budget.calls >= budget.maxCalls) {
        return "Execution stopped: agent invocation budget reached.";
      }
      budget.calls += 1;

      this.emit("model-request", {
        agent: agentName,
        step: step + 1,
        provider: this.byok.provider,
        model: this.byok.model,
        toolCount: tools.length
      });

      const response = await this.callModel(messages, tools);

      // Push assistant message (with tool_calls if any)
      const assistantMsg = {
        role: "assistant",
        content: response.content || ""
      };
      if (response.toolCalls && response.toolCalls.length) {
        assistantMsg.tool_calls = response.toolCalls.map((tc) => ({
          id: tc.id,
          type: "function",
          function: {
            name: tc.name,
            arguments: typeof tc.rawArgs === "string" ? tc.rawArgs : JSON.stringify(tc.arguments || {})
          }
        }));
      }
      messages.push(assistantMsg);

      if (!response.toolCalls || !response.toolCalls.length) {
        this.emit("agent-done", { agent: agentName, depth });
        return response.content || "(No text returned by model.)";
      }

      // Dispatch every tool call requested by the model
      for (const tc of response.toolCalls) {
        const resultText = await this.dispatchToolCall(agent, tc, slyData, depth, budget);
        messages.push({
          role: "tool",
          tool_call_id: tc.id,
          name: tc.name,
          content: resultText
        });
      }

      // Return highlight to parent agent after sub-agent/tool completes
      this.emit("agent-active", { agent: agentName, depth });
    }

    this.emit("agent-done", { agent: agentName, depth });
    return "Completed maximum steps for this turn.";
  }

  async dispatchToolCall(parentAgent, tc, parentSlyData, depth, budget) {
    const toolName = tc.name;
    const args = tc.arguments || {};

    // 1. Internal specialist agent handoff
    if (this.agents.has(toolName)) {
      const subAgent = this.agents.get(toolName);
      const downstreamRule = parentAgent.allow?.to_downstream?.sly_data;
      const childSly = filterSlyData(parentSlyData, downstreamRule);
      const requestText = typeof args.request === "string" ? args.request : JSON.stringify(args);

      this.emit("agent-delegate", {
        from: parentAgent.name,
        to: toolName,
        request: requestText.slice(0, 200),
        passedSlyKeys: Object.keys(childSly)
      });

      const childMessages = [
        { role: "system", content: subAgent.expandedInstructions },
        { role: "user", content: requestText }
      ];
      const childReply = await this.executeAgentLoop(toolName, childMessages, childSly, depth + 1, budget);
      this.emit("agent-return", { from: toolName, to: parentAgent.name, preview: childReply.slice(0, 180) });
      return childReply;
    }

    // 2. Local grounded site action (website_*)
    if (this.actions.has(toolName)) {
      const action = this.actions.get(toolName);
      this.emit("tool-call", {
        agent: parentAgent.name,
        tool: toolName,
        effect: action.effect,
        arguments: args
      });

      const validation = validateArgsAgainstSchema(args, action.inputSchema);
      if (!validation.ok) {
        const errPayload = { ok: false, status: "error", reason: validation.reason };
        this.emit("tool-result", { agent: parentAgent.name, tool: toolName, status: "error", result: errPayload });
        return JSON.stringify(errPayload);
      }

      // User-owned confirmation gate BEFORE any irreversible action (§3.1, §5)
      if (action.effect === "irreversible") {
        this.emit("confirm-requested", { agent: parentAgent.name, tool: toolName, arguments: validation.value });
        let approved = false;
        try {
          approved = await this.onConfirmAction({
            action: action.name,
            toolName,
            effect: action.effect,
            destination: "This browser (SHA-256 local file export)",
            arguments: validation.value
          });
        } catch {
          approved = false;
        }
        if (!approved) {
          const declined = {
            ok: false,
            status: "cancelled",
            reason: `The user declined ${toolName}. Nothing was exported or changed.`
          };
          this.emit("tool-result", { agent: parentAgent.name, tool: toolName, status: "cancelled", result: declined });
          return JSON.stringify(declined);
        }
      }

      try {
        const result = await action.execute(validation.value);
        const status = result && result.ok === false ? "error" : "succeeded";
        this.emit("tool-result", { agent: parentAgent.name, tool: toolName, status, result });
        return JSON.stringify(result);
      } catch (err) {
        const errText = `Error from tool ${toolName}: ${err.message}`;
        this.emit("tool-result", { agent: parentAgent.name, tool: toolName, status: "error", result: { error: err.message } });
        return errText;
      }
    }

    return `Error: unknown tool "${toolName}".`;
  }

  /**
   * Call the configured BYOK LLM router (OpenAI-compatible or Anthropic Messages).
   * The visitor's API key is sent ONLY in the authorization header to the selected router URL.
   */
  async callModel(messages, tools) {
    const preset = PROVIDER_PRESETS[this.byok.provider] || PROVIDER_PRESETS.otari;
    const base = (this.byok.baseUrl || preset.baseUrl).replace(/\/+$/, "");
    const model = this.byok.model || preset.model;
    const key = this.byok.apiKey; // Exact key as typed

    if (preset.wire === "anthropic" || base.includes("api.anthropic.com")) {
      return await this.callAnthropic(base, model, key, messages, tools);
    }

    const endpoint = /\/(chat\/completions|responses)$/.test(base)
      ? base
      : `${base}/chat/completions`;

    const payload = {
      model,
      messages,
      stream: false
    };
    if (tools && tools.length) {
      payload.tools = tools;
      payload.tool_choice = "auto";
    }

    const resp = await fetch(endpoint, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${key}`
      },
      body: JSON.stringify(payload)
    });

    if (!resp.ok) {
      const errBody = await resp.text().catch(() => "");
      throw new Error(`Model router ${new URL(endpoint).host} answered HTTP ${resp.status}: ${errBody.slice(0, 220)}`);
    }

    const data = await resp.json();
    const choice = data?.choices?.[0];
    const msg = choice?.message || {};
    const toolCalls = [];

    if (Array.isArray(msg.tool_calls)) {
      for (const tc of msg.tool_calls) {
        const fn = tc?.function || {};
        let parsedArgs = {};
        if (typeof fn.arguments === "string" && fn.arguments.trim()) {
          try {
            parsedArgs = JSON.parse(fn.arguments);
          } catch {
            parsedArgs = { request: fn.arguments };
          }
        } else if (fn.arguments && typeof fn.arguments === "object") {
          parsedArgs = fn.arguments;
        }
        toolCalls.push({
          id: tc.id || `call_${Math.random().toString(36).slice(2, 10)}`,
          name: fn.name,
          rawArgs: typeof fn.arguments === "string" ? fn.arguments : JSON.stringify(parsedArgs),
          arguments: parsedArgs
        });
      }
    }

    return {
      content: typeof msg.content === "string" ? msg.content : "",
      toolCalls
    };
  }

  async callAnthropic(base, model, key, messages, tools) {
    const endpoint = base.endsWith("/messages") ? base : `${base}/messages`;
    const systemParts = [];
    const anthMessages = [];

    for (const m of messages) {
      if (m.role === "system") {
        systemParts.push(m.content);
      } else if (m.role === "user") {
        anthMessages.push({ role: "user", content: m.content });
      } else if (m.role === "assistant") {
        const blocks = [];
        if (m.content) blocks.push({ type: "text", text: m.content });
        if (Array.isArray(m.tool_calls)) {
          for (const tc of m.tool_calls) {
            let input = {};
            try {
              input = JSON.parse(tc.function.arguments || "{}");
            } catch {
              input = {};
            }
            blocks.push({ type: "tool_use", id: tc.id, name: tc.function.name, input });
          }
        }
        anthMessages.push({ role: "assistant", content: blocks.length ? blocks : m.content || "" });
      } else if (m.role === "tool") {
        anthMessages.push({
          role: "user",
          content: [{ type: "tool_result", tool_use_id: m.tool_call_id, content: m.content }]
        });
      }
    }

    const anthTools = (tools || []).map((t) => ({
      name: t.function.name,
      description: t.function.description,
      input_schema: t.function.parameters || { type: "object", properties: {} }
    }));

    const payload = {
      model,
      max_tokens: 1024,
      system: systemParts.join("\n\n"),
      messages: anthMessages
    };
    if (anthTools.length) {
      payload.tools = anthTools;
    }

    const resp = await fetch(endpoint, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "x-api-key": key,
        "anthropic-version": "2023-06-01",
        "anthropic-dangerous-direct-browser-access": "true"
      },
      body: JSON.stringify(payload)
    });

    if (!resp.ok) {
      const errBody = await resp.text().catch(() => "");
      throw new Error(`Anthropic API answered HTTP ${resp.status}: ${errBody.slice(0, 220)}`);
    }

    const data = await resp.json();
    let content = "";
    const toolCalls = [];
    for (const block of data?.content || []) {
      if (block.type === "text") content += block.text;
      if (block.type === "tool_use") {
        toolCalls.push({
          id: block.id,
          name: block.name,
          rawArgs: JSON.stringify(block.input || {}),
          arguments: block.input || {}
        });
      }
    }
    return { content, toolCalls };
  }

  /**
   * Zero-Key Live OSV.dev Guided Demo Mode:
   * Runs the exact 4-agent delegation workflow locally in the browser with REAL live OSV.dev + npm/PyPI fetches!
   */
  async runZeroKeyDemoTurn(userMessage) {
    this.emit("mode", { mode: "zero-key-demo" });
    const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

    // Step 1: patchpulse_coordinator inspects workspace & parses any packages in userMessage
    this.emit("agent-active", { agent: "patchpulse_coordinator", depth: 0 });
    const mentioned = extractPackagesFromText(userMessage);
    if (mentioned.length) {
      workspace.addPackages(mentioned);
    }

    const wsTool = this.actions.get("website_get_workspace_state");
    this.emit("tool-call", {
      agent: "patchpulse_coordinator",
      tool: "website_get_workspace_state",
      effect: "read",
      arguments: {}
    });
    const wsState = await wsTool.execute({});
    this.emit("tool-result", {
      agent: "patchpulse_coordinator",
      tool: "website_get_workspace_state",
      status: "succeeded",
      result: { packages: wsState.packages.length, workspaceId: wsState.workspaceId }
    });

    const targets = mentioned.length ? mentioned : wsState.packages;
    if (!targets.length) {
      return {
        ok: true,
        mode: "zero-key-demo",
        text: "No packages are loaded in the workspace yet. Click a preset pack (e.g., `lodash@4.17.20`) or paste your `package.json` / `requirements.txt` on the left!"
      };
    }

    const wantsExport = /\b(export|seal|download|attest)\b/i.test(userMessage);
    const osvResults = [];
    const regResults = [];

    // Step 2: Delegate to osv_cve_inspector (LIVE api.osv.dev/v1/query calls!)
    this.emit("agent-delegate", {
      from: "patchpulse_coordinator",
      to: "osv_cve_inspector",
      request: `Query live OSV.dev CVEs for ${targets.map((p) => `${p.name}@${p.version} (${p.ecosystem})`).join(", ")}`,
      passedSlyKeys: ["workspace_id", "ecosystem_hint"]
    });
    this.emit("agent-active", { agent: "osv_cve_inspector", depth: 1 });
    await sleep(180);

    const osvAction = this.actions.get("website_query_osv_vulnerabilities");
    for (const pkg of targets) {
      const args = { packageName: pkg.name, version: pkg.version, ecosystem: pkg.ecosystem };
      this.emit("tool-call", { agent: "osv_cve_inspector", tool: "website_query_osv_vulnerabilities", effect: "read", arguments: args });
      const res = await osvAction.execute(args);
      this.emit("tool-result", {
        agent: "osv_cve_inspector",
        tool: "website_query_osv_vulnerabilities",
        status: res.ok ? "succeeded" : "error",
        result: res.ok
          ? { source: res.source, vulns: res.vulnerabilityCount, highest: res.highestSeverity, minFixed: res.minFixedVersion }
          : res
      });
      osvResults.push(res);
    }
    this.emit("agent-return", { from: "osv_cve_inspector", to: "patchpulse_coordinator", preview: `Scanned ${targets.length} packages via OSV.dev` });

    // Step 3: Delegate to upgrade_path_planner (LIVE npm / PyPI registry calls!)
    this.emit("agent-delegate", {
      from: "patchpulse_coordinator",
      to: "upgrade_path_planner",
      request: `Inspect safe patched versions, breaking-change risk & SPDX licenses for ${targets.map((p) => p.name).join(", ")}`,
      passedSlyKeys: ["workspace_id", "ecosystem_hint"]
    });
    this.emit("agent-active", { agent: "upgrade_path_planner", depth: 1 });
    await sleep(180);

    const regAction = this.actions.get("website_inspect_package_registry");
    for (let i = 0; i < targets.length; i += 1) {
      const pkg = targets[i];
      const osv = osvResults[i];
      const args = {
        packageName: pkg.name,
        ecosystem: pkg.ecosystem,
        currentVersion: pkg.version,
        minFixedVersion: osv?.minFixedVersion || ""
      };
      this.emit("tool-call", { agent: "upgrade_path_planner", tool: "website_inspect_package_registry", effect: "read", arguments: args });
      const res = await regAction.execute(args);
      this.emit("tool-result", {
        agent: "upgrade_path_planner",
        tool: "website_inspect_package_registry",
        status: res.ok ? "succeeded" : "error",
        result: res.ok
          ? { source: res.source, recommended: res.recommendedVersion, risk: res.breakingRisk, license: res.license }
          : res
      });
      regResults.push(res);
    }
    this.emit("agent-return", { from: "upgrade_path_planner", to: "patchpulse_coordinator", preview: `Computed safe upgrades & SPDX license checks` });

    // Step 4: Delegate to remediation_brief_writer
    this.emit("agent-delegate", {
      from: "patchpulse_coordinator",
      to: "remediation_brief_writer",
      request: `Synthesize severity matrix, manifest upgrade diff, and PR checklist for ${targets.length} audited dependencies`,
      passedSlyKeys: ["workspace_id", "ecosystem_hint"]
    });
    this.emit("agent-active", { agent: "remediation_brief_writer", depth: 1 });
    await sleep(160);

    const briefMarkdown = this.composeGuidedMarkdown(targets, osvResults, regResults);
    const totalVulns = osvResults.reduce((sum, r) => sum + (r.vulnerabilityCount || 0), 0);
    const draftTitle = `PatchPulse Triage Brief — ${targets.map((p) => p.name).join(", ")}`;

    const saveAction = this.actions.get("website_save_remediation_draft");
    const saveArgs = {
      title: draftTitle,
      ecosystem: targets[0].ecosystem,
      summary: `Audited ${targets.length} package(s) via live OSV.dev & registry lookups; discovered ${totalVulns} advisory match(es).`,
      markdown: briefMarkdown
    };
    this.emit("tool-call", { agent: "remediation_brief_writer", tool: "website_save_remediation_draft", effect: "write", arguments: { title: draftTitle, ecosystem: saveArgs.ecosystem } });
    const saved = await saveAction.execute(saveArgs);
    this.emit("tool-result", { agent: "remediation_brief_writer", tool: "website_save_remediation_draft", status: "succeeded", result: saved });

    let exportNote = "";
    if (wantsExport) {
      const exportAction = this.actions.get("website_export_remediation_report");
      const exportArgs = {
        title: draftTitle,
        format: /\bjson\b/i.test(userMessage) ? "json" : "markdown",
        notes: "Generated via PatchPulse Zero-Key Live OSV.dev Triage",
        includeSbom: true
      };
      this.emit("tool-call", { agent: "remediation_brief_writer", tool: "website_export_remediation_report", effect: "irreversible", arguments: exportArgs });
      const approved = await this.onConfirmAction({
        action: "export_remediation_report",
        toolName: "website_export_remediation_report",
        effect: "irreversible",
        destination: "This browser (SHA-256 local file export)",
        arguments: exportArgs
      });
      if (approved) {
        const expRes = await exportAction.execute(exportArgs);
        this.emit("tool-result", { agent: "remediation_brief_writer", tool: "website_export_remediation_report", status: "succeeded", result: expRes });
        exportNote = `\n\n> **Exported & Sealed:** \`${expRes.receipt.filename}\` (SHA-256: \`${expRes.receipt.sha256.slice(0, 16)}…\`)`;
      } else {
        this.emit("tool-result", { agent: "remediation_brief_writer", tool: "website_export_remediation_report", status: "cancelled", result: { ok: false, status: "cancelled" } });
        exportNote = "\n\n> **Export cancelled:** You declined the confirmation dialog; no file was exported.";
      }
    }

    this.emit("agent-return", { from: "remediation_brief_writer", to: "patchpulse_coordinator", preview: "Remediation brief drafted & saved to workspace" });
    this.emit("agent-active", { agent: "patchpulse_coordinator", depth: 0 });
    this.emit("agent-done", { agent: "patchpulse_coordinator", depth: 0 });

    return {
      ok: true,
      mode: "zero-key-demo",
      text: `${briefMarkdown}${exportNote}\n\n_Executed in **Zero-Key Live OSV.dev Mode** (live public CORS queries to \`api.osv.dev\` & package registries). Add a BYOK API key above at any time to run the same 4-agent Neuro SAN graph on your own LLM._`
    };
  }

  composeGuidedMarkdown(targets, osvResults, regResults) {
    const lines = [
      "### PatchPulse Live Multi-Agent Triage Report",
      "",
      "| Package | Ecosystem | CVEs | Highest | Safe Target | Risk | SPDX License | Source |",
      "| --- | --- | ---: | --- | --- | --- | --- | --- |"
    ];

    const npmUpgrades = [];
    const pyUpgrades = [];
    const cargoUpgrades = [];
    const advisoryBullets = [];

    for (let i = 0; i < targets.length; i += 1) {
      const pkg = targets[i];
      const osv = osvResults[i] || {};
      const reg = regResults[i] || {};
      const cves = osv.vulnerabilityCount ?? 0;
      const highest = osv.highestSeverity || "NONE";
      const targetVer = reg.recommendedVersion || osv.minFixedVersion || pkg.version;
      const risk = reg.breakingRisk || "UNKNOWN";
      const lic = reg.license || "UNKNOWN";
      const src = osv.source === "live-osv.dev" ? "Live OSV.dev" : (osv.source || "Checked");

      lines.push(
        `| \`${pkg.name}@${pkg.version}\` | ${pkg.ecosystem} | ${cves} | **${highest}** | \`${targetVer}\` | ${risk} | ${lic} | ${src} |`
      );

      if (pkg.ecosystem === "npm") npmUpgrades.push(`    "${pkg.name}": "^${targetVer}"`);
      if (pkg.ecosystem === "PyPI") pyUpgrades.push(`${pkg.name}>=${targetVer}`);
      if (pkg.ecosystem === "crates.io") cargoUpgrades.push(`${pkg.name} = "${targetVer}"`);

      if (osv.vulnerabilities && osv.vulnerabilities.length) {
        const top = osv.vulnerabilities.slice(0, 3);
        for (const v of top) {
          const aliasText = v.aliases?.length ? ` (${v.aliases.slice(0, 2).join(", ")})` : "";
          const fixText = v.fixedVersions?.length ? ` — fixed in \`${v.fixedVersions[0]}\`` : "";
          advisoryBullets.push(`- **${v.severity}** \`${v.id}\`${aliasText} on \`${pkg.name}@${pkg.version}\`: ${v.summary}${fixText}`);
        }
      } else {
        advisoryBullets.push(`- **CLEAN** \`${pkg.name}@${pkg.version}\`: 0 known advisories returned by OSV.dev.`);
      }
    }

    lines.push("", "#### Key Advisories Discovered (`osv_cve_inspector`)", ...advisoryBullets);

    lines.push("", "#### Recommended Manifest Upgrade Snippet (`remediation_brief_writer`)");
    if (npmUpgrades.length) {
      lines.push("```json", "{", '  "dependencies": {', npmUpgrades.join(",\n"), "  }", "}", "```");
    }
    if (pyUpgrades.length) {
      lines.push("```txt", ...pyUpgrades, "```");
    }
    if (cargoUpgrades.length) {
      lines.push("```toml", "[dependencies]", ...cargoUpgrades, "```");
    }

    lines.push(
      "",
      "#### PR Verification Checklist",
      "- [ ] Regenerate lockfile and run full automated test suite",
      "- [ ] Review changelog for any `MAJOR` version upgrades flagged by `upgrade_path_planner`",
      "- [ ] Confirm SPDX license compatibility (`PERMISSIVE` vs copyleft notices)",
      "- [ ] Re-scan updated manifest in PatchPulse to verify 0 CRITICAL/HIGH advisories"
    );

    return lines.join("\n");
  }
}
