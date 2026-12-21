// Lightweight nsdeploy-actions-v1 read-only cross-origin bridge handler.
import { registerActions } from "./bridge-actions.js";

const registry = new Map();
registerActions({
  register(def) {
    if (def && typeof def.name === "string" && def.effect === "read") {
      registry.set(def.name, def);
    }
  }
});

function callerAllowed(def, origin) {
  const list = Array.isArray(def.callerOrigins) ? def.callerOrigins : [];
  return list.includes("*") || list.includes(origin);
}

window.addEventListener("message", async (event) => {
  const msg = event.data;
  if (!msg || typeof msg !== "object" || msg.protocol !== "nsdeploy-actions-v1") return;
  const replyTarget = event.ports && event.ports[0] ? event.ports[0] : event.source;
  const respond = (payload) => {
    if (event.ports && event.ports[0]) {
      event.ports[0].postMessage(payload);
    } else if (replyTarget && typeof replyTarget.postMessage === "function") {
      replyTarget.postMessage(payload, event.origin || "*");
    }
  };

  if (msg.type === "list") {
    const actions = [];
    for (const def of registry.values()) {
      if (callerAllowed(def, event.origin)) {
        actions.push({
          name: def.name,
          description: def.description,
          effect: def.effect,
          inputSchema: def.inputSchema
        });
      }
    }
    respond({ protocol: "nsdeploy-actions-v1", id: msg.id, ok: true, actions });
    return;
  }

  if (msg.type === "invoke") {
    const def = registry.get(msg.action);
    if (!def || !callerAllowed(def, event.origin)) {
      respond({ protocol: "nsdeploy-actions-v1", id: msg.id, ok: false, error: `Action "${msg.action}" not available.` });
      return;
    }
    try {
      const result = await def.execute(msg.arguments || {});
      respond({ protocol: "nsdeploy-actions-v1", id: msg.id, ok: true, status: "succeeded", result });
    } catch (err) {
      respond({ protocol: "nsdeploy-actions-v1", id: msg.id, ok: false, status: "error", error: err.message });
    }
  }
});

if (window.parent && window.parent !== window) {
  window.parent.postMessage({ protocol: "nsdeploy-actions-v1", type: "ready" }, "*");
}
