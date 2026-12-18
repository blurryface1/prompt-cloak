// Request payload validation, cache lookup, and batch redaction delegation.

import { existsSync, readFileSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";

import { ShieldBlockedError, sanitizeBatchViaCore } from "./bridge.mjs";
import { defaultVaultPath, lookupCachedMessage } from "./readonly_vault.mjs";

const TOKEN_STRIP_RE = /‹PS:(?:THEME|STYLE|ROLE|SCENE|TAG|NAME|MISC)_\d{3,}›/g;

function loadBlacklistTerms() {
  const cfgPath =
    process.env.PROMPT_SHIELD_CONFIG || join(homedir(), ".config", "prompt-shield", "config.json");
  if (!existsSync(cfgPath)) return [];
  try {
    const raw = JSON.parse(readFileSync(cfgPath, "utf8"));
    return Array.isArray(raw?.blacklist_terms) ? raw.blacklist_terms.filter((t) => typeof t === "string" && t) : [];
  } catch {
    return [];
  }
}

function hasResidualBlacklist(text, blacklistTerms) {
  if (!blacklistTerms.length) return false;
  const stripped = text.replace(TOKEN_STRIP_RE, "");
  return blacklistTerms.some((term) => stripped.includes(term));
}

function collectSchemaSlots(schema, register) {
  if (Array.isArray(schema)) {
    schema.forEach((item) => collectSchemaSlots(item, register));
    return;
  }
  if (!schema || typeof schema !== "object") return;
  for (const [key, val] of Object.entries(schema)) {
    if ((key === "description" || key === "title" || key === "default") && typeof val === "string") {
      register("tool_def", val, (next) => {
        schema[key] = next;
      });
    } else if ((key === "examples" || key === "enum") && Array.isArray(val)) {
      val.forEach((item, idx) => {
        if (typeof item === "string") {
          register("tool_def", item, (next) => {
            val[idx] = next;
          });
        } else {
          collectSchemaSlots(item, register);
        }
      });
    } else {
      collectSchemaSlots(val, register);
    }
  }
}

function collectJsonArgSlots(value, register) {
  if (Array.isArray(value)) {
    value.forEach((item, idx) => {
      if (typeof item === "string") {
        register("tool_args", item, (next) => {
          value[idx] = next;
        });
      } else {
        collectJsonArgSlots(item, register);
      }
    });
    return;
  }
  if (value && typeof value === "object") {
    for (const [k, v] of Object.entries(value)) {
      if (typeof v === "string") {
        register("tool_args", v, (next) => {
          value[k] = next;
        });
      } else {
        collectJsonArgSlots(v, register);
      }
    }
  }
}

export async function sanitizeChatPayload(payload, opts = {}) {
  const providerId = opts.providerId || "shield";
  if (!payload || typeof payload !== "object") {
    throw new ShieldBlockedError("invalid_json", "Request body must be a JSON object", 400);
  }
  const model = typeof payload.model === "string" ? payload.model.trim() : "";
  if (!model) {
    throw new ShieldBlockedError("invalid_model", "Missing model field", 400);
  }
  if (model.startsWith(`${providerId}/`)) {
    throw new ShieldBlockedError("loop_detected", "Refusing recursive shield/* model request", 400);
  }
  if (!Array.isArray(payload.messages)) {
    throw new ShieldBlockedError("invalid_messages", "messages must be an array", 400);
  }

  const cloned = structuredClone(payload);
  const dbPath = opts.vaultPath || defaultVaultPath();
  const namespace = opts.namespace || "default";
  const blacklistTerms = opts.strictBlacklist !== false ? loadBlacklistTerms() : [];
  const pending = [];
  const setters = new Map();
  const finalizers = [];
  let seq = 0;

  const register = (role, text, setter) => {
    if (!text || !text.trim()) return;
    const cached = lookupCachedMessage(dbPath, namespace, role, text);
    if (cached !== null && !hasResidualBlacklist(cached, blacklistTerms)) {
      setter(cached);
      return;
    }
    const id = `s_${++seq}`;
    pending.push({ id, role, text });
    setters.set(id, setter);
  };

  for (const msg of cloned.messages) {
    if (!msg || typeof msg !== "object") {
      throw new ShieldBlockedError("invalid_message", "Each message must be an object", 400);
    }
    const role = String(msg.role || "user");
    if (typeof msg.content === "string") {
      register(role, msg.content, (next) => {
        msg.content = next;
      });
    } else if (Array.isArray(msg.content)) {
      for (const part of msg.content) {
        if (!part || typeof part !== "object" || part.type !== "text" || typeof part.text !== "string") {
          throw new ShieldBlockedError(
            "unsupported_multimodal_content",
            `Blocked non-text content part (${part?.type}) under Fail-Closed policy`,
            400
          );
        }
        register(role, part.text, (next) => {
          part.text = next;
        });
      }
    } else if (msg.content !== null && msg.content !== undefined) {
      throw new ShieldBlockedError("unsupported_content_type", "Unsupported content type", 400);
    }

    if (Array.isArray(msg.tool_calls)) {
      for (const tc of msg.tool_calls) {
        const rawArgs = tc?.function?.arguments;
        if (typeof rawArgs !== "string" || !rawArgs.trim()) continue;
        try {
          const parsedArgs = JSON.parse(rawArgs);
          collectJsonArgSlots(parsedArgs, register);
          finalizers.push(() => {
            tc.function.arguments = JSON.stringify(parsedArgs);
          });
        } catch {
          register("tool_args", rawArgs, (next) => {
            tc.function.arguments = next;
          });
        }
      }
    }
  }

  if (Array.isArray(cloned.tools)) {
    for (const tool of cloned.tools) {
      const fn = tool?.function;
      if (!fn || typeof fn !== "object") continue;
      if (typeof fn.description === "string") {
        register("tool_def", fn.description, (next) => {
          fn.description = next;
        });
      }
      if (fn.parameters) {
        collectSchemaSlots(fn.parameters, register);
      }
    }
  }

  let degraded = false;
  if (pending.length > 0) {
    const batchRes = await sanitizeBatchViaCore(pending, {
      namespace,
      offlineMode: opts.strictFailClosed ? "strict_fail_closed" : "static_fallback",
      fallbackMacLlm: Boolean(opts.fallbackMacLlm),
      strictBlacklist: opts.strictBlacklist !== false,
      signal: opts.signal,
    });
    degraded = batchRes.degraded;
    for (const item of batchRes.items) {
      const fn = setters.get(item.id);
      if (fn) fn(item.sanitized_text);
    }
  }
  for (const run of finalizers) run();
  return { payload: cloned, degraded, hadPending: pending.length > 0 };
}
