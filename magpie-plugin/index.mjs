// Magpie native Bun Provider Plugin entrypoint (must export ONLY plugin functions).

import { ShieldBlockedError } from "./lib/bridge.mjs";
import { defaultVaultPath, loadTokenMap } from "./lib/readonly_vault.mjs";
import { sanitizeChatPayload } from "./lib/sanitizer.mjs";
import { createSseRestoreStream, restoreCompletionJson } from "./lib/stream.mjs";

const PROVIDER_ID = "shield";
const HOP_HEADER = "x-prompt-shield-hop";
const NAMESPACE_HEADER = "x-prompt-shield-namespace";
const UPSTREAM_BASE = process.env.PROMPT_SHIELD_UPSTREAM_URL || "http://127.0.0.1:3425/v1";

const EXPOSED_MODELS = [
  { id: "auto/deepseek-v4.1-flash", name: "Shield · DeepSeek V4.1 Flash", context: 128000, output: 16384 },
  { id: "auto/claude-sonnet-5-5", name: "Shield · Claude Sonnet 5.5", context: 200000, output: 16384 },
  { id: "auto/claude-opus-5-5", name: "Shield · Claude Opus 5.5", context: 200000, output: 16384 },
  { id: "auto/gpt-6.2-astra", name: "Shield · GPT-6.2 Astra", context: 200000, output: 16384 },
  { id: "group/never-stuck", name: "Shield · 永不卡住", context: 200000, output: 16384 },
];

function jsonErrorResponse(status, code, message) {
  return new Response(
    JSON.stringify({
      error: { message, type: "prompt_shield_error", code },
    }),
    { status, headers: { "content-type": "application/json; charset=utf-8" } }
  );
}

export async function PromptShieldPlugin({ magpie } = {}) {
  const readOption = (key, fallback) => {
    const val = magpie?.options?.(PROVIDER_ID)?.[key];
    return typeof val === "boolean" ? val : fallback;
  };

  return {
    config: async (cfg) => {
      cfg.provider ??= {};
      const models = Object.fromEntries(
        EXPOSED_MODELS.map((m) => [
          m.id,
          {
            id: m.id,
            name: m.name,
            api: { id: m.id, url: UPSTREAM_BASE, npm: "@ai-sdk/openai-compatible" },
            limit: { context: m.context, output: m.output },
          },
        ])
      );
      cfg.provider[PROVIDER_ID] = {
        name: "Prompt Shield",
        npm: "@ai-sdk/openai-compatible",
        api: UPSTREAM_BASE,
        models,
      };
    },
    auth: {
      provider: PROVIDER_ID,
      maxConcurrency: 1,
      methods: [
        {
          type: "api",
          label: "Enable local Prompt-Shield (enter any local label, e.g. local-shield)",
        },
      ],
      options: [
        {
          key: "strict_fail_closed",
          label: "Strict Fail-Closed when Windows offline",
          description:
            "Off (default): fall back to static rules + Vault history when Windows LLM is offline. On: block outbound requests with 503 whenever local LLM is unreachable.",
          labels: { zh: "Windows 离线时严格阻断" },
          descriptions: {
            zh: "关闭（默认）：Windows 未开机时自动降级为静态词典与历史密码本兜底过滤；开启：Windows 离线时直接阻断外发（503），适合整理陌生新视频防漏检。",
          },
          default: false,
        },
        {
          key: "fallback_mac_llm",
          label: "Fallback to running Mac local-llm",
          description:
            "When Windows is unreachable, use Mac 127.0.0.1:8081 if already started (never auto-starts local-llm).",
          labels: { zh: "自动备援已启动的 Mac 本地模型" },
          descriptions: {
            zh: "Windows 不可达且本机 Mac local-llm (:8081) 已手动启动时自动切换接管（绝不静默拉起占内存）。",
          },
          default: false,
        },
        {
          key: "strict_blacklist",
          label: "Strict blacklist re-check",
          description: "Verify configured blacklist terms do not remain unredacted before forwarding.",
          labels: { zh: "严格黑名单二次复检" },
          descriptions: {
            zh: "外发前二次检查是否存在未替换的高危黑名单词，命中即阻断。",
          },
          default: true,
        },
      ],
      async loader() {
        return {
          baseURL: UPSTREAM_BASE,
          apiKey: "local-shield",
          async fetch(input, init) {
            const url = input instanceof Request ? input.url : String(input);
            const method = (init?.method || (input instanceof Request ? input.method : "POST")).toUpperCase();
            const headers = new Headers(input instanceof Request ? input.headers : init?.headers);

            if (headers.get(HOP_HEADER)) {
              return jsonErrorResponse(400, "loop_detected", "Recursive Prompt-Shield hop blocked");
            }
            if (method !== "POST" || !url.replace(/\/+$/, "").endsWith("/chat/completions")) {
              return jsonErrorResponse(
                501,
                "unsupported_endpoint",
                `Prompt-Shield only supports POST /chat/completions (got ${method} ${url})`
              );
            }

            const rawBody =
              typeof init?.body === "string"
                ? init.body
                : input instanceof Request
                  ? await input.clone().text()
                  : "";
            let parsed;
            try {
              parsed = JSON.parse(rawBody);
            } catch {
              return jsonErrorResponse(400, "invalid_json", "Request body is not valid JSON");
            }

            const namespace = (headers.get(NAMESPACE_HEADER) || "").trim() || "default";
            const dbPath = defaultVaultPath();
            let sanitized;
            try {
              sanitized = await sanitizeChatPayload(parsed, {
                providerId: PROVIDER_ID,
                vaultPath: dbPath,
                namespace,
                strictFailClosed: readOption("strict_fail_closed", false),
                fallbackMacLlm: readOption("fallback_mac_llm", false),
                strictBlacklist: readOption("strict_blacklist", true),
                signal: init?.signal,
              });
            } catch (err) {
              if (err instanceof ShieldBlockedError) {
                return jsonErrorResponse(err.status, err.code, err.message);
              }
              return jsonErrorResponse(
                503,
                "fail_closed_unexpected_error",
                `Outbound request blocked: ${err?.name || "Error"}`
              );
            }

            const forwardHeaders = new Headers(headers);
            forwardHeaders.set("content-type", "application/json");
            forwardHeaders.set(HOP_HEADER, "1");
            forwardHeaders.delete("content-length");

            const upstreamResp = await fetch(url, {
              method: "POST",
              headers: forwardHeaders,
              body: JSON.stringify(sanitized.payload),
              signal: init?.signal,
            });
            if (upstreamResp.status >= 400) {
              return upstreamResp;
            }

            const tokenMap = loadTokenMap(dbPath, namespace);
            const respHeaders = new Headers(upstreamResp.headers);
            respHeaders.set(
              "x-prompt-shield-mode",
              sanitized.degraded ? "static_fallback" : sanitized.hadPending ? "llm" : "cache"
            );

            const ctype = (upstreamResp.headers.get("content-type") || "").toLowerCase();
            if ((sanitized.payload.stream || ctype.includes("text/event-stream")) && upstreamResp.body) {
              const restoredStream = upstreamResp.body.pipeThrough(createSseRestoreStream(tokenMap));
              return new Response(restoredStream, { status: upstreamResp.status, headers: respHeaders });
            }

            const rawRespText = await upstreamResp.text();
            try {
              const respJson = JSON.parse(rawRespText);
              const restored = restoreCompletionJson(respJson, tokenMap);
              respHeaders.delete("content-length");
              return new Response(JSON.stringify(restored), {
                status: upstreamResp.status,
                headers: respHeaders,
              });
            } catch {
              return new Response(rawRespText, { status: upstreamResp.status, headers: respHeaders });
            }
          },
        };
      },
    },
  };
}
