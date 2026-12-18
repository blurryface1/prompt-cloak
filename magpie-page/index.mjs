import { startUiServer } from "./lib/ui_server.mjs";

const DEFAULT_UI_PORT = 3462;
let activeHandle = null;

function resolvePort(options) {
  const raw = options?.uiPort;
  if (raw === undefined || raw === null || raw === "") {
    return DEFAULT_UI_PORT;
  }
  const parsed = Number(raw);
  if (!Number.isInteger(parsed) || parsed < 0 || parsed > 65535) {
    return DEFAULT_UI_PORT;
  }
  return parsed;
}

function readShieldProviderOptions(input) {
  try {
    const fn = input?.magpie?.options;
    if (typeof fn === "function") {
      const opts = fn("shield");
      if (opts && typeof opts === "object") {
        return {
          strict_fail_closed: Boolean(opts.strict_fail_closed),
          fallback_mac_llm: Boolean(opts.fallback_mac_llm),
          strict_blacklist:
            opts.strict_blacklist === undefined ? true : Boolean(opts.strict_blacklist),
          source: "magpie_live",
        };
      }
    }
  } catch {
    // Fallback to default values when provider is not registered in this host.
  }
  return null;
}

export default {
  id: "prompt-shield-page",
  async server(input, options) {
    if (activeHandle) {
      return {};
    }
    const port = resolvePort(options);
    try {
      activeHandle = await startUiServer({
        port,
        getProviderOptions: () => readShieldProviderOptions(input),
        unrefServer: true,
      });
    } catch (err) {
      if (err && err.code === "EADDRINUSE") {
        // Another long-lived host instance already holds the UI port.
        return {};
      }
      throw err;
    }
    return {};
  },
};
