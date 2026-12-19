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

export default {
  id: "prompt-shield-page",
  async server(_input, options) {
    if (activeHandle) {
      return {};
    }
    const port = resolvePort(options);
    try {
      activeHandle = await startUiServer({
        port,
        unrefServer: true,
      });
    } catch (err) {
      if (err && err.code === "EADDRINUSE") {
        return {};
      }
      throw err;
    }
    return {};
  },
};
