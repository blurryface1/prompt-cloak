import { startUiServer } from "./lib/ui_server.mjs";

const DEFAULT_UI_PORT = 3462;
const RETRY_DELAYS_MS = [200, 400, 800, 1500, 2500, 4000, 6000];
let activeHandle = null;
let retryTimer = null;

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

function scheduleHandoverRetry(port, attempt = 0) {
  if (activeHandle || attempt >= RETRY_DELAYS_MS.length) {
    return;
  }
  const delay = RETRY_DELAYS_MS[attempt];
  retryTimer = setTimeout(async () => {
    retryTimer = null;
    if (activeHandle) return;
    try {
      activeHandle = await startUiServer({ port, unrefServer: true });
    } catch (err) {
      if (err && err.code === "EADDRINUSE") {
        scheduleHandoverRetry(port, attempt + 1);
      }
    }
  }, delay);
  if (typeof retryTimer.unref === "function") {
    retryTimer.unref();
  }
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
        // Handle Magpie update/restart handover where the old plugin-host releases the port shortly after.
        scheduleHandoverRetry(port, 0);
        return {};
      }
      throw err;
    }
    return {};
  },
};
