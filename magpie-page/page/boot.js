(async function boot() {
  const statusEl = document.getElementById("boot-status");
  const DEFAULT_PORT = 3462;
  const BRIDGE_TIMEOUT_MS = 1500;

  function setStatus(text) {
    if (statusEl) statusEl.textContent = text;
  }

  function withTimeout(promise, ms, fallbackValue) {
    if (!promise || typeof promise.then !== "function") {
      return Promise.resolve(promise);
    }
    let timer = null;
    return Promise.race([
      Promise.resolve(promise).finally(() => {
        if (timer !== null) clearTimeout(timer);
      }),
      new Promise((resolve) => {
        timer = setTimeout(() => resolve(fallbackValue), ms);
      }),
    ]);
  }

  let lang = String(navigator.language || "zh").toLowerCase().startsWith("zh") ? "zh" : "en";
  let theme =
    window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches
      ? "dark"
      : "light";
  let port = DEFAULT_PORT;
  let serviceUrl = "";

  try {
    const info = await withTimeout(window.magpie?.ready, BRIDGE_TIMEOUT_MS, null);
    if (info && typeof info.lang === "string" && info.lang) {
      lang = info.lang;
    }
    if (info && typeof info.dark === "boolean") {
      theme = info.dark ? "dark" : "light";
    }
  } catch {
    // Keep detected defaults when bridge handshake fails.
  }

  try {
    const opts = await withTimeout(window.magpie?.options?.get?.(), BRIDGE_TIMEOUT_MS, null);
    const customPort = Number(opts?.uiPort);
    if (Number.isInteger(customPort) && customPort > 0 && customPort <= 65535) {
      port = customPort;
    }
  } catch {
    // Keep default port.
  }

  // Only use window.magpie.service when running under HTTP/HTTPS reverse proxy (magpie web).
  // In macOS desktop Wails mode, location.href uses wails:// so we connect directly to 127.0.0.1:<port>.
  try {
    const rawService = window.magpie?.service;
    if (typeof rawService === "string" && rawService.trim()) {
      const resolved = new URL(rawService.trim(), window.location.href);
      if (resolved.protocol === "http:" || resolved.protocol === "https:") {
        serviceUrl = resolved.href;
      }
    }
  } catch {
    // Desktop mode uses loopback directly.
  }

  let target = serviceUrl || `http://127.0.0.1:${port}/`;
  try {
    const u = new URL(target, window.location.href);
    if (!u.pathname.endsWith("/")) u.pathname += "/";
    u.searchParams.set("lang", lang);
    u.searchParams.set("theme", theme);
    target = u.href;
  } catch {
    const sep = target.includes("?") ? "&" : "?";
    target = `${target}${sep}lang=${encodeURIComponent(lang)}&theme=${encodeURIComponent(theme)}`;
  }

  setStatus("已就绪，正在打开 Prompt Shield 控制台…");

  function navigateNow() {
    try {
      window.location.replace(target);
    } catch {
      // Meta refresh handles navigation fallback.
    }
  }

  // Insert meta refresh fallback for WKWebView before calling location.replace.
  const meta = document.createElement("meta");
  meta.httpEquiv = "refresh";
  meta.content = `1;url=${target}`;
  document.head.appendChild(meta);

  try {
    if (typeof window.magpie?.onVisibility === "function") {
      window.magpie.onVisibility((visible) => {
        if (visible) navigateNow();
      });
    }
  } catch {
    // Ignore optional visibility hook errors.
  }

  setTimeout(navigateNow, 120);
})();
