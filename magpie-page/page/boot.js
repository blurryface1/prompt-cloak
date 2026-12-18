(async function boot() {
  const statusEl = document.getElementById("boot-status");
  const DEFAULT_PORT = 3462;

  function setStatus(text) {
    if (statusEl) statusEl.textContent = text;
  }

  let lang = "zh";
  let theme = window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
  let port = DEFAULT_PORT;
  let serviceBase = "";

  try {
    if (window.magpie && window.magpie.ready) {
      const info = await window.magpie.ready;
      if (info && info.lang) lang = String(info.lang);
      if (info && typeof info.dark === "boolean") {
        theme = info.dark ? "dark" : "light";
      }
    }
    if (window.magpie && window.magpie.options && typeof window.magpie.options.get === "function") {
      const opts = await window.magpie.options.get();
      const customPort = Number(opts && opts.uiPort);
      if (Number.isInteger(customPort) && customPort > 0 && customPort <= 65535) {
        port = customPort;
      }
    }
    if (window.magpie && typeof window.magpie.service === "string" && window.magpie.service.trim()) {
      serviceBase = window.magpie.service.trim();
    }
  } catch {
    // Proceed with defaults when bridge info is unavailable.
  }

  const base = serviceBase
    ? serviceBase.endsWith("/") ? serviceBase : `${serviceBase}/`
    : `http://127.0.0.1:${port}/`;
  const params = new URLSearchParams({ lang, theme });
  const target = `${base}?${params.toString()}`;

  setStatus("正在进入 Prompt Shield 控制台…");
  window.location.replace(target);
})();
