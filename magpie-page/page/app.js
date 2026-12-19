(function initPromptShieldApp() {
  const tokenMeta = document.querySelector('meta[name="shield-ui-token"]');
  const UI_TOKEN = tokenMeta ? tokenMeta.getAttribute("content") || "" : "";
  const REVEAL_SECONDS = 15;
  const TOKEN_REGEX = new RegExp("\u2039PS:[A-Z]+_\\d+\\u203a", "g");

  const revealTimers = new Map();
  let currentVaultItems = [];

  function applyTheme() {
    const params = new URLSearchParams(window.location.search);
    const paramTheme = params.get("theme");
    if (paramTheme === "dark" || paramTheme === "light") {
      document.documentElement.setAttribute("data-theme", paramTheme);
      return;
    }
    const dark = window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches;
    document.documentElement.setAttribute("data-theme", dark ? "dark" : "light");
  }

  async function apiFetch(relPath, options = {}) {
    const headers = {
      "X-Shield-UI-Token": UI_TOKEN,
      ...(options.headers || {}),
    };
    if (options.body !== undefined) {
      headers["Content-Type"] = "application/json";
    }
    const resp = await fetch(relPath, {
      ...options,
      headers,
      cache: "no-store",
    });
    const data = await resp.json().catch(() => ({ ok: false, error: `HTTP ${resp.status}` }));
    return { status: resp.status, ok: resp.ok, data };
  }

  function setPill(el, text, variant) {
    el.textContent = text;
    el.className = `pill pill-${variant}`;
  }

  function showAlert(el, message, variant) {
    el.textContent = message;
    el.className = `alert alert-${variant}`;
  }

  function hideEl(el) {
    el.classList.add("hidden");
  }

  function renderHighlightedText(container, text) {
    container.textContent = "";
    let cursor = 0;
    TOKEN_REGEX.lastIndex = 0;
    let match = TOKEN_REGEX.exec(text);
    while (match) {
      if (match.index > cursor) {
        container.appendChild(document.createTextNode(text.slice(cursor, match.index)));
      }
      const span = document.createElement("span");
      span.className = "token-pill";
      span.textContent = match[0];
      container.appendChild(span);
      cursor = match.index + match[0].length;
      match = TOKEN_REGEX.exec(text);
    }
    if (cursor < text.length) {
      container.appendChild(document.createTextNode(text.slice(cursor)));
    }
  }

  async function toggleMagpiePrivacy(nextEnabled, btn) {
    const fb = document.getElementById("overview-feedback");
    hideEl(fb);
    btn.disabled = true;
    try {
      const { ok, data } = await apiFetch("./api/privacy-toggle", {
        method: "POST",
        body: JSON.stringify({ enabled: nextEnabled }),
      });
      if (!ok || !data.ok) {
        showAlert(fb, data.error || "切换全局脱敏状态失败", "error");
        return;
      }
      showAlert(
        fb,
        nextEnabled
          ? "已开启 Magpie 全局无感脱敏（与 Privacy & Security 同步生效）"
          : "已暂停脱敏斗篷规则包（Magpie 原有密钥脱敏不受影响）",
        "ok"
      );
      await refreshStatus();
    } finally {
      btn.disabled = false;
    }
  }

  function renderProviderSwitches(opts, privacyRules) {
    const host = document.getElementById("provider-switches");
    host.textContent = "";
    const pr = privacyRules || {};
    const defs = [
      {
        name: "Magpie 全局无感脱敏",
        on: Boolean(pr.ready),
        toggleable: Boolean(pr.plugin_installed),
        desc: pr.ready
          ? "已生效：所有经 Magpie 的模型自动双向脱敏与流式还原"
          : pr.plugin_installed
            ? "已暂停或未开总闸：点击按钮即可一键开启"
            : "未挂载 magpie-privacy-rules 插件",
      },
      {
        name: "二级语义备援节点",
        on: Boolean(opts.fallback_mac_llm),
        toggleable: false,
        desc: opts.fallback_mac_llm
          ? "已开启：主节点离线时自动切换至二级备援（如飞牛 ONNX）"
          : "关闭：主节点离线后直接降级静态规则",
      },
      {
        name: "离线严格阻断策略",
        on: Boolean(opts.strict_fail_closed),
        toggleable: false,
        desc: opts.strict_fail_closed
          ? "已开启：双节点离线时返回 Fail-Closed 阻断外发"
          : "关闭（默认）：双节点离线时自动降级静态词典兜底",
      },
    ];
    for (const item of defs) {
      const box = document.createElement("div");
      box.className = "switch-item";
      const top = document.createElement("div");
      top.className = "switch-top";
      const title = document.createElement("span");
      title.className = "switch-name";
      title.textContent = item.name;
      top.appendChild(title);
      if (item.toggleable) {
        const btn = document.createElement("button");
        btn.type = "button";
        btn.className = item.on ? "btn btn-secondary" : "btn btn-primary";
        btn.style.padding = "3px 10px";
        btn.style.fontSize = "12px";
        btn.textContent = item.on ? "已开启 · 点击暂停" : "已暂停 · 点击开启";
        btn.addEventListener("click", () => toggleMagpiePrivacy(!item.on, btn));
        top.appendChild(btn);
      } else {
        const badge = document.createElement("span");
        badge.className = `pill ${item.on ? "pill-ok" : "pill-neutral"}`;
        badge.textContent = item.on ? "开启" : "关闭";
        top.appendChild(badge);
      }
      const desc = document.createElement("div");
      desc.className = "switch-desc";
      desc.textContent = item.desc;
      box.append(top, desc);
      host.appendChild(box);
    }
  }

  async function refreshStatus() {
    const modePill = document.getElementById("mode-pill");
    setPill(modePill, "探测中…", "neutral");
    const { ok, data } = await apiFetch("./api/status");
    if (!ok || !data.ok) {
      setPill(modePill, "服务异常", "err");
      return;
    }
    const win = data.backend.windows;
    const mac = data.backend.mac_fallback;
    const modeLabels = {
      windows_llm: ["主节点语义模式", "ok"],
      mac_fallback: ["二级备援语义模式", "ok"],
      static_fallback: ["离线静态兜底模式", "warn"],
      strict_blocked: ["严格阻断（双节点离线）", "err"],
    };
    const [modeText, modeVar] = modeLabels[data.effective_mode] || ["未知状态", "neutral"];
    setPill(modePill, modeText, modeVar);

    setPill(document.getElementById("win-badge"), win.ok ? `在线 · ${win.latency_ms}ms` : "离线", win.ok ? "ok" : "warn");
    document.getElementById("win-model").textContent = win.model || "qwen3-vl-8b";
    document.getElementById("win-meta").textContent = `${win.url} (${win.detail})`;

    setPill(
      document.getElementById("mac-badge"),
      mac.ok ? `在线 · ${mac.latency_ms}ms` : "未启动",
      mac.ok ? "ok" : "neutral"
    );
    document.getElementById("mac-model").textContent = mac.model || "local-llm";
    document.getElementById("mac-meta").textContent = `${mac.url} (${mac.detail})`;

    setPill(document.getElementById("vault-epoch-badge"), `epoch ${data.rules_epoch}`, "neutral");
    document.getElementById("vault-count").textContent = `${data.mapping_count} 条`;

    const agyBadge = document.getElementById("agy-badge");
    setPill(
      agyBadge,
      data.antigravity_plugin_present ? "Antigravity 插件已就绪" : "未检测到 Antigravity 插件",
      data.antigravity_plugin_present ? "ok" : "warn"
    );

    renderProviderSwitches(data.provider_options || {}, data.privacy_rules_status || {});
  }

  async function runSandboxTest() {
    const inputEl = document.getElementById("sandbox-input");
    const modeEl = document.getElementById("sandbox-mode");
    const btn = document.getElementById("btn-run-sandbox");
    const errEl = document.getElementById("sandbox-error");
    const resWrap = document.getElementById("sandbox-result");
    const text = inputEl.value;
    if (!text.trim()) {
      showAlert(errEl, "请先输入一段需要测试脱敏的文本。", "warn");
      return;
    }
    hideEl(errEl);
    btn.disabled = true;
    btn.textContent = "试跑中…";
    try {
      const { ok, data } = await apiFetch("./api/test-sanitize", {
        method: "POST",
        body: JSON.stringify({
          text,
          offline_mode: modeEl.value,
          sandbox_only: true,
        }),
      });
      if (!ok || !data.ok) {
        hideEl(resWrap);
        showAlert(errEl, `${data.code || "Error"}: ${data.message || data.error || "试跑失败"}`, "error");
        return;
      }
      resWrap.classList.remove("hidden");
      const metaEl = document.getElementById("sandbox-meta");
      metaEl.textContent = "";
      const tags = [
        [`后端: ${data.backend_used}`, data.degraded ? "warn" : "ok"],
        [`命中: ${data.replaced_count} 处`, "neutral"],
        [`新生成令牌: ${data.new_tokens_created}`, "neutral"],
        [`耗时: ${data.elapsed_ms} ms`, "neutral"],
        [data.roundtrip_exact ? "100% 字符级精确还原" : "还原存在差异", data.roundtrip_exact ? "ok" : "err"],
      ];
      for (const [label, variant] of tags) {
        const pill = document.createElement("span");
        pill.className = `pill pill-${variant}`;
        pill.textContent = label;
        metaEl.appendChild(pill);
      }
      renderHighlightedText(document.getElementById("sandbox-sanitized"), data.sanitized_text);
      document.getElementById("sandbox-restored").textContent = data.restored_text;
    } finally {
      btn.disabled = false;
      btn.textContent = "运行沙盒试跑";
    }
  }

  function clearRevealTimer(token) {
    const existing = revealTimers.get(token);
    if (existing) {
      clearInterval(existing);
      revealTimers.delete(token);
    }
  }

  function maskCell(cell, rawLength) {
    cell.textContent = "";
    const masked = document.createElement("span");
    masked.className = "masked-text";
    masked.textContent = `•••••• (${rawLength} 字)`;
    cell.appendChild(masked);
  }

  async function toggleReveal(item, rawCell, revealBtn) {
    if (revealTimers.has(item.token)) {
      clearRevealTimer(item.token);
      maskCell(rawCell, item.raw_length);
      revealBtn.textContent = "显示";
      return;
    }
    revealBtn.disabled = true;
    try {
      const qs = new URLSearchParams({ token: item.token });
      const { ok, data } = await apiFetch(`./api/vault/reveal?${qs.toString()}`);
      if (!ok || !data.ok) {
        return;
      }
      rawCell.textContent = "";
      const span = document.createElement("span");
      span.className = "revealed-text";
      span.textContent = data.raw;
      rawCell.appendChild(span);

      let left = REVEAL_SECONDS;
      revealBtn.textContent = `隐藏 (${left}s)`;
      const timer = setInterval(() => {
        left -= 1;
        if (left <= 0) {
          clearRevealTimer(item.token);
          maskCell(rawCell, item.raw_length);
          revealBtn.textContent = "显示";
        } else {
          revealBtn.textContent = `隐藏 (${left}s)`;
        }
      }, 1000);
      revealTimers.set(item.token, timer);
    } finally {
      revealBtn.disabled = false;
    }
  }

  function renderVaultTable(items) {
    const tbody = document.getElementById("vault-tbody");
    for (const token of Array.from(revealTimers.keys())) {
      clearRevealTimer(token);
    }
    tbody.textContent = "";
    if (!items.length) {
      const tr = document.createElement("tr");
      const td = document.createElement("td");
      td.colSpan = 5;
      td.className = "empty-cell";
      td.textContent = "当前条件下暂无密码本词条";
      tr.appendChild(td);
      tbody.appendChild(tr);
      return;
    }
    for (const item of items) {
      const tr = document.createElement("tr");

      const tdToken = document.createElement("td");
      const tokSpan = document.createElement("span");
      tokSpan.className = "token-pill mono";
      tokSpan.textContent = item.token;
      tdToken.appendChild(tokSpan);

      const tdCat = document.createElement("td");
      tdCat.textContent = item.category;

      const tdSrc = document.createElement("td");
      tdSrc.textContent = item.source;

      const tdRaw = document.createElement("td");
      maskCell(tdRaw, item.raw_length);

      const tdAct = document.createElement("td");
      const actWrap = document.createElement("div");
      actWrap.className = "row-actions";

      const btnReveal = document.createElement("button");
      btnReveal.type = "button";
      btnReveal.className = "btn btn-ghost";
      btnReveal.textContent = "显示";
      btnReveal.addEventListener("click", () => toggleReveal(item, tdRaw, btnReveal));

      const btnDel = document.createElement("button");
      btnDel.type = "button";
      btnDel.className = "btn btn-danger";
      btnDel.textContent = "删除";
      btnDel.addEventListener("click", () => removeVaultEntry(item.token));

      actWrap.append(btnReveal, btnDel);
      tdAct.appendChild(actWrap);
      tr.append(tdToken, tdCat, tdSrc, tdRaw, tdAct);
      tbody.appendChild(tr);
    }
  }

  async function loadVault() {
    const q = document.getElementById("vault-search").value.trim();
    const category = document.getElementById("vault-filter-cat").value;
    const source = document.getElementById("vault-filter-source").value;
    const params = new URLSearchParams();
    if (q) params.set("q", q);
    if (category) params.set("category", category);
    if (source) params.set("source", source);
    const { ok, data } = await apiFetch(`./api/vault?${params.toString()}`);
    if (!ok || !data.ok) {
      showAlert(document.getElementById("vault-feedback"), data.error || "加载密码本失败", "error");
      return;
    }
    currentVaultItems = data.items || [];
    renderVaultTable(currentVaultItems);
  }

  async function addVaultEntry(event) {
    if (event && typeof event.preventDefault === "function") event.preventDefault();
    const termInput = document.getElementById("vault-new-term");
    const catInput = document.getElementById("vault-new-cat");
    const fb = document.getElementById("vault-feedback");
    const term = termInput.value.trim();
    if (!term) return;
    const { ok, data } = await apiFetch("./api/vault/add", {
      method: "POST",
      body: JSON.stringify({ term, category: catInput.value }),
    });
    if (!ok || !data.ok) {
      showAlert(fb, data.error || "新增失败", "error");
      return;
    }
    termInput.value = "";
    showAlert(fb, `已录入词条并分配令牌 ${data.token}（已自动刷新缓存代次）`, "ok");
    await Promise.all([loadVault(), refreshStatus()]);
  }

  async function removeVaultEntry(token) {
    const fb = document.getElementById("vault-feedback");
    const { ok, data } = await apiFetch("./api/vault/remove", {
      method: "POST",
      body: JSON.stringify({ target: token }),
    });
    if (!ok || !data.ok) {
      showAlert(fb, data.error || "删除失败", "error");
      return;
    }
    showAlert(fb, `已移除 ${token} 并递增 rules_epoch 刷新缓存`, "ok");
    await Promise.all([loadVault(), refreshStatus()]);
  }

  async function loadStaticRules() {
    const fb = document.getElementById("rules-feedback");
    hideEl(fb);
    const { ok, data } = await apiFetch("./api/static-rules");
    if (!ok || !data.ok) {
      showAlert(fb, data.error || "读取静态规则失败", "error");
      return;
    }
    document.getElementById("rules-path").textContent = data.path;
    document.getElementById("rules-editor").value = data.content || "";
    setPill(
      document.getElementById("rules-count-pill"),
      `自定义 ${data.count} 条`,
      data.valid ? "ok" : "err"
    );

    const strip = document.getElementById("builtin-summary");
    strip.textContent = "";
    const summary = data.builtin_summary || {};
    const totalPill = document.createElement("span");
    totalPill.className = "pill pill-neutral";
    totalPill.textContent = `内置兜底规则共 ${summary.total || 0} 条（字面 ${summary.literal_count || 0} · 正则 ${summary.regex_count || 0}）`;
    strip.appendChild(totalPill);
    for (const [cat, cnt] of Object.entries(summary.by_category || {})) {
      const p = document.createElement("span");
      p.className = "pill pill-neutral";
      p.textContent = `${cat}: ${cnt}`;
      strip.appendChild(p);
    }
  }

  async function submitStaticRules(validateOnly) {
    const content = document.getElementById("rules-editor").value;
    const fb = document.getElementById("rules-feedback");
    const { ok, data } = await apiFetch("./api/static-rules", {
      method: "POST",
      body: JSON.stringify({ content, validate_only: validateOnly }),
    });
    if (!ok || !data.ok) {
      const lines = (data.errors || []).map((e) => `第 ${e.line} 行：${e.message}`).join("\n");
      showAlert(fb, lines || data.error || "规则校验未通过，未写入磁盘", "error");
      return;
    }
    setPill(document.getElementById("rules-count-pill"), `自定义 ${data.count} 条`, "ok");
    showAlert(
      fb,
      validateOnly
        ? `语法校验通过，共 ${data.count} 条有效规则。`
        : `校验通过并已原子写入（权限 0600），共 ${data.count} 条有效规则。`,
      "ok"
    );
  }

  function bindTabs() {
    const tabs = document.querySelectorAll(".tab");
    const panels = document.querySelectorAll(".panel");
    tabs.forEach((tab) => {
      tab.addEventListener("click", () => {
        const name = tab.getAttribute("data-tab");
        tabs.forEach((t) => {
          const active = t === tab;
          t.classList.toggle("is-active", active);
          t.setAttribute("aria-selected", active ? "true" : "false");
        });
        panels.forEach((p) => {
          p.classList.toggle("is-active", p.id === `panel-${name}`);
        });
        if (name === "vault") loadVault();
        if (name === "rules") loadStaticRules();
      });
    });
  }

  applyTheme();
  bindTabs();

  document.getElementById("btn-refresh-all").addEventListener("click", () => {
    refreshStatus();
    loadVault();
  });
  document.getElementById("btn-run-sandbox").addEventListener("click", runSandboxTest);
  document.getElementById("btn-reload-vault").addEventListener("click", loadVault);
  document.getElementById("btn-vault-add").addEventListener("click", addVaultEntry);
  document.getElementById("vault-new-term").addEventListener("keydown", (e) => {
    if (e.key === "Enter") addVaultEntry(e);
  });
  document.getElementById("vault-search").addEventListener("input", loadVault);
  document.getElementById("vault-filter-cat").addEventListener("change", loadVault);
  document.getElementById("vault-filter-source").addEventListener("change", loadVault);
  document.getElementById("btn-validate-rules").addEventListener("click", () => submitStaticRules(true));
  document.getElementById("btn-save-rules").addEventListener("click", () => submitStaticRules(false));

  refreshStatus();
  loadVault();
  loadStaticRules();
})();
