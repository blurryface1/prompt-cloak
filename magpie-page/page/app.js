(function initPromptShieldApp() {
  const tokenMeta = document.querySelector('meta[name="shield-ui-token"]');
  const UI_TOKEN = tokenMeta ? tokenMeta.getAttribute("content") || "" : "";
  const REVEAL_SECONDS = 15;
  const TOKEN_REGEX = new RegExp("\u2039PS:[A-Z]+_\\d+\\u203a", "g");

  const revealTimers = new Map();
  let currentVaultItems = [];
  let configProviders = [];
  let probeById = new Map();
  let editingProviderId = null;
  let currentPrivacyReady = false;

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

  function slugifyId(text, existingIds) {
    const base =
      String(text || "")
        .toLowerCase()
        .replace(/[^a-z0-9]+/g, "-")
        .replace(/^-+|-+$/g, "")
        .slice(0, 32) || "provider";
    let candidate = base;
    let seq = 2;
    while (existingIds.has(candidate)) {
      candidate = `${base}-${seq}`;
      seq += 1;
    }
    return candidate;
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

  function normalizePriorities(list) {
    return list.map((item, idx) => ({
      ...item,
      priority: (idx + 1) * 10,
    }));
  }

  async function persistProviders(nextList, extraPayload = {}) {
    const fb = document.getElementById("overview-feedback");
    hideEl(fb);
    const normalized = normalizePriorities(nextList);
    const { ok, data } = await apiFetch("./api/providers", {
      method: "POST",
      body: JSON.stringify({ providers: normalized, ...extraPayload }),
    });
    if (!ok || !data.ok) {
      showAlert(fb, data.error || "保存渠道配置失败", "error");
      return false;
    }
    configProviders = Array.isArray(data.providers) ? data.providers : normalized;
    showAlert(fb, "检测渠道配置已原子保存并热重载生效。", "ok");
    await refreshStatus();
    return true;
  }

  function openProviderEditor(provider) {
    editingProviderId = provider ? provider.id : null;
    document.getElementById("provider-editor-title").textContent = provider
      ? `编辑渠道：${provider.name}`
      : "新增检测渠道";
    document.getElementById("prov-name").value = provider ? provider.name : "";
    document.getElementById("prov-model").value = provider ? provider.model : "";
    document.getElementById("prov-url").value = provider ? provider.base_url : "";
    document.getElementById("prov-key-env").value = provider ? provider.api_key_env || "" : "";
    document.getElementById("prov-secrets-bin").value = provider ? provider.secrets_bin || "" : "";
    document.getElementById("prov-timeout").value =
      provider && provider.timeout_s != null ? String(provider.timeout_s) : "";
    document.getElementById("prov-id").value = provider ? provider.id : "";
    document.getElementById("provider-editor").classList.remove("hidden");
  }

  function closeProviderEditor() {
    editingProviderId = null;
    document.getElementById("provider-editor").classList.add("hidden");
  }

  async function saveProviderFromEditor() {
    const fb = document.getElementById("overview-feedback");
    const name = document.getElementById("prov-name").value.trim();
    const model = document.getElementById("prov-model").value.trim();
    const baseUrl = document.getElementById("prov-url").value.trim();
    const apiKeyEnv = document.getElementById("prov-key-env").value.trim();
    const secretsBin = document.getElementById("prov-secrets-bin").value.trim();
    const timeoutRaw = document.getElementById("prov-timeout").value.trim();
    let id = document.getElementById("prov-id").value.trim().toLowerCase();

    if (!name || !model || !baseUrl) {
      showAlert(fb, "请填写渠道名称、模型 ID 和 Base URL。", "warn");
      return;
    }
    const existingIds = new Set(
      configProviders.filter((p) => p.id !== editingProviderId).map((p) => p.id)
    );
    if (!id) {
      id = slugifyId(name, existingIds);
    }

    const entry = {
      id,
      name,
      base_url: baseUrl,
      model,
      enabled: editingProviderId
        ? Boolean((configProviders.find((p) => p.id === editingProviderId) || {}).enabled ?? true)
        : true,
      priority: (configProviders.length + 1) * 10,
      api_key_env: apiKeyEnv,
      secrets_bin: secretsBin,
    };
    if (timeoutRaw) {
      entry.timeout_s = Number(timeoutRaw);
    }

    const next = editingProviderId
      ? configProviders.map((p) => (p.id === editingProviderId ? { ...entry, priority: p.priority } : p))
      : [...configProviders, entry];

    const btn = document.getElementById("btn-save-provider");
    btn.disabled = true;
    try {
      const saved = await persistProviders(next);
      if (saved) closeProviderEditor();
    } finally {
      btn.disabled = false;
    }
  }

  function renderProvidersTable() {
    const tbody = document.getElementById("providers-tbody");
    tbody.textContent = "";
    if (!configProviders.length) {
      const tr = document.createElement("tr");
      const td = document.createElement("td");
      td.colSpan = 5;
      td.className = "empty-cell";
      td.textContent = "未配置大模型检测渠道，当前仅使用「静态规则 + 历史密码本」纯静态模式。";
      tr.appendChild(td);
      tbody.appendChild(tr);
      return;
    }

    configProviders.forEach((prov, index) => {
      const probe = probeById.get(prov.id);
      const tr = document.createElement("tr");
      if (!prov.enabled) tr.className = "row-disabled";

      const tdPrio = document.createElement("td");
      const prioSpan = document.createElement("span");
      prioSpan.className = "pill pill-neutral mono";
      prioSpan.textContent = `#${index + 1}`;
      tdPrio.appendChild(prioSpan);

      const tdName = document.createElement("td");
      const titleDiv = document.createElement("div");
      titleDiv.className = "provider-title";
      titleDiv.textContent = prov.name;
      const subDiv = document.createElement("div");
      subDiv.className = "provider-sub mono";
      subDiv.textContent = `${prov.model}${prov.api_key_env ? ` · env:${prov.api_key_env}` : ""}`;
      tdName.append(titleDiv, subDiv);

      const tdUrl = document.createElement("td");
      const urlCode = document.createElement("code");
      urlCode.className = "mono";
      urlCode.textContent = prov.base_url;
      tdUrl.appendChild(urlCode);

      const tdStatus = document.createElement("td");
      const statusPill = document.createElement("span");
      if (!prov.enabled) {
        setPill(statusPill, "已停用", "neutral");
      } else if (probe && probe.ok) {
        setPill(statusPill, `在线 · ${probe.latency_ms}ms`, "ok");
      } else if (probe) {
        setPill(statusPill, `离线 (${probe.detail})`, "warn");
      } else {
        setPill(statusPill, "待探测", "neutral");
      }
      tdStatus.appendChild(statusPill);

      const tdAct = document.createElement("td");
      const wrap = document.createElement("div");
      wrap.className = "row-actions";

      const btnUp = document.createElement("button");
      btnUp.type = "button";
      btnUp.className = "btn btn-ghost";
      btnUp.textContent = "↑";
      btnUp.title = "提高优先级";
      btnUp.disabled = index === 0;
      btnUp.addEventListener("click", () => {
        const next = [...configProviders];
        [next[index - 1], next[index]] = [next[index], next[index - 1]];
        persistProviders(next);
      });

      const btnDown = document.createElement("button");
      btnDown.type = "button";
      btnDown.className = "btn btn-ghost";
      btnDown.textContent = "↓";
      btnDown.title = "降低优先级";
      btnDown.disabled = index === configProviders.length - 1;
      btnDown.addEventListener("click", () => {
        const next = [...configProviders];
        [next[index], next[index + 1]] = [next[index + 1], next[index]];
        persistProviders(next);
      });

      const btnToggle = document.createElement("button");
      btnToggle.type = "button";
      btnToggle.className = "btn btn-ghost";
      btnToggle.textContent = prov.enabled ? "停用" : "启用";
      btnToggle.addEventListener("click", () => {
        const next = configProviders.map((p) =>
          p.id === prov.id ? { ...p, enabled: !p.enabled } : p
        );
        persistProviders(next);
      });

      const btnEdit = document.createElement("button");
      btnEdit.type = "button";
      btnEdit.className = "btn btn-ghost";
      btnEdit.textContent = "编辑";
      btnEdit.addEventListener("click", () => openProviderEditor(prov));

      const btnDel = document.createElement("button");
      btnDel.type = "button";
      btnDel.className = "btn btn-danger";
      btnDel.textContent = "删除";
      btnDel.addEventListener("click", () => {
        const next = configProviders.filter((p) => p.id !== prov.id);
        persistProviders(next);
      });

      wrap.append(btnUp, btnDown, btnToggle, btnEdit, btnDel);
      tdAct.appendChild(wrap);
      tr.append(tdPrio, tdName, tdUrl, tdStatus, tdAct);
      tbody.appendChild(tr);
    });
  }

  async function toggleMagpiePrivacy() {
    const fb = document.getElementById("overview-feedback");
    const btn = document.getElementById("btn-privacy-toggle");
    hideEl(fb);
    btn.disabled = true;
    const nextEnabled = !currentPrivacyReady;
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

  async function refreshStatus() {
    const modePill = document.getElementById("mode-pill");
    setPill(modePill, "探测中…", "neutral");
    const [statusRes, provRes] = await Promise.all([
      apiFetch("./api/status"),
      apiFetch("./api/providers"),
    ]);
    if (!statusRes.ok || !statusRes.data.ok) {
      setPill(modePill, "服务异常", "err");
      return;
    }
    const data = statusRes.data;
    const probedList = Array.isArray(data.providers) ? data.providers : [];
    probeById = new Map(probedList.map((p) => [p.id, p]));
    if (provRes.ok && provRes.data.ok && Array.isArray(provRes.data.providers)) {
      configProviders = provRes.data.providers;
    } else {
      configProviders = probedList;
    }

    const activeProv = probedList.find((p) => p.id === data.active_provider_id);
    if (activeProv) {
      setPill(modePill, `大模型检测 · ${activeProv.name}`, "ok");
      setPill(document.getElementById("active-provider-badge"), `在线 · ${activeProv.latency_ms}ms`, "ok");
      document.getElementById("active-provider-name").textContent = activeProv.name;
      document.getElementById("active-provider-meta").textContent = `${activeProv.model} @ ${activeProv.base_url}`;
    } else if (data.effective_mode === "strict_blocked") {
      setPill(modePill, "严格阻断（无可用渠道）", "err");
      setPill(document.getElementById("active-provider-badge"), "已阻断", "err");
      document.getElementById("active-provider-name").textContent = "无可用大模型渠道";
      document.getElementById("active-provider-meta").textContent = "Fail-Closed：外发请求将被安全拦停";
    } else {
      setPill(modePill, "静态规则兜底模式", "warn");
      setPill(document.getElementById("active-provider-badge"), "静态兜底", "warn");
      document.getElementById("active-provider-name").textContent = "静态规则 + 历史密码本";
      document.getElementById("active-provider-meta").textContent =
        configProviders.length === 0 ? "未配置大模型渠道（纯静态运行）" : "当前所有启用渠道均离线，已自动降级";
    }

    const pr = data.privacy_rules_status || {};
    currentPrivacyReady = Boolean(pr.ready);
    const privBtn = document.getElementById("btn-privacy-toggle");
    privBtn.disabled = !pr.plugin_installed;
    privBtn.className = currentPrivacyReady ? "btn btn-secondary btn-compact" : "btn btn-primary btn-compact";
    privBtn.textContent = !pr.plugin_installed
      ? "未安装规则包"
      : currentPrivacyReady
        ? "点击暂停"
        : "一键开启";
    document.getElementById("privacy-state-main").textContent = currentPrivacyReady
      ? "已开启（全局无感）"
      : pr.plugin_installed
        ? "已暂停"
        : "未挂载";

    setPill(document.getElementById("vault-epoch-badge"), `epoch ${data.rules_epoch}`, "neutral");
    document.getElementById("vault-count").textContent = `${data.mapping_count} 条`;
    setPill(
      document.getElementById("agy-badge"),
      data.antigravity_plugin_present ? "Antigravity 插件就绪" : "未检测到 Antigravity 插件",
      data.antigravity_plugin_present ? "ok" : "warn"
    );

    const offlineSel = document.getElementById("offline-mode-select");
    if (data.offline_mode === "strict_fail_closed" || data.offline_mode === "static_fallback") {
      offlineSel.value = data.offline_mode;
    }

    renderProvidersTable();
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
        [`命中渠道: ${data.backend_used}`, data.degraded ? "warn" : "ok"],
        [`替换: ${data.replaced_count} 处`, "neutral"],
        [`新令牌: ${data.new_tokens_created}`, "neutral"],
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
      if (!ok || !data.ok) return;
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
    for (const token of Array.from(revealTimers.keys())) clearRevealTimer(token);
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
    setPill(document.getElementById("rules-count-pill"), `自定义 ${data.count} 条`, data.valid ? "ok" : "err");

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
  document.getElementById("btn-privacy-toggle").addEventListener("click", toggleMagpiePrivacy);
  document.getElementById("btn-show-add-provider").addEventListener("click", () => openProviderEditor(null));
  document.getElementById("btn-cancel-provider").addEventListener("click", closeProviderEditor);
  document.getElementById("btn-save-provider").addEventListener("click", saveProviderFromEditor);
  document.getElementById("offline-mode-select").addEventListener("change", async (e) => {
    await persistProviders(configProviders, { offline_mode: e.target.value });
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
